#include "aead.h"

#include <algorithm>
#include <atomic>
#include <compare>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <span>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

namespace fish_aead
{
namespace
{
constexpr std::size_t SessionSize = 16;
constexpr std::size_t TimestampSize = 6;
constexpr std::size_t CounterSize = 8;
constexpr std::size_t HeaderSize = SessionSize + TimestampSize + CounterSize;
constexpr std::size_t TagSize = 16;
constexpr std::size_t MaxWireSize = HeaderSize + MaxPlaintextLength + TagSize;
constexpr std::size_t ReplayWindowSize = 64;
constexpr std::string_view Base64url = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

using Session = std::array<unsigned char, SessionSize>;
using Header = std::span<const unsigned char, HeaderSize>;
using CipherContext = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using Kdf = std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)>;
using KdfContext = std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)>;

struct ErrorQueueScope
{
	const bool marked = ERR_set_mark() == 1;

	~ErrorQueueScope()
	{
		// mIRC uses the same libcrypto and may have its own thread-local errors.
		if (marked)
			ERR_pop_to_mark();
		else
			ERR_clear_error();
	}
};

template <std::size_t N>
struct SensitiveBytes
{
	std::array<unsigned char, N> bytes{};
	~SensitiveBytes() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
};

using Digest = std::array<unsigned char, 32>;

struct SendState
{
	Session session{};
	std::uint64_t nextCounter = 0;
	bool exhausted = false;
};

struct ReplayWindow
{
	std::uint64_t highest;
	std::uint64_t seen;
};

struct Epoch
{
	ReplayWindow window;
	// Newest authenticated timestamp. Once it leaves the freshness window,
	// every frame of this epoch is stale and the epoch can be forgotten.
	std::int64_t newestTimestamp;
	std::list<Session>::iterator recent;
};

struct KeyReplay
{
	std::map<Session, Epoch> epochs;
	// Most recently used session first.
	std::list<Session> recent;

	void Erase(std::map<Session, Epoch>::iterator epoch)
	{
		recent.erase(epoch->second.recent);
		epochs.erase(epoch);
	}
};

struct State
{
	std::mutex mutex;
	// Sending state is per conversation key so that unrelated conversations
	// and networks never observe the same session ID.
	std::map<Digest, SendState> senders;
	// Every session this process has used to send, under any key.
	std::set<Session> ownSessions;
	// Replay state per conversation key, so that one conversation cannot
	// displace the state of another.
	std::map<Digest, KeyReplay> replay;
};

#ifdef FISH_AEAD_TEST
// Test executables simulate separate processes with independent states.
std::array<State, 2> testStates;
std::atomic<std::size_t> testPeer = 0;

State& CurrentState()
{
	return testStates[testPeer.load()];
}
#else
State& CurrentState()
{
	static State state;
	return state;
}
#endif

#ifdef FISH_AEAD_TEST
constexpr std::int64_t SystemClock = INT64_MIN;
std::atomic<std::int64_t> testClock = SystemClock;
#endif

// Unix time in seconds, or a negative value if it cannot be represented on the wire.
std::int64_t Now()
{
#ifdef FISH_AEAD_TEST
	if (const auto fixed = testClock.load(); fixed != SystemClock)
		return fixed;
#endif
	const auto now = static_cast<std::int64_t>(std::time(nullptr));
	return now >= 0 && now < (std::int64_t{1} << (8 * TimestampSize)) ? now : -1;
}

std::int64_t HeaderTimestamp(Header header)
{
	std::int64_t timestamp = 0;
	for (const auto byte : header.subspan<SessionSize, TimestampSize>())
		timestamp = (timestamp << 8) | byte;
	return timestamp;
}

bool Fresh(std::int64_t timestamp, std::int64_t now)
{
	return now >= 0 && timestamp >= now - FreshnessWindowSeconds && timestamp <= now + FreshnessWindowSeconds;
}

bool KeyDigest(const Key& key, Digest& digest)
{
	// Index in-memory state without retaining the conversation key itself.
	std::size_t digestLength = 0;
	return EVP_Q_digest(nullptr, "SHA256", nullptr, key.data(), key.size(), digest.data(), &digestLength) == 1
		&& digestLength == digest.size();
}

bool ReserveHeader(const Key& key, std::span<unsigned char, HeaderSize> header)
{
	Digest digest;
	const auto now = Now();
	if (now < 0 || !KeyDigest(key, digest))
		return false;
	auto& state = CurrentState();
	const std::lock_guard lock(state.mutex);
	auto found = state.senders.find(digest);
	if (found == state.senders.end())
	{
		// Create a random session lazily, the first time this key is used to send.
		SendState fresh;
		if (RAND_bytes(fresh.session.data(), static_cast<int>(fresh.session.size())) != 1)
			return false;
		found = state.senders.emplace(digest, fresh).first;
		state.ownSessions.insert(fresh.session);
	}
	auto& sender = found->second;
	if (sender.exhausted)
		return false;

	std::copy(sender.session.begin(), sender.session.end(), header.begin());
	for (std::size_t i = 0; i < TimestampSize; ++i)
		header[SessionSize + TimestampSize - 1 - i] = static_cast<unsigned char>(now >> (8 * i));
	for (std::size_t i = 0; i < CounterSize; ++i)
		header[HeaderSize - 1 - i] = static_cast<unsigned char>(sender.nextCounter >> (8 * i));
	// Reserve before encryption and burn the value on any subsequent failure.
	if (sender.nextCounter == UINT64_MAX)
		sender.exhausted = true;
	else
		++sender.nextCounter;
	return true;
}

bool AcceptCounter(const Key& key, Header header)
{
	Session session;
	std::copy_n(header.begin(), SessionSize, session.begin());
	Digest digest;
	if (!KeyDigest(key, digest))
		return false;
	std::uint64_t counter = 0;
	for (const auto byte : header.last<CounterSize>())
		counter = (counter << 8) | byte;
	const auto timestamp = HeaderTimestamp(header);
	const auto now = Now();

	// Only authenticated, valid messages reach this lock or consume an epoch slot.
	auto& state = CurrentState();
	const std::lock_guard lock(state.mutex);
	// A relay can reflect our own frames back to us. Nobody else uses our
	// sessions, so a frame carrying one of them never comes from a peer.
	if (state.ownSessions.contains(session))
		return false;

	auto& replay = state.replay[digest];
	for (auto epoch = replay.epochs.begin(); epoch != replay.epochs.end();)
	{
		const auto current = epoch++;
		if (!Fresh(current->second.newestTimestamp, now))
			replay.Erase(current);
	}

	const auto found = replay.epochs.find(session);
	if (found == replay.epochs.end())
	{
		// Every holder of the key can create sessions at will. Evict the least
		// recently used epoch instead of refusing new sessions for everyone.
		if (replay.epochs.size() >= MaxReplayEpochsPerKey)
		{
			const auto oldest = replay.epochs.find(replay.recent.back());
			replay.Erase(oldest);
		}
		replay.recent.push_front(session);
		replay.epochs.emplace(session, Epoch{ReplayWindow{counter, 1}, timestamp, replay.recent.begin()});
		return true;
	}

	auto& epoch = found->second;
	auto& window = epoch.window;
	if (counter > window.highest)
	{
		const auto delta = counter - window.highest;
		window.seen = delta < ReplayWindowSize ? (window.seen << delta) | 1 : 1;
		window.highest = counter;
	}
	else
	{
		const auto delta = window.highest - counter;
		if (delta >= ReplayWindowSize)
			return false;
		const auto mask = std::uint64_t{1} << delta;
		if ((window.seen & mask) != 0)
			return false;
		window.seen |= mask;
	}
	epoch.newestTimestamp = std::max(epoch.newestTimestamp, timestamp);
	replay.recent.splice(replay.recent.begin(), replay.recent, epoch.recent);
	return true;
}

bool DeriveTrafficKey(const Key& key, Header header, Key& trafficKey)
{
	const Kdf kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr), EVP_KDF_free);
	if (!kdf)
		return false;
	const KdfContext context(EVP_KDF_CTX_new(kdf.get()), EVP_KDF_CTX_free);
	if (!context)
		return false;

	char digest[] = "SHA256";
	char info[] = "FiSH-AEAD1 traffic";
	int mode = EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND;
	const OSSL_PARAM params[] = {
		OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
		OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode),
		OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<unsigned char*>(key.data()), key.size()),
		OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<unsigned char*>(header.data()), SessionSize),
		OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info, sizeof(info) - 1),
		OSSL_PARAM_construct_end()
	};
	return EVP_KDF_derive(context.get(), trafficKey.data(), trafficKey.size(), params) == 1;
}

bool InitCipher(EVP_CIPHER_CTX* context, const Key& trafficKey, Header header, bool encrypt)
{
	std::array<unsigned char, 4 + CounterSize> nonce{};
	const auto counter = header.last<CounterSize>();
	std::copy(counter.begin(), counter.end(), nonce.begin() + 4);
	int unused = 0;
	return EVP_CipherInit_ex2(context, EVP_chacha20_poly1305(), trafficKey.data(), nonce.data(), encrypt, nullptr) == 1
		&& EVP_CipherUpdate(context, nullptr, &unused, reinterpret_cast<const unsigned char*>(Marker.data()),
			static_cast<int>(Marker.size())) == 1
		&& EVP_CipherUpdate(context, nullptr, &unused, header.data(), static_cast<int>(header.size())) == 1;
}

std::string Encode(std::span<const unsigned char> bytes)
{
	std::string frame(Marker);
	frame.reserve(Marker.size() + (4 * bytes.size() + 2) / 3);
	std::uint32_t bits = 0;
	unsigned int count = 0;
	for (const auto byte : bytes)
	{
		bits = (bits << 8) | byte;
		count += 8;
		while (count >= 6)
		{
			count -= 6;
			frame += Base64url[(bits >> count) & 63];
		}
	}
	if (count != 0)
		frame += Base64url[(bits << (6 - count)) & 63];
	return frame;
}

bool Decode(std::string_view payload, std::span<unsigned char, MaxWireSize> bytes, std::size_t& size)
{
	if (payload.size() % 4 == 1 || payload.size() * 6 / 8 > bytes.size())
		return false;
	std::uint32_t bits = 0;
	unsigned int count = 0;
	size = 0;
	for (const char character : payload)
	{
		const auto value = Base64url.find(character);
		if (value == std::string_view::npos)
			return false;
		bits = (bits << 6) | static_cast<std::uint32_t>(value);
		count += 6;
		if (count >= 8)
		{
			count -= 8;
			bytes[size++] = static_cast<unsigned char>(bits >> count);
		}
	}
	// RFC 4648 canonical encoding requires zero bits beyond the final byte.
	return (bits & ((std::uint32_t{1} << count) - 1)) == 0;
}

int HexValue(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

bool ValidPlaintext(std::string_view text)
{
	return !text.empty() && text.size() <= MaxPlaintextLength
		&& text.find_first_of(std::string_view("\0\r\n", 3)) == std::string_view::npos;
}
}

bool ParseKey(std::string_view hex, Key& key)
{
	if (hex.size() != key.size() * 2)
		return false;
	SensitiveBytes<32> parsed;
	unsigned char any = 0;
	for (std::size_t i = 0; i < parsed.bytes.size(); ++i)
	{
		const int high = HexValue(hex[i * 2]);
		const int low = HexValue(hex[i * 2 + 1]);
		if (high < 0 || low < 0)
			return false;
		parsed.bytes[i] = static_cast<unsigned char>((high << 4) | low);
		any |= parsed.bytes[i];
	}
	// An all-zero key is a placeholder, never a generated secret.
	if (any == 0)
		return false;
	key = parsed.bytes;
	return true;
}

bool GenerateKeyHex(std::string& hex)
{
	const ErrorQueueScope errors;
	SensitiveBytes<32> key;
	unsigned char any = 0;
	do
	{
		if (RAND_bytes(key.bytes.data(), static_cast<int>(key.bytes.size())) != 1)
			return false;
		any = 0;
		for (const auto byte : key.bytes)
			any |= byte;
	} while (any == 0);

	constexpr std::string_view Digits = "0123456789abcdef";
	std::string encoded(key.bytes.size() * 2, '0');
	for (std::size_t i = 0; i < key.bytes.size(); ++i)
	{
		encoded[i * 2] = Digits[key.bytes[i] >> 4];
		encoded[i * 2 + 1] = Digits[key.bytes[i] & 15];
	}
	if (!hex.empty())
		OPENSSL_cleanse(hex.data(), hex.size());
	hex.swap(encoded);
	OPENSSL_cleanse(encoded.data(), encoded.size());
	return true;
}

bool Seal(const Key& key, std::string_view plaintext, std::string& frame)
{
	if (!ValidPlaintext(plaintext))
		return false;
	const ErrorQueueScope errors;
	std::array<unsigned char, MaxWireSize> wire{};
	const auto header = std::span(wire).first<HeaderSize>();
	if (!ReserveHeader(key, header))
		return false;

	SensitiveBytes<32> trafficKey;
	const CipherContext context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
	if (!context || !DeriveTrafficKey(key, header, trafficKey.bytes)
		|| !InitCipher(context.get(), trafficKey.bytes, header, true))
		return false;

	auto* encrypted = wire.data() + HeaderSize;
	const int size = static_cast<int>(plaintext.size());
	int written = 0;
	int final = 0;
	if (EVP_EncryptUpdate(context.get(), encrypted, &written,
		reinterpret_cast<const unsigned char*>(plaintext.data()), size) != 1
		|| written != size || EVP_EncryptFinal_ex(context.get(), encrypted + written, &final) != 1
		|| final != 0 || EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_GET_TAG, TagSize, encrypted + size) != 1)
		return false;
	frame = Encode(std::span(wire).first(HeaderSize + size + TagSize));
	return true;
}

bool Open(const Key& key, std::string_view frame, std::string& plaintext)
{
	if (!frame.starts_with(Marker) || frame.size() > MaxFrameLength)
		return false;
	std::array<unsigned char, MaxWireSize> wire{};
	std::size_t wireSize = 0;
	if (!Decode(frame.substr(Marker.size()), wire, wireSize) || wireSize <= HeaderSize + TagSize)
		return false;
	const ErrorQueueScope errors;
	const auto header = std::span(wire).first<HeaderSize>();
	const int size = static_cast<int>(wireSize - HeaderSize - TagSize);
	// Replay state lives in memory only. The freshness window bounds what a
	// restarted receiver, which has lost that state, can be made to accept again.
	if (!Fresh(HeaderTimestamp(header), Now()))
		return false;

	SensitiveBytes<32> trafficKey;
	const CipherContext context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
	if (!context || !DeriveTrafficKey(key, header, trafficKey.bytes)
		|| !InitCipher(context.get(), trafficKey.bytes, header, false))
		return false;

	SensitiveBytes<MaxPlaintextLength + EVP_MAX_BLOCK_LENGTH> clear;
	auto* encrypted = wire.data() + HeaderSize;
	int written = 0;
	int final = 0;
	if (EVP_DecryptUpdate(context.get(), clear.bytes.data(), &written, encrypted, size) != 1
		|| written != size || EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_SET_TAG, TagSize, encrypted + size) != 1
		|| EVP_DecryptFinal_ex(context.get(), clear.bytes.data() + written, &final) != 1 || final != 0)
		return false;
	const std::string_view text(reinterpret_cast<const char*>(clear.bytes.data()), size);
	if (!ValidPlaintext(text) || !AcceptCounter(key, header))
		return false;
	plaintext.assign(text);
	return true;
}

#ifdef FISH_AEAD_TEST
namespace test
{
// Test executables only. The production DLL always uses an OS-seeded session.
void SetSender(const Key& key, const Session& session, std::uint64_t counter)
{
	Digest digest;
	if (!KeyDigest(key, digest))
		std::abort();
	auto& state = CurrentState();
	const std::lock_guard lock(state.mutex);
	state.senders[digest] = SendState{session, counter, false};
	state.ownSessions.insert(session);
}

// Use a fixed Unix time, or the system clock for INT64_MIN.
void SetClock(std::int64_t now)
{
	testClock = now;
}

// Number of replay epochs retained for a conversation key in the current peer.
std::size_t EpochCount(const Key& key)
{
	Digest digest;
	if (!KeyDigest(key, digest))
		std::abort();
	auto& state = CurrentState();
	const std::lock_guard lock(state.mutex);
	const auto found = state.replay.find(digest);
	return found == state.replay.end() ? 0 : found->second.epochs.size();
}

// Select which simulated process subsequent operations use.
void UsePeer(std::size_t peer)
{
	testPeer = peer;
}
}
#endif
}
