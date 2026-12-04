// Cross-version compatibility harness for released and current fish_10.dll builds.
//
//   compat gen   <fish_10.dll> <dll-dir> <fixture.txt> [--clock <unix-time>]
//   compat check <fish_10.dll> <dll-dir> <fixture.txt> [--verbose]
//   compat ref   <fish_10.dll> <dll-dir> [--verbose]
//   compat call  <fish_10.dll> <dll-dir> <export|in|out> [data...]
//
// "gen" encrypts a fixed corpus with fixed keys through one fish_10.dll and writes
// fixture.txt, plus fixture.ini: a blow.ini written by that same DLL. "check" loads a
// (usually different) fish_10.dll and verifies every record of the fixture and the
// blow.ini expectations. "ref" checks the DLL against tests/ecb-vectors.inc, the
// vectors produced by the original FiSH 10 Blowfish code.
//
// The DLL is driven like mIRC drives it: the libcrypto of <dll-dir> is loaded with its
// legacy provider (as fish_inject.dll does), LoadDll is called, and the IRC line engine
// registers with a stub fish_inject.dll that sits next to compat.exe. Outgoing and
// incoming IRC lines are then fed straight to the released engine callbacks.
//
// AEAD frames carry their sealing time and are only accepted within 600 seconds of the
// receiver's clock. To check committed AEAD frames, the harness pins the clock that the
// DLL under test reads (kernel32 GetSystemTimeAsFileTime in its import table) to the
// recorded sealing time. Nothing else about the DLL is modified.
#include <windows.h>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <cstring>
#include <fstream>
#include <map>
#include <string>
#include <vector>
#include "fish-inject-engine.h"
#include "mircdll.h"

namespace
{
typedef int(__stdcall* MircFunction)(HWND, HWND, char*, char*, BOOL, BOOL);
typedef void(__stdcall* LoadDllFunction)(LOADINFO*);
typedef const fish_inject_engine_t* (*RegisteredEngineFunction)();
typedef void* (*ProviderLoadFunction)(void*, const char*);

constexpr DWORD MircBytes = 8192;
constexpr char Network[] = "CompatNet";
constexpr char IniCheckText[] = "compat blow.ini check";
constexpr char AeadMark[] = "[AEAD] ";

struct Call
{
	int code = -1;
	std::string data;
	bool exists = false;
};

HMODULE s_fish = nullptr;
const fish_inject_engine_t* s_engine = nullptr;
std::map<std::string, HANDLE> s_sockets;
std::atomic<long long> s_pinnedTime{0};
void(WINAPI* s_realSystemTime)(LPFILETIME) = nullptr;
bool s_clockPinnable = false;
bool s_verbose = false;
int s_passed = 0, s_failed = 0, s_skipped = 0;

// ---------------------------------------------------------------- helpers

std::string Hex(const std::string& a_bytes)
{
	static const char digits[] = "0123456789abcdef";
	std::string out;
	for(unsigned char c : a_bytes)
	{
		out += digits[c >> 4];
		out += digits[c & 15];
	}
	return out;
}

std::string Unhex(const std::string& a_hex)
{
	std::string out;
	for(size_t i = 0; i + 1 < a_hex.size(); i += 2)
		out += static_cast<char>(std::stoi(a_hex.substr(i, 2), nullptr, 16));
	return out;
}

std::string Printable(const std::string& a_text)
{
	std::string out;
	for(unsigned char c : a_text)
	{
		if(c >= 0x20 && c < 0x7f && c != '\\')
			out += static_cast<char>(c);
		else
		{
			char buf[8];
			sprintf_s(buf, "\\x%02x", c);
			out += buf;
		}
	}
	return out.size() > 160 ? out.substr(0, 160) + "...(" + std::to_string(a_text.size()) + " bytes)" : out;
}

std::vector<std::string> Split(const std::string& a_line, char a_separator)
{
	std::vector<std::string> out;
	size_t start = 0;
	for(;;)
	{
		const size_t end = a_line.find(a_separator, start);
		out.push_back(a_line.substr(start, end - start));
		if(end == std::string::npos)
			break;
		start = end + 1;
	}
	return out;
}

void Result(bool a_ok, const std::string& a_what, const std::string& a_detail = {})
{
	if(a_ok)
		++s_passed;
	else
		++s_failed;
	if(!a_ok || s_verbose)
		std::printf("%s %s%s%s\n", a_ok ? "PASS" : "FAIL", a_what.c_str(), a_detail.empty() ? "" : ": ", a_detail.c_str());
}

void Expect(const std::string& a_what, const std::string& a_got, const std::string& a_want)
{
	Result(a_got == a_want, a_what, a_got == a_want ? std::string() : "got [" + Printable(a_got) + "] want [" + Printable(a_want) + "]");
}

void NotApplicable(const std::string& a_what, const std::string& a_reason)
{
	++s_skipped;
	if(s_verbose)
		std::printf("N/A  %s: %s\n", a_what.c_str(), a_reason.c_str());
}

// ---------------------------------------------------------------- DLL access

bool HasExport(const char* a_name)
{
	return ::GetProcAddress(s_fish, a_name) != nullptr;
}

Call Invoke(const char* a_name, const std::string& a_data)
{
	Call result;
	const auto function = reinterpret_cast<MircFunction>(::GetProcAddress(s_fish, a_name));
	if(!function)
		return result;
	result.exists = true;
	std::vector<char> buffer(MircBytes * 2, '\0');
	memcpy(buffer.data(), a_data.data(), (std::min)(a_data.size(), static_cast<size_t>(MircBytes - 1)));
	result.code = function(nullptr, nullptr, buffer.data(), nullptr, FALSE, TRUE);
	result.data = buffer.data();
	return result;
}

// The result an mIRC script sees from $dll(): the data buffer for MIRC_RET_DATA_RETURN.
std::string Returned(const char* a_name, const std::string& a_data)
{
	const Call call = Invoke(a_name, a_data);
	return call.code == MIRC_RET_DATA_RETURN ? call.data : std::string("<rc ") + std::to_string(call.code) + ">";
}

void SetIni(const std::string& a_path)
{
	Invoke("FiSH_SetIniPath", a_path);
}

std::string EngineLine(bool a_outgoing, HANDLE a_socket, const std::string& a_line)
{
	const auto callback = a_outgoing ? s_engine->OnOutgoingIRCLine : s_engine->OnIncomingIRCLine;
	char* result = callback(a_socket, a_line.c_str(), a_line.size());
	if(!result)
		return "<unchanged>";
	std::string out = result;
	s_engine->FreeString(result);
	return out;
}

HANDLE Socket(const std::string& a_network)
{
	auto found = s_sockets.find(a_network);
	if(found != s_sockets.end())
		return found->second;
	HANDLE socket = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(0x1000 + 0x10 * s_sockets.size()));
	s_sockets[a_network] = socket;
	// The engine learns the network name from the 005 reply, as on a real connection.
	EngineLine(false, socket, ":irc.compat.test 005 me CHANTYPES=# NETWORK=" + a_network + " :are supported by this server\r\n");
	return socket;
}

void WINAPI PinnedSystemTime(LPFILETIME a_time)
{
	const long long pinned = s_pinnedTime.load();
	if(!pinned)
	{
		s_realSystemTime(a_time);
		return;
	}
	const unsigned long long ticks = (static_cast<unsigned long long>(pinned) + 11644473600ULL) * 10000000ULL;
	a_time->dwLowDateTime = static_cast<DWORD>(ticks);
	a_time->dwHighDateTime = static_cast<DWORD>(ticks >> 32);
}

// Redirect one import of a module to a replacement function.
bool PatchImport(HMODULE a_module, const char* a_dll, const char* a_function, void* a_replacement, void** a_original)
{
	auto base = reinterpret_cast<BYTE*>(a_module);
	auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
	auto nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
	const auto& directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
	if(!directory.VirtualAddress)
		return false;
	for(auto import = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + directory.VirtualAddress); import->Name; ++import)
	{
		if(_stricmp(reinterpret_cast<char*>(base + import->Name), a_dll) != 0 || !import->OriginalFirstThunk)
			continue;
		auto names = reinterpret_cast<IMAGE_THUNK_DATA*>(base + import->OriginalFirstThunk);
		auto addresses = reinterpret_cast<IMAGE_THUNK_DATA*>(base + import->FirstThunk);
		for(; names->u1.AddressOfData; ++names, ++addresses)
		{
			if(IMAGE_SNAP_BY_ORDINAL(names->u1.Ordinal))
				continue;
			auto byName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base + names->u1.AddressOfData);
			if(strcmp(reinterpret_cast<char*>(byName->Name), a_function) != 0)
				continue;
			DWORD protection;
			if(!::VirtualProtect(&addresses->u1.Function, sizeof(addresses->u1.Function), PAGE_READWRITE, &protection))
				return false;
			*a_original = reinterpret_cast<void*>(addresses->u1.Function);
			addresses->u1.Function = reinterpret_cast<ULONG_PTR>(a_replacement);
			::VirtualProtect(&addresses->u1.Function, sizeof(addresses->u1.Function), protection, &protection);
			return true;
		}
	}
	return false;
}

std::string Directory(const std::string& a_path)
{
	const size_t slash = a_path.find_last_of("\\/");
	return slash == std::string::npos ? "." : a_path.substr(0, slash);
}

std::string FullPath(const std::string& a_path)
{
	char buffer[MAX_PATH * 2] = {};
	::GetFullPathNameA(a_path.c_str(), static_cast<DWORD>(sizeof(buffer)), buffer, nullptr);
	return buffer;
}

bool LoadFish(const std::string& a_fishDll, const std::string& a_dllDir)
{
	const std::string dllDir = FullPath(a_dllDir);
	::SetDllDirectoryA(dllDir.c_str());

	// mIRC has the default provider loaded for its own TLS, and fish_inject.dll then loads the
	// legacy provider from the folder of libcrypto-3.dll. Loading a provider explicitly
	// disables the implicit default provider (random numbers, ChaCha20-Poly1305), so load both.
	const HMODULE crypto = ::LoadLibraryA((dllDir + "\\libcrypto-3.dll").c_str());
	const auto loadProvider = crypto ? reinterpret_cast<ProviderLoadFunction>(::GetProcAddress(crypto, "OSSL_PROVIDER_load")) : nullptr;
	if(!loadProvider || !loadProvider(nullptr, "default") || !loadProvider(nullptr, (dllDir + "\\libcrypto-legacy.dll").c_str()))
	{
		std::fprintf(stderr, "Could not load libcrypto-3.dll with its default and legacy providers from %s\n", dllDir.c_str());
		return false;
	}

	char self[MAX_PATH * 2] = {};
	::GetModuleFileNameA(nullptr, self, static_cast<DWORD>(sizeof(self)));
	const std::string stubPath = Directory(self) + "\\fish_inject.dll";
	const HMODULE stub = ::LoadLibraryA(stubPath.c_str());
	const auto registered = stub ? reinterpret_cast<RegisteredEngineFunction>(::GetProcAddress(stub, "CompatRegisteredEngine")) : nullptr;
	if(!registered)
	{
		std::fprintf(stderr, "Could not load the injector stub %s\n", stubPath.c_str());
		return false;
	}

	s_fish = ::LoadLibraryA(FullPath(a_fishDll).c_str());
	if(!s_fish)
	{
		std::fprintf(stderr, "Could not load %s (error %lu)\n", a_fishDll.c_str(), ::GetLastError());
		return false;
	}
	s_clockPinnable = PatchImport(s_fish, "KERNEL32.dll", "GetSystemTimeAsFileTime",
		reinterpret_cast<void*>(&PinnedSystemTime), reinterpret_cast<void**>(&s_realSystemTime));

	const auto loadDll = reinterpret_cast<LoadDllFunction>(::GetProcAddress(s_fish, "LoadDll"));
	if(!loadDll)
	{
		std::fprintf(stderr, "%s has no LoadDll export\n", a_fishDll.c_str());
		return false;
	}
	LOADINFO info = {};
	info.mVersion = MAKELONG(7, 81);
	info.mBytes = MircBytes;
	loadDll(&info);
	s_engine = registered();
	if(!s_engine)
	{
		std::fprintf(stderr, "%s did not register its IRC line engine\n", a_fishDll.c_str());
		return false;
	}
	return true;
}

// Scratch blow.ini files, removed when the process exits.
struct TempFiles
{
	std::vector<std::string> paths;
	~TempFiles()
	{
		for(const auto& path : paths)
			::DeleteFileA(path.c_str());
	}
} s_tempFiles;

std::string TempIni(const char* a_name)
{
	char directory[MAX_PATH] = {};
	::GetTempPathA(MAX_PATH, directory);
	const std::string path = std::string(directory) + "reefcrypt-compat-" + std::to_string(::GetCurrentProcessId()) + "-" + a_name + ".ini";
	::DeleteFileA(path.c_str());
	s_tempFiles.paths.push_back(path);
	return path;
}

void IniWrite(const std::string& a_ini, const char* a_section, const char* a_key, const std::string& a_value)
{
	::WritePrivateProfileStringA(a_section, a_key, a_value.c_str(), a_ini.c_str());
}

long long FrameTimestamp(const std::string& a_frame)
{
	// 40 Base64url characters of header: 16-byte session, 6-byte big-endian timestamp, 8-byte counter.
	static const std::string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
	const size_t start = a_frame.find("+FISH-AEAD1 ");
	if(start == std::string::npos || a_frame.size() < start + 12 + 40)
		return 0;
	std::string header;
	unsigned bits = 0, count = 0;
	for(char c : a_frame.substr(start + 12, 40))
	{
		const size_t value = alphabet.find(c);
		if(value == std::string::npos)
			return 0;
		bits = (bits << 6) | static_cast<unsigned>(value);
		count += 6;
		if(count >= 8)
		{
			count -= 8;
			header += static_cast<char>((bits >> count) & 0xff);
		}
	}
	long long timestamp = 0;
	for(int i = 16; i < 22; ++i)
		timestamp = (timestamp << 8) | static_cast<unsigned char>(header[i]);
	return timestamp;
}

// ---------------------------------------------------------------- corpus

struct Key
{
	std::string id;
	std::string bytes;
	bool cbc;      // usable as a CBC key
	bool exports;  // usable through FiSH_EncryptMsg10 (no spaces)
};

struct Text
{
	std::string id;
	std::string bytes;
	bool engine;  // also sent as an IRC line (no leading or trailing spaces, fits a line)
};

std::string Pattern(size_t a_length)
{
	static const std::string sentence = "The quick brown fox jumps over the lazy dog 0123456789. ";
	std::string out;
	while(out.size() < a_length)
		out += sentence;
	out.resize(a_length);
	// IRC clients strip trailing spaces from outgoing lines.
	if(out.back() == ' ')
		out.back() = '!';
	return out;
}

std::vector<Key> Keys()
{
	std::string k56, k64, k72;
	for(int i = 0; i < 72; ++i)
	{
		const char c = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"[i % 62];
		if(i < 56) k56 += c;
		if(i < 64) k64 += c;
		k72 += c;
	}
	return {
		{"k1", "k", true, true},
		{"k8", "8bytekey", true, true},
		{"k16", "abcdefghijklmnop", true, true},
		{"special", "k3y!@#$%^&*()_+-=[]{};':\",./<>?|`~", true, true},
		{"utf8", "cl\xc3\xa9\xe2\x82\xac\xc3\xbc", true, true},
		{"k56", k56, true, true},
		{"space", "key with  spaces", true, false},
		// Legacy ECB keys of 57 to 72 bytes (blow.ini enforce_max_key_length=0).
		{"k64", k64, false, true},
		{"k72", k72, false, true},
	};
}

std::vector<Text> Texts()
{
	return {
		{"c1", "a", true},
		{"c7", "abcdefg", false},
		{"c8", "abcdefgh", true},
		{"c9", "abcdefghi", false},
		{"c16", "0123456789ABCDEF", false},
		{"c17", "0123456789ABCDEFG", false},
		{"space", " ", false},
		{"padded", "  padded text  ", false},
		{"alphabet", "./0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", true},
		{"utf8", "h\xc3\xa9llo w\xc3\xb6rld \xe2\x80\x94 \xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e \xf0\x9f\x90\x9f", true},
		{"latin1", "caf\xe9 cr\xe8me br\xfbl\xe9" "e", false},
		{"mirc", "\x02" "bold\x02 \x03" "04,01red\x03 \x1f" "under\x1f \x16rev\x16 \x1ditalic\x1d \x0freset", true},
		{"prefix", "+OK mcps *star +FISH-AEAD1 lookalike", true},
		{"len255", Pattern(255), false},
		{"len300", Pattern(300), true},
		{"len340", Pattern(340), false},
		{"len400", Pattern(400), false},
		{"len1000", Pattern(1000), false},
	};
}

// Engine line kinds: what is sent, and how the peer receives it.
struct LineKind
{
	const char* id;
	const char* target;
};

const LineKind s_lineKinds[] = {
	{"privmsg", "#compat"},
	{"query", "Bob"},
	{"action", "#compat"},
	{"notice", "#compat"},
	{"topic", "#compat"},
};

std::string OutgoingLine(const std::string& a_kind, const std::string& a_target, const std::string& a_text)
{
	if(a_kind == "action")
		return "PRIVMSG " + a_target + " :\x01" "ACTION " + a_text + "\x01\r\n";
	if(a_kind == "notice")
		return "NOTICE " + a_target + " :" + a_text + "\r\n";
	if(a_kind == "topic")
		return "TOPIC " + a_target + " :" + a_text + "\r\n";
	return "PRIVMSG " + a_target + " :" + a_text + "\r\n";
}

// Payload of an encrypted outgoing line: "+OK ..." (or "\x01ACTION +OK ...\x01").
std::string Payload(const std::string& a_outgoing)
{
	const size_t colon = a_outgoing.find(" :");
	if(colon == std::string::npos)
		return {};
	std::string payload = a_outgoing.substr(colon + 2);
	while(!payload.empty() && (payload.back() == '\n' || payload.back() == '\r'))
		payload.pop_back();
	return payload;
}

// The incoming lines a peer receives for an outgoing line, with the line it must display.
std::vector<std::pair<std::string, std::string>> IncomingLines(const std::string& a_kind, const std::string& a_target,
	const std::string& a_payload, const std::string& a_text)
{
	const std::string peer = a_kind == "query" ? a_target : "Peer";
	const std::string from = ":" + peer + "!user@compat.test ";
	if(a_kind == "query")
		return {{from + "PRIVMSG me :" + a_payload + "\r\n", from + "PRIVMSG me :" + a_text + "\n"}};
	if(a_kind == "action")
		return {{from + "PRIVMSG " + a_target + " :" + a_payload + "\r\n", from + "PRIVMSG " + a_target + " :\x01" "ACTION " + a_text + "\x01\n"}};
	if(a_kind == "notice")
		return {{from + "NOTICE " + a_target + " :" + a_payload + "\r\n", from + "NOTICE " + a_target + " :" + a_text + "\n"}};
	if(a_kind == "topic")
		return {
			{from + "TOPIC " + a_target + " :" + a_payload + "\r\n", from + "TOPIC " + a_target + " :" + a_text + "\n"},
			{":irc.compat.test 332 me " + a_target + " :" + a_payload + "\r\n", ":irc.compat.test 332 me " + a_target + " :" + a_text + "\n"},
		};
	return {{from + "PRIVMSG " + a_target + " :" + a_payload + "\r\n", from + "PRIVMSG " + a_target + " :" + a_text + "\n"}};
}

std::string ReplaceFirst(std::string a_text, const std::string& a_from, const std::string& a_to)
{
	const size_t at = a_text.find(a_from);
	if(at != std::string::npos)
		a_text.replace(at, a_from.size(), a_to);
	return a_text;
}

// A scratch blow.ini with the settings the corpus needs, as a user would set them.
std::string PrepareMessageIni()
{
	const std::string ini = TempIni("messages");
	IniWrite(ini, "FiSH", "process_incoming", "1");
	IniWrite(ini, "FiSH", "process_outgoing", "1");
	IniWrite(ini, "FiSH", "encrypt_notice", "1");
	IniWrite(ini, "FiSH", "encrypt_action", "1");
	IniWrite(ini, "FiSH", "enforce_max_key_length", "0");
	IniWrite(ini, "FiSH", "plain_prefix", "+p ");
	IniWrite(ini, "#compat", "encrypt_topic", "1");
	IniWrite(ini, (std::string(Network) + ":#compat").c_str(), "encrypt_topic", "1");
	SetIni(ini);
	return ini;
}

std::string StoredKey(const std::string& a_key, bool a_cbc)
{
	return (a_cbc ? "cbc:" : "") + a_key;
}

bool StoreKey(const std::string& a_target, const std::string& a_key, bool a_cbc)
{
	return Returned("FiSH_WriteKey10", "raw_bytes " + std::string(Network) + " " + a_target + " " + StoredKey(a_key, a_cbc)) == "ok";
}

std::string ExportEncrypt(const std::string& a_key, bool a_cbc, const std::string& a_text)
{
	return Returned("FiSH_EncryptMsg10", "hex_key " + StoredKey(Hex(a_key), a_cbc) + " " + a_text);
}

std::string ExportDecrypt(const std::string& a_key, bool a_cbc, const std::string& a_wire)
{
	return Returned("FiSH_DecryptMsg10", "hex_key " + StoredKey(Hex(a_key), a_cbc) + " " + a_wire);
}

// AEAD conversation keys used by the corpus (fixed test values).
const char* const s_aeadKeys[] = {
	"5f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0",
	"c0ffee00112233445566778899aabbccddeeff00112233445566778899aabbcc",
	"0000000000000000000000000000000000000000000000000000000000000001",
};

// ---------------------------------------------------------------- records

struct Writer
{
	std::ofstream out;
	int selfFailures = 0;

	void Record(std::initializer_list<std::string> a_fields)
	{
		bool first = true;
		for(const auto& field : a_fields)
		{
			out << (first ? "" : "\t") << field;
			first = false;
		}
		out << "\n";
	}

	void Self(bool a_ok, const std::string& a_what, const std::string& a_detail)
	{
		if(a_ok)
			return;
		++selfFailures;
		std::printf("SELF-CHECK FAIL %s: %s\n", a_what.c_str(), a_detail.c_str());
	}
};

void GenerateMessages(Writer& a_writer)
{
	PrepareMessageIni();
	const auto keys = Keys();
	const auto texts = Texts();

	// Export path, used by scripts: FiSH_EncryptMsg10 / FiSH_DecryptMsg10.
	for(const auto& key : keys)
	{
		if(!key.exports)
			continue;
		for(const auto& text : texts)
		{
			for(bool cbc : {false, true})
			{
				if(cbc && !key.cbc)
					continue;
				const std::string wire = ExportEncrypt(key.bytes, cbc, text.bytes);
				const std::string id = std::string(cbc ? "cbc" : "ecb") + "/" + key.id + "/" + text.id;
				a_writer.Self(ExportDecrypt(key.bytes, cbc, "+OK " + wire) == text.bytes, id, "does not decrypt its own output " + Printable(wire));
				a_writer.Record({cbc ? "cbc" : "ecb", id, Hex(key.bytes), Hex(text.bytes), wire});
			}
		}
	}

	// Engine path: what goes on the wire for outgoing IRC lines, keys taken from blow.ini.
	for(const auto& key : keys)
	{
		for(bool cbc : {false, true})
		{
			if(cbc && !key.cbc)
				continue;
			for(const auto& kind : s_lineKinds)
			{
				if(!StoreKey(kind.target, key.bytes, cbc))
				{
					a_writer.Self(false, key.id, "FiSH_WriteKey10 refused the key");
					continue;
				}
				for(const auto& text : texts)
				{
					if(!text.engine)
						continue;
					const std::string id = std::string(cbc ? "cbc" : "ecb") + "/" + kind.id + "/" + key.id + "/" + text.id;
					const std::string out = EngineLine(true, Socket(Network), OutgoingLine(kind.id, kind.target, text.bytes));
					for(const auto& incoming : IncomingLines(kind.id, kind.target, Payload(out), text.bytes))
						a_writer.Self(EngineLine(false, Socket(Network), incoming.first) == incoming.second, id, "does not decrypt its own line " + Printable(out));
					a_writer.Record({"line", id, cbc ? "cbc" : "ecb", kind.id, kind.target, Hex(key.bytes), Hex(text.bytes), Hex(out)});
				}
			}
		}
	}

	// AEAD v1 frames (releases that have AEAD).
	if(HasExport("FiSH_WriteAeadKey10"))
	{
		const std::pair<const char*, const char*> targets[] = {{"#aead", s_aeadKeys[0]}, {"Erin", s_aeadKeys[1]}, {"#edge", s_aeadKeys[2]}};
		for(const auto& target : targets)
		{
			a_writer.Self(Returned("FiSH_WriteAeadKey10", std::string(Network) + " " + target.first + " " + target.second) == "ok",
				target.first, "FiSH_WriteAeadKey10 failed");
			for(const auto& text : texts)
			{
				if(!text.engine)
					continue;
				const std::string kind = target.first[0] == '#' ? "privmsg" : "query";
				const std::string out = EngineLine(true, Socket(Network), OutgoingLine(kind, target.first, text.bytes));
				const std::string id = std::string("aead/") + kind + "/" + target.first + "/" + text.id;
				if(out.find("+FISH-AEAD1 ") == std::string::npos)
				{
					// Over-long frames are refused on purpose; any other refusal is a finding.
					a_writer.Self(text.bytes.size() > 200, id, "no frame produced: " + Printable(out));
					continue;
				}
				a_writer.Record({"aead", id, kind, target.first, target.second, Hex(text.bytes), Hex(out), std::to_string(FrameTimestamp(out))});
			}
		}
	}

	// DH1080: key pairs and the shared secret both sides must compute.
	for(int i = 0; i < 3; ++i)
	{
		const auto a = Split(Returned("DH1080_gen", ""), ' ');
		const auto b = Split(Returned("DH1080_gen", ""), ' ');
		if(a.size() != 2 || b.size() != 2)
		{
			a_writer.Self(false, "dh", "DH1080_gen failed");
			continue;
		}
		const std::string secret = Returned("DH1080_comp", a[0] + " " + b[1]);
		a_writer.Self(secret == Returned("DH1080_comp", b[0] + " " + a[1]), "dh", "the two sides disagree");
		a_writer.Record({"dh", "dh/" + std::to_string(i), a[0], a[1], b[0], b[1], secret});
	}
}

// blow.ini written by the DLL under test. Expectations are what FiSH_GetKey10 must return.
void GenerateIni(Writer& a_writer, const std::string& a_ini)
{
	::DeleteFileA(a_ini.c_str());
	// Settings and hand-edited entries as users of earlier FiSH versions have them.
	IniWrite(a_ini, "FiSH", "process_incoming", "1");
	IniWrite(a_ini, "FiSH", "process_outgoing", "1");
	IniWrite(a_ini, "FiSH", "enforce_max_key_length", "0");
	IniWrite(a_ini, "Net1:Legacy", "key", "plaintextlegacykey");
	IniWrite(a_ini, "Net1:Old", "Alias", "Legacy");
	SetIni(a_ini);

	const auto keys = Keys();
	const auto keyBytes = [&keys](const char* a_id) {
		for(const auto& key : keys)
			if(key.id == a_id)
				return key.bytes;
		return std::string();
	};
	struct Entry { const char* network; const char* contact; std::string value; };
	const Entry writes[] = {
		{"Net1", "#chan", keyBytes("k16")},
		{"Net2", "#chan", "net2channelkey"},  // also overwrites the global [#chan] entry
		{"Net1", "Bob", "cbc:" + keyBytes("k8")},
		{"Net1", "#spaces", keyBytes("space")},
		{"Net1", "#special", keyBytes("special")},
		{"Net1", "#max", keyBytes("k56")},
		{"Net1", "#long", keyBytes("k64")},
		{"Net1", "#cbcmax", "cbc:" + keyBytes("k56")},
		{"Net1", "[Nick]", "bracketnickkey"},
		{"Net1", "Gone", "deletedkey"},
		{"Net1", "#aead", "legacykeybesideaead"},
	};
	for(const auto& write : writes)
	{
		a_writer.Self(Returned("FiSH_WriteKey10", std::string("raw_bytes ") + write.network + " " + write.contact + " " + write.value) == "ok",
			write.contact, "FiSH_WriteKey10 failed");
	}
	a_writer.Self(Returned("FiSH_WriteAlias10", "Net1 Carol Bob") == "ok", "alias", "FiSH_WriteAlias10 failed");
	Invoke("FiSH_WriteAlias10", "Net1 Dave Bob nick");
	Invoke("FiSH_DelKey10", "Net1 Gone");

	const Entry expected[] = {
		{"Net1", "#chan", keyBytes("k16")},
		{"Net2", "#chan", "net2channelkey"},
		{"Net3", "#chan", "net2channelkey"},  // global fallback for a network without its own entry
		{"Net1", "Bob", "cbc:" + keyBytes("k8")},
		{"Net1", "Carol", "cbc:" + keyBytes("k8")},
		{"Net1", "Dave", "cbc:" + keyBytes("k8")},
		{"Net1", "#spaces", keyBytes("space")},
		{"Net1", "#special", keyBytes("special")},
		{"Net1", "#max", keyBytes("k56")},
		{"Net1", "#long", keyBytes("k64")},
		{"Net1", "#cbcmax", "cbc:" + keyBytes("k56")},
		{"Net1", "[Nick]", "bracketnickkey"},
		{"Net1", "Gone", ""},
		{"Net1", "Legacy", "plaintextlegacykey"},
		{"Net1", "Old", "plaintextlegacykey"},
		{"Net1", "#aead", "legacykeybesideaead"},
	};
	for(const auto& entry : expected)
	{
		const std::string got = Returned("FiSH_GetKey10", std::string(entry.network) + " " + entry.contact);
		a_writer.Self(got == entry.value, std::string("ini ") + entry.network + " " + entry.contact, "reads back as " + Printable(got));
		a_writer.Record({"inikey", std::string("ini/") + entry.network + "/" + entry.contact, entry.network, entry.contact, Hex(entry.value)});
	}

	if(HasExport("FiSH_WriteAeadKey10"))
	{
		const Entry aead[] = {{"Net1", "#aead", s_aeadKeys[0]}, {"Net1", "Erin", s_aeadKeys[1]}, {"Net1", "[Ae]", s_aeadKeys[2]}};
		for(const auto& entry : aead)
		{
			a_writer.Self(Returned("FiSH_WriteAeadKey10", std::string(entry.network) + " " + entry.contact + " " + entry.value) == "ok",
				entry.contact, "FiSH_WriteAeadKey10 failed");
			// A frame sealed by this DLL under the stored key. A checker opens it with the key it
			// reads from this blow.ini (a process never accepts frames of its own sessions).
			const std::string out = EngineLine(true, Socket(entry.network), std::string("PRIVMSG ") + entry.contact + " :" + IniCheckText + "\r\n");
			a_writer.Self(out.find(":+FISH-AEAD1 ") != std::string::npos, entry.contact, "no frame produced: " + Printable(out));
			a_writer.Record({"iniaead", std::string("ini/aead/") + entry.network + "/" + entry.contact, entry.network, entry.contact, entry.value,
				Hex(out), std::to_string(FrameTimestamp(out))});
		}
	}
}

int Generate(const std::string& a_fixture)
{
	Writer writer;
	writer.out.open(a_fixture, std::ios::binary | std::ios::trunc);
	if(!writer.out)
	{
		std::fprintf(stderr, "Cannot write %s\n", a_fixture.c_str());
		return 2;
	}
	writer.out << "# ReefCrypt cross-version compatibility fixture. Generated by tests/compat/compat.cpp, do not edit.\n";
	writer.out << "# Fields are tab separated. Keys and texts are hex, ciphertexts as sent on the wire.\n";
	writer.Record({"format", "1"});
	writer.Record({"version", Hex(Returned("FiSH_GetVersion", ""))});
	GenerateMessages(writer);
	const std::string ini = a_fixture.substr(0, a_fixture.find_last_of('.')) + ".ini";
	GenerateIni(writer, ini);
	writer.out.close();
	std::printf("Wrote %s and %s (%d self-check failures)\n", a_fixture.c_str(), ini.c_str(), writer.selfFailures);
	return writer.selfFailures ? 1 : 0;
}

// ---------------------------------------------------------------- check

struct Checker
{
	std::string messageIni;
	std::string referenceIni;
	bool hasAead = false;
};

void CheckExport(const std::vector<std::string>& a_fields)
{
	const bool cbc = a_fields[0] == "cbc";
	const std::string& id = a_fields[1];
	const std::string key = Unhex(a_fields[2]);
	const std::string text = Unhex(a_fields[3]);
	const std::string& wire = a_fields[4];
	// Every framing a FiSH peer may use: "+OK ", "mcps " and the bare ciphertext.
	Expect(id + " decrypt +OK", ExportDecrypt(key, cbc, "+OK " + wire), text);
	Expect(id + " decrypt mcps", ExportDecrypt(key, cbc, "mcps " + wire), text);
	Expect(id + " decrypt bare", ExportDecrypt(key, cbc, wire), text);
	if(!cbc)  // ECB is deterministic: the ciphertext must be byte-identical.
		Expect(id + " encrypt", ExportEncrypt(key, false, text), wire);
	else      // CBC uses a random IV: compare the mode marker and length only.
	{
		const std::string again = ExportEncrypt(key, true, text);
		Result(again.size() == wire.size() && !again.empty() && again[0] == '*', id + " encrypt shape", again.size() == wire.size() ? std::string() :
			"length " + std::to_string(again.size()) + " vs " + std::to_string(wire.size()));
	}
}

void CheckLine(Checker& a_checker, const std::vector<std::string>& a_fields)
{
	const std::string& id = a_fields[1];
	const bool cbc = a_fields[2] == "cbc";
	const std::string& kind = a_fields[3];
	const std::string& target = a_fields[4];
	const std::string key = Unhex(a_fields[5]);
	const std::string text = Unhex(a_fields[6]);
	const std::string out = Unhex(a_fields[7]);
	SetIni(a_checker.messageIni);
	if(!StoreKey(target, key, cbc))
	{
		Result(false, id, "FiSH_WriteKey10 refused the key");
		return;
	}
	const std::string payload = Payload(out);
	for(const auto& incoming : IncomingLines(kind, target, payload, text))
	{
		Expect(id + " receive", EngineLine(false, Socket(Network), incoming.first), incoming.second);
		if(payload.find("+OK ") != std::string::npos)
			Expect(id + " receive mcps", EngineLine(false, Socket(Network), ReplaceFirst(incoming.first, "+OK ", "mcps ")), incoming.second);
	}
	const std::string again = EngineLine(true, Socket(Network), OutgoingLine(kind, target, text));
	if(!cbc)
		Expect(id + " send", again, out);
	else
	{
		const bool shaped = again.size() == out.size() && again.find("+OK *") != std::string::npos;
		Result(shaped, id + " send shape", shaped ? std::string() : "got [" + Printable(again) + "]");
	}
}

// Open a recorded AEAD frame as the peer receives it. Frames older than a few minutes are
// opened with the clock of the DLL pinned to their sealing time.
void OpenFrame(const std::string& a_what, const std::string& a_network, const std::string& a_kind, const std::string& a_target,
	const std::string& a_frameLine, const std::string& a_text, long long a_sealed, std::string* ar_incoming = nullptr)
{
	const long long now = static_cast<long long>(time(nullptr));
	const bool pin = std::llabs(now - a_sealed) > 300;
	if(pin && !s_clockPinnable)
	{
		Result(false, a_what, "frame is too old to check and the clock of this fish_10.dll cannot be pinned");
		return;
	}
	if(pin)
		s_pinnedTime = a_sealed;
	const auto incoming = IncomingLines(a_kind, a_target, Payload(a_frameLine), std::string(AeadMark) + a_text);
	Expect(a_what, EngineLine(false, Socket(a_network), incoming[0].first), incoming[0].second);
	if(ar_incoming)
		*ar_incoming = incoming[0].first;
	s_pinnedTime = 0;
}

void CheckAead(Checker& a_checker, const std::vector<std::string>& a_fields, std::map<std::string, std::pair<std::string, long long>>& a_firstFrames)
{
	const std::string& id = a_fields[1];
	if(!a_checker.hasAead)
	{
		NotApplicable(id, "this fish_10.dll has no AEAD support");
		return;
	}
	const std::string& kind = a_fields[2];
	const std::string& target = a_fields[3];
	const long long sealed = std::stoll(a_fields[7]);
	SetIni(a_checker.referenceIni);
	Returned("FiSH_WriteAeadKey10", std::string(Network) + " " + target + " " + a_fields[4]);
	std::string incoming;
	OpenFrame(id + " open", Network, kind, target, Unhex(a_fields[6]), Unhex(a_fields[5]), sealed, &incoming);
	// A replayed frame must never be shown as authenticated.
	auto first = a_firstFrames.find(target);
	if(first == a_firstFrames.end())
		a_firstFrames[target] = {incoming, sealed};
	else
	{
		const long long now = static_cast<long long>(time(nullptr));
		if(std::llabs(now - first->second.second) > 300)
			s_pinnedTime = first->second.second;
		const std::string replay = EngineLine(false, Socket(Network), first->second.first);
		s_pinnedTime = 0;
		Result(replay.find(AeadMark) == std::string::npos, id + " replay rejected", Printable(replay));
	}
}

void CheckDh(const std::vector<std::string>& a_fields)
{
	const std::string& id = a_fields[1];
	Expect(id + " A side", Returned("DH1080_comp", a_fields[2] + " " + a_fields[5]), a_fields[6]);
	Expect(id + " B side", Returned("DH1080_comp", a_fields[4] + " " + a_fields[3]), a_fields[6]);
	// A fresh key pair of this DLL agrees with the recorded peer as well.
	const auto mine = Split(Returned("DH1080_gen", ""), ' ');
	if(mine.size() == 2)
		Expect(id + " fresh pair", Returned("DH1080_comp", mine[0] + " " + a_fields[3]), Returned("DH1080_comp", a_fields[2] + " " + mine[1]));
	else
		Result(false, id + " fresh pair", "DH1080_gen failed");
}

void CheckIniKey(const std::string& a_ini, const std::vector<std::string>& a_fields)
{
	const std::string& id = a_fields[1];
	const std::string& network = a_fields[2];
	const std::string& contact = a_fields[3];
	const std::string value = Unhex(a_fields[4]);
	SetIni(a_ini);
	Expect(id + " FiSH_GetKey10", Returned("FiSH_GetKey10", network + " " + contact), value);
	const std::string out = EngineLine(true, Socket(network), "PRIVMSG " + contact + " :" + IniCheckText + "\r\n");
	if(value.empty())
	{
		Expect(id + " send stays plaintext", out, "<unchanged>");
		return;
	}
	const std::string payload = Payload(out);
	if(payload.compare(0, 12, "+FISH-AEAD1 ") == 0 && HasExport("FiSH_WriteAeadKey10"))
	{
		// An AEAD key for the same contact takes precedence (checked by the iniaead records).
		Result(true, id + " send uses AEAD");
		return;
	}
	std::string key = value;
	const bool cbc = key.compare(0, 4, "cbc:") == 0;
	if(cbc)
		key.erase(0, 4);
	Result(payload.compare(0, cbc ? 5 : 4, cbc ? "+OK *" : "+OK ") == 0, id + " send encrypted", Printable(out));
	Expect(id + " send uses the stored key", ExportDecrypt(key, cbc, payload), IniCheckText);
}

void CheckIniAead(Checker& a_checker, const std::string& a_ini, const std::vector<std::string>& a_fields)
{
	const std::string& id = a_fields[1];
	if(!a_checker.hasAead)
	{
		NotApplicable(id, "this fish_10.dll has no AEAD support");
		return;
	}
	const std::string& network = a_fields[2];
	const std::string& contact = a_fields[3];
	SetIni(a_ini);
	if(HasExport("FiSH_HasAeadKey10"))
		Expect(id + " FiSH_HasAeadKey10", Returned("FiSH_HasAeadKey10", contact), "1");
	// The frame was sealed by the generating DLL with the key it stored in this blow.ini.
	const std::string kind = contact[0] == '#' ? "privmsg" : "query";
	OpenFrame(id + " stored key opens the frame", network, kind, contact, Unhex(a_fields[5]), IniCheckText, std::stoll(a_fields[6]));
	const std::string out = EngineLine(true, Socket(network), "PRIVMSG " + contact + " :" + IniCheckText + "\r\n");
	Result(out.find(":+FISH-AEAD1 ") != std::string::npos, id + " send sealed", Printable(out));
}

bool CopyIni(const std::string& a_from, const std::string& a_to)
{
	return ::CopyFileA(a_from.c_str(), a_to.c_str(), FALSE) != FALSE;
}

void Check(const std::string& a_fixture)
{
	std::ifstream in(a_fixture, std::ios::binary);
	if(!in)
	{
		Result(false, "fixture", "cannot read " + a_fixture);
		return;
	}
	Checker checker;
	checker.hasAead = HasExport("FiSH_WriteAeadKey10");
	checker.messageIni = PrepareMessageIni();
	checker.referenceIni = TempIni("reference");

	// Never modify the fixture: the DLL writes to its blow.ini (for example [Test] StartUp).
	const std::string fixtureIni = a_fixture.substr(0, a_fixture.find_last_of('.')) + ".ini";
	const std::string ini = TempIni("fixture");
	const bool haveIni = CopyIni(fixtureIni, ini);

	std::map<std::string, std::pair<std::string, long long>> firstFrames;
	std::string line;
	int records = 0;
	while(std::getline(in, line))
	{
		while(!line.empty() && (line.back() == '\r' || line.back() == '\n'))
			line.pop_back();
		if(line.empty() || line[0] == '#')
			continue;
		const auto fields = Split(line, '\t');
		const std::string& type = fields[0];
		static const std::map<std::string, size_t> arity = {{"format", 2}, {"version", 2}, {"ecb", 5}, {"cbc", 5}, {"line", 8},
			{"aead", 8}, {"dh", 7}, {"inikey", 5}, {"iniaead", 7}};
		const auto expected = arity.find(type);
		if(expected == arity.end() || fields.size() != expected->second)
		{
			Result(false, "fixture", "malformed record: " + Printable(line));
			continue;
		}
		++records;
		if(type == "format")
		{
			if(fields[1] != "1")
				Result(false, "fixture", "unsupported format " + fields[1]);
		}
		else if(type == "version")
			std::printf("fixture generated by: %s\n", Printable(Unhex(fields[1])).c_str());
		else if(type == "ecb" || type == "cbc")
			CheckExport(fields);
		else if(type == "line")
			CheckLine(checker, fields);
		else if(type == "aead")
			CheckAead(checker, fields, firstFrames);
		else if(type == "dh")
			CheckDh(fields);
		else if(!haveIni)
			Result(false, fields[1], "missing " + fixtureIni);
		else if(type == "inikey")
			CheckIniKey(ini, fields);
		else if(type == "iniaead")
			CheckIniAead(checker, ini, fields);
	}
	if(!records)
		Result(false, "fixture", "no records in " + a_fixture);
}

// ---------------------------------------------------------------- reference vectors

struct Vector
{
	const char* key;
	const char* plain;
	const char* cipher;
	const char* decrypted;
	int decryptResult;
};

const Vector s_vectors[] = {
#include "ecb-vectors.inc"
};

void CheckReference()
{
	int index = 0;
	for(const auto& vector : s_vectors)
	{
		++index;
		const std::string key = Unhex(vector.key);
		const std::string plain = Unhex(vector.plain);
		// The message API cannot carry NUL bytes or empty messages.
		if(plain.empty() || plain.find('\0') != std::string::npos || !*vector.cipher)
			continue;
		const std::string id = "ref/" + std::to_string(index) + " (key " + std::to_string(key.size()) + " bytes)";
		Expect(id + " encrypt", ExportEncrypt(key, false, plain), vector.cipher);
		Expect(id + " decrypt", ExportDecrypt(key, false, std::string("+OK ") + vector.cipher), Unhex(vector.decrypted));
	}
}

int Usage()
{
	std::fputs("usage: compat gen   <fish_10.dll> <dll-dir> <fixture.txt> [--clock <unix-time>]\n"
		"       compat check <fish_10.dll> <dll-dir> <fixture.txt> [--verbose]\n"
		"       compat ref   <fish_10.dll> <dll-dir> [--verbose]\n"
		"       compat call  <fish_10.dll> <dll-dir> <export|in|out> [data...]\n"
		"--clock seals the AEAD frames of a generated fixture at the given time; use it only to\n"
		"test the clock pinning of check, never for committed fixtures.\n", stderr);
	return 2;
}
}  // namespace

int main(int argc, char** argv)
{
	if(argc < 4)
		return Usage();
	const std::string command = argv[1];
	long long clock = 0;
	if(command != "call")
	{
		for(int i = 4; i < argc; ++i)
		{
			if(!strcmp(argv[i], "--verbose"))
				s_verbose = true;
			else if(!strcmp(argv[i], "--clock") && i + 1 < argc && command == "gen")
				clock = std::stoll(argv[++i]);
			else if(i > 4 || command == "ref")
				return Usage();
		}
	}
	if(command != "gen" && command != "check" && command != "ref" && command != "call")
		return Usage();
	if(command != "ref" && argc < 5)
		return Usage();
	if(!LoadFish(argv[2], argv[3]))
		return 2;

	if(command == "gen")
	{
		if(clock && !s_clockPinnable)
		{
			std::fputs("--clock: the clock of this fish_10.dll cannot be pinned\n", stderr);
			return 2;
		}
		s_pinnedTime = clock;
		return Generate(FullPath(argv[4]));
	}
	if(command == "call")
	{
		// Debugging aid: call one export, or feed one IRC line ("in" or "out") to the engine.
		std::string data;
		for(int i = 5; i < argc; ++i)
			data += (i > 5 ? " " : "") + std::string(argv[i]);
		if(!strcmp(argv[4], "in") || !strcmp(argv[4], "out"))
		{
			SetIni(PrepareMessageIni());
			std::printf("%s\n", Printable(EngineLine(!strcmp(argv[4], "out"), Socket(Network), data + "\r\n")).c_str());
			return 0;
		}
		const Call call = Invoke(argv[4], data);
		std::printf("rc %d [%s]\n", call.code, Printable(call.data).c_str());
		return call.exists ? 0 : 1;
	}

	std::printf("checking %s\n", Printable(Returned("FiSH_GetVersion", "")).c_str());
	if(command == "check")
		Check(FullPath(argv[4]));
	else
		CheckReference();
	std::printf("%s: %d passed, %d failed, %d not applicable\n", s_failed ? "FAIL" : "OK", s_passed, s_failed, s_skipped);
	return s_failed ? 1 : 0;
}
