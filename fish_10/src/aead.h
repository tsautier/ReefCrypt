#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace fish_aead
{
using Key = std::array<unsigned char, 32>;

inline constexpr std::string_view Marker = "+FISH-AEAD1 ";
inline constexpr std::size_t MaxFrameLength = 512;
// The decoded frame has a 16-byte session, a 6-byte timestamp, an 8-byte counter and a 16-byte tag.
inline constexpr std::size_t MaxPlaintextLength = (MaxFrameLength - Marker.size()) * 3 / 4 - 46;
// Receivers reject frames whose sender timestamp differs from their clock by more than this.
inline constexpr std::int64_t FreshnessWindowSeconds = 600;
// Replay state retained per conversation key. The least recently used session is evicted.
inline constexpr std::size_t MaxReplayEpochsPerKey = 256;

// Parse exactly 32 hexadecimal bytes that are not all zero.
// Output arguments are assigned on success only.
bool ParseKey(std::string_view hex, Key& key);
// Generate a new random conversation key as 64 lowercase hexadecimal characters.
bool GenerateKeyHex(std::string& hex);
bool Seal(const Key& key, std::string_view plaintext, std::string& frame);

// Open authenticates the entire frame, rejects frames outside the freshness window,
// and rejects replays of fresh frames for this process lifetime.
bool Open(const Key& key, std::string_view frame, std::string& plaintext);
}
