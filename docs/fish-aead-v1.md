# FiSH AEAD v1

This specification defines an opt-in ChaCha20-Poly1305 format for regular IRC `PRIVMSG` text in private conversations and `#` or `&` channels. It requires FiSH to be loaded and intercepting a native IRC TCP or TLS connection. It builds on the ECB/CBC compatibility work in [PR #83](https://github.com/flakes/mirc_fish_10/pull/83). This repository contains the implementation in `fish_10/src/aead.cpp` and its tests in `tests/`.

## Configuration and compatibility

- Keep existing ECB/CBC settings, wire formats, and defaults. A nonempty `aead_key` in the explicit network/contact section of `blow.ini` selects AEAD for that conversation. It is exactly 64 hexadecimal characters encoding an independently generated 32-byte random key. An all-zero key is rejected. `/FiSH.genaeadkey <target>` generates a key with the OpenSSL CSPRNG, stores it for the target on the current network, and displays it once locally for distribution. Use the same key across participants in one conversation and a different key for every other conversation. Provision it over a separate authenticated channel and rotate it when membership or trust changes.
- Targets containing a square bracket or tilde use a separate INI section whose target is hex-encoded. Reprovision these targets with the AEAD key command after upgrading from the initial v1 implementation. Old entries containing a tilde may represent multiple targets and block sending until a new exact key is configured. Remove the old ambiguous entry manually only after reviewing every affected target.
- AEAD keys are direct and network-scoped. Legacy aliases and DH1080 do not import or derive them. The mIRC script's NickTracker copies a contact's AEAD key to the contact's new nickname unless that nickname already has one. Removing the AEAD key restores the conversation's configured legacy behavior. FiSH stores new AEAD keys as `+OK ` followed by the key wrapped with the blow.ini key, like legacy keys, and still reads raw 64-character hexadecimal entries. With the built-in blow.ini key this is obfuscation only. Protect the INI and backups as they contain the AEAD key in recoverable form.
- For configured targets, regular outgoing `PRIVMSG` uses AEAD, including text beginning with the legacy plaintext prefix. Invalid keys, unavailable crypto, disabled outgoing encryption, a missing or mismatched network identity or target spelling for a known AEAD target, and failures to format or encrypt block the send and report a local error. There is no automatic fallback. CTCP and `CPRIVMSG` to these targets are blocked in v1. The mIRC script rejects `/me`, `/action` and `/describe` to these targets before mIRC shows the action locally. `NOTICE` and `TOPIC` retain their existing settings and are not AEAD-protected. Sending a `NOTICE` to an AEAD target reports a local warning.
- FiSH uses the mIRC-compatible normalized `NETWORK` value for lookup. A known AEAD target without a resolvable key on the current network is blocked even when its spelling matches another configured network or is an IRC case-equivalent. This prevents a server from using a changed `NETWORK` token to make a configured target leak plaintext. Use a distinct target or remove the AEAD configuration explicitly when intentionally sending in legacy mode to an identically named target elsewhere.
- A v1 receiver only opens v1 ciphertext in an AEAD-configured conversation. Unsupported versions, malformed frames, failed authentication, and replays remain opaque. ECB/CBC ciphertext for a regular `PRIVMSG` in an AEAD conversation remains opaque. FiSH prefixes every authenticated and decrypted line with a configurable mark (`aead_mark`, default `[AEAD]`) followed by a space. The mark cannot be disabled. In a conversation whose AEAD key resolves on the current network, every other incoming `PRIVMSG` or action, whether ordinary plaintext, legacy ciphertext, or a rejected frame, is prefixed with `aead_unauthenticated_mark` (default `[UNAUTHENTICATED]`), or dropped when `aead_drop_plaintext` is set. Other CTCP requests, `NOTICE`, and `TOPIC` are not marked. Such text carries no authentication. A valid tag proves possession of the shared conversation key. Each holder can create a message attributed by IRC to any nickname, so AEAD establishes no individual identity.

## Wire encoding and cryptography

```text
"+FISH-AEAD1 " || base64url(header || ciphertext || tag)
header      = session_id || timestamp || counter   (30 bytes, 40 Base64url characters)
session_id  = 16 bytes
timestamp   = 6 bytes, unsigned, big-endian Unix time in seconds at sealing
counter     = 8 bytes, unsigned, big-endian
tag         = 16 bytes
```

Base64url uses the RFC 4648 URL-safe alphabet with zero unused bits, no padding, and no whitespace. Quoted strings below are ASCII without a terminating NUL.

- Traffic key: HKDF-SHA-256 extract-and-expand, 32-byte output, IKM equal to the conversation key, salt equal to the session ID, info equal to `"FiSH-AEAD1 traffic"`.
- Nonce: four zero bytes followed by the counter as encoded on the wire. AAD: `"+FISH-AEAD1 "` including its trailing space, followed by the raw 30-byte header (session ID, timestamp, and counter as encoded on the wire). The distinct conversation key binds scope. The wire format does not depend on nickname spelling, server prefixes, or IRCv3 tags.
- Plaintext: nonempty message bytes as supplied by the IRC client, preserving significant spaces. NUL, CR, and LF are invalid. CTCP-framed text is outside v1. Verify the full tag before releasing any plaintext to mIRC.
- The non-tag part of an IRC line has a 512-byte v1 budget including CRLF. The sender budgets the command, target, separator, wire marker, exact Base64url expansion, and CRLF, and reserves 128 bytes for the relay prefix. IRCv3 tags use their separate allowance. Oversize messages are blocked before sending, with no truncation or fragmentation. Multi-target messages that the existing socket layer can split are evaluated per recipient. A list that cannot be split is blocked if it contains an AEAD target.

## Session and replay rules

Sending state is kept separately for each conversation key. The first message a process sends under a conversation key creates a new 128-bit CSPRNG session ID for that key, with a counter starting at zero. Different conversations and networks therefore never share a session ID, so the session ID does not link a user across conversations. The timestamp is the sender's clock when the counter is reserved. A sender without a representable clock (before 1970 or at or beyond 2^48 seconds) does not seal. Allocation is serialized and values are consumed before sealing, even if the send later fails. Reconnects in a running process retain the session and counter. A restart creates new state. At exhaustion, sending under that key stops until fresh process state is created. RNG failures block encryption. Cloning or restoring an already running process can duplicate its live state. Rotate the conversation key before using a restored live snapshot.

For `q` independently generated sessions under the same conversation key, the probability of a repeated session ID is at most `q(q-1)/2^129`. Rotate before `2^32` such sessions under one key, which bounds that probability below `2^-65`. This bound assumes a functioning CSPRNG and fresh session generation.

A receiver rejects any frame whose session ID equals one of its own sending sessions, under any key. Session IDs are random and private to their sender, so such a frame can only be one of the receiver's own messages reflected back by a server, bouncer, or other relay. The AAD does not name a sender or direction. Rejecting own sessions is what prevents a relay from presenting a user's own message as a reply from another participant.

After authentication, the receiver tracks each session under a conversation key in a 64-counter sliding window. It accepts unseen counters within the window and rejects duplicates and older counters. Replay state is kept separately for each conversation key, with at most 256 sessions per key. At capacity, a new session evicts the least recently used session of the same key instead of being refused, so one conversation cannot exhaust the replay state of another, and a participant cannot block new senders. A session whose newest accepted timestamp has left the freshness window is forgotten, because all of its frames are then stale. Eviction lets frames of an evicted session that are still inside the freshness window be accepted again. Only a holder of the conversation key can create the hundreds of fresh sessions needed for that, and such a holder can already create arbitrary messages for the conversation. Unauthenticated packets do not allocate or advance replay state. Receiver replay state is in memory and resets on process restart.

A receiver rejects any frame whose timestamp differs from its own clock by more than 600 seconds in either direction. It checks this before decryption and again relies on the tag for the timestamp's authenticity. Frames recorded in an earlier session become unacceptable once they leave this window, so a restarted receiver can be made to accept a replay only of frames sealed within the last 10 minutes. Participants need clocks within about 10 minutes of each other, minus IRC delivery delay. A sender or receiver whose clock is off by more than that has its messages rejected as stale, which fails closed. Bouncer playback of older messages also stays opaque. Keep system time synchronized, for example with Windows Time.

## Reference vector

All binary values below are hex. The plaintext bytes spell `FiSH AEAD v1`. A receiver accepts this vector only with its clock within the freshness window of the timestamp. The values were computed with OpenSSL and cross-checked with the Python `cryptography` package.

```text
conversation key  000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
session ID        000102030405060708090a0b0c0d0e0f
timestamp         00006955b900 (1767225600, 2026-01-01T00:00:00Z)
counter           000000000000002a
header            000102030405060708090a0b0c0d0e0f00006955b900000000000000002a
traffic key       2e9cf2e06ce23001585cfd2e758eb09d3fac57b34b137bbf0e1c5a6314ecdd45
nonce             00000000000000000000002a
AAD               2b464953482d414541443120000102030405060708090a0b0c0d0e0f00006955b900000000000000002a
plaintext         466953482041454144207631
ciphertext        221f9345955182bb82ec7c1d
tag               333f8f0e475ec96db40600b32f9cd7f2
wire              +FISH-AEAD1 AAECAwQFBgcICQoLDA0ODwAAaVW5AAAAAAAAAAAqIh-TRZVRgruC7HwdMz-PDkdeyW20BgCzL5zX8g
```

## Implementation acceptance

- Verify RFC 8439 §2.8.2 and the FiSH vector using independent implementations. Run deterministic crypto tests in Win32 CI.
- Verify parallel sending, fresh process sessions, multiple channel senders, counter exhaustion and RNG failure behavior, valid out-of-order delivery, replay, and rejection without state advancement after authentication failure.
- Verify wrong keys, malformed or truncated frames, altered header/ciphertext/tag, newline and NUL rejection, and line budgets at the boundary. Verify no cleartext or downgrade on a blocked send.
- Run mIRC Win32 loopback tests with AEAD and legacy ECB/CBC conversations, including mixed-mode handling and packet capture to confirm what is emitted. Cover plain IRC and verified TLS where available.

## References

- [Nir and Langley, RFC 8439, June 2018](https://www.rfc-editor.org/rfc/rfc8439#section-2.8)
- [Krawczyk and Eronen, RFC 5869, May 2010](https://www.rfc-editor.org/rfc/rfc5869)
- [Josefsson, RFC 4648, October 2006](https://www.rfc-editor.org/rfc/rfc4648#section-5)
- [Kalt, RFC 2812, April 2000](https://www.rfc-editor.org/rfc/rfc2812#section-2.3) and [IRCv3 Message Tags size limit](https://ircv3.net/specs/extensions/message-tags#size-limit)
- [OpenSSL 3.5 EVP ChaCha20-Poly1305](https://docs.openssl.org/3.5/man3/EVP_chacha20/)
