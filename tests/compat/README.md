# Cross-version compatibility tests

ReefCrypt must keep interoperating with every earlier release and with other FiSH
clients: Blowfish ECB, Blowfish CBC (`+OK *...`), DH1080 and AEAD v1
(`+FISH-AEAD1 ...`) traffic, and existing `blow.ini` files. This folder checks that
with the DLLs that were actually shipped, not with recompiled sources.

## How it works

`compat.cpp` loads one `fish_10.dll` the way mIRC does: it loads `libcrypto-3.dll` from
the same folder with the default and legacy OpenSSL providers (as `fish_inject.dll`
does), calls `LoadDll`, and lets the DLL register its IRC line engine with
`inject-stub.cpp`, a stand-in `fish_inject.dll` that hooks nothing. It then calls the
exports (`FiSH_EncryptMsg10`, `FiSH_DecryptMsg10`, `FiSH_WriteKey10`, `DH1080_*`, ...)
and feeds outgoing and incoming IRC lines straight to the engine callbacks. AEAD is only
reachable through the engine (outgoing `PRIVMSG` to a target with an AEAD key), so this
is how AEAD frames are produced and opened by each release.

    compat gen   <fish_10.dll> <dll-dir> <fixture.txt>
    compat check <fish_10.dll> <dll-dir> <fixture.txt> [--verbose]
    compat ref   <fish_10.dll> <dll-dir>

`gen` encrypts a fixed corpus with fixed keys and writes `fixture.txt`, plus
`fixture.ini`, a `blow.ini` written by the same DLL. `check` makes another DLL verify
every record. `ref` checks the DLL against `tests/ecb-vectors.inc`, the vectors of the
original FiSH 10 Blowfish code (the original FiSH 10 binaries are not available).

| Record | Produced by the generating DLL | Verified by the checking DLL |
| --- | --- | --- |
| `ecb` | `FiSH_EncryptMsg10` ciphertext | decrypts with `+OK `, `mcps ` and no prefix; re-encryption is byte-identical |
| `cbc` | `FiSH_EncryptMsg10` ciphertext (random IV) | decrypts with every prefix; re-encryption has the same shape |
| `line` | outgoing `PRIVMSG` (channel and query), `ACTION`, `NOTICE`, `TOPIC` with the key in `blow.ini` | the peer's incoming line (also `332` and `mcps `) shows the plaintext; ECB lines are re-sent byte-identically |
| `aead` | AEAD v1 frames to a channel and a query | the frame opens with the `[AEAD]` mark; a replay is rejected |
| `dh` | two DH1080 key pairs and their shared secret | both sides compute the same secret, also with a fresh key pair |
| `inikey` | keys written with `FiSH_WriteKey10`, `FiSH_WriteAlias10` (also `nick`) and `FiSH_DelKey10`, plus hand-edited legacy entries (plaintext `key=`, `Alias=`) | `FiSH_GetKey10` returns the key, and an outgoing line is encrypted with it |
| `iniaead` | AEAD keys written with `FiSH_WriteAeadKey10` and a frame sealed with each | the key read from the `blow.ini` opens the frame |

The corpus covers ECB and CBC keys of 1, 8, 16 and 56 bytes, the 64 and 72 byte legacy
ECB keys (`enforce_max_key_length=0`), keys with spaces, punctuation and UTF-8, and texts
of 1, 7, 8, 9, 16 and 17 bytes, a single space, padded text, the FiSH Base64 alphabet,
UTF-8, Latin-1, mIRC control codes, text that looks like `+OK`/`mcps`/AEAD prefixes, and
lines of 255 to 1000 bytes. The `blow.ini` part covers per-network sections, the global
fallback for other networks, CBC flags, `[nick]` contacts, aliases and deleted keys.

Releases without AEAD (1.0.0) report the AEAD records as not applicable.

### AEAD frames and the clock

An AEAD v1 receiver rejects frames sealed more than 600 seconds away from its clock.
To check committed AEAD frames, `check` pins the clock the DLL under test reads
(`GetSystemTimeAsFileTime` in the import table of `fish_10.dll`) to the recorded sealing
time while it opens a frame. The DLL is otherwise unmodified. The live run with
`-OldReleases` exchanges fresh frames without pinning. `gen --clock <unix-time>` seals
frames at another time; it exists only to test the pinning and must not be used for
committed fixtures.

## Running

    pwsh -File tests\compat\test-compat.ps1 [-FishDir <folder>] [-OldReleases <folder>,<folder>] [-DownloadReleases]

The script builds `compat.exe` and the stub in a Visual Studio x86 developer shell, then

1. checks `-FishDir` (default `Release`) against the original FiSH 10 ECB vectors and
   against every committed fixture (old releases to this build, `blow.ini` included);
2. with `-OldReleases` or `-DownloadReleases`, generates a fixture with this build and
   lets every old release check it (this build to old releases), and lets each old
   release generate a fresh fixture for this build to check.

`-DownloadReleases` downloads the ZIPs listed in `releases.csv` with `gh release
download` and refuses any ZIP whose SHA256 differs from the pinned value. CI runs the
script this way after the Release build. The script exits non-zero if any step fails.

## Committed fixtures

| Fixture | Release | `fish_10.dll` SHA256 | Release ZIP SHA256 |
| --- | --- | --- | --- |
| `fixtures/reefcrypt-1.0.0.*` | [v1.0.0](https://github.com/tsautier/ReefCrypt/releases/tag/v1.0.0) `ReefCrypt-1.0.0-win32.zip` | `449b9e7074a0d96f899288abd65e0375372c900a6adb6bb18dceffb9d0c093d0` | `914bc1cbd00b6a3ed500e31f13ec30a306b174e8d0a41e7199aca9c6f6e077b0` |
| `fixtures/reefcrypt-1.1.0.*` | [v1.1.0](https://github.com/tsautier/ReefCrypt/releases/tag/v1.1.0) `ReefCrypt-1.1.0-win32.zip` | `d1daad5e5f02a0239d874c4a535cb0b83c7b13ccf3c62ca0b9e3a5bce7f60c76` | `264a4f184e6c97b9e8d267a4ea2d608b304c5616b669df332a6cec2029474d14` |
| `fixtures/reefcrypt-1.1.1.*` | [v1.1.1](https://github.com/tsautier/ReefCrypt/releases/tag/v1.1.1) `ReefCrypt-1.1.1-win32.zip` | `ffd3aa0c238fc2e6ef120445ef5c5290193e730bd9b3531144ec57c9f30f0914` | `af12df8cae94892cef210affba62d72705525ba38f03da7027627c009f39372d` |

The ZIP hashes match the `SHA256SUMS.txt` published with each release. Fixtures are
generated once and never regenerated: a fixture that no longer passes is a regression,
not a stale file. `.gitattributes` keeps them byte-exact.

## Release checklist: add the fixture of a new release

After a release is published:

1. Download `ReefCrypt-<version>-win32.zip` and `SHA256SUMS.txt` from the release,
   check the ZIP hash and extract it to an empty folder.
2. Build the harness in an empty folder from a Visual Studio x86 developer prompt.
   The stub must be named `fish_inject.dll` and sit next to `compat.exe`:

       cl /nologo /EHsc /std:c++20 /LD /I<repo>\src /Fe:fish_inject.dll <repo>\tests\compat\inject-stub.cpp
       cl /nologo /EHsc /std:c++20 /I<repo>\src /I<repo>\tests /Fe:compat.exe <repo>\tests\compat\compat.cpp

3. Generate the fixture with the released DLL, never with a local build:

       compat gen <folder>\fish_10.dll <folder> tests\compat\fixtures\reefcrypt-<version>.txt

   It must report 0 self-check failures.
4. Add the release to `releases.csv` (tag, ZIP name, ZIP SHA256) and to the table above
   (with the SHA256 of `fish_10.dll`).
5. Run `test-compat.ps1 -DownloadReleases` and commit the new fixture pair with the
   updated files.

If a deliberate format change makes an old fixture fail, that is a compatibility break.
It needs an explicit decision and documentation, not a regenerated fixture.
