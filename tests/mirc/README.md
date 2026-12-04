# mIRC end-to-end regression harness

`run-mirc-e2e.ps1` starts two real mIRC clients (Alice and Bob), loads a ReefCrypt
build in each and lets them talk through a throwaway local IRC server. Everything the
clients send is captured in `wire.log` and checked for plaintext leaks. Run it locally
before a release; it is not part of CI because mIRC is shareware and cannot be
committed or downloaded automatically.

## Requirements

- Windows 10 or 11 with an interactive desktop (mIRC opens windows; dialogs are
  clicked away automatically).
- PowerShell 7.
- Visual Studio 2022 or Build Tools with the C++ x86 tools (only to compile the tiny
  `mcmd.cpp` helper once; it is cached under `%TEMP%\reefcrypt-e2e-tools`).
- Python 3 on `PATH` (runs `ircd.py` and `mallory.py`).
- A clean mIRC 7.73+ install folder (containing `mirc.exe`). It is only copied, never
  modified, and nothing of mIRC is stored in this repository.
- A ReefCrypt build folder containing `fish_10.dll`, `fish_inject.dll`, `fish_10.mrc`,
  `libcrypto-3.dll`, `libssl-3.dll` and `libcrypto-legacy.dll` (the `Release` output
  folder or an extracted release zip).

## Running

```powershell
./tests/mirc/run-mirc-e2e.ps1 -Mirc C:\path\to\mirc-install -Build .\Release
```

Parameters: `-PeerBuild` (build used by Bob, default `-Build`), `-Port` (local IRC
server port, default 16667), `-Work` (work directory, default a new temp folder),
`-KeepWork` (keep an automatically created work directory after a passing run).

The script prints one `PASS`, `FAIL` or `SKIP` line per check and a summary, and exits
with 1 if any check failed. After a failure the work directory is kept; look at
`wire.log` and `alice\events.log` / `bob\events.log` (what each client saw after
decryption). The script only stops the mIRC and Python processes it started itself.

### Cross-version check

Download an older release zip from
<https://github.com/tsautier/ReefCrypt/releases>, extract it and pass it as the peer:

```powershell
./tests/mirc/run-mirc-e2e.ps1 -Mirc C:\path\to\mirc-install -Build .\Release `
    -PeerBuild C:\path\to\ReefCrypt-1.0.0-win32
```

Alice runs the current build, Bob the old one. AEAD scenarios are skipped
automatically when a build does not export the AEAD functions in `fish_10.dll`
(for example 1.0.0), so the non-AEAD scenarios still show that old and new builds
interoperate.

## Scenarios

| # | Covers |
|---|--------|
| S1 | Channel ECB, both directions. |
| S2 | Channel CBC both ways, CBC `/describe` (ACTION) and `/notice` both ways (`encrypt_action=1`, `encrypt_notice=1`), `+OK *` on the wire. |
| S3 | `+p ` prefix typed in the edit box sends plaintext on purpose (the only allowed plaintext marker), and encryption resumes for the next message. |
| S4 | DH1080 `/keyx`, then an encrypted query both ways. |
| S5 | Peer changes nick; the key follows and the query stays encrypted both ways. |
| S6 | Wrong key on one side: the other side shows undecryptable text, never plaintext, in both directions. |
| S7 | AEAD (ChaCha20-Poly1305): keys from `FiSH_GenAeadKey10` / `FiSH_WriteAeadKey10`; channel and query messages travel as `+FISH-AEAD1 ...` and decrypt (with the `[AEAD]` mark); `/me` and `/describe` to an AEAD target are refused and nothing reaches the wire; a replayed and a tampered frame injected by `mallory.py` are not accepted by either client. |
| S8 | The AEAD key follows a nick change of the peer in a query. |

Every scenario uses unique markers. After each scenario the wire log is searched and
any marker found in a client-to-server line is a `FAIL`, except the deliberate `+p`
one. Delivery is also checked on the receiving side through `testhook.mrc`, which logs
the decrypted text of each incoming message to `events.log`.

## mIRC quirks the harness works around

- FiSH must be loaded before the client connects, and mIRC needs `[ssl] load=1` in
  `mirc.ini` (the harness writes it).
- The About dialog blocks mIRC's startup until closed, and a script replaced outside
  mIRC is skipped from `[rfiles]` at startup. The harness therefore clicks Yes, Cancel
  and OK on dialogs of its own instances and loads the scripts with `/load -rs`; if
  the init that normally runs on START did not happen, it performs the same init
  itself.
- Only the first matching `on INPUT` per script fires, and `/msg` does not trigger
  `on INPUT`. Scenarios that depend on it (`+p`, `/me`, `/describe` refusal) use
  `/editbox -n <window> <text>`, which simulates typing.
- mIRC renames a query window before `on NICK` fires, so the nick change scenarios use
  `/msg` rather than window names.
- A blocking dialog would hang the SendMessage API call, so every call to mIRC keeps
  clicking dialogs while it waits. `mcmd.exe` uses a per-run shared-memory index
  (`MCMD_INDEX`) so concurrent runs do not collide.
