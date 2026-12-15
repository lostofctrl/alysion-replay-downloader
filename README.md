# Alysion replay downloader

Save the match replays from **your own** Digimon Alysion account, without opening each one
in the game client. Pick them in a small browser page, get one `.zip` you can keep or import
into a companion collection tracker that reads the same archive.

Runs locally. Nothing is uploaded anywhere except the sign-in you already do against the
game.

## What it does

* Signs in to your game account (once, in a page on `127.0.0.1`).
* Lists the matches the server returns for your account, with the result, opponent, mode,
  round count and date taken from the game's own match records.
* Downloads the replays you select and writes one archive:
  `alysion-replays-<name>-<date>-<random>.zip`.
* Reads archives back (`--check-archive`), so you can tell a good file from a truncated one
  before importing it.

## What it can't do

The server hands a replay only to the account that played the match. The request carries
your own role id, and any other id is refused with error `1003`. So:

* there is no "download anyone's replays" mode;
* there is no way around signing in as the account that played them;
* this tool never registers accounts, and never asks for anyone else's credentials.

It also only sees what the server returns for your history. If the game hides or trims old
matches, they will not appear here.

## Binaries

Download the build for your platform from
[Releases](https://github.com/lostofctrl/alysion-replay-downloader/releases). They are
self-contained: no Python to install.

| platform | file | first run |
| --- | --- | --- |
| Windows x64 | `…-windows-x64.zip` | unzip anywhere, run `alysion-replay-downloader.exe` |
| macOS Apple silicon | `…-macos-arm64.zip` | unzip, right-click the binary → **Open** (it is ad-hoc signed, not notarised) |
| macOS Intel | `…-macos-x64.zip` | same; if macOS still refuses: `xattr -dr com.apple.quarantine alysion-replay-downloader` |
| Android | from the `android` workflow's artifacts | debug APK, sideload it; see **Known gaps** for what is and is not verified yet |

The binaries are unsigned apart from the ad-hoc macOS signature, so Windows SmartScreen may
ask you to confirm the first launch. Verify any download against the `SHA256SUMS.txt`
attached to the release.

Every binary still needs your `alysion.proto`: the schema is derived from the game client and
is not redistributed here. The binaries ask for it on the page at first run instead of taking
a flag.

## Requirements

* Python 3.10 or newer (only for running from source). The code itself needs nothing
  newer than 3.8; 3.10 is the oldest version the CI matrix can actually install on a
  current runner image.
* `protobuf` (`python3 -m pip install -r requirements.txt`).
* **A `alysion.proto` schema from your own game client.** The schema is derived from the
  game and is deliberately not shipped in this repository. Point `--proto` at your copy or
  set `ALYSION_PROTO`. Nothing works without it.

## Run

```bash
python3 -m pip install -r requirements.txt
python3 replay_downloader.py --proto /path/to/alysion.proto
```

Open <http://127.0.0.1:8765/>, sign in, tick the matches you want, press **Download**.

Start it without `--proto` and the page asks you to load the schema file once instead; that
is how the packaged binaries work.

Options:

| flag | meaning |
| --- | --- |
| `--proto PATH` | the game schema (or `ALYSION_PROTO`) |
| `--out DIR` | where archives are written (default `replays/`) |
| `--port N` | loopback port (default `8765`) |
| `--check-archive ZIP` | validate an archive and exit; add `--proto` to check payloads too |
| `--selftest` | check the build's protobuf, TLS trust store and zip support, then exit |

The sign-in page asks for the account name and password. The password is used once, in
memory, to obtain a session token and is then dropped: it is never written to disk, never
logged and never accepted as a command-line flag.

## The archive

One versioned ZIP, read by both this tool and the companion app:

```
manifest.json            format, version, when it was made, which account it came from,
                         and one entry per replay (room id, result, rounds, seats)
replays/<room id>.dat    the replay payload, base64 text, exactly as the game returns it
```

`manifest.json` looks like this:

```json
{
  "format": "alysion-replay-archive",
  "version": 1,
  "created": "2026-12-14T09:12:44Z",
  "account": { "nickname": "you", "role_id": "000000000000000000" },
  "count": 1,
  "entries": [
    {
      "room": "000000000000000000",
      "file": "replays/000000000000000000.dat",
      "result": "win",
      "fight": 1,
      "rounds": 12,
      "mode": 3,
      "mode_name": "Ranked",
      "ended": 1796654642,
      "seats": {
        "A": { "id": "111111111111111111", "name": "you" },
        "B": { "id": "222222222222222222", "name": "them" }
      }
    }
  ]
}
```

Rules both implementations enforce when reading:

* room ids are ASCII decimal, and the file name must be `replays/<that room>.dat`;
* `result` is the exporting account's own result, from the game's record for that match;
  seats are the replay's own seats, not account-relative;
* every member is declared by the manifest, appears once, and is neither encrypted nor a
  symlink; paths must be normalised, relative and inside the archive;
* limits: 2 000 entries, 8 MiB per entry, 256 MiB expanded.

## Known gaps

* **The Android APK builds, but it has not been run on a device.** The `android` workflow
  produces a debug APK (arm64-v8a + armeabi-v7a) and captures the whole Buildozer log. It is
  verified to contain a CPython 3.11 interpreter, the webview bootstrap and this tool, and the
  build log shows certifi's CA store and protobuf in the bundle. What is *not* verified: that it
  installs, that the page loads on a phone, that the schema file picker works there, and that
  the archive can be saved from a phone's WebView (Android may need a download handler for
  that). Treat Android as buildable but untested until someone installs it; the desktop
  binaries are the supported path. The APK is deliberately not attached to a GitHub Release
  until it has been run on a device.

  Getting the build to pass took five fixes, each read from the captured log rather than
  guessed: Buildozer asked sdkmanager for `build-tools;38.0.0rc1`, which is not in the SDK
  repository (CI now pre-installs a released build-tools and restores the legacy
  `<sdk>/tools/bin/sdkmanager` path); `LT_SYS_SYMBOL_USCORE` was undefined while p4a built
  libffi (that macro lives in libtool's `ltdl.m4`, which Ubuntu's `libtool` package does not
  ship — `libltdl-dev` does); on p4a master, `pyjnius` and `android` became recipes that
  pip-install a prebuilt wheel with `--only-binary=:all: --platform=android_...`, and neither
  publishes such a wheel, so the toolchain is pinned to p4a `v2024.01.21`; pyjnius 1.6.1 does
  not compile under Cython 3, so the host uses Cython 0.29; and `minapi` has to equal the NDK
  API or p4a refuses to package.
* **macOS builds are ad-hoc signed, not notarised.** Gatekeeper still quarantines a
  download; the README table says how to open it. Notarisation needs an Apple Developer
  account and secrets, which is a decision for the repo owner, not a default.
* **Windows builds are unsigned**, so SmartScreen may ask once.

## Security model

The page is a local convenience, treated as hostile input:

* binds to `127.0.0.1` only, and answers only an exact loopback `Host` header, so a
  DNS-rebinding name cannot reach it;
* state-changing requests need the exact `Origin` and a per-launch CSRF token; nothing
  changes state over `GET`; the CSP forbids framing and third-party resources;
* sign-in, sign-out and downloads are serialised, so two tabs cannot share a socket or
  swap accounts mid-batch;
* the game socket is **TLS-verified**: endpoints arrive as bare IPs, so the certificate is
  checked against the officially signed game hostname instead of the IP, and any failure
  stops the tool. There is no insecure fallback and no `CERT_NONE`;
* archives are parsed in memory under the limits above, and a payload that is not a
  replay is refused before anything is written; the archive file is replaced atomically.

Found a hole? Open an issue with the details, or a PR with a failing test.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

They use synthetic payloads and a stub schema: no network, no game schema, no credentials.

## Notes

Unofficial, not affiliated with or endorsed by Bandai Namco. Use it with your own account
and in line with the game's terms.
