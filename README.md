# 3ds-updater

A self-update library for Nintendo 3DS homebrew titles. A game links it in, and
on boot (opt-in) it checks whether a newer build of that game is published, asks
the player, then downloads the new CIA and installs it **over the running title**
before relaunching into the new version.

It is deliberately host-agnostic: it contains no game paths, no release URLs and
no version macros of its own. Everything host-specific is supplied at init.

## What it does

- Checks a **primary** source, then a **fallback**, for a newer version.
- Streams the downloaded CIA straight into the install handle in bounded chunks,
  so a several-hundred-megabyte title never has to be buffered in RAM.
- Downloads the CIA as up to four concurrent HTTP Range streams when the host
  serves ranges, and verifies the reassembled file against the published size and
  every checksum the source offered (archive.org CRC32, GitHub SHA-256) before
  anything is installed. A disagreement is `UPDATER_ERR_INTEGRITY` and the temp
  file is removed; nothing that did not verify is ever installed.
- Installs in place over the running title with FBI's recipe
  (`AM_StartCiaInstall` after preparing the SD title database,
  512 KiB chunks, `AM_FinishCiaInstall`), after an
  `AM_GetCiaRequiredSpace` free-space check, and cancels rather than
  leaving a pending title behind if anything fails.
- Relaunches by setting APT's chainloader to the title itself: the
  game then quits normally and the freshly installed build starts.
- Runs **all** network, SD and install work off the frame loop on one updater
  worker thread. While a download is in flight that worker acts as a coordinator
  and spawns up to four short-lived download workers (one per concurrent HTTP
  Range stream), all joined before the install proceeds. The main thread only
  reads a published status, so a slow or dead network cannot stall a frame.

## Requirements

- devkitARM / libctru
- [`3ds-curl`](https://github.com/devkitPro/pacman-packages) and
  `3ds-mbedtls`:
  `pacman -S 3ds-curl 3ds-mbedtls`

The library is meant to be compiled only when those portlibs are present. A host
normally guards its own call sites with a feature macro and excludes
`src/updater_3ds.cpp` from the build when the portlibs are missing, so a tree
without them is byte-identical to one that never had the updater.

## Integrating

Include `include/3ds_updater/updater.h` (add `include/` to your include path) and
compile `src/updater_3ds.cpp`.

You then supply the host seam declared in `include/3ds_updater/updater_host.h`:

```c
struct UpdaterHostInfo {
    const char *cfg_dir, *cfg_path;        /* your writable config location   */
    const char *ca_path;                   /* where to write the CA bundle    */
    const char *temp_cia_path;             /* scratch space for the download  */
    const char *archive_meta_url;          /* primary: archive.org metadata   */
    const char *archive_dl_url;
    const char *archive_artifact_name;     /* the "files" entry that is the CIA */
    const char *github_url;                /* fallback: releases/latest API    */
    const char *user_agent_header;         /* full "User-Agent: ..." line      */
};

void updater_host_thread_init(void);            /* first thing on the worker   */
void updater_host_log(const char *msg);         /* diagnostics                 */
void updater_host_local_version(int out[3]);    /* your (major, minor, rev)    */
```

`updater_host_thread_init()` exists because embedded targets often require
per-thread numerical setup (for example Flush-to-Zero / Default-NaN on ARM). The
library never touches FPSCR itself and has no opinion about your numerical mode.

Call `updater_init(&your_host_info)` early, `updater_start_check()` once, then
poll `updater_status()` from your UI. On `UpdaterStatus::UpdateAvailable` ask the
player; on yes call `updater_start_install()`, show `updater_get_progress()`, and
when you reach `ReadyToRelaunch` call `updater_relaunch()`. Call
`updater_shutdown()` during your normal teardown, before you shut networking down.

**Release it early: it is not free while it sits there.** From `updater_init()`
until `updater_shutdown()`, the library holds a 4 MiB `socInit` buffer
(memaligned from the main heap) and a 128 KiB worker stack. On a CIA in 64 MB
mode that 4.4 MB was enough to run a game out of main heap mid-level (MDK 1.0.3).
Call `updater_shutdown()` as soon as the check settles (`UpToDate`, `Failed`,
`Cancelled`) and before any heavy load, not only at exit. While an accepted
update is downloading, installing, or waiting at `ReadyToRelaunch`, keep the
game's "start" inputs locked, and handle the relaunch press before any early
"nothing happened this frame" exit in your menu loop.

`updater_cancel()` aborts an in-flight transfer within about a second (a curl
progress callback). DNS lookups cannot be cancelled: devkitPro's curl has no
threaded resolver, so a cancel during `getaddrinfo` lands when it returns.

Every endpoint in `UpdaterHostInfo` is only a default — each can be overridden at
runtime by the `key=value` config file at `cfg_path`, so a shipped title can be
retargeted without a rebuild. Unknown keys are ignored, so a newer config never
breaks an older build. Checking is **opt-in**: `checked=0` by default.

## Downloading

The CIA is fetched by `src/updater_download.h`. When more than one stream is
configured (the default), the updater first sends one `Range: 0-0` probe:

- A `206` whose `Content-Range` is exactly `bytes 0-0/TOTAL` (and that returned
  the one byte asked for) proves the route serves ranges and gives the size. The
  file is split into that many contiguous ranges and downloaded by up to
  `download_threads` worker threads at once, each with its own curl handle, part
  file, staging buffer and progress slot.
- A `200`, a `206` with a malformed or unexpected `Content-Range`, a `206` that
  sent the wrong number of bytes, or a non-`200`/`206` status such as
  `416`/`405`/`400` all mean the route will not do ranges. The route is then
  fetched with exactly **one** plain GET — the same single-stream path used when
  `download_threads=1`. A worker thread that cannot be created, or a temp path too
  long to name a part file, also falls back to the single stream.
- Only a probe that fails for **network or TLS** reasons is treated as a route
  failure with no fallback, so a dead mirror is not hidden behind a slow one.

The parts are copied into the temp file in order, each deleted as soon as it is
copied and the copy digested as it goes, so peak SD use is the artifact plus about
one part rather than twice the artifact. The free-space precheck accounts for that
peak (about 1.25x the artifact) plus headroom.

**Config:** `download_threads` (default 4, range 1–4) is a `key=value` line in
`updater.cfg`; `1` is a plain single-stream download with no range probe at all,
which makes a single-versus-parallel comparison a config edit instead of a
rebuild.

**Checksums:** after the last byte the size and every published checksum are
checked — archive.org's per-file CRC32 and GitHub's release-asset SHA-256 digest
(`sha256:<64 hex>`). CRC32 is computed with a table-driven standard zlib CRC-32
(no zlib dependency); SHA-256 uses the mbedtls already linked for TLS. A source
that publishes neither is still checked against the published size, and the log
says only the size was verified. A published checksum that is present but not the
exact shape that checksum is fails the install closed rather than silently
verifying less.

**Threads, stack and memory:** the coordinator creates the part threads and joins
every one on every path (success, cancel, error, partial startup); none is detached
and none outlives the call. Each part's file, staging buffer, curl handle and
progress slot belong to exactly one thread. The only shared state is the
cancel/abort flags and the progress counters, accessed through atomic helpers.
Each worker's first statement is `updater_host_thread_init()` (FPSCR is
per-thread). Memory while downloading is one 128 KiB stack plus one 64 KiB heap
staging buffer per active stream, on top of the curl/mbedtls handshake state and
the host's 4 MiB socket arena — a host with a tight main heap should lower
`download_threads` rather than discover the limit mid-download.

**Cancellation:** `updater_cancel()` aborts every in-flight stream within about a
second (a curl progress callback checks the cancel flag), including the parts no
write callback sees. DNS lookups still cannot be interrupted (devkitPro's curl has
no threaded resolver).

**Route fallback:** the download always comes from the accepted source. The
archive.org download URL is tried as a second route **only** when archive.org is
the accepted source — a GitHub release never falls back to an archive.org
artifact, because that would pair one source's version with another's bytes.

The host still integrates by compiling exactly one file, `src/updater_3ds.cpp`;
the engine is header-only (`src/updater_download.h`,
`src/updater_download_policy.h`) and needs no extra translation unit or link
dependency beyond libcurl and mbedtls.

## Behaviour worth knowing

**Failover, not merge.** The primary source wins when it answers, and the
fallback is consulted only when the primary is unreachable or yields no usable
artifact. The accepted source and its download URL always travel together — a
version is never paired with a different source's URL. This policy lives in one
function, `select_update_candidate()` in `src/updater_3ds.cpp`; if you want
newest-across-sources instead of primary-wins, that is the one place to change.

**A failed check is silent.** If the player is offline, or both sources are down,
nothing is shown and the game just boots. Only a failure *after* the player
already agreed to an update is surfaced, because that is a failure they are
waiting on. This is a nice-to-have feature, not a necessity, and it should never
nag.

**TLS verification is never disabled.** `CURLOPT_SSL_VERIFYPEER` and
`CURLOPT_SSL_VERIFYHOST` stay on and a CA bundle is written to `ca_path` at every
init (so an updated bundle reaches the SD card with the update that carries it).
`include/3ds_updater/updater_ca.h` embeds 19 major public roots, RSA and ECC; it
is GENERATED by `tools/make_ca_header.sh` from `tools/ca_roots.txt` (the system
trust store) -- do not hand-edit it. `tools/check_ca_bundle.sh` proves on the host
that every endpoint verifies against it, including the hosts downloads redirect
to (archive.org's item servers; GitHub's release-asset hosts, which chain to
ISRG Root X1, while api.github.com chains to Sectigo E46). Run both after
retargeting the endpoints or when a host changes certificate authority. Until
2026-12-02 the bundle held two roots and the GitHub fallback could not connect.
A console whose clock is badly wrong fails the check with
`BADCERT_EXPIRED`/`BADCERT_FUTURE`; that is the clock, not the build.

## Status: hardware-verified in MDK (2026-11-30)

Confirmed on a physical 3DS in MDK, the canary deployment: TLS to
archive.org, the metadata comparison, the full download with live
progress, and installing over the running title. Still worth care:

- The worker stack size (128 KiB is a conservative guess; a stack overflow
  in the network path would be silent corruption).
- `statvfs` free-space reporting on `sdmc:` (only ever a best-effort gate).

## Lessons from the canary (2026-11-30, each cost a hardware cycle)

- **`amInit()` or every AM call fails `0xD8E007F7`** (invalid handle)
  at install time, after a perfect download.
- **archive.org's metadata is a LIST** of `{"name": ...}` objects, not
  a filename-keyed dict. Match the entry whose name equals the
  artifact name.
- **AM refuses same-version installs** (and outdated ones). The archive.org
  path compares the item's own `metadata.version` with the build's version
  (`src/updater_policy.h`, `decide_archive`): an item version that is not
  newer is never offered, and a newer one is offered unless the hosted
  artifact is the one recorded as installed (or already refused by AM). The
  recorded artifact is written only from facts: a finished install, or AM
  answering "already exists", which is reported as up-to-date. Without a
  usable version the size/mtime identity test is the fallback. Bump the title
  version every release; the item version and the CIA's packed title version
  must move together. Upload the CIA first and set the version after it (a
  version set first only costs an already-installed check for a copy whose
  recorded artifact is stale).
- **Read the item version only from the top-level `metadata` object.** The
  response lists `files` first, and archive.org's derived files (the item
  torrent, always) carry `"source":"metadata"`; a substring search for
  `"metadata"` lands there and finds no version (the 2026-12-16 guard did).
  `tests/` runs the policy on a captured response: `make -C tests`.
- **No total download timeout.** Failure is a stall: 0 bytes of
  progress for 30 consecutive seconds (`LOW_SPEED_LIMIT=1`,
  `LOW_SPEED_TIME=30`).
- **Speed lives in the socket buffers** (FBI PR #4): 48K/48K
  SO_RCVBUF/SO_SNDBUF via a sockopt callback, plus big staging.
  The soc defaults cap the TCP window at ~100 KB/s territory.
- **Redirects are the server's choice.** Follow up to 10 hops of any
  3xx, fail over between the direct item-server URL and the
  /download/ endpoint automatically, and log curl's own error text
  on refusal -- never guess from a generic failure.

## License

MIT — see [LICENSE](LICENSE). You may use this in a closed-source title; you are
not required to release your source. Including the copyright and license notice
in substantial copies is the only obligation, and attribution is appreciated but
not enforced beyond that.
