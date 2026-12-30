/* updater_3ds.cpp -- in-game updater implementation for the 3DS.
 *
 * Compiled ONLY when the build finds 3ds-curl + 3ds-mbedtls (THREEDS_UPDATER,
 * see Makefile.3ds). When those portlibs are absent this file is excluded and
 * every call site in the game is compiled out, so the game is byte-identical to
 * a tree with no updater.
 *
 * What it does (all on one worker thread, never on the frame loop — AGENTS.md
 * P5): on a check it queries archive.org first and GitHub only as a fallback,
 * decides whether a newer build exists, and publishes the result. On the
 * player's yes it downloads the CIA to the SD card, then installs it IN PLACE
 * over the running title (AM_StartCiaInstallOverwrite) and asks to relaunch.
 *
 * The worker copies the MusicStream idiom exactly (music_3ds.cpp): a class
 * owning a Thread + LightLock + volatile exit flag, threadCreate with a
 * documented stack, updater_host_thread_init() as the FIRST line of thread_entry
 * (AGENTS.md R1 — FPSCR is per-thread), a 25 ms svcSleepThread poll loop under
 * the lock, and threadJoin+threadFree in shutdown.
 *
 * NOTHING here is verified on hardware: the curl/mbedtls TLS handshake on stock
 * firmware, overwriting the running title in place, and self-relaunch are all
 * owner-gated device checks (AGENTS.md P6). Every failure path degrades to a
 * silent (or at most a one-line, non-blocking) message and the game always
 * boots. See the report for the explicit unverified list.
 */

#ifdef THREEDS_UPDATER

#include <3ds.h>
#include <curl/curl.h>
#include <sys/socket.h>
#include <poll.h>               /* pollfd/nfds_t for the __wrap_poll below */

#include <stdio.h>
#include <stdlib.h>
#include <malloc.h>          /* memalign for the soc buffer (mallinfo is NOT used: the pool budget is fixed) */
#include <string.h>
#include <stdint.h>
#include <sys/statvfs.h>
#include <sys/stat.h>
#include <strings.h>

#include "3ds_updater/updater.h"
#include "3ds_updater/updater_ca.h"
#include "3ds_updater/updater_host.h"
#include "updater_policy.h"

namespace {

using updater_policy::parse_version;
using updater_policy::compare_version;
using updater_policy::json_string;
using updater_policy::json_object_containing;
using updater_policy::json_named_object;
using updater_policy::archive_metadata_version;
using updater_policy::ArchiveFacts;
using updater_policy::ArchiveVerdict;
using updater_policy::decide_archive;
using updater_policy::archive_direct_url;

/* ---- configuration / endpoints ---------------------------------------- */

/* Everything host-specific arrives through updater_init()'s UpdaterHostInfo.
 * These are the library's working copies, filled once at init before any use;
 * the library holds no paths, endpoints or artifact names of its own. */
UpdaterHostInfo g_host = {};


/* Worker sizing. The TLS handshake (mbedtls X.509 + record layer) is the stack
 * hog; 128 KiB is a conservative guess that MUST be confirmed on device — a
 * worker stack overflow is silent corruption in the network path.
 * The network context buffer is 1 MiB, NOT the usual 4 MiB libctru arena: the
 * 3dsDL downloader runs its whole TLS/HTTP stack on a 1 MiB soc buffer on the
 * same hardware, and on a CIA in 64 MB mode every MiB here comes straight out
 * of the main heap the game needs (vault: 40-incidents/2026-12-01-updater-held-
 * 4mb-main-heap-cia-oom). Dropping 4 MiB -> 1 MiB hands ~3 MiB back — which is
 * what pays for the bigger buffer pool and the four TLS sessions below. */
constexpr u32  WORKER_STACK_SIZE = 128 * 1024;
constexpr u32  SOC_BUFFER_SIZE   = 1 * 1024 * 1024;
constexpr int  WORKER_POLL_MS    = 25;

/* Bounded buffers: the manifest is small (metadata JSON); the CIA is streamed
 * in bounded chunks and NEVER buffered whole (the CIA is ~284 MB). */
constexpr size_t MANIFEST_CAP   = 2u * 1024u * 1024u;   /* 2 MiB manifest ceiling */
constexpr size_t INSTALL_CHUNK  = 512u * 1024u;         /* 512 KiB stream chunk (3dsDL/FBI) */
constexpr int    DEFAULT_TIMEOUT_SEC = 20;              /* per-source bound */

/* svcGetProcessInfo type that yields the running process's program/title ID. */
constexpr u32 PROCESSINFO_PROGRAM_ID = 0x10000;

constexpr Result AM_ALREADY_EXISTS = (Result)0xC8E083FC;

/* ---- updater config (key=value, tolerant, forwards-compatible) --------- */

struct UpdaterCfg {
    int   checked;                 /* opt-in master switch (default 0) */
    int   timeout_sec;             /* per-source network bound */
    int   connections;             /* parallel range downloads, clamped 1..4 (default 4) */
    char  archive_meta[256];
    char  archive_dl[512];
    char  github[256];
    char  ca_path[256];
    u64   installed_size;          /* artifact this install was built from */
    u64   installed_mtime;
};

void cfg_set_defaults(UpdaterCfg *c)
{
    c->checked = 0;
    c->timeout_sec = DEFAULT_TIMEOUT_SEC;
    c->connections = 4;            /* the 3dsDL shape: 4 range connections by default. The pool
                                    * budget (DL_POOL_BUDGET) is sized for 4 x 256 KiB + curl buffers;
                                    * a heap that cannot give four TLS sessions sheds parts on the
                                    * same route (see download_multi), it never dies */
    snprintf(c->archive_meta, sizeof(c->archive_meta), "%s", g_host.archive_meta_url);
    snprintf(c->archive_dl,   sizeof(c->archive_dl),   "%s", g_host.archive_dl_url);
    snprintf(c->github,       sizeof(c->github),       "%s", g_host.github_url);
    snprintf(c->ca_path,      sizeof(c->ca_path),      "%s", g_host.ca_path);
    c->installed_size = 0;
    c->installed_mtime = 0;
}

/* Trim trailing CR/LF/space/tab in place. */
void trim_end(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && (s[n-1] == '\r' || s[n-1] == '\n' || s[n-1] == ' ' || s[n-1] == '\t'))
        s[--n] = '\0';
}

/* One tolerant key=value line, modeled on controls_3ds.cpp::parse_line.
 * Unknown keys and malformed lines are ignored so a future cfg never breaks
 * an older build. */
void cfg_parse_line(UpdaterCfg *c, char *line)
{
    trim_end(line);
    if (line[0] == '#' || line[0] == '\0') return;

    char *eq = strchr(line, '=');
    if (!eq) return;
    *eq = '\0';
    char *key = line;
    char *val = eq + 1;
    while (*val == ' ' || *val == '\t') val++;

    if      (strcmp(key, "checked") == 0)          c->checked = atoi(val) ? 1 : 0;
    else if (strcmp(key, "timeout_sec") == 0)      { int t = atoi(val); if (t > 0) c->timeout_sec = t; }
    else if (strcmp(key, "connections") == 0)      { int n = atoi(val); if (n < 1) n = 1; if (n > 4) n = 4; c->connections = n; }
    else if (strcmp(key, "archive_url") == 0)      snprintf(c->archive_meta, sizeof(c->archive_meta), "%s", val);
    else if (strcmp(key, "archive_download_url") == 0) snprintf(c->archive_dl, sizeof(c->archive_dl), "%s", val);
    else if (strcmp(key, "github_url") == 0)       snprintf(c->github, sizeof(c->github), "%s", val);
    else if (strcmp(key, "ca_path") == 0)          snprintf(c->ca_path, sizeof(c->ca_path), "%s", val);
    else if (strcmp(key, "installed_size") == 0)   c->installed_size = strtoull(val, nullptr, 10);
    else if (strcmp(key, "installed_mtime") == 0)  c->installed_mtime = strtoull(val, nullptr, 10);
    /* unknown keys ignored on purpose */
}

void cfg_load(UpdaterCfg *c)
{
    cfg_set_defaults(c);
    FILE *f = fopen(g_host.cfg_path, "r");
    if (!f) return;                 /* no cfg -> defaults (opt-in off) */
    char line[600];
    while (fgets(line, sizeof(line), f))
        cfg_parse_line(c, line);
    fclose(f);
}

void cfg_save(const UpdaterCfg *c)
{
    mkdir(g_host.cfg_dir, 0777);           /* harmless if it exists */
    FILE *f = fopen(g_host.cfg_path, "w");
    if (!f) return;
    fprintf(f, "# updater settings — edit by hand or use the in-game menu.\n");
    fprintf(f, "# checked=1 opts in to update checking on boot (default 0).\n");
    fprintf(f, "checked=%d\n", c->checked);
    fprintf(f, "timeout_sec=%d\n", c->timeout_sec);
    fprintf(f, "# connections=1..4 parallel HTTP range downloads of the CIA (default 4; 1 = single stream).\n");
    fprintf(f, "# The writer pool is one buffer per connection inside a fixed budget; its size\n");
    fprintf(f, "# adapts 256K->16K, it sheds a connection when a shape cannot be allocated or a\n");
    fprintf(f, "# TLS session does not fit, and falls back to the single stream only at the floor.\n");
    fprintf(f, "connections=%d\n", c->connections);
    fprintf(f, "# remote endpoints (override to reuse this updater for another title).\n");
    fprintf(f, "archive_url=%s\n", c->archive_meta);
    fprintf(f, "archive_download_url=%s\n", c->archive_dl);
    fprintf(f, "github_url=%s\n", c->github);
    fprintf(f, "ca_path=%s\n", c->ca_path);
    fprintf(f, "# identity of the artifact this install was built from (set on install).\n");
    fprintf(f, "installed_size=%llu\n", (unsigned long long)c->installed_size);
    fprintf(f, "installed_mtime=%llu\n", (unsigned long long)c->installed_mtime);
    fclose(f);
}

/* ---- version, JSON and offer policy: updater_policy.h ---------------- */

void local_version(int out[3])
{
    /* The host owns its version scheme; the library never reads its macros. */
    updater_host_local_version(out);
}

/* ---- curl write sinks -------------------------------------------------- */

struct ManifestBuf {
    char  *data;
    size_t len;
    size_t cap;
    bool   overflow;
};

size_t manifest_write(char *ptr, size_t size, size_t nmemb, void *userp)
{
    ManifestBuf *m = (ManifestBuf *)userp;
    size_t add = size * nmemb;
    if (m->len + add > m->cap) { m->overflow = true; return 0; }   /* abort */
    char *grown = (char *)realloc(m->data, m->len + add + 1);
    if (!grown) { m->overflow = true; return 0; }
    m->data = grown;
    memcpy(m->data + m->len, ptr, add);
    m->len += add;
    m->data[m->len] = '\0';
    return add;
}

/* Redirects are the server's choice, not ours: archive.org moves
 * downloads between mirrors with 301/302s whenever it likes. So the
 * mechanism ACCOUNTS for them instead of avoiding them: follow up to
 * 10 hops, pin redirect protocols to HTTPS explicitly, and capture
 * curl's own error text on failure so the log says what the stack
 * actually refused. */
void apply_redirect_policy(CURL *curl, char *errbuf)
{
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 10L);
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "https");
    if (errbuf) curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, errbuf);
}

/* Socket buffers for every transfer (Steveice10/FBI PR #4, measured on
 * hardware there): the soc service's defaults cap the TCP receive
 * window over high-latency links. 48K/48K was their measured fastest
 * of the sizes the stack accepts (64K+ reliably breaks the TLS
 * handshake mid-flight). Errors are ignored; the stack clamps. */
int updater_sockopt(void * /*userdata*/, curl_socket_t fd, curlsocktype /*purpose*/)
{
    int rcvbuf = 48 * 1024;
    int sndbuf = 48 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, (const void *)&rcvbuf, sizeof(rcvbuf));
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, (const void *)&sndbuf, sizeof(sndbuf));
    return CURL_SOCKOPT_OK;
}

/* Cancel for every transfer, including the parts no write callback sees
 * (connect, the TLS handshake, a stalled body): curl calls this at least
 * about once a second while a transfer runs, and a non-zero return aborts it
 * with CURLE_ABORTED_BY_CALLBACK. Without it a cancelled CHECK ran on to its
 * CURLOPT_TIMEOUT (timeout_sec per source, archive.org then GitHub), so a host
 * that shuts the updater down to take its memory back (shutdown() sets the
 * flag, then joins) could block for that long. NOT covered: the name lookup.
 * devkitPro's curl is built --disable-threaded-resolver and this library sets
 * NOSIGNAL, so getaddrinfo blocks with no callback; a cancel lands after it.
 * select_update_candidate() checks the flag between sources so a cancel does
 * not pay a second lookup. */
int cancel_xferinfo_cb(void *userp, curl_off_t, curl_off_t, curl_off_t, curl_off_t)
{
    const volatile bool *flag = (const volatile bool *)userp;
    return (flag && *flag) ? 1 : 0;
}

/* ---- shared DNS + TLS session cache ---------------------------------------
 * Every easy handle this library creates (the metadata fetches, one per multi
 * part, the single-stream download) points at ONE process-wide CURLSH sharing
 * the DNS cache and the TLS session-resumption tickets. Route failover, a shed
 * retry and the next check in the same session then skip the name lookup and
 * most of a second handshake instead of re-resolving and re-verifying from zero
 * (3dsDL's net::sharedCache — its study measured the repeated CA parse +
 * handshake as a fixed cost per connection). Only the worker thread ever uses a
 * handle, so nothing is truly concurrent here; the lock callbacks exist because
 * curl REQUIRES them once anything is shared, and they stay correct if a future
 * host drives the library from more than one thread. No CONNECT share: two
 * parts on one connection is not what ranges are for. */
CURLSH *g_share = nullptr;
constexpr int SHARE_LOCK_SLOTS = 8;      /* curl_lock_data runs NONE(0)..CONNECT(6) */
LightLock g_share_locks[SHARE_LOCK_SLOTS];
bool g_share_locks_ready = false;

void share_lock_cb(CURL *, curl_lock_data data, curl_lock_access, void *)
{
    const int i = (int)data;
    if (i >= 0 && i < SHARE_LOCK_SLOTS) LightLock_Lock(&g_share_locks[i]);
}

void share_unlock_cb(CURL *, curl_lock_data data, void *)
{
    const int i = (int)data;
    if (i >= 0 && i < SHARE_LOCK_SLOTS) LightLock_Unlock(&g_share_locks[i]);
}

/* Idempotent: repeated init()/shutdown() cycles rebuild it. A failure leaves
 * g_share null and every handle simply keeps its own cache — the old behaviour. */
void share_acquire()
{
    if (g_share) return;
    if (!g_share_locks_ready) {
        for (int i = 0; i < SHARE_LOCK_SLOTS; i++) LightLock_Init(&g_share_locks[i]);
        g_share_locks_ready = true;
    }
    g_share = curl_share_init();
    if (!g_share) {
        updater_host_log("updater: share init failed, no DNS/session cache\n");
        return;
    }
    curl_share_setopt(g_share, CURLSHOPT_LOCKFUNC, share_lock_cb);
    curl_share_setopt(g_share, CURLSHOPT_UNLOCKFUNC, share_unlock_cb);
    if (curl_share_setopt(g_share, CURLSHOPT_SHARE, (long)CURL_LOCK_DATA_DNS) != CURLSHE_OK ||
        curl_share_setopt(g_share, CURLSHOPT_SHARE, (long)CURL_LOCK_DATA_SSL_SESSION) != CURLSHE_OK) {
        updater_host_log("updater: share setup failed, no DNS/session cache\n");
        curl_share_cleanup(g_share);
        g_share = nullptr;
    }
}

/* Must run while curl is globally initialized and after the worker is joined
 * (the worker was the only handle user). */
void share_release()
{
    if (!g_share) return;
    curl_share_cleanup(g_share);
    g_share = nullptr;
}

/* ---- measurement (run-data/TODO.md 11.1) ----------------------------------
 * Integer milliseconds only: R4 bans double in the 3DS build, and curl's
 * *_TIME_T getinfos are integer microseconds, so every conversion here is an
 * integer divide by a constant. This runs once per download route and once per
 * install -- cold worker path, never inside a frame. osGetTime() is libctru's
 * clock in ms (tools/updater_test/mock: a monotonic host clock). */
u64 now_ms() { return osGetTime(); }
u64 ms_since(u64 then) { const u64 n = now_ms(); return n > then ? n - then : 0; }

/* Integer KB/s; 0 when the window is too small to divide by. */
u64 kbps_of(u64 bytes, u64 ms) { return ms > 0 ? (bytes / 1024) * 1000 / ms : 0; }

/* One route's timings, ms. curl phase times stay -1 when the phase never
 * happened (no TLS on a plain route, a failure before connect). */
struct RouteTiming {
    u64 wall_ms = 0;      /* curl_easy_perform + the final sink flush */
    u64 open_ms = 0;      /* fopen of the temp file (SD); multi: the writer's open+SetSize */
    u64 close_ms = 0;     /* fclose: flushes stdio's own buffer to the SD; multi: the writer's close */
    u64 write_ms = 0;     /* fwrite time inside the sink: the SD write share; multi: the writer's */
    int parts = 0;        /* multi: the number of range connections (0 = single stream) */
    int buf_kb = 0;       /* multi: the pool buffer size actually allocated, KiB (0 = single stream) */
    u64 w_wait_ms = 0;    /* multi: writer time waiting for a filled buffer */
    int w_calls = 0;      /* multi: writer FSFILE_Write calls */
    long long dns_ms = -1, conn_ms = -1, tls_ms = -1, ttfb_ms = -1, total_ms = -1;
    char ip[48] = "";     /* CURLINFO_PRIMARY_IP (an IPv6 literal fits) */
};

/* Pull the integer curl timings after a perform. The *_TIME_T values are
 * microseconds since the request started, -1 when the phase was skipped. */
void collect_route_timing(CURL *curl, RouteTiming &t)
{
    curl_off_t v = -1;
    if (curl_easy_getinfo(curl, CURLINFO_NAMELOOKUP_TIME_T, &v) == CURLE_OK && v >= 0)    t.dns_ms   = (long long)(v / 1000);
    if (curl_easy_getinfo(curl, CURLINFO_CONNECT_TIME_T, &v) == CURLE_OK && v >= 0)       t.conn_ms  = (long long)(v / 1000);
    if (curl_easy_getinfo(curl, CURLINFO_APPCONNECT_TIME_T, &v) == CURLE_OK && v >= 0)    t.tls_ms   = (long long)(v / 1000);
    if (curl_easy_getinfo(curl, CURLINFO_STARTTRANSFER_TIME_T, &v) == CURLE_OK && v >= 0) t.ttfb_ms  = (long long)(v / 1000);
    if (curl_easy_getinfo(curl, CURLINFO_TOTAL_TIME_T, &v) == CURLE_OK && v >= 0)         t.total_ms = (long long)(v / 1000);
    char *ip = nullptr;
    if (curl_easy_getinfo(curl, CURLINFO_PRIMARY_IP, &ip) == CURLE_OK && ip && ip[0])
        snprintf(t.ip, sizeof(t.ip), "%s", ip);
}

/* Streams straight to the SD temp file. Aborts (returns != requested) if the
 * player cancels, the worker is exiting, or a write fails. */
struct FileSink {
    FILE  *file;
    u64    written;
    volatile bool *abort_flag;
    volatile u64 *progress;   /* mirrors written for get_progress readers */
    LightLock *plock = nullptr;  /* the updater's lock: a u64 store can tear on ARM11 */
    u64    write_ms = 0;      /* time spent in fwrite: the SD write share of the route */
    /* Staging: curl hands over <=16K chunks; flushing 64K at a time
     * quarters the fwrite calls into the SD layer (FBI PR #4's shape). */
    char   stage[64 * 1024];
    size_t staged = 0;
    u64    landed = 0;      /* bytes actually written to the card: what progress publishes */
    bool flush()
    {
        if (staged == 0) return true;
        const u64 t0 = now_ms();
        size_t n = fwrite(stage, 1, staged, file);
        write_ms += ms_since(t0);
        if (n != staged) return false;
        landed += staged;
        staged = 0;
        if (progress) {   /* publish at flush granularity (64K), under the updater lock, monotonic:
                          * a same-route fallback restarts this stream at 0 and must not walk the
                          * player's percent backwards. Publish LANDED, not `written`: `written` runs
                          * ahead of the stage by the current callback's bytes, so when the total is
                          * an exact multiple of the stage the final flush() early-returns and a
                          * `written`-based publish would leave progress one callback short of the
                          * whole file. */
            if (plock) { LightLock_Lock(plock); if (landed > *progress) *progress = landed; LightLock_Unlock(plock); }
            else if (landed > *progress) *progress = landed;
        }
        return true;
    }
};

size_t file_write_cb(char *ptr, size_t size, size_t nmemb, void *userp)
{
    FileSink *s = (FileSink *)userp;
    size_t want = size * nmemb;
    if (s->abort_flag && *s->abort_flag) return 0;
    const char *in = ptr;
    size_t left = want;
    while (left > 0) {
        size_t room = sizeof(s->stage) - s->staged;
        size_t take = left < room ? left : room;
        memcpy(s->stage + s->staged, in, take);
        s->staged += take;
        in += take;
        left -= take;
        if (s->staged == sizeof(s->stage) && !s->flush()) return 0;
    }
    s->written += want;
    return want;   /* progress is published in flush(), under the updater lock */
}

/* ---- multi-connection range download + SD writer thread (TODO 11.2/11.3) --
 *
 * WHY: one connection is bounded by receive-window / RTT (48 KB over ~100 ms is
 * about 480 KB/s), and the single-stream path writes the SD while it is NOT
 * receiving. archive.org answers HTTP range requests, and the owner's PC
 * measurement (run-data/TODO.md 11) got ~3x the single-stream rate from four
 * parallel parts of the same file.
 *
 * SHAPE (all on the existing worker thread except the writer):
 *  - N contiguous byte ranges, one curl easy handle per range, driven by ONE
 *    curl_multi on the worker thread (no extra receiver threads).
 *  - ONE writer thread owns the raw SD file handle: it opens the temp file
 *    (FS_OPEN_WRITE|FS_OPEN_CREATE), pre-sizes it to the exact artifact size
 *    (FSFILE_SetSize), then places each full buffer at its absolute offset with
 *    FSFILE_Write. Receive and write overlap; the file is still written exactly
 *    once and the installed title is still untouched until the whole file is
 *    down (11.6's atomicity is kept).
 *  - Handoff is a small pool of adaptive-size buffers under a LightLock; both
 *    sides wait with short svcSleepThread polls that re-check cancel / thread
 *    exit / write_error (no busy-spin; a 2 ms poll is noise against a 256 KiB
 *    SD write).
 *
 * MEMORY (Old 3DS, the game keeps ~10 MiB of main heap; measured 2026-12-29,
 * reshaped 2026-12-30 to the 3dsDL downloader's numbers):
 *   soc buffer 1 MiB (3dsDL runs its whole downloader on 1 MiB; the older 4 MiB
 *   libctru default was eating the heap the TLS sessions need - see the worker
 *   sizing comment above) + worker 128 KiB + writer 64 KiB
 *   + buffer pool (parts) x buf_size PLUS one curl receive buffer per connection
 *     min(DL_CURL_BUF_MAX, buf_size), all from a FIXED conservative budget
 *     DL_POOL_BUDGET = 1536 KiB; buf_size is adaptive over
 *     {256K,128K,64K,32K,16K} but ONLY within that budget. At the default
 *     connections=4 that is exactly 3dsDL's shape: 4 x 256 KiB pool buffers +
 *     4 x 128 KiB curl buffers = 1536 KiB.
 *   + one mbedTLS session per connection (roughly 150-250 KiB each, honest
 *     estimate not measured), which now live in the ~3 MiB the smaller soc
 *     buffer gave back. Default connections=4; 4 is the tested ceiling (cfg
 *   clamps). The measured history that shaped this, all from the Old 3DS
 *   appliance bench: (a) 2026-12-29, with the 4 MiB soc buffer: a fixed 256 KiB
 *   pool could not be allocated at all (bench c2), so EVERY connections=2
 *   download silently degraded to a single stream; (b) a malloc-only adaptive
 *   pool DID allocate (3 x 128 KiB at parts=2 on c2, 5 x 64 KiB at parts=4 on
 *   c4) and then every TLS session OOMed - rc=35 "mbedTLS: ssl_init failed",
 *   rc=27 "Failed sending HTTP request", rc=77 CA-cert read "PK - Memory
 *   allocation failed"; (c) sizing the pool against the FREE HEAP (mallinfo)
 *   with a per-connection TLS reserve then REJECTED the working small plans
 *   outright (c2 fordblks ~352 KiB < the 360448 B parts=2 reserve), and
 *   mallinfo().fordblks proved unreliable in both directions - it undercounts
 *   app-heap that was never sbrk'd and says nothing about contiguity - so
 *   selection does not depend on it. The pool therefore takes a FIXED budget
 *   (DL_POOL_BUDGET below) and the whole remaining heap is left for the mbedTLS
 *   sessions. Selection: for the requested part count take the largest ladder
 *   size B with
 *       parts*B + parts*min(DL_CURL_BUF_MAX, B) <= DL_POOL_BUDGET
 *   whose malloc succeeds; when no size allocates at this part count, shed a
 *   part (down to 2); when even 2 x 16 KiB cannot be allocated, the download
 *   degrades to the single-stream path, and it never fails from that. Under the
 *   96 KiB budget of 2026-12-29 the appliance picked 2 x 32 KiB (parts=2) and
 *   4 x 16 KiB (parts=4), and it ANSWERED the TLS question on 2026-12-30: at
 *   connections=2 two mbedTLS sessions fit (bench c2: 2 x 32 KiB, http=206,
 *   byte-exact, ~99 kbps); at connections=4 they did not (bench c4: the pool
 *   allocated, parts 0/1 downloaded, parts 2/3 died at SEND with rc=27 "Failed
 *   sending HTTP request" got=0 - curl out of memory for the TLS record
 *   buffers). So a multi attempt that fails that way SHEDS a part and retries
 *   the SAME route (see download_multi): each shed connection hands its mbedTLS
 *   session's heap back to the sessions that remain, down to the 2-part floor,
 *   and only then falls back to the single stream. With the soc buffer at 1 MiB
 *   and the budget at 1536 KiB the four-session question is open again on
 *   hardware - the shed loop is the safety net while it is answered.
 *
 * RANGE SAFETY: a part's header callback aborts the transfer unless the FINAL
 * response (after any redirects) is 206 with a Content-Range total matching
 * the artifact size — a server that ignores Range and answers 200 is detected
 * before any body byte can corrupt the part layout, and the caller falls back
 * to the legacy single-stream path on that same route.
 */

/* Pool buffer size ladder, tried largest to smallest (see MEMORY above: the Old 3DS heap
 * could not always give the fixed 256 KiB pool, and every degraded connection cost the whole
 * multi win). download_multi tries the REQUESTED part count at every size that fits the pool
 * budget before shedding a part, so the part count survives and the buffers shrink
 * first. A part is ALSO shed (whole attempt retried on the same route) when the attempt fails
 * with a resource/TLS-init curl code at zero bytes - the Old 3DS c4 outcome where four TLS
 * sessions did not fit the heap; see download_multi. The 16 KiB floor is deliberate: the
 * writer does one FSFILE_Write per buffer, and below 16 KiB the per-write and 2 ms-poll
 * overhead starts to eat the SD-overlap win multi exists for. */
constexpr size_t DL_BUF_SIZES[] = { 256 * 1024, 128 * 1024, 64 * 1024, 32 * 1024, 16 * 1024 };
constexpr int    DL_BUF_SIZES_N = (int)(sizeof DL_BUF_SIZES / sizeof DL_BUF_SIZES[0]);
constexpr size_t DL_BUF_MAX     = DL_BUF_SIZES[0];   /* tried first: New 3DS / roomy heap keeps 256 KiB */

/* The pool's FIXED total budget (Old 3DS appliance bench 2026-12-29/30, reshaped
 * 2026-12-30 to the 3dsDL downloader's numbers). The heap that is left after the
 * pool is what every mbedTLS session has to live in (~150-250 KiB each,
 * estimated), and the measured history is in MEMORY above: a bigger pool that
 * leaves TLS nothing always fails (rc=27/35/77), and sizing the pool against
 * mallinfo() instead rejected the shapes that work. So the pool takes a fixed
 * allowance and the heap keeps the rest - and because the soc buffer dropped
 * 4 MiB -> 1 MiB (3dsDL's size), that allowance can now BE 3dsDL's shape:
 * 4 connections x 256 KiB pool buffers + 4 x 128 KiB curl receive buffers =
 * exactly 1536 KiB, with the ~3 MiB the soc buffer gave back holding the four
 * TLS sessions. A shape (P parts, buffer size B) is tried only when
 *     P*B + P*min(DL_CURL_BUF_MAX, B)  <=  DL_POOL_BUDGET
 * - the pool AND every connection's curl receive buffer inside the budget,
 * nothing counted twice. That admits 2 x 256 KiB (768 KiB used) at parts=2 and
 * 4 x 256 KiB (1536 KiB) at parts=4 - the largest ladder sizes, and the shapes
 * the host suite pins (S33). */
constexpr size_t DL_POOL_BUDGET      = 1536 * 1024;  /* pool + curl receive buffers, TOTAL */
constexpr size_t DL_CURL_BUF_MAX     =  128 * 1024;  /* per-easy CURLOPT_BUFFERSIZE cap in multi */

#ifdef TUROK_UPDATER_HOSTTEST
/* host-test hooks: the test's --wrap=malloc injector needs the ladder to fail ONLY pool
 * allocations (curl's own buffers are 64 KiB+1 single-stream and 128 KiB+1 multi, and must
 * keep working), and the budget tests read back what the pool actually chose - including the
 * budget and the curl-buffer cap themselves, so no test hardcodes them. The pool plan is a
 * fixed function of the part count now (DL_POOL_BUDGET), so there is nothing heap-shaped to
 * inject - which is exactly what S33c proves. */
extern "C" int updater_ht_dl_buf_size(void) { return (int)DL_BUF_MAX; }
extern "C" long long updater_ht_pool_budget(void) { return (long long)DL_POOL_BUDGET; }
extern "C" int updater_ht_curl_buf_max(void) { return (int)DL_CURL_BUF_MAX; }
extern "C" int updater_ht_buf_size_count(void) { return DL_BUF_SIZES_N; }
extern "C" int updater_ht_buf_size_at(int i) { return (i >= 0 && i < DL_BUF_SIZES_N) ? (int)DL_BUF_SIZES[i] : -1; }
extern "C" int updater_ht_is_buf_size(int sz)
{
    for (int i = 0; i < DL_BUF_SIZES_N; i++) if ((int)DL_BUF_SIZES[i] == sz) return 1;
    return 0;
}
static volatile int g_ht_chosen_buf_kb = 0, g_ht_chosen_parts = 0;
extern "C" int updater_ht_chosen_buf_kb(void) { return g_ht_chosen_buf_kb; }
extern "C" int updater_ht_chosen_parts(void) { return g_ht_chosen_parts; }
/* Simulate the Old 3DS hardware bench c4 failure (2026-12-30): in an attempt run with MORE parts
 * than n, every part at index >= n fails exactly like the hardware's extra TLS sessions did -
 * CURLE_OUT_OF_MEMORY on send ("Failed sending HTTP request"), zero bytes - without touching the
 * network, and the parts below it complete normally. The attempt must then shed a part and retry
 * the same route; at n parts the hook is inert and the attempt runs for real. n=0 (default)
 * disables the hook entirely. */
static volatile int g_ht_multi_oom_above_parts = 0;
extern "C" void updater_ht_set_multi_oom_above_parts(int n) { g_ht_multi_oom_above_parts = n; }
#endif
constexpr int    DL_MAX_PARTS = 4;               /* cfg clamps connections to this */
constexpr int    DL_MIN_MULTI = 1024 * 1024;     /* never split smaller than 1 MiB */
constexpr u32    WRITER_STACK_SIZE = 64 * 1024;  /* FS call + one log line; no TLS */
constexpr int    DL_POLL_MS   = 2;               /* both wait polls */

enum MultiResult { MULTI_NA = 0, MULTI_OK, MULTI_FAILED, MULTI_RANGE_UNSUPPORTED, MULTI_CANCELLED,
                   /* INTERNAL to the shed loop: download_multi_attempt reports a resource/TLS-init
                    * failure worth one more attempt with one fewer part; download_multi consumes it
                    * and never returns it to the route loop. */
                   MULTI_SHED };

struct DlBuf {
    char         *data;
    volatile int  state;      /* 0 free, 1 filled (writer pending), 2 in use */
    u64           offset;
    u32           len;
};

struct WriterCtx {
    DlBuf     bufs[DL_MAX_PARTS];      /* one buffer per part - see the pool budget below */
    int       nbufs = 0;
    size_t    buf_size = 0;              /* the size every allocated buffer actually has (ladder) */
    LightLock lock = 0;
    u64       total_size = 0;
    volatile bool ready = false;         /* handle opened + pre-sized (or write_error) */
    volatile bool write_error = false;
    volatile bool exit_writer = false;
    volatile bool close_error = false;   /* FSFILE_Close failed: the bytes may not be on the card */
    u64  written_done = 0;               /* bytes on the SD, monotonic, only after a good write — under lock */
    u64  write_ms = 0;                   /* writer-only until the join; the worker reads after it */
    u64  wait_ms = 0;
    int  calls = 0;
    u64  prealloc_ms = 0;
    u64  close_ms = 0;
    const volatile bool *cancel = nullptr;   /* the updater's cancel flag */
    /* Progress is NOT published here: the writer never touches the updater's progress_done. The worker
     * pulls written_done under this lock and publishes it under the updater's own lock (see download_multi). */
};

struct DlPart {
    WriterCtx *w = nullptr;
    const volatile bool *cancel = nullptr;
    const volatile bool *exit_flag = nullptr;
    CURL   *easy = nullptr;
    struct curl_slist *headers = nullptr;
    char    errbuf[CURL_ERROR_SIZE];
    u64   start = 0, len = 0, got = 0, enqueued = 0;
    u64   total = 0;                 /* artifact size (Content-Range check) */
    char *buf = nullptr;             /* current pool buffer, borrowed */
    int   buf_idx = -1;
    size_t buf_used = 0;
    bool  done = false;
    CURLcode rc = CURLE_FAILED_INIT;
    long  http = 0;                  /* final response status (after redirects) */
    bool  content_range_ok = false;
    bool  range_bad = false;         /* server ignored or mis-specified the range */
    long long ttfb_ms = -1, conn_ms = -1, tls_ms = -1, dns_ms = -1;
    char  ip[48] = "";
};

Result open_sd_file_handle(const char *path, u32 flags, Handle *out);   /* defined below */

/* Cross-thread flags are one-byte and single-writer, but ARM11 MPCore is weakly ordered: publish and
 * take them with acquire/release atomics rather than trusting volatile alone. u64 counters cannot use a
 * byte atomic and tear on ARM11, so every cross-thread read of written_done happens under WriterCtx::lock;
 * the plain stats (write_ms/wait_ms/calls/prealloc_ms/close_ms) are written only by the writer and read
 * only after threadJoin, which is itself the synchronisation point. */
inline bool flag_get(const volatile bool *f) { return __atomic_load_n(f, __ATOMIC_ACQUIRE); }
inline void flag_set(volatile bool *f, bool v) { __atomic_store_n(f, v, __ATOMIC_RELEASE); }

/* Writer thread body: open + pre-size the temp file, then place every filled
 * buffer at its absolute offset until exit_writer. R1: the entry does
 * updater_host_thread_init() first (see writer_entry). */
void writer_loop(WriterCtx *w)
{
    Handle h = 0;
    bool have_h = false;
    const u64 t0 = now_ms();
    Result r = open_sd_file_handle(g_host.temp_cia_path, FS_OPEN_WRITE | FS_OPEN_CREATE, &h);
    if (R_SUCCEEDED(r)) {
        r = FSFILE_SetSize(h, w->total_size);
        if (R_SUCCEEDED(r)) have_h = true;
        else FSFILE_Close(h);
    }
    w->prealloc_ms = ms_since(t0);
    if (!have_h) {
        char b[96];
        snprintf(b, sizeof b, "updater: writer open/setsize failed r=0x%08lX\n", (unsigned long)r);
        updater_host_log(b);
        flag_set(&w->write_error, true);
    }
    flag_set(&w->ready, true);
    while (!flag_get(&w->exit_writer)) {
        int take = -1;
        LightLock_Lock(&w->lock);
        for (int i = 0; i < w->nbufs; i++)
            if (w->bufs[i].state == 1) { w->bufs[i].state = 2; take = i; break; }
        LightLock_Unlock(&w->lock);
        if (take < 0) {
            const u64 wt = now_ms();
            svcSleepThread((s64)DL_POLL_MS * 1000 * 1000);
            w->wait_ms += ms_since(wt);
            continue;
        }
        DlBuf *b = &w->bufs[take];
        u32 wr_bytes = 0;
        const u64 wt = now_ms();
        Result wr = have_h ? FSFILE_Write(h, &wr_bytes, b->offset, b->data, b->len, 0)
                           : (Result)0xC8804464;
        w->write_ms += ms_since(wt);
        w->calls++;
        /* a short success (R_SUCCEEDED with written < len) is a failed write: the file would have a hole */
        const bool good = R_SUCCEEDED(wr) && wr_bytes == b->len;
        if (good) {
            LightLock_Lock(&w->lock);
            w->written_done += b->len;
            LightLock_Unlock(&w->lock);
        } else if (!flag_get(&w->write_error)) {
            char msg[128];
            snprintf(msg, sizeof msg, "updater: writer SD write failed r=0x%08lX at %llu/%u (wrote %u)\n",
                     (unsigned long)wr, (unsigned long long)b->offset, b->len, wr_bytes);
            updater_host_log(msg);
            flag_set(&w->write_error, true);
        }
        LightLock_Lock(&w->lock);
        b->state = 0;
        LightLock_Unlock(&w->lock);
    }
    if (have_h) {
        const u64 ct = now_ms();
        const Result cr = FSFILE_Close(h);
        w->close_ms = ms_since(ct);
        if (R_FAILED(cr)) {
            char b[96];
            snprintf(b, sizeof b, "updater: writer close failed r=0x%08lX\n", (unsigned long)cr);
            updater_host_log(b);
            flag_set(&w->close_error, true);
        }
    }
}

void writer_entry(void *p)
{
    /* R1 (AGENTS.md): FPSCR is per-thread; this worker touches no float math
     * itself, but the FS service calls and the log path must not inherit a
     * surprise mode either. Same idiom as the updater worker. */
    updater_host_thread_init();
    writer_loop((WriterCtx *)p);
}

/* Take a free pool buffer for a part, waiting in short polls. False when the
 * download is being torn down (cancel / exit / a writer error). */
bool dl_acquire(WriterCtx *w, DlPart *p)
{
    for (;;) {
        LightLock_Lock(&w->lock);
        for (int i = 0; i < w->nbufs; i++) {
            if (w->bufs[i].state == 0) {
                w->bufs[i].state = 2;
                p->buf_idx = i; p->buf = w->bufs[i].data; p->buf_used = 0;
                LightLock_Unlock(&w->lock);
                return true;
            }
        }
        LightLock_Unlock(&w->lock);
        if (*p->cancel || *p->exit_flag || flag_get(&w->write_error)) return false;
        svcSleepThread((s64)DL_POLL_MS * 1000 * 1000);
    }
}

/* Hand the part's buffer to the writer queue at its absolute offset. */
void dl_enqueue(WriterCtx *w, DlPart *p, u32 len)
{
    DlBuf *b = &w->bufs[p->buf_idx];
    b->offset = p->start + p->enqueued;
    b->len = len;
    p->enqueued += len;
    LightLock_Lock(&w->lock);
    b->state = 1;
    LightLock_Unlock(&w->lock);
    p->buf = nullptr; p->buf_idx = -1; p->buf_used = 0;
}

size_t part_write_cb(char *ptr, size_t size, size_t nmemb, void *userp)
{
    DlPart *p = (DlPart *)userp;
    size_t want = size * nmemb;
    if (*p->cancel || *p->exit_flag || flag_get(&p->w->write_error)) return 0;
    /* The headers are fully validated before the body starts: a 206 without a strict Content-Range, or
     * more bytes than this part's range, cannot be placed at the agreed offset — refuse it outright. */
    if (!p->content_range_ok || p->got + want > p->len) return 0;
    while (want > 0) {
        if (!p->buf && !dl_acquire(p->w, p)) return 0;
        const size_t bsz = p->w->buf_size;   /* adaptive: whatever the pool actually allocated */
        size_t room = bsz - p->buf_used;
        size_t take = want < room ? want : room;
        memcpy(p->buf + p->buf_used, ptr, take);
        p->buf_used += take;
        p->got += take;
        want -= take;
        if (p->buf_used == bsz) dl_enqueue(p->w, p, (u32)bsz);
    }
    return size * nmemb;
}

/* Track the final status line and validate Content-Range on the fly: a 200
 * (Range ignored) or a wrong total aborts BEFORE any body byte arrives, so a
 * part can never be written at the wrong offset. 3xx redirects pass through. */
size_t part_header_cb(char *line, size_t size, size_t nmemb, void *userp)
{
    DlPart *p = (DlPart *)userp;
    size_t n = size * nmemb;
    if (n >= 5 && strncmp(line, "HTTP/", 5) == 0) {
        /* curl does not promise NUL-terminated lines: parse a bounded copy, never the raw buffer. */
        char st[64];
        if (n >= sizeof st) return 0;                 /* an absurd status line gets no body */
        memcpy(st, line, n); st[n] = '\0';
        p->http = 0;
        p->content_range_ok = false;
        const char *sp = strchr(st, ' ');
        if (sp) p->http = strtol(sp + 1, nullptr, 10);
        if (p->http == 206) return n;
        if (p->http >= 300 && p->http < 400) return n;   /* a redirect: the next status line decides */
        if (p->http == 200) p->range_bad = true;
        return 0;                                        /* never receive a body we cannot place */
    }
    if (p->http == 206 && n > 13 && strncasecmp(line, "Content-Range", 13) == 0) {
        /* A header merely STARTING with the token is a different field — "Content-Range-Foo" is an
         * extension, not our header: ignore it (it must not abort a well-formed 206 that carries a
         * real Content-Range too). RFC 7230 allows no whitespace before the colon, so the colon must
         * follow the token exactly. */
        if (line[13] != ':') return n;
        /* Strict: the exact token "Content-Range:" + spaces + "bytes <start>-<end>/<total>",
         * the span EXACTLY this part's and the total the artifact's, and nothing after the total but
         * whitespace. A wrong unit, a suffix range, trailing garbage or an oversized line are
         * refusals — those bytes would land at an offset the server never agreed
         * to. Parse a NUL-terminated bounded copy: the callback line is not terminated and the
         * network owns it; strtoull must never run past the buffer. */
        char hdr[128];
        if (n >= sizeof hdr) { p->range_bad = true; return 0; }   /* oversized: refuse */
        memcpy(hdr, line, n);
        hdr[n] = '\0';
        const char *c = hdr + 13;
        while (*c == ' ' || *c == '\t') c++;
        bool ok = false;
        if (*c == ':') {
            c++;
            while (*c == ' ' || *c == '\t') c++;
            if (strncasecmp(c, "bytes ", 6) == 0) {
                char *ep = nullptr;
                const char *sbegin = c + 6;
                const unsigned long long s0 = strtoull(sbegin, &ep, 10);
                if (ep && ep != sbegin && *ep == '-') {
                    const char *dbegin = ep + 1;
                    const unsigned long long e0 = strtoull(dbegin, &ep, 10);
                    if (ep && ep != dbegin && *ep == '/') {
                        const char *tbegin = ep + 1;
                        const unsigned long long tot = strtoull(tbegin, &ep, 10);
                        if (ep != tbegin) {
                            while (*ep == ' ' || *ep == '\t' || *ep == '\r' || *ep == '\n') ep++;
                            ok = *ep == '\0' && tot == p->total && s0 == p->start && e0 == p->start + p->len - 1;
                        }
                    }
                }
            }
        }
        if (ok) { p->content_range_ok = true; return n; }
        p->range_bad = true;
        return 0;
    }
    return n;
}

/* Cancel for every part: the updater's flags plus a writer error (a dead SD
 * write must stop the receiving too, not fill buffers nobody drains). */
int dl_xferinfo(void *up, curl_off_t, curl_off_t, curl_off_t, curl_off_t)
{
    DlPart *p = (DlPart *)up;
    return (*p->cancel || *p->exit_flag || flag_get(&p->w->write_error)) ? 1 : 0;
}

/* ---- the updater ------------------------------------------------------- */

class Updater {
    public:
    bool init();
    void shutdown();
    void start_check();
    UpdaterStatus status() const { return status_; }
    void get_result(UpdaterResult *out);
    void start_install();
    void cancel();
    void relaunch();
    void get_progress(u64 *done, u64 *total);
    int  check_enabled() const { return cfg_.checked; }
    void set_enabled(int on);

    private:
    void thread_loop();
    static void thread_entry(void *self);

    void do_check();
    void do_install();
    bool fetch(const char *url, ManifestBuf *out, int *http_code);
    MultiResult download_multi(const char *url, u64 size, RouteTiming &t,
                               CURLcode *out_rc, long *out_http);
    MultiResult download_multi_attempt(int try_parts, const char *url, u64 size, RouteTiming &t,
                                       CURLcode *out_rc, long *out_http, int *out_used_parts);
    bool select_update_candidate(UpdaterResult *res);   /* the failover policy */
    void record_installed_artifact(u64 size, u64 mtime);
    bool write_ca_bundle();
    bool sd_has_room(u64 bytes);

    bool          initialized = false;
    bool          curl_ready = false;
    bool          soc_ready = false;
    bool          sslc_ready = false;
    bool          am_ready = false;
    u32          *soc_buffer = nullptr;

    UpdaterCfg    cfg_;

    Thread        thread = nullptr;
    LightLock     lock = 0;
    LightLock     cfg_lock = 0;   /* cfg_ writes + cfg_save: main thread (set_enabled) vs worker */
    volatile bool thread_exit = false;
    volatile bool check_requested = false;
    volatile bool install_requested = false;
    volatile bool cancel_requested = false;

    volatile UpdaterStatus status_ = UpdaterStatus::Idle;
    UpdaterResult result_ = {};
    volatile u64  progress_done = 0;
    volatile u64  progress_total = 0;
};

/* ---- worker thread (MusicStream idiom) --------------------------------- */

void Updater::thread_entry(void *self)
{
    /* R1 (AGENTS.md §3): FPSCR is per-thread state and this worker runs float
     * math inside libcurl/mbedtls. Establish Flush-to-Zero (FZ) + Default-NaN
     * (DN) at entry so denormal results cannot stall the VFP11 on this thread,
     * independent of what libctru initialized. See main_3ds.h for the full
     * rationale. This MUST stay the first statement of the worker. */
    updater_host_thread_init();
    static_cast<Updater *>(self)->thread_loop();
}

void Updater::thread_loop()
{
    while (!thread_exit) {
        if (check_requested) {
            check_requested = false;
            cancel_requested = false;
            do_check();
        }
        if (install_requested) {
            install_requested = false;
            cancel_requested = false;
            do_install();
        }
        svcSleepThread((s64)WORKER_POLL_MS * 1000 * 1000);
    }
}

/* ---- lifecycle --------------------------------------------------------- */

bool Updater::init()
{
    if (initialized) return true;

    /* First, before any early return: set_enabled() and get_result() take
     * these even when the updater stays inert. */
    LightLock_Init(&lock);
    LightLock_Init(&cfg_lock);

    cfg_load(&cfg_);
    if (!cfg_.checked) {
        /* Opt-in off: stay fully inert — no curl, no sockets, no thread. */
        initialized = true;
        status_ = UpdaterStatus::Idle;
        return true;
    }

    mkdir(g_host.cfg_dir, 0777);

    if (!write_ca_bundle()) {
        updater_host_log("updater: could not write CA bundle, update checking disabled\n");
        initialized = true;
        return true;   /* inert, not a boot failure */
    }

    if (curl_global_init(CURL_GLOBAL_ALL) != 0) {
        updater_host_log("updater: curl_global_init failed\n");
        initialized = true;
        return true;
    }
    curl_ready = true;
    share_acquire();      /* one DNS + TLS session cache for every handle below */

    soc_buffer = (u32 *)memalign(0x1000, SOC_BUFFER_SIZE);
    if (!soc_buffer || socInit(soc_buffer, SOC_BUFFER_SIZE) != 0) {
        updater_host_log("updater: socInit failed (no wifi?), update checking disabled\n");
        if (soc_buffer) { free(soc_buffer); soc_buffer = nullptr; }
        share_release();
        curl_global_cleanup(); curl_ready = false;
        initialized = true;
        return true;
    }
    soc_ready = true;

    /* devkitPro's mbedTLS draws its random numbers through
     * sslcGenerateRandomData and never checks the result: with no open SSLC
     * session every TLS handshake is keyed from whatever happens to be on the
     * stack (3dsDL's Services::start opens sslcInit(0) for exactly this
     * reason). Non-fatal here: log and carry on — a console without the ssl
     * service still gets a working handshake, weakly keyed, which is what every
     * build before this had. The host test never compiles this (no __3DS__). */
#ifdef __3DS__
    {
        const Result ssr = sslcInit(0);
        if (R_FAILED(ssr)) {
            char b[96];
            snprintf(b, sizeof b, "updater: sslcInit failed r=0x%08lX (TLS random will be weak)\n",
                     (unsigned long)ssr);
            updater_host_log(b);
        } else {
            sslc_ready = true;
        }
    }
#endif

    /* AM serves every install call below (and the title lookups).
     * Without amInit the service handle is invalid and they all fail
     * 0xD8E007F7 (invalid handle) -- measured on hardware 2026-11-30
     * after a full download died at StartCiaInstallOverwrite. */
    {
        Result amr = amInit();
        if (R_FAILED(amr)) {
            char b[96];
            snprintf(b, sizeof(b), "updater: amInit failed r=0x%08lX, install disabled\n", (unsigned long)amr);
            updater_host_log(b);
#ifdef __3DS__
            if (sslc_ready) { sslcExit(); sslc_ready = false; }
#endif
            socExit(); soc_ready = false;
            free(soc_buffer); soc_buffer = nullptr;
            share_release();
            curl_global_cleanup(); curl_ready = false;
            initialized = true;
            return true;   /* inert, not a boot failure */
        }
        am_ready = true;
    }

    thread_exit = false;
    thread = threadCreate(thread_entry, this, WORKER_STACK_SIZE, 0x28, -2, false);
    if (!thread) {
        updater_host_log("updater: threadCreate failed\n");
#ifdef __3DS__
        if (sslc_ready) { sslcExit(); sslc_ready = false; }
#endif
        socExit(); soc_ready = false;
        free(soc_buffer); soc_buffer = nullptr;
        share_release();
        curl_global_cleanup(); curl_ready = false;
        initialized = true;
        return true;
    }

    initialized = true;
    return true;
}

void Updater::shutdown()
{
    if (!initialized) return;

    if (thread) {
        thread_exit = true;
        cancel_requested = true;     /* unblock a running transfer's write cb */
        threadJoin(thread, U64_MAX);
        threadFree(thread);
        thread = nullptr;
    }
    /* The worker is joined: it was the only user of the shared caches, so the
     * CURLSH goes away here (while curl is still globally initialized). */
    share_release();
    if (am_ready) { amExit(); am_ready = false; }
#ifdef __3DS__
    if (sslc_ready) { sslcExit(); sslc_ready = false; }   /* before socExit, 3dsDL's order */
#endif
    if (soc_ready) { socExit(); soc_ready = false; }
    if (soc_buffer) { free(soc_buffer); soc_buffer = nullptr; }
    if (curl_ready) { curl_global_cleanup(); curl_ready = false; }

    initialized = false;
}

void Updater::start_check()
{
    if (!initialized || !thread) return;
    if (!cfg_.checked) return;
    if (status_ == UpdaterStatus::Checking) return;
    memset(&result_, 0, sizeof(result_));
    status_ = UpdaterStatus::Checking;
    check_requested = true;
}

void Updater::start_install()
{
    if (!initialized || !thread) return;
    if (status_ != UpdaterStatus::UpdateAvailable) return;
    install_requested = true;
}

void Updater::cancel()
{
    cancel_requested = true;
    if (status_ == UpdaterStatus::Downloading || status_ == UpdaterStatus::Installing ||
        status_ == UpdaterStatus::Checking) {
        status_ = UpdaterStatus::Cancelled;
    }
}

void Updater::get_result(UpdaterResult *out)
{
    if (!out) return;
    LightLock_Lock(&lock);
    *out = result_;
    out->status = status_;
    LightLock_Unlock(&lock);
}

void Updater::get_progress(u64 *done, u64 *total)
{
    /* The worker publishes progress under this lock (single-stream sink flush, multi drain loop);
     * readers take the same lock so a u64 cannot tear on ARM11. */
    LightLock_Lock(&lock);
    if (done)  *done  = progress_done;
    if (total) *total = progress_total;
    LightLock_Unlock(&lock);
}

void Updater::set_enabled(int on)
{
    LightLock_Lock(&cfg_lock);
    cfg_.checked = on ? 1 : 0;
    cfg_save(&cfg_);
    LightLock_Unlock(&cfg_lock);
}

/* ---- CA bundle --------------------------------------------------------- */

bool Updater::write_ca_bundle()
{
    FILE *f = fopen(cfg_.ca_path, "wb");
    if (!f) return false;
    size_t n = strlen(UPDATER_CA_BUNDLE_PEM);
    size_t w = fwrite(UPDATER_CA_BUNDLE_PEM, 1, n, f);
    /* A full SD card fails at the flush: a truncated bundle must not pass. */
    const bool closed = fclose(f) == 0;
    return w == n && closed;
}

/* ---- free space (best effort) ------------------------------------------ *
 * statvfs on sdmc is unreliable on some firmwares (often reports 0). A 0 return
 * means "unknown" and callers must proceed and let the install API fail rather
 * than block a real update on a missing number. */

u64 sd_free_bytes()
{
    struct statvfs st;
    if (statvfs("sdmc:/", &st) != 0) return 0;        /* unknown */
    return (u64)st.f_bavail * (u64)st.f_frsize;       /* 0 also means unknown */
}

bool Updater::sd_has_room(u64 bytes)
{
    u64 free_bytes = sd_free_bytes();
    if (free_bytes == 0) return true;                 /* unknown -> let install decide */
    return free_bytes > bytes;
}

/* ---- HTTP fetch -------------------------------------------------------- */

bool Updater::fetch(const char *url, ManifestBuf *out, int *http_code)
{
    CURL *curl = curl_easy_init();
    if (!curl) return false;

    out->data = nullptr; out->len = 0; out->cap = MANIFEST_CAP; out->overflow = false;

    struct curl_slist *headers = nullptr;
    headers = curl_slist_append(headers, g_host.user_agent_header);
    headers = curl_slist_append(headers, "Accept: application/json");

    curl_easy_setopt(curl, CURLOPT_URL, (char *)url);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_SOCKOPTFUNCTION, updater_sockopt);
    curl_easy_setopt(curl, CURLOPT_BUFFERSIZE, 64L * 1024L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, manifest_write);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, out);
    curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, cancel_xferinfo_cb);
    curl_easy_setopt(curl, CURLOPT_XFERINFODATA, (void *)&cancel_requested);
    char errbuf[CURL_ERROR_SIZE] = "";
    apply_redirect_policy(curl, errbuf);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, (long)cfg_.timeout_sec);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, (long)cfg_.timeout_sec);
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS, (long)CURLPROTO_HTTPS);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);   /* never disabled */
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_CAINFO, cfg_.ca_path);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    if (g_share) curl_easy_setopt(curl, CURLOPT_SHARE, g_share);

    CURLcode rc = curl_easy_perform(curl);
    long code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    if (http_code) *http_code = (int)code;
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    if (rc != CURLE_OK || out->overflow || out->data == nullptr) {
        /* Redirects are the server's business, not ours (we follow up
         * to 10 hops of any 301/302/307/308, cross-host included). If
         * the stack still refuses, the log must say exactly what it
         * refused, because guessing costs a hardware cycle each. */
        char logbuf[192];
        snprintf(logbuf, sizeof(logbuf), "updater: fetch failed rc=%d http=%ld err=%s\n",
                 (int)rc, code, errbuf[0] ? errbuf : "(none)");
        updater_host_log(logbuf);
        if (out->data) free(out->data);
        out->data = nullptr; out->len = 0;
        return false;
    }
    if (code != 200) { free(out->data); out->data = nullptr; out->len = 0; return false; }
    return true;
}

void Updater::record_installed_artifact(u64 size, u64 mtime)
{
    LightLock_Lock(&cfg_lock);
    cfg_.installed_size = size;
    cfg_.installed_mtime = mtime;
    cfg_save(&cfg_);
    LightLock_Unlock(&cfg_lock);
}

/* ---- the failover policy (single place) -------------------------------- */
/* archive.org is PRIMARY; GitHub is consulted ONLY when archive.org is
 * unreachable or has no usable artifact entry. The accepted source
 * supplies BOTH the version and the download URL — never mixed across sources.
 * Returns true if a newer artifact was found (result_ filled). */
bool Updater::select_update_candidate(UpdaterResult *res)
{
    int local[3];
    local_version(local);
    res->local[0] = local[0]; res->local[1] = local[1]; res->local[2] = local[2];

    /* ---- PRIMARY: archive.org metadata ---- */
    ManifestBuf ab = {};
    int ahttp = 0;
    bool archive_answered = fetch(cfg_.archive_meta, &ab, &ahttp);
    if (archive_answered) {
        const char *b = nullptr, *e = nullptr;
        if (json_named_object(ab.data, g_host.archive_artifact_name, &b, &e)) {
            /* copy the object span so the key search stays local to it */
            size_t span = (size_t)(e - b);
            char *obj = (char *)malloc(span + 1);
            if (obj) {
                memcpy(obj, b, span); obj[span] = '\0';
                char mtime_s[32] = "", size_s[32] = "", crc[16] = "";
                json_string(obj, "mtime", mtime_s, sizeof(mtime_s), nullptr);
                json_string(obj, "size",  size_s,  sizeof(size_s),  nullptr);
                json_string(obj, "crc32", crc,     sizeof(crc),     nullptr);
                free(obj);

                u64 size  = strtoull(size_s, nullptr, 10);
                u64 mtime = strtoull(mtime_s, nullptr, 10);

                char version[32] = "";
                ArchiveFacts facts = {};
                facts.have_version = archive_metadata_version(ab.data, version, sizeof(version)) &&
                                     parse_version(version, facts.remote);
                for (int i = 0; i < 3; i++) facts.local[i] = local[i];
                facts.size = size;
                facts.mtime = mtime;
                facts.base_size = cfg_.installed_size;
                facts.base_mtime = cfg_.installed_mtime;
                const ArchiveVerdict verdict = decide_archive(facts);

                /* Report what archive.org holds even when it is not offered,
                 * so the host can show the published version. */
                res->size = size;
                res->mtime = mtime;
                snprintf(res->crc32, sizeof(res->crc32), "%s", crc);
                for (int i = 0; i < 3; i++)
                    res->remote[i] = facts.have_version ? facts.remote[i] : local[i];
                if (facts.have_version)
                    snprintf(res->version, sizeof(res->version), "%s", version);

                if (verdict == ArchiveVerdict::Bootstrap)
                    record_installed_artifact(size, mtime);

                if (verdict == ArchiveVerdict::Offer) {
                    res->source = UpdaterSource::ArchiveOrg;
                    /* Go straight at the item's own server (the metadata's
                     * d1 + dir): the /download/ endpoint answers with a
                     * redirect to exactly this host, and every redirect
                     * hop is another chance for the handheld stack to
                     * fail (301/302 handling, a second TLS handshake).
                     * No redirect, no hop. The configured URL stays the
                     * fallback when the fields are absent. */
                    if (!archive_direct_url(ab.data, g_host.archive_artifact_name,
                                            res->url, sizeof(res->url)))
                        snprintf(res->url, sizeof(res->url), "%s", cfg_.archive_dl);
                    free(ab.data);
                    return true;
                }
                /* archive.org answered but artifact is not newer: literal rule —
                 * archive.org wins, do NOT consult GitHub. */
                free(ab.data);
                return false;
            }
        }
        free(ab.data);
        /* answered but no usable entry -> fall through to GitHub */
    }

    /* Cancelled during the archive.org fetch: do not start a second
     * source (its blocking name lookup would delay a host's shutdown). */
    if (cancel_requested) {
        return false;
    }

    /* ---- FALLBACK: GitHub releases/latest ---- */
    ManifestBuf gb = {};
    int ghttp = 0;
    if (!fetch(cfg_.github, &gb, &ghttp)) {
        /* both sources failed */
        res->error = archive_answered ? UPDATER_ERR_NO_MANIFEST : UPDATER_ERR_NO_NETWORK;
        snprintf(res->error_text, sizeof(res->error_text), "no release info");
        return false;
    }

    char tag[32] = "";
    json_string(gb.data, "tag_name", tag, sizeof(tag), nullptr);

    /* find the .cia asset object and take its url + size from the SAME source */
    const char *b = nullptr, *e = nullptr;
    bool have_asset = json_object_containing(gb.data, ".cia", &b, &e);
    char url[512] = "", size_s[32] = "";
    if (have_asset) {
        size_t span = (size_t)(e - b);
        char *obj = (char *)malloc(span + 1);
        if (obj) {
            memcpy(obj, b, span); obj[span] = '\0';
            json_string(obj, "browser_download_url", url, sizeof(url), nullptr);
            json_string(obj, "size", size_s, sizeof(size_s), nullptr);
            free(obj);
        }
    }
    free(gb.data);

    int remote[3];
    if (!parse_version(tag, remote) || url[0] == '\0') {
        res->error = UPDATER_ERR_NO_MANIFEST;
        snprintf(res->error_text, sizeof(res->error_text), "bad release manifest");
        return false;
    }

    if (compare_version(remote, local) <= 0)
        return false;   /* up to date */

    res->source = UpdaterSource::Github;
    snprintf(res->version, sizeof(res->version), "%s", tag);
    snprintf(res->url, sizeof(res->url), "%s", url);
    res->size = strtoull(size_s, nullptr, 10);
    res->mtime = 0;
    res->remote[0] = remote[0]; res->remote[1] = remote[1]; res->remote[2] = remote[2];
    return true;
}

/* ---- check pass -------------------------------------------------------- */

void Updater::do_check()
{
    UpdaterResult res = {};
    res.source = UpdaterSource::None;
    res.error = UPDATER_ERR_NONE;

    bool newer = select_update_candidate(&res);

    LightLock_Lock(&lock);
    if (cancel_requested) {
        status_ = UpdaterStatus::Cancelled;
    } else if (res.error != UPDATER_ERR_NONE && !newer) {
        status_ = UpdaterStatus::Failed;     /* degrades silently — no popup */
    } else {
        status_ = newer ? UpdaterStatus::UpdateAvailable : UpdaterStatus::UpToDate;
    }
    result_ = res;
    result_.status = status_;
    LightLock_Unlock(&lock);
}

/* ---- title identity ---------------------------------------------------- */

u64 running_title_id()
{
    s64 tid = 0;
    if (R_SUCCEEDED(svcGetProcessInfo(&tid, 0xFFFF8001 /*current process*/, PROCESSINFO_PROGRAM_ID)))
        return (u64)tid;
    return 0;
}

/* Find which media (SD first, then NAND) holds our title, for in-place
 * overwrite. Defaults to SD (FBI's usual target) if not found. */
FS_MediaType running_title_media(u64 tid)
{
    static u64 ids[2048];
    const FS_MediaType medias[2] = { MEDIATYPE_SD, MEDIATYPE_NAND };
    for (int m = 0; m < 2; m++) {
        u32 count = 0;
        if (R_FAILED(AM_GetTitleCount(medias[m], &count))) continue;
        u32 n = count < 2048 ? count : 2048;
        count = 0;
        if (R_FAILED(AM_GetTitleList(&count, medias[m], n, ids))) continue;
        for (u32 i = 0; i < count; i++)
            if (ids[i] == tid) return medias[m];
    }
    return MEDIATYPE_SD;
}

/* Open an SD file by absolute path and return a raw file Handle (for
 * AM_GetCiaRequiredSpace). Builds a UTF-16 path from the ASCII path. The
 * ARCHIVE_SDMC archive is rooted at the SD card, so the path must be relative
 * to it — strip a leading "sdmc:" from the libc-style path. */
Result open_sd_file_handle(const char *path, u32 flags, Handle *out)
{
    static u16 wpath[600];
    if (strncmp(path, "sdmc:", 5) == 0) path += 5;   /* archive is already SDMC-rooted */
    size_t i = 0;
    for (; path[i] && i < 600 - 1; i++) wpath[i] = (u16)path[i];
    wpath[i] = 0;
    FS_Path empty;
    empty.type = PATH_EMPTY;
    empty.size = 0;
    empty.data = nullptr;
    FS_Path p;
    p.type = PATH_UTF16;
    p.size = (u32)((i + 1) * sizeof(u16));
    p.data = wpath;
    return FSUSER_OpenFileDirectly(out, ARCHIVE_SDMC, empty, p, flags, 0);
}

/* ---- the multi-connection receiver (worker thread) ---------------------- *
 * N range parts on one curl_multi + the SD writer thread. download_multi is the SHED loop: it
 * runs download_multi_attempt at the requested part count, and when an attempt fails the way an
 * over-subscribed heap fails on the Old 3DS - a part died with a resource/TLS-init curl code
 * BEFORE producing a single byte (bench c4 2026-12-30: rc=27 "Failed sending HTTP request"
 * got=0 on the parts past the two the heap could give a TLS session) - it tears that attempt
 * down completely and retries the SAME route with one fewer part, down to the 2-part floor.
 * Each shed hands one mbedTLS session's heap back to the sessions that remain. The loop is
 * bounded: at most one attempt per part count, requested down to 2; a parts=2 failure, or any
 * failure that is not resource-class-at-zero-bytes, returns MULTI_FAILED like before.
 * Returns MULTI_NA when resources are unavailable (caller: single stream, same route),
 * MULTI_RANGE_UNSUPPORTED when the server refused to honour ranges (caller: single stream, same
 * route), MULTI_CANCELLED on cancel/exit, MULTI_FAILED for everything else (caller: next
 * route). Every attempt joins its writer and frees its pool before returning; a shed attempt
 * also removes the temp file (the retry rewrites every byte from scratch) and published
 * progress never moves backwards (publish keeps the max), so a shed mid-download cannot make
 * the player's percent go down. */
MultiResult Updater::download_multi(const char *url, u64 size, RouteTiming &t,
                                    CURLcode *out_rc, long *out_http)
{
    *out_rc = CURLE_OK; *out_http = 0;
    int try_parts = cfg_.connections;
    if (try_parts > DL_MAX_PARTS) try_parts = DL_MAX_PARTS;
    for (;;) {
        int used_parts = 0;
        const MultiResult r = download_multi_attempt(try_parts, url, size, t, out_rc, out_http,
                                                     &used_parts);
        if (r != MULTI_SHED) return r;   /* the shed condition guarantees used_parts >= 3 here */
        /* The attempt proved this route DOES serve ranges (its good parts got 206) but the heap
         * could not give every connection a TLS session: retry the same route with one fewer
         * part. out_rc carries the first bad part's real curl code, so the line says what
         * actually failed (bench c4: rc=27). */
        char b[128];
        snprintf(b, sizeof b, "updater: multi failed rc=%d on parts=%d, retrying with parts=%d\n",
                 (int)*out_rc, used_parts, used_parts - 1);
        updater_host_log(b);
        try_parts = used_parts - 1;
    }
}

/* One multi attempt at (at most) try_parts: pool, writer, curl_multi, validation, full cleanup.
 * *out_used_parts reports the part count actually run (the pool ladder may already have shed
 * below try_parts on malloc failure); it is set only when the attempt returns MULTI_SHED. */
MultiResult Updater::download_multi_attempt(int try_parts, const char *url, u64 size, RouteTiming &t,
                                            CURLcode *out_rc, long *out_http, int *out_used_parts)
{
    *out_rc = CURLE_OK; *out_http = 0;
    if (out_used_parts) *out_used_parts = 0;
    int nparts = try_parts;
    if (nparts > DL_MAX_PARTS) nparts = DL_MAX_PARTS;
    int pool_buf_kb = 0;   /* the ladder's choice, kept after free_pool() zeroes w.buf_size */

    /* One download runs at a time (the worker is serial), so one static ctx. Every field is reset
     * explicitly — WriterCtx holds a LightLock and default member initializers, so no memset.
     * ALL pool slots are nulled on entry, not just the ones this attempt uses: a previous download's
     * freed pointers must never survive here, or a later malloc-failure cleanup frees them twice. */
    static WriterCtx wctx;
    WriterCtx &w = wctx;
    for (int i = 0; i < DL_MAX_PARTS; i++) {
        w.bufs[i].data = nullptr; w.bufs[i].state = 0; w.bufs[i].offset = 0; w.bufs[i].len = 0;
    }
    w.nbufs = 0;
    w.buf_size = 0;
#ifdef TUROK_UPDATER_HOSTTEST
    g_ht_chosen_buf_kb = 0; g_ht_chosen_parts = 0;   /* a failed attempt must not report the last one */
#endif
    w.total_size = 0;
    flag_set(&w.ready, false); flag_set(&w.write_error, false);
    flag_set(&w.exit_writer, false); flag_set(&w.close_error, false);
    w.written_done = 0; w.write_ms = 0; w.wait_ms = 0; w.calls = 0;
    w.prealloc_ms = 0; w.close_ms = 0;

    /* Free exactly the slots this attempt allocated, nulling every pointer freed — on EVERY path
     * (threadCreate fail, cancel wait, writer open error, multi init fail, normal return). A
     * dangling slot that outlives the attempt is a double free waiting for the next malloc failure. */
    auto free_pool = [&]() {
        for (int i = 0; i < w.nbufs; i++) { free(w.bufs[i].data); w.bufs[i].data = nullptr; w.bufs[i].state = 0; }
        w.nbufs = 0;
        w.buf_size = 0;   /* the next attempt re-derives both: a stale size with nbufs==0 would
                           * let part_write_cb compute room = stale - 0 and overrun a smaller pool */
    };

    /* Buffer pool: ONE buffer per part (nbufs == parts), sized from the FIXED
     * DL_POOL_BUDGET (Old 3DS hardware bench 2026-12-29: the malloc-only ladder
     * gave 3 x 128 KiB at parts=2 and 5 x 64 KiB at parts=4, the heap had nothing
     * left for the TLS sessions and every connection failed; the mallinfo-reserve
     * replacement then rejected those working plans outright - see DL_POOL_BUDGET
     * above). Preference order: the requested part count first - that is what the
     * config asked for - at the largest ladder size that fits the budget and
     * actually allocates; only when no size fits or allocates at this part count
     * is a part shed. With one buffer per part a part never holds two buffers, so
     * backpressure is bounded and deadlock-free with one writer: the writer only
     * ever waits on queued (state 1) buffers, which no part can reclaim, and a
     * part waiting in dl_acquire holds at most its own partial buffer, which the
     * receiving keeps filling until it enqueues. On allocation failure the partial
     * buffers of that step are freed before the next size is tried, so a failed
     * ladder step can never leak or double free. */
    bool pool_ok = false;
    long long pool_bytes = 0;   /* the chosen shape's budget use (pool + curl bufs), for the log */
    for (int try_parts = nparts; try_parts >= 2 && !pool_ok; try_parts--) {
        for (int si = 0; si < DL_BUF_SIZES_N && !pool_ok; si++) {
            const size_t bs = DL_BUF_SIZES[si];
            const size_t curl_buf = bs < DL_CURL_BUF_MAX ? bs : DL_CURL_BUF_MAX;
            /* the pool plus every connection's curl receive buffer must fit the budget */
            const long long shape = (long long)try_parts * ((long long)bs + (long long)curl_buf);
            if (shape > (long long)DL_POOL_BUDGET) continue;
            w.nbufs = try_parts;
            int got = 0;
            for (; got < w.nbufs; got++) {
                w.bufs[got].data = (char *)malloc(bs);
                w.bufs[got].state = 0;
                if (!w.bufs[got].data) break;
            }
            if (got == w.nbufs) {
                pool_ok = true;
                w.buf_size = bs;
                pool_buf_kb = (int)(bs / 1024);
                nparts = try_parts;
                pool_bytes = shape;
                break;
            }
            for (int j = 0; j < got; j++) { free(w.bufs[j].data); w.bufs[j].data = nullptr; w.bufs[j].state = 0; }
            w.nbufs = 0;
        }
    }
    if (!pool_ok) {
        updater_host_log("updater: multi buffers unavailable, single stream\n");
        return MULTI_NA;
    }
    {   /* One line per multi download: the shape the fixed budget chose and the bytes
         * of it the pool actually took. This is the visible proof the budget worked (the
         * Old 3DS and New 3DS show the same plan - 2 x 256 KiB at connections=2,
         * 4 x 256 KiB at connections=4 - the plan is heap-independent by design), and
         * the runner and host tests parse it. */
        char mb[160];
        snprintf(mb, sizeof mb,
                 "updater: multi buffers %d x %u KiB (parts=%d) pool_bytes=%lld\n",
                 w.nbufs, (unsigned)(w.buf_size / 1024), nparts, pool_bytes);
        updater_host_log(mb);
    }
#ifdef TUROK_UPDATER_HOSTTEST
    g_ht_chosen_buf_kb = (int)(w.buf_size / 1024); g_ht_chosen_parts = nparts;
#endif
    w.total_size = size;
    w.cancel = &cancel_requested;
    LightLock_Init(&w.lock);

    Thread wt = threadCreate(writer_entry, &w, WRITER_STACK_SIZE, 0x28, -2, false);
    if (!wt) {
        free_pool();
        updater_host_log("updater: writer thread create failed, single stream\n");
        return MULTI_NA;
    }
    /* Wait for the writer's open + pre-size (a local SD op; only cancel/exit
     * can bound it). */
    while (!flag_get(&w.ready)) {
        if (cancel_requested || thread_exit) {
            flag_set(&w.exit_writer, true);
            threadJoin(wt, U64_MAX); threadFree(wt);
            free_pool();
            return MULTI_CANCELLED;
        }
        svcSleepThread((s64)DL_POLL_MS * 1000 * 1000);
    }
    if (flag_get(&w.write_error)) {   /* open or FSFILE_SetSize failed */
        flag_set(&w.exit_writer, true);
        threadJoin(wt, U64_MAX); threadFree(wt);
        free_pool();
        *out_rc = CURLE_WRITE_ERROR;
        return MULTI_FAILED;
    }

    DlPart part[DL_MAX_PARTS];
    CURLM *m = curl_multi_init();
    if (!m) {
        flag_set(&w.exit_writer, true);
        threadJoin(wt, U64_MAX); threadFree(wt);
        free_pool();
        *out_rc = CURLE_OUT_OF_MEMORY;
        return MULTI_NA;
    }

    /* Progress ownership: the writer NEVER touches the updater's progress_done. The worker pulls
     * written_done under the writer lock and publishes it under the updater lock, monotonic, at
     * least every poll — so get_progress() sees one consistent, never-decreasing number. */
    auto publish = [&](u64 wd) {
        LightLock_Lock(&lock);
        if (wd > progress_done) progress_done = wd;
        LightLock_Unlock(&lock);
    };

    /* Balanced contiguous ranges, 64-bit safe: the first `rem` parts take one
     * extra byte. */
    const u64 base = size / (u64)nparts;
    const u64 rem  = size % (u64)nparts;
    u64 start = 0;
    int added = 0;
    bool init_ok = true;
    for (int i = 0; i < nparts && init_ok; i++) {
        DlPart &q = part[i];
        q.w = &w; q.cancel = &cancel_requested; q.exit_flag = &thread_exit;
        q.total = size;
        q.start = start;
        q.len = base + (u64)(i < (int)rem ? 1 : 0);
        start += q.len;
#ifdef TUROK_UPDATER_HOSTTEST
        if (g_ht_multi_oom_above_parts > 0 && nparts > g_ht_multi_oom_above_parts &&
            i >= g_ht_multi_oom_above_parts) {
            /* Hardware simulation (updater_ht_set_multi_oom_above_parts): this connection's
             * TLS/send path OOMed before a single byte arrived - exactly the bench c4 failure
             * (rc=27, got=0, "Failed sending HTTP request"). The part never enters the multi;
             * the validation loop below sees it as a bad part and the attempt sheds. */
            q.done = true;
            q.rc = CURLE_OUT_OF_MEMORY;
            snprintf(q.errbuf, sizeof q.errbuf, "Failed sending HTTP request");
            continue;
        }
#endif
        q.easy = curl_easy_init();
        if (!q.easy) { init_ok = false; break; }
        char range[64];
        snprintf(range, sizeof range, "%llu-%llu",
                 (unsigned long long)q.start, (unsigned long long)(q.start + q.len - 1));
        q.headers = curl_slist_append(nullptr, g_host.user_agent_header);
        curl_easy_setopt(q.easy, CURLOPT_URL, url);
        curl_easy_setopt(q.easy, CURLOPT_HTTPHEADER, q.headers);
        curl_easy_setopt(q.easy, CURLOPT_RANGE, range);
        curl_easy_setopt(q.easy, CURLOPT_SOCKOPTFUNCTION, updater_sockopt);
        /* Per-easy receive buffer: curl reads the socket into this before handing chunks to
         * part_write_cb, so in multi every connection holds one on the main heap ON TOP of the
         * pool — the fixed budget above counts exactly min(DL_CURL_BUF_MAX, buf_size) per part,
         * so this setopt must stay equal to that value or the budget lies. The cap is 128 KiB
         * (3dsDL's measured curl buffer size): the socket keeps its own 48 KiB SO_RCVBUF
         * (updater_sockopt), so this is curl's copy-out buffer, and every KiB here is a KiB
         * taken from the heap the TLS sessions live in — the budget counts it precisely so the
         * shape stays affordable. The single-stream path keeps its 64 KiB unchanged. */
        curl_easy_setopt(q.easy, CURLOPT_BUFFERSIZE,
                         (long)(w.buf_size < DL_CURL_BUF_MAX ? w.buf_size : DL_CURL_BUF_MAX));
        curl_easy_setopt(q.easy, CURLOPT_WRITEFUNCTION, part_write_cb);
        curl_easy_setopt(q.easy, CURLOPT_WRITEDATA, &q);
        curl_easy_setopt(q.easy, CURLOPT_HEADERFUNCTION, part_header_cb);
        curl_easy_setopt(q.easy, CURLOPT_HEADERDATA, &q);
        curl_easy_setopt(q.easy, CURLOPT_NOPROGRESS, 0L);
        curl_easy_setopt(q.easy, CURLOPT_XFERINFOFUNCTION, dl_xferinfo);
        curl_easy_setopt(q.easy, CURLOPT_XFERINFODATA, &q);
        apply_redirect_policy(q.easy, q.errbuf);
        curl_easy_setopt(q.easy, CURLOPT_CONNECTTIMEOUT, (long)cfg_.timeout_sec);
        curl_easy_setopt(q.easy, CURLOPT_LOW_SPEED_LIMIT, 1L);
        curl_easy_setopt(q.easy, CURLOPT_LOW_SPEED_TIME, 30L);
        curl_easy_setopt(q.easy, CURLOPT_PROTOCOLS, (long)CURLPROTO_HTTPS);
        curl_easy_setopt(q.easy, CURLOPT_SSL_VERIFYPEER, 1L);
        curl_easy_setopt(q.easy, CURLOPT_SSL_VERIFYHOST, 2L);
        curl_easy_setopt(q.easy, CURLOPT_CAINFO, cfg_.ca_path);
        curl_easy_setopt(q.easy, CURLOPT_NOSIGNAL, 1L);
        curl_easy_setopt(q.easy, CURLOPT_PRIVATE, (void *)&q);
        if (g_share) curl_easy_setopt(q.easy, CURLOPT_SHARE, g_share);
        curl_multi_add_handle(m, q.easy);
        added++;
    }

    bool aborted = false;
    const u64 wall_t0 = now_ms();
    if (!init_ok) {
        aborted = true;   /* cleanup below; the result comes out via all_ok=false */
    } else {
        int running = 0;
        do {
            curl_multi_perform(m, &running);
            struct CURLMsg *msg = nullptr;
            int mq = 0;
            while ((msg = curl_multi_info_read(m, &mq)) != nullptr) {
                if (msg->msg != CURLMSG_DONE) continue;
                char *priv = nullptr;
                curl_easy_getinfo(msg->easy_handle, CURLINFO_PRIVATE, &priv);
                DlPart *q = (DlPart *)priv;
                if (!q) continue;
                q->done = true;
                q->rc = msg->data.result;
                long code = 0;
                curl_easy_getinfo(q->easy, CURLINFO_RESPONSE_CODE, &code);
                q->http = code;
                curl_off_t v = -1;
                if (curl_easy_getinfo(q->easy, CURLINFO_STARTTRANSFER_TIME_T, &v) == CURLE_OK && v >= 0) q->ttfb_ms = (long long)(v / 1000);
                v = -1;
                if (curl_easy_getinfo(q->easy, CURLINFO_CONNECT_TIME_T, &v) == CURLE_OK && v >= 0) q->conn_ms = (long long)(v / 1000);
                v = -1;
                if (curl_easy_getinfo(q->easy, CURLINFO_APPCONNECT_TIME_T, &v) == CURLE_OK && v >= 0) q->tls_ms = (long long)(v / 1000);
                v = -1;
                if (curl_easy_getinfo(q->easy, CURLINFO_NAMELOOKUP_TIME_T, &v) == CURLE_OK && v >= 0) q->dns_ms = (long long)(v / 1000);
                char *ip = nullptr;
                if (curl_easy_getinfo(q->easy, CURLINFO_PRIMARY_IP, &ip) == CURLE_OK && ip && ip[0])
                    snprintf(q->ip, sizeof(q->ip), "%s", ip);
            }
            LightLock_Lock(&w.lock); const u64 wd_now = w.written_done; LightLock_Unlock(&w.lock);
            publish(wd_now);
            if (cancel_requested || thread_exit || flag_get(&w.write_error)) { aborted = true; break; }
            for (int i = 0; i < nparts; i++)
                if (part[i].range_bad) { aborted = true; break; }
            if (aborted) break;
            if (running) curl_multi_wait(m, nullptr, 0, 100, nullptr);
        } while (running > 0);
    }

    /* Validate every part before believing a byte of it, and log each bad part with its REAL curl
     * code, http status, byte count and curl's error text — the first bad part's failure is carried
     * out for the summary line, so the fallback never reports a guessed rc=56/http=0. */
    bool all_ok = !aborted && init_ok;
    bool range_unsupported = false;
    bool bad_reported = false;
    bool resource_zero = false;   /* >=1 bad part died at zero bytes with a resource/TLS-init code */
    for (int i = 0; i < nparts; i++) {
        DlPart &q = part[i];
        if (q.range_bad) range_unsupported = true;
        const bool good = q.done && q.rc == CURLE_OK && q.http == 206 &&
                          q.content_range_ok && q.got == q.len;
        if (good) continue;
        all_ok = false;
        /* Resource/TLS-init class (bench c4): the part died BEFORE a single byte arrived with a
         * curl code that means the stack could not even start the transfer - out of memory (27,
         * the hardware's "Failed sending HTTP request"), a TLS session that could not initialize
         * (35 "mbedTLS: ssl_init failed"), a CA read that could not allocate (77 "PK - Memory
         * allocation failed"), or a failed init inside perform (2). Fewer connections is the fix
         * for exactly this class; a mid-body failure (PARTIAL_FILE, RECV_ERROR, timeouts) is not,
         * and a part that never reported DONE has no real rc (its default IS CURLE_FAILED_INIT)
         * and must not classify. */
        if (q.done && q.got == 0 &&
            (q.rc == CURLE_OUT_OF_MEMORY || q.rc == CURLE_SSL_CONNECT_ERROR ||
             q.rc == CURLE_SSL_CACERT_BADFILE || q.rc == CURLE_FAILED_INIT))
            resource_zero = true;
        char b[256];
        snprintf(b, sizeof b, "updater: multi part %d rc=%d http=%ld got=%llu/%llu err=%s\n",
                 i, (int)q.rc, q.http, (unsigned long long)q.got, (unsigned long long)q.len,
                 q.errbuf[0] ? q.errbuf : "(none)");
        updater_host_log(b);
        if (!bad_reported) {
            *out_rc = q.done ? q.rc : CURLE_RECV_ERROR;
            *out_http = q.http;
            bad_reported = true;
        }
    }
    if (all_ok) {
        for (int i = 0; i < nparts; i++)
            if (part[i].buf_used > 0) dl_enqueue(&w, &part[i], (u32)part[i].buf_used);
        u64 wd = 0;
        for (;;) {
            LightLock_Lock(&w.lock); wd = w.written_done; LightLock_Unlock(&w.lock);
            publish(wd);
            if (wd >= size || flag_get(&w.write_error) || cancel_requested || thread_exit) break;
            svcSleepThread((s64)DL_POLL_MS * 1000 * 1000);
        }
        if (wd != size) {
            /* the final partial buffers never reached the card (write error mid-drain): carry a real
             * code out, so a MULTI_FAILED is never reported as rc=0/http=0 to the route decision. */
            all_ok = false;
            if (!bad_reported) { *out_rc = CURLE_WRITE_ERROR; *out_http = 206; bad_reported = true; }
        }
    }
    /* Late writer death the part audit cannot see: the loop aborted on write_error AFTER every part
     * had already looked individually good (done + 206 + complete), so no part was bad, the drain
     * never ran, and out_rc would leave as the initial CURLE_OK — a route failure reported as rc=0
     * that the final classification would blame on TLS. Same honest code as the drain path. */
    if (!all_ok && !bad_reported && flag_get(&w.write_error)) {
        *out_rc = CURLE_WRITE_ERROR; *out_http = 206; bad_reported = true;
        updater_host_log("updater: multi writer died after the parts validated; the tail never landed\n");
    }

    /* Guard on easy != nullptr as well as on `added`: the host-test simulation can leave a SUFFIX
     * of parts never created (updater_ht_set_multi_oom_above_parts), and a part is in the multi
     * exactly when it has an easy handle. */
    for (int i = 0; i < added; i++)
        if (part[i].easy) curl_multi_remove_handle(m, part[i].easy);
    curl_multi_cleanup(m);
    for (int i = 0; i < nparts; i++) {
        if (part[i].easy) curl_easy_cleanup(part[i].easy);
        if (part[i].headers) curl_slist_free_all(part[i].headers);
    }

    /* The writer owns the SD handle until it is joined: signal exit, join, and only THEN read its
     * stats (threadJoin is the synchronisation point) and honour a failed close — bytes the card
     * never committed are not a completed download. */
    flag_set(&w.exit_writer, true);
    threadJoin(wt, U64_MAX);
    threadFree(wt);
    free_pool();
    if (flag_get(&w.close_error)) {
        all_ok = false;
        if (!bad_reported) { *out_rc = CURLE_WRITE_ERROR; *out_http = 206; bad_reported = true; }
    }

    /* Aggregated timing for the route line: worst phase across parts, first ip. */
    t.parts = init_ok ? nparts : 0;
    t.buf_kb = init_ok ? pool_buf_kb : 0;
    t.open_ms = w.prealloc_ms;
    t.close_ms = w.close_ms;
    t.write_ms = w.write_ms;
    t.w_wait_ms = w.wait_ms;
    t.w_calls = w.calls;
    for (int i = 0; i < nparts; i++) {
        if (part[i].dns_ms  > t.dns_ms)  t.dns_ms  = part[i].dns_ms;
        if (part[i].ttfb_ms > t.ttfb_ms) t.ttfb_ms = part[i].ttfb_ms;
        if (part[i].conn_ms > t.conn_ms) t.conn_ms = part[i].conn_ms;
        if (part[i].tls_ms  > t.tls_ms)  t.tls_ms  = part[i].tls_ms;
        if (t.ip[0] == '\0' && part[i].ip[0]) snprintf(t.ip, sizeof t.ip, "%s", part[i].ip);
    }
    t.wall_ms = ms_since(wall_t0);

    if (cancel_requested || thread_exit) return MULTI_CANCELLED;
    if (range_unsupported)               return MULTI_RANGE_UNSUPPORTED;
    if (!all_ok) {
        /* Shed decision (see download_multi): a resource-class zero-byte failure with room to
         * shed. Parts that already downloaded are simply re-downloaded by the retry - the temp
         * is removed here (the writer is joined, so the card is idle) and the retry rewrites
         * every byte; published progress keeps its max, so the player's percent only climbs. */
        if (resource_zero && nparts > 2) {
            if (out_used_parts) *out_used_parts = nparts;
            remove(g_host.temp_cia_path);
            return MULTI_SHED;
        }
        return MULTI_FAILED;
    }
    *out_rc = CURLE_OK; *out_http = 206;
    return MULTI_OK;
}

/* ---- install pass ------------------------------------------------------ */

void Updater::do_install()
{
    UpdaterResult res = {};
    LightLock_Lock(&lock);
    res = result_;
    LightLock_Unlock(&lock);

    LightLock_Lock(&lock);
    progress_total = res.size;
    progress_done = 0;
    LightLock_Unlock(&lock);
    status_ = UpdaterStatus::Downloading;

    /* Free-space precheck against the known size (best effort). */
    if (res.size != 0 && !sd_has_room(res.size + (64u * 1024u * 1024u))) {
        LightLock_Lock(&lock);
        result_.error = UPDATER_ERR_NO_SPACE;
        snprintf(result_.error_text, sizeof(result_.error_text), "not enough free space");
        status_ = UpdaterStatus::Failed;
        LightLock_Unlock(&lock);
        return;
    }

    /* 1. Stream the CIA to the SD card (atomic: the title is untouched until
     *    the whole file is down). Redirects are the server's business --
     *    archive.org moves downloads between mirrors whenever it likes --
     *    so the mechanism accounts for them automatically: curl follows
     *    up to 10 hops of any 3xx, and if a route still dies (a mirror
     *    refusing, a TLS path the stack dislikes) the other known route
     *    is tried. Every refusal is logged with curl's own error text. */
    const char *routes[2] = { res.url, cfg_.archive_dl };
    bool downloaded = false;
    CURLcode last_rc = CURLE_FAILED_INIT;
    long last_code = 0;
    u64 written = 0;
    RouteTiming ok_t;   /* timings of the route that won, for the run summary */
    for (int attempt = 0; attempt < 2 && !downloaded; attempt++) {
        const char *url = routes[attempt];
        if (!url || !url[0]) continue;
        if (attempt > 0 && strcmp(url, routes[0]) == 0) break;
        remove(g_host.temp_cia_path);
        /* progress_done is NOT reset per route: during a download the percent only moves forward. */
        /* 11.2/11.3: with a known, big-enough artifact and connections>=2, try
         * the multi-connection range download on this route first. MULTI_NA
         * (not eligible / resources unavailable) and MULTI_RANGE_UNSUPPORTED
         * both fall through to the legacy single-stream path on this SAME
         * route; MULTI_FAILED moves to the next route like any dead route. */
        if (cfg_.connections >= 2 && res.size >= DL_MIN_MULTI) {
            RouteTiming mt;
            CURLcode mrc = CURLE_OK;
            long mhttp = 0;
            const MultiResult mr = download_multi(url, res.size, mt, &mrc, &mhttp);
            if (mr == MULTI_OK) {
                downloaded = true; written = res.size; ok_t = mt;
                last_rc = CURLE_OK; last_code = 206;
                char logbuf[320];
                snprintf(logbuf, sizeof logbuf,
                         "updater: route %d rc=0 http=206 bytes=%llu ms=%llu kbps=%llu wms=%llu open=%llu close=%llu dns=%lld conn=%lld tls=%lld ttfb=%lld ip=%s parts=%d wq=%llu wcalls=%d buf=%d\n",
                         attempt, (unsigned long long)written, (unsigned long long)mt.wall_ms,
                         (unsigned long long)kbps_of(written, mt.wall_ms),
                         (unsigned long long)mt.write_ms, (unsigned long long)mt.open_ms,
                         (unsigned long long)mt.close_ms,
                         mt.dns_ms, mt.conn_ms, mt.tls_ms, mt.ttfb_ms, mt.ip[0] ? mt.ip : "-",
                         mt.parts, (unsigned long long)mt.w_wait_ms, mt.w_calls, mt.buf_kb);
                updater_host_log(logbuf);
                break;
            }
            if (mr == MULTI_CANCELLED) break;   /* settled by the cancel check below the loop */
            if (cancel_requested || thread_exit) break;   /* a cancel never falls back */
            if (mr == MULTI_FAILED) {
                /* The route is not necessarily dead — only the multi attempt failed (a server that
                 * 500s or mis-slices one range can still serve the whole file). Fall back to the
                 * SAME route's single stream, carrying the real curl code/http so a final failure
                 * reports what actually happened. */
                last_rc = mrc; last_code = mhttp;
                {   char mb[96];
                    snprintf(mb, sizeof mb, "updater: multi failed rc=%d http=%ld, single stream on the same route\n",
                             (int)mrc, mhttp);
                    updater_host_log(mb);
                }
            } else if (mr == MULTI_RANGE_UNSUPPORTED) {
                updater_host_log("updater: route ignores ranges, single stream\n");
            }
            /* MULTI_NA (not eligible / resources unavailable — logged at the cause) falls through
             * too. Either way the temp file may hold partial range data: remove it. Progress is NOT
             * reset: the single stream publishes max(old, its own bytes), so the percent keeps
             * climbing from wherever the multi attempt got to. */
            remove(g_host.temp_cia_path);
        }
        char errbuf[CURL_ERROR_SIZE] = "";
        CURLcode rc = CURLE_FAILED_INIT;
        long code = 0;
        u64 got = 0;
        RouteTiming t;
        const u64 open_t0 = now_ms();
        FILE *tmp = fopen(g_host.temp_cia_path, "wb");
        t.open_ms = ms_since(open_t0);
        if (!tmp) {
            /* A multi attempt may have pre-sized the temp file with FSFILE_SetSize; a failed fopen
             * must not leave that hole on the card. */
            remove(g_host.temp_cia_path);
            LightLock_Lock(&lock);
            result_.error = UPDATER_ERR_INSTALL;
            snprintf(result_.error_text, sizeof(result_.error_text), "cannot open temp file");
            status_ = UpdaterStatus::Failed;
            LightLock_Unlock(&lock);
            return;
        }
        /* FileSink stages 64 KiB itself and fwrites whole buffers; stdio's own
         * buffering would copy those bytes a second time AND split them into
         * its small default chunks on the way to the FS service. Unbuffered:
         * every fwrite is one whole staged SD write. */
        setvbuf(tmp, nullptr, _IONBF, 0);
        CURL *curl = curl_easy_init();
        if (curl) {
            FileSink sink = { tmp, 0, &cancel_requested, &progress_done, &lock };
            struct curl_slist *headers = curl_slist_append(nullptr, g_host.user_agent_header);
            curl_easy_setopt(curl, CURLOPT_URL, url);
            curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
            curl_easy_setopt(curl, CURLOPT_SOCKOPTFUNCTION, updater_sockopt);
            curl_easy_setopt(curl, CURLOPT_BUFFERSIZE, 64L * 1024L);
            curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, file_write_cb);
            curl_easy_setopt(curl, CURLOPT_WRITEDATA, &sink);
            curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 0L);
            curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, cancel_xferinfo_cb);
            curl_easy_setopt(curl, CURLOPT_XFERINFODATA, (void *)&cancel_requested);
            apply_redirect_policy(curl, errbuf);
            curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, (long)cfg_.timeout_sec);
            curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, 1L);
            curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, 30L);
            curl_easy_setopt(curl, CURLOPT_PROTOCOLS, (long)CURLPROTO_HTTPS);
            curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
            curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
            curl_easy_setopt(curl, CURLOPT_CAINFO, cfg_.ca_path);
            curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
            if (g_share) curl_easy_setopt(curl, CURLOPT_SHARE, g_share);
            const u64 perf_t0 = now_ms();
            rc = curl_easy_perform(curl);
            if (rc == CURLE_OK && !sink.flush()) rc = CURLE_WRITE_ERROR;
            curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
            t.wall_ms  = ms_since(perf_t0);   /* includes the final sink flush */
            t.write_ms = sink.write_ms;
            collect_route_timing(curl, t);
            curl_slist_free_all(headers);
            curl_easy_cleanup(curl);
            got = sink.written;
        }
        const u64 close_t0 = now_ms();
        const int frc = fclose(tmp);   /* the buffered tail is only on the card once this succeeds */
        t.close_ms = ms_since(close_t0);
        if (frc != 0 && rc == CURLE_OK) {
            rc = CURLE_WRITE_ERROR;
            snprintf(errbuf, sizeof errbuf, "temp close failed");
        }
        last_rc = rc; last_code = code; written = got;
        /* 11.1 measurement: one line per route attempt, won or failed. wall ms
         * minus wms is receive + decrypt (the cipher runs inside curl) plus
         * curl/stdio overhead; dns/conn/tls/ttfb are curl's own phase marks. */
        {
            char logbuf[224];
            snprintf(logbuf, sizeof(logbuf),
                     "updater: route %d rc=%d http=%ld bytes=%llu ms=%llu kbps=%llu wms=%llu open=%llu close=%llu dns=%lld conn=%lld tls=%lld ttfb=%lld ip=%s\n",
                     attempt, (int)rc, code,
                     (unsigned long long)got, (unsigned long long)t.wall_ms,
                     (unsigned long long)kbps_of(got, t.wall_ms),
                     (unsigned long long)t.write_ms, (unsigned long long)t.open_ms,
                     (unsigned long long)t.close_ms,
                     t.dns_ms, t.conn_ms, t.tls_ms, t.ttfb_ms, t.ip[0] ? t.ip : "-");
            updater_host_log(logbuf);
        }
        if (rc == CURLE_OK && code == 200) { downloaded = true; ok_t = t; break; }
        {
            char logbuf[224];
            snprintf(logbuf, sizeof(logbuf),
                     "updater: download route %d failed rc=%d http=%ld err=%s\n",
                     attempt, (int)rc, code, errbuf[0] ? errbuf : "(none)");
            updater_host_log(logbuf);
        }
        if (cancel_requested) break;
    }

    if (cancel_requested) { remove(g_host.temp_cia_path); status_ = UpdaterStatus::Cancelled; return; }
    if (!downloaded) {
        remove(g_host.temp_cia_path);
        LightLock_Lock(&lock);
        /* Classify by the REAL curl failure, not by what is missing from the http code: a route that
         * 500s is HTTP, a refused connection is not a certificate problem, and a transfer that died
         * mid-body is an incomplete download. last_rc carries the multi attempt's real code too
         * (download_multi reports the first bad part), so a failed multi+fallback pair is honest. */
        UpdaterError err;
        if (last_code != 0 && last_code != 200)                err = UPDATER_ERR_HTTP;
        else switch (last_rc) {
            case CURLE_SSL_CONNECT_ERROR: case CURLE_SSL_CERTPROBLEM:
            case CURLE_SSL_CIPHER: case CURLE_SSL_CACERT_BADFILE:
            case CURLE_SSL_CACERT: case CURLE_USE_SSL_FAILED:
            case CURLE_SSL_ISSUER_ERROR:                       err = UPDATER_ERR_TLS; break;
            case CURLE_COULDNT_RESOLVE_PROXY:
            case CURLE_COULDNT_RESOLVE_HOST:                   err = UPDATER_ERR_DNS; break;
            case CURLE_COULDNT_CONNECT: case CURLE_FAILED_INIT: err = UPDATER_ERR_NO_NETWORK; break;
            case CURLE_OPERATION_TIMEDOUT: case CURLE_RECV_ERROR:
            case CURLE_PARTIAL_FILE:                           err = UPDATER_ERR_SHORT_READ; break;
            /* a refused write callback is the SD refusing (full card / FS fault), not a certificate;
             * ABORTED_BY_CALLBACK is only reachable here through the write-error abort (a player
             * cancel is settled above); curl init/memory failures are space/network, never TLS. */
            case CURLE_WRITE_ERROR: case CURLE_ABORTED_BY_CALLBACK:
            case CURLE_OUT_OF_MEMORY:                          err = UPDATER_ERR_NO_SPACE; break;
            default:                                           err = UPDATER_ERR_TLS; break;
        }
        result_.error = err;
        snprintf(result_.error_text, sizeof(result_.error_text), "download failed");
        status_ = UpdaterStatus::Failed;
        LightLock_Unlock(&lock);
        return;
    }
    if (res.size != 0 && written != res.size) {
        remove(g_host.temp_cia_path);
        LightLock_Lock(&lock);
        result_.error = UPDATER_ERR_SHORT_READ;
        snprintf(result_.error_text, sizeof(result_.error_text), "incomplete download");
        status_ = UpdaterStatus::Failed;
        LightLock_Unlock(&lock);
        return;
    }

    /* Which title are we, and where does it live? Needed both for the required-
     * space query and for the in-place overwrite target. */
    u64 tid = running_title_id();
    FS_MediaType media = running_title_media(tid);

    /* 2. Required-space check on the downloaded CIA (named API). Gate only when
     * both the requirement and the free space are known; otherwise proceed and
     * let AM_FinishCiaInstall fail (it reports its own error) rather than block
     * a real update on statvfs being unable to report free space. */
    Handle ciaFile = 0;
    if (R_SUCCEEDED(open_sd_file_handle(g_host.temp_cia_path, FS_OPEN_READ, &ciaFile))) {
        u64 required = 0;
        if (R_SUCCEEDED(AM_GetCiaRequiredSpace(&required, media, ciaFile))) {
            u64 free_bytes = sd_free_bytes();
            {
                char logbuf[128];
                snprintf(logbuf, sizeof(logbuf),
                         "updater: CIA requires %llu bytes on media %d (%llu free)\n",
                         (unsigned long long)required, (int)media,
                         (unsigned long long)free_bytes);
                updater_host_log(logbuf);
            }
            if (required != 0 && free_bytes != 0 && free_bytes < required) {
                FSFILE_Close(ciaFile);
                remove(g_host.temp_cia_path);
                LightLock_Lock(&lock);
                result_.error = UPDATER_ERR_NO_SPACE;
                snprintf(result_.error_text, sizeof(result_.error_text), "not enough free space");
                status_ = UpdaterStatus::Failed;
                LightLock_Unlock(&lock);
                return;
            }
        }
        FSFILE_Close(ciaFile);
    }

    /* 3. Install IN PLACE over the running title. FBI's recipe (3dsDL
     * installer.cpp, proven): never remove the installed copy first,
     * plain AM_StartCiaInstall (not the Overwrite variant, which is
     * the system updater's and refused here), and create the SD title
     * database first if AM says there is none. */
    {
        bool dbAvailable = true;
        if (media == MEDIATYPE_SD &&
            R_SUCCEEDED(AM_QueryAvailableExternalTitleDatabase(&dbAvailable)) && !dbAvailable) {
            AM_InitializeExternalTitleDatabase(false);
        }
    }
    status_ = UpdaterStatus::Installing;
    Handle installHandle = 0;
    Result r = AM_StartCiaInstall(media, &installHandle);
    if (R_FAILED(r)) {
        { char b[96]; snprintf(b, sizeof(b), "updater: StartCiaInstall failed r=0x%08lX media=%d\n", (unsigned long)r, (int)media); updater_host_log(b); }
        remove(g_host.temp_cia_path);
        LightLock_Lock(&lock);
        result_.error = UPDATER_ERR_INSTALL;
        snprintf(result_.error_text, sizeof(result_.error_text), "overwrite install failed");
        status_ = UpdaterStatus::Failed;
        LightLock_Unlock(&lock);
        return;
    }

    FILE *tmp = fopen(g_host.temp_cia_path, "rb");
    if (!tmp) {
        AM_CancelCIAInstall(installHandle);
        remove(g_host.temp_cia_path);
        LightLock_Lock(&lock);
        result_.error = UPDATER_ERR_INSTALL; status_ = UpdaterStatus::Failed;
        LightLock_Unlock(&lock);
        return;
    }

    u8 *chunk = (u8 *)malloc(INSTALL_CHUNK);
    u64 offset = 0;
    bool io_ok = chunk != nullptr;
    bool already_installed = false;
    /* 11.1 measurement: split the install into reading the temp file back
     * (SD read) and FSFILE_Write into AM. Integer ms, cold path. */
    const u64 inst_t0 = now_ms();
    u64 read_ms = 0, am_ms = 0;
    size_t n = 0;
    while (io_ok) {
        const u64 rt = now_ms();
        n = fread(chunk, 1, INSTALL_CHUNK, tmp);
        read_ms += ms_since(rt);
        if (n == 0) break;
        if (cancel_requested) { io_ok = false; break; }
        u32 written = 0;
        const u64 wt = now_ms();
        Result wr = FSFILE_Write(installHandle, &written, offset, chunk, (u32)n, 0);
        am_ms += ms_since(wt);
        if (R_FAILED(wr) || written != n) {
            char b[128];
            already_installed = (wr == AM_ALREADY_EXISTS);
            if (already_installed) {
                snprintf(b, sizeof(b), "updater: install already exists at %llu/%llu\n",
                         (unsigned long long)offset, (unsigned long long)n);
            } else {
                snprintf(b, sizeof(b), "updater: install write failed r=0x%08lX at %llu/%llu\n",
                         (unsigned long)wr, (unsigned long long)offset, (unsigned long long)n);
            }
            updater_host_log(b);
            io_ok = false; break;
        }
        offset += n;
        LightLock_Lock(&lock); progress_done = offset; LightLock_Unlock(&lock);
    }
    free(chunk);
    if (fclose(tmp) != 0) {
        /* read-side close: every byte was already handed to AM, so this must not override the
         * install result — but it is not silent either; the temp is removed by every path below. */
        updater_host_log("updater: install read-close failed (bytes already with AM)\n");
    }
    const u64 install_ms = ms_since(inst_t0);
    {
        char b[160];
        snprintf(b, sizeof(b), "updater: install bytes=%llu ms=%llu read_ms=%llu am_ms=%llu\n",
                 (unsigned long long)offset, (unsigned long long)install_ms,
                 (unsigned long long)read_ms, (unsigned long long)am_ms);
        updater_host_log(b);
    }
    /* 11.1 per-run summary: the winning route's download numbers plus the
     * install. write_ms is the download's SD fwrite share; am_ms is the
     * install's AM write. */
    {
        char b[320];
        snprintf(b, sizeof(b),
                 "updater: stats bytes=%llu ms=%llu kbps=%llu write_ms=%llu conn=%lld tls=%lld ttfb=%lld ip=%s http=%ld install_ms=%llu read_ms=%llu am_ms=%llu parts=%d buf=%d\n",
                 (unsigned long long)written, (unsigned long long)ok_t.wall_ms,
                 (unsigned long long)kbps_of(written, ok_t.wall_ms),
                 (unsigned long long)ok_t.write_ms, ok_t.conn_ms, ok_t.tls_ms, ok_t.ttfb_ms,
                 ok_t.ip[0] ? ok_t.ip : "-", last_code,
                 (unsigned long long)install_ms, (unsigned long long)read_ms, (unsigned long long)am_ms,
                 ok_t.parts, ok_t.buf_kb);
        updater_host_log(b);
    }

    if (cancel_requested || !io_ok) {
        AM_CancelCIAInstall(installHandle);   /* atomic: no pending title left */
        remove(g_host.temp_cia_path);
        if (cancel_requested) {
            status_ = UpdaterStatus::Cancelled;
        } else if (already_installed) {
            record_installed_artifact(res.size, res.mtime);
            LightLock_Lock(&lock);
            result_.error = UPDATER_ERR_NONE;
            result_.error_text[0] = '\0';
            status_ = UpdaterStatus::UpToDate;
            LightLock_Unlock(&lock);
        } else {
            LightLock_Lock(&lock);
            result_.error = UPDATER_ERR_INSTALL;
            snprintf(result_.error_text, sizeof(result_.error_text), "install write failed");
            status_ = UpdaterStatus::Failed;
            LightLock_Unlock(&lock);
        }
        return;
    }

    r = AM_FinishCiaInstall(installHandle);   /* commits the overwrite */
    if (R_FAILED(r)) { char b[96]; snprintf(b, sizeof(b), "updater: FinishCiaInstall failed r=0x%08lX\n", (unsigned long)r); updater_host_log(b); }
    remove(g_host.temp_cia_path);

    if (R_FAILED(r)) {
        LightLock_Lock(&lock);
        result_.error = UPDATER_ERR_INSTALL;
        snprintf(result_.error_text, sizeof(result_.error_text), "commit failed");
        status_ = UpdaterStatus::Failed;
        LightLock_Unlock(&lock);
        return;
    }

    /* Record the installed artifact identity so future archive.org checks have
     * a baseline (see updater_policy::decide_archive). */
    record_installed_artifact(res.size, res.mtime);

    status_ = UpdaterStatus::ReadyToRelaunch;
}

/* ---- relaunch (UNVERIFIED on hardware) --------------------------------- */

void Updater::relaunch()
{
    /* The proven self-update exit (3dsDL software_update.cpp, FBI's
     * case): set APT's chainloader to this title, then let the game
     * quit NORMALLY -- closing starts the version just put in place.
     * (The previous NS_RebootToTitle/LaunchTitle+Terminate approach
     * was never proven on hardware.) The caller must quit the game
     * after this returns; see updater.h. */
    aptSetChainloaderToSelf();
}

Updater g_updater;

} // namespace

#ifdef __3DS__
/* ---- poll() stepped OUTSIDE the soc service (3dsDL's socket_wait.cpp) -------
 * libctru's poll blocks INSIDE the soc service: while curl waits there, the soc
 * worker is parked with it. curl_multi_wait lands in that wait once per poll.
 * This wrap moves the sleeping to the CALLING thread: poll(0) asks the service,
 * svcSleepThread sleeps here — 1 ms for the first 5 ms of a wait, 5 ms until
 * 50 ms, 20 ms after (3dsDL's measured ladder: quick while a transfer starts,
 * cheap once it settles). A timed wait with no fds sleeps here outright: libctru
 * answers those with EINVAL and curl then spins. It only becomes active when
 * the host links -Wl,--wrap=poll (Turok's Makefile.3ds does whenever the
 * updater is compiled in; the flag is also what resolves __real_poll, so a host
 * compiling this library MUST pass it — see the submodule README). No recursion:
 * the wrap calls __real_poll, never poll. Integer ms only — this runs on the
 * worker, so it stays R4/R11-clean by construction (no float, no runtime divide). */
extern "C" int __real_poll(struct pollfd *fds, nfds_t nfds, int timeout_ms);
extern "C" int __wrap_poll(struct pollfd *fds, nfds_t nfds, int timeout_ms)
{
    if (nfds == 0 && timeout_ms > 0) {          /* curl's no-socket sleep */
        svcSleepThread((s64)timeout_ms * 1000 * 1000);
        return 0;
    }
    if (nfds == 0 || timeout_ms == 0) return __real_poll(fds, nfds, timeout_ms);
    const u64 start = osGetTime();
    for (;;) {
        const int ready = __real_poll(fds, nfds, 0);
        if (ready != 0) return ready;          /* >0 ready, <0 error: hand it straight back */
        u64 now = osGetTime();
        const u64 waited = now > start ? now - start : 0;
        if (timeout_ms > 0 && waited >= (u64)timeout_ms) return 0;
        u64 step = waited < 5 ? 1 : (waited < 50 ? 5 : 20);
        if (timeout_ms > 0 && step > (u64)timeout_ms - waited) step = (u64)timeout_ms - waited;
        if (step == 0) return 0;
        svcSleepThread((s64)step * 1000 * 1000);
    }
}
#endif /* __3DS__ */

/* ---- public API (updater.h) -------------------------------------------- */

bool updater_init(const UpdaterHostInfo *host)
{
    /* No host identity means no paths and no endpoints, so there is nothing
     * sensible to do — refuse instead of guessing another title's layout. */
    if (!host || !host->cfg_dir || !host->cfg_path || !host->ca_path ||
        !host->temp_cia_path || !host->archive_meta_url || !host->archive_dl_url ||
        !host->archive_artifact_name || !host->github_url || !host->user_agent_header) {
        updater_host_log("updater: init without a complete UpdaterHostInfo — disabled\n");
        return false;
    }
    g_host = *host;
    return g_updater.init();
}
void updater_shutdown(void) { g_updater.shutdown(); }
void updater_start_check(void) { g_updater.start_check(); }
UpdaterStatus updater_status(void) { return g_updater.status(); }
void updater_get_result(UpdaterResult *out) { g_updater.get_result(out); }
void updater_start_install(void) { g_updater.start_install(); }
void updater_cancel(void) { g_updater.cancel(); }
void updater_relaunch(void) { g_updater.relaunch(); }
void updater_get_progress(u64 *done, u64 *total) { g_updater.get_progress(done, total); }
int  updater_check_enabled(void) { return g_updater.check_enabled(); }
void updater_set_enabled(int enabled) { g_updater.set_enabled(enabled); }

#endif /* THREEDS_UPDATER */
