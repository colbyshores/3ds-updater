/* updater_download.h -- the download engine: one route, up to four concurrent
 * HTTP Range streams, a verified file out.
 *
 * Header-only on purpose. The library is one translation unit (src/updater_3ds.cpp)
 * and a device test harness must be able to take the engine without linking a
 * second object or touching the game's updater state, so everything here is
 * inline and everything it needs comes from libcurl, libctru, libmbedcrypto and
 * updater_download_policy.h. Include it from a translation unit that defines
 * THREEDS_UPDATER (it needs curl and 3ds.h); the pure decisions it delegates to
 * are in updater_download_policy.h and are host-tested.
 *
 * How a download goes
 * -------------------
 *   probe   when more than one stream was asked for, one GET with "Range: 0-0" on
 *           the route URL. A 206 whose Content-Range is exactly "bytes 0-0/TOTAL"
 *           and whose body is the one byte asked for proves the route serves
 *           ranges and tells us the size (the probe's total is the size of record
 *           when the metadata did not carry one). A 200 means the route ignores
 *           Range; the probe aborts after the first byte so the fallback single
 *           stream is the only full transfer this route ever makes. Anything else
 *           the route answers cleanly -- a 206 with a malformed or unexpected
 *           Content-Range, a 206 that sent the wrong number of bytes, or a
 *           non-200/206 status such as 416/405/400 -- means the route will not do
 *           ranges and is answered with exactly ONE plain GET, not a route
 *           failure. Only a probe that fails for NETWORK or TLS reasons is a ROUTE
 *           failure with no fallback: falling back there would hide a dead mirror
 *           behind a slow one.
 *   parts   plan_ranges() splits the file, one worker thread per range, each
 *           with its own curl easy handle, its own part file, its own heap
 *           staging buffer and its own progress slot. Every part must answer 206
 *           with exactly the Content-Range it was asked for and exactly that
 *           many bytes.
 *   verify  parts are copied into the temp file in order, each deleted as soon
 *           as it is copied (peak SD usage stays at the artifact plus about one
 *           part instead of doubling), and the copy is digested while it is
 *           copied. Size, CRC32 and SHA-256 are all checked before this returns
 *           Ok; nothing that did not verify is ever left in place to install.
 *   fallback single stream: one full GET, same verification. Used when the host
 *           asked for one stream, when the route ignores Range, when a part
 *           answers with something that is not its range, or when a worker
 *           thread could not be created.
 *
 * Threading and ownership (AGENTS.md P4 for the host that embeds this)
 * ------------------------------------------------------------------
 *   The coordinator (the updater's worker thread) creates the part threads,
 *   joins every one of them on every path -- success, cancel, error, partial
 *   startup -- and frees them. No thread is detached and none outlives the call.
 *   Each part's file, staging buffer, curl handle and progress slot belong to
 *   exactly one thread; the coordinator reads a part's results only after that
 *   part has been joined. The only shared state is the abort/cancel flags and the
 *   progress counters, and every access to those goes through the __atomic_*
 *   helpers below -- `volatile` alone is not synchronization.
 *   Every worker's FIRST statement is updater_host_thread_init(): FPSCR is
 *   per-thread and the host owns its numerical mode (AGENTS.md R1).
 *   curl_global_init/cleanup and socInit/socExit belong to the host's updater
 *   lifecycle, NOT to a download: the part threads share the one global curl
 *   state and the one socket arena. Each thread uses its own easy handle, which
 *   is the supported way to use libcurl from several threads. devkitARM's newlib
 *   gets real lock primitives from libsysbase (__libc_lock_*), so malloc and
 *   distinct FILE objects are safe across these threads; nothing here shares one
 *   FILE between threads anyway.
 *   Memory while downloading: DOWNLOAD_STACK_SIZE per worker plus one heap
 *   staging buffer per active transfer (4 x 128 KiB stacks + 4 x 64 KiB staging
 *   + the curl/mbedtls state each handshake needs, call it ~1 MB on top of the
 *   artifact). That is on top of the 4 MiB soc buffer the host already holds, so
 *   a host with a tight main heap should lower download_threads rather than
 *   discover the limit mid-download.
 *
 * No templates, no exceptions, no std::, no virtuals (the host's language
 * contract; the library is built -fno-exceptions -fno-rtti). */

#ifndef UPDATER_DOWNLOAD_H
#define UPDATER_DOWNLOAD_H

#ifdef THREEDS_UPDATER

#include <3ds.h>
#include <curl/curl.h>
#include <sys/socket.h>
#include <mbedtls/sha256.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "3ds_updater/updater_host.h"
#include "updater_download_policy.h"

namespace updater_download {

using updater_dl_policy::ascii_lower;
using updater_dl_policy::bytes_to_hex;
using updater_dl_policy::clamp_download_threads;
using updater_dl_policy::crc32_begin;
using updater_dl_policy::crc32_finish;
using updater_dl_policy::crc32_to_hex;
using updater_dl_policy::crc32_update;
using updater_dl_policy::parse_content_range;
using updater_dl_policy::plan_ranges;
using updater_dl_policy::range_count;
using updater_dl_policy::sha256_hex_equal;
using updater_dl_policy::ByteRange;
using updater_dl_policy::UPDATER_MAX_DOWNLOAD_THREADS;

/* ---- sizing ------------------------------------------------------------ *
 * The stack mirrors the updater's own worker budget (128 KiB): the TLS
 * handshake inside mbedtls is the stack hog and a worker stack overflow in the
 * network path is silent corruption. It is deliberately NOT bigger to hold the
 * staging buffer -- staging is heap-allocated per transfer, so a worker's stack
 * only ever carries curl/mbedtls frames and small locals. */
constexpr u32    DOWNLOAD_STACK_SIZE  = 128 * 1024;
/* Below the updater worker (0x28): a download part must never preempt the
 * thread that owns the game's update state. */
constexpr int    DOWNLOAD_PRIORITY    = 0x30;
/* curl hands over <= BUFFERSIZE bytes at a time; flushing 64 KiB at a time
 * keeps the number of fwrite calls into the SD layer low (FBI PR #4's shape). */
constexpr size_t DOWNLOAD_STAGE_BYTES = 64 * 1024;
constexpr size_t DOWNLOAD_HEADER_CAP  = 128;
constexpr int    DOWNLOAD_STALL_SEC   = 30;
constexpr int    DOWNLOAD_DEFAULT_TIMEOUT_SEC = 20;

/* ---- error classification ---------------------------------------------- *
 * Internal to the library: the host maps these onto its own public error enum
 * (see updater_3ds.cpp), so adding a case here never changes a published value. */
enum class Error : int32_t {
    Ok = 0,
    Cancelled,          /* the player (or a host shutdown) asked to stop */
    Network,            /* the transfer failed: connection, reset, stall */
    Tls,                /* the TLS layer refused */
    Http,               /* an HTTP status this library cannot use */
    RangeUnsupported,   /* the route ignores Range -- single-stream it instead */
    RangeInvalid,       /* a part answered with a range that was not the one asked for */
    ShortRead,          /* a transfer ended with fewer bytes than promised */
    SizeMismatch,       /* not the size the metadata (or the probe) promised */
    ChecksumMismatch,   /* the file is complete but not the file that was published */
    Io,                 /* SD open/read/write/close failed */
    Thread,             /* a worker could not be started -- single-stream instead */
    NoUrl,              /* nothing to download */
};

inline const char *error_name(Error e)
{
    switch (e) {
    case Error::Ok:               return "ok";
    case Error::Cancelled:        return "cancelled";
    case Error::Network:          return "network";
    case Error::Tls:              return "tls";
    case Error::Http:             return "http";
    case Error::RangeUnsupported: return "range-unsupported";
    case Error::RangeInvalid:     return "range-invalid";
    case Error::ShortRead:        return "short-read";
    case Error::SizeMismatch:     return "size-mismatch";
    case Error::ChecksumMismatch: return "checksum-mismatch";
    case Error::Io:               return "io";
    case Error::Thread:           return "thread";
    case Error::NoUrl:            return "no-url";
    }
    return "unknown";
}

/* ---- cross-thread state ------------------------------------------------ *
 * Plain ints and 64-bit counters through GCC's __atomic_* builtins: no
 * templates, no std::atomic, and on ARMv6 the compiler lowers them to a single
 * LDR/STR (32-bit) or an LDREXD/STREXD loop (64-bit) with no libatomic call --
 * verified against the installed arm-none-eabi-g++ before relying on it. */
inline int      flag_read(const volatile int *p)              { return __atomic_load_n(p, __ATOMIC_ACQUIRE); }
inline void     flag_store(volatile int *p, int v)            { __atomic_store_n(p, v, __ATOMIC_RELEASE); }
inline void     counter_add(volatile uint64_t *p, uint64_t n) { __atomic_fetch_add(p, n, __ATOMIC_RELAXED); }
inline uint64_t counter_load(const volatile uint64_t *p)      { return __atomic_load_n(p, __ATOMIC_ACQUIRE); }
inline void     counter_store(volatile uint64_t *p, uint64_t v) { __atomic_store_n(p, v, __ATOMIC_RELEASE); }

/* ---- progress ---------------------------------------------------------- *
 * One slot per part (written only by that part's thread) plus an aggregate every
 * transfer adds its delta to with an atomic add. The aggregate is what a reader
 * sees: it only ever grows within an attempt, so a progress bar cannot go
 * backwards, and an atomic add cannot lose a part's bytes the way a
 * read-modify-write of a shared total would. Callers reset it only while no
 * transfer is running. */
struct Progress {
    volatile uint64_t part[UPDATER_MAX_DOWNLOAD_THREADS];
    volatile uint64_t aggregate;
    volatile uint64_t total;
};

inline void progress_reset(Progress *p)
{
    if (!p) return;
    for (int i = 0; i < UPDATER_MAX_DOWNLOAD_THREADS; i++) counter_store(&p->part[i], 0);
    counter_store(&p->aggregate, 0);
}

inline void progress_set_total(Progress *p, uint64_t total)
{
    if (p) counter_store(&p->total, total);
}

inline uint64_t progress_bytes(const Progress *p)   { return p ? counter_load(&p->aggregate) : 0; }
inline uint64_t progress_total(const Progress *p)   { return p ? counter_load(&p->total) : 0; }

/* Publish a byte count from a single-threaded caller (the install copy). */
inline void progress_publish(Progress *p, uint64_t done)
{
    if (p) counter_store(&p->aggregate, done);
}

/* Cross-check for the log: the parts must add up to the aggregate. If they ever
 * stop agreeing, a counter is being written from the wrong thread. */
inline uint64_t progress_parts_sum(const Progress *p)
{
    if (!p) return 0;
    uint64_t sum = 0;
    for (int i = 0; i < UPDATER_MAX_DOWNLOAD_THREADS; i++) sum += counter_load(&p->part[i]);
    return sum;
}

/* ---- request and result ------------------------------------------------ */

struct Request {
    const char *url;               /* the route to download from */
    const char *temp_path;         /* where the verified file must end up */
    const char *ca_path;           /* CA bundle for TLS verification */
    const char *user_agent_header; /* complete "User-Agent: ..." line */
    int      timeout_sec;          /* connect bound; also the probe's total bound */
    int      download_threads;     /* clamped here; 1 = single stream, no probe */
    uint64_t expected_size;        /* from the release metadata; 0 = unknown */
    bool     have_crc32;
    uint32_t expected_crc32;       /* valid only when have_crc32 */
    char     expected_sha256[65];  /* normalized lowercase hex, "" = not available */
    /* Cancel / worker-exit flag. Read, never written, by this engine. */
    volatile int *cancel;
    Progress *progress;            /* may be null */
};

struct Result {
    Error    error;               /* Ok means: the file is there and it verified */
    uint64_t bytes_written;
    uint64_t remote_total;        /* size the server itself reported (0 = never learned) */
    long     http_code;           /* last HTTP status seen on this route */
    int      curl_code;           /* last curl code seen on this route */
    bool     used_range;          /* the file arrived as concurrent ranges */
    bool     fell_back;           /* a range was attempted and this route single-streamed */
    int      parts;               /* ranges actually run */
    bool     crc32_checked;
    bool     sha256_checked;
    uint32_t got_crc32;
    char     got_sha256[65];      /* "" when not computed */
    uint64_t elapsed_ms;
};

/* ---- logging and timing ------------------------------------------------ *
 * One bounded line per event, always a single host-log call: the host's hook is
 * a plain function and may not be reentrant, so a line is never split across
 * calls. These lines are the on-device benchmark record (mode, threads, bytes,
 * HTTP status, elapsed, what was verified), so they stay under 256 bytes. */
inline void log_line(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

inline void log_line(const char *fmt, ...)
{
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    updater_host_log(buf);
}

/* svcGetSystemTick counts at SYSCLOCK_ARM11 on every model (libctru os.h), so a
 * New 3DS CPU boost does not change the conversion. */
inline uint64_t ms_since(u64 start)
{
    const u64 ticks = svcGetSystemTick() - start;
    return (uint64_t)((ticks * 1000u) / (u64)SYSCLOCK_ARM11);
}

/* ---- the shared HTTP policy -------------------------------------------- *
 * Socket buffers for every transfer (Steveice10/FBI PR #4, measured on
 * hardware there): the soc service's defaults cap the TCP receive window over
 * high-latency links. 48K/48K was their measured fastest of the sizes the
 * stack accepts (64K+ reliably breaks the TLS handshake mid-flight). Errors are
 * ignored; the stack clamps. */
inline int sockopt_buffers(void * /*userdata*/, curl_socket_t fd, curlsocktype /*purpose*/)
{
    int rcvbuf = 48 * 1024;
    int sndbuf = 48 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, (const void *)&rcvbuf, sizeof(rcvbuf));
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, (const void *)&sndbuf, sizeof(sndbuf));
    return CURL_SOCKOPT_OK;
}

/* Redirects are the server's choice, not ours: archive.org moves downloads
 * between mirrors whenever it likes. So the mechanism ACCOUNTS for them instead
 * of avoiding them: follow up to 10 hops, pin redirect protocols to HTTPS
 * explicitly, and capture curl's own error text on failure so the log says what
 * the stack actually refused. */
inline void apply_redirect_policy(CURL *curl, char *errbuf)
{
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 10L);
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "https");
    if (errbuf) curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, errbuf);
}

/* A handle with this library's policy already on it.
 *
 * `bounded` is the difference between a probe and a download. A download has NO
 * total timeout -- the owner's rule is that a slow transfer is not a failure, a
 * STALL is (0 bytes for DOWNLOAD_STALL_SEC seconds, LOW_SPEED_LIMIT/TIME). A
 * probe is a control message, not a transfer: it must answer or give up inside
 * the per-source bound, or a route that accepts connections and says nothing
 * would stall the whole install behind a 1-byte question. */
inline CURL *new_transfer(const Request &req, struct curl_slist **headers, char *errbuf, bool bounded)
{
    CURL *curl = curl_easy_init();
    if (!curl) return nullptr;
    *headers = curl_slist_append(nullptr, req.user_agent_header);
    if (!*headers) { curl_easy_cleanup(curl); return nullptr; }

    const long connect_timeout = (long)(req.timeout_sec > 0 ? req.timeout_sec
                                                           : DOWNLOAD_DEFAULT_TIMEOUT_SEC);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, *headers);
    curl_easy_setopt(curl, CURLOPT_SOCKOPTFUNCTION, sockopt_buffers);
    curl_easy_setopt(curl, CURLOPT_BUFFERSIZE, (long)DOWNLOAD_STAGE_BYTES);
    curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 0L);
    apply_redirect_policy(curl, errbuf);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, connect_timeout);
    if (bounded) {
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, connect_timeout);
    } else {
        curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, 1L);
        curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, (long)DOWNLOAD_STALL_SEC);
    }
    /* Non-deprecated form of the existing "HTTPS only" rule (curl 7.85+). */
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);   /* never disabled */
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_CAINFO, req.ca_path);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    return curl;
}

/* Cancel for every transfer, including the parts no write callback sees
 * (connect, the TLS handshake, a stalled body): curl calls this at least about
 * once a second while a transfer runs, and a non-zero return aborts it with
 * CURLE_ABORTED_BY_CALLBACK. That is what keeps a cancel inside about a second
 * per part. NOT covered: the name lookup -- devkitPro's curl is built
 * --disable-threaded-resolver and this library sets NOSIGNAL, so getaddrinfo
 * blocks with no callback. */
inline int cancel_xferinfo(void *userp, curl_off_t, curl_off_t, curl_off_t, curl_off_t)
{
    const volatile int *flag = (const volatile int *)userp;
    return (flag && flag_read(flag)) ? 1 : 0;
}

/* ---- digests ----------------------------------------------------------- */

struct Digest {
    bool want_crc32;
    bool want_sha256;
    bool sha_usable;
    uint32_t crc32;
    mbedtls_sha256_context sha;
};

inline void digest_init(Digest *d, bool want_crc32, bool want_sha256)
{
    d->want_crc32 = want_crc32;
    d->want_sha256 = want_sha256;
    d->sha_usable = false;
    d->crc32 = crc32_begin();
    mbedtls_sha256_init(&d->sha);
    if (want_sha256) d->sha_usable = (mbedtls_sha256_starts_ret(&d->sha, 0) == 0);
}

inline void digest_free(Digest *d)
{
    mbedtls_sha256_free(&d->sha);
}

inline void digest_feed(Digest *d, const void *data, size_t len)
{
    if (!d) return;
    if (d->want_crc32) d->crc32 = crc32_update(d->crc32, data, len);
    if (d->want_sha256 && d->sha_usable &&
        mbedtls_sha256_update_ret(&d->sha, (const uint8_t *)data, len) != 0)
        d->sha_usable = false;
}

/* False means "the digest could not be computed", which is a verification
 * failure, not a pass: an artifact nobody could check is never installed. */
inline bool digest_finish(Digest *d, uint32_t *crc, char sha_hex[65])
{
    if (crc) *crc = d->want_crc32 ? crc32_finish(d->crc32) : 0;
    if (sha_hex) sha_hex[0] = '\0';
    if (!d->want_sha256) return true;
    if (!d->sha_usable) return false;
    uint8_t raw[32];
    if (mbedtls_sha256_finish_ret(&d->sha, raw) != 0) return false;
    bytes_to_hex(raw, sizeof(raw), sha_hex);
    return true;
}

/* ---- write sink -------------------------------------------------------- */

struct Sink {
    FILE    *file;              /* null for a body nobody keeps */
    char    *stage;             /* heap staging, never an array on a worker stack */
    size_t   stage_cap;
    size_t   staged;
    uint64_t written;
    uint64_t limit;             /* bytes this transfer may deliver; 0 = unbounded */
    volatile int *abort;        /* set when a sibling failed or the plan is off */
    volatile int *cancel;
    volatile uint64_t *own;     /* this transfer's progress slot (may be null) */
    Progress *shared;
    Digest  *digest;            /* null when the digest happens at reassembly */
    bool     over_limit;        /* the server sent more than the range promised */
    bool     io_error;
};

inline bool sink_flush(Sink *s)
{
    if (s->staged == 0) return true;
    if (!s->file) { s->io_error = true; return false; }
    const size_t n = fwrite(s->stage, 1, s->staged, s->file);
    if (n != s->staged) { s->io_error = true; return false; }
    s->staged = 0;
    return true;
}

inline size_t sink_write(char *ptr, size_t size, size_t nmemb, void *userp)
{
    Sink *s = (Sink *)userp;
    const size_t want = size * nmemb;
    if (s->abort && flag_read(s->abort)) return 0;
    if (s->cancel && flag_read(s->cancel)) return 0;
    if (s->limit != 0 && s->written + want > s->limit) {
        /* The route is sending more than the range it was given -- it ignored
         * Range and is streaming the whole file into a part that has room for
         * one slice of it. Stop now (and tell the siblings to stop) rather than
         * fill the SD card with a duplicate of the artifact. */
        s->over_limit = true;
        if (s->abort) flag_store(s->abort, 1);
        return 0;
    }
    size_t left = want;
    while (left > 0) {
        const size_t room = s->stage_cap - s->staged;
        const size_t take = left < room ? left : room;
        memcpy(s->stage + s->staged, ptr, take);
        digest_feed(s->digest, ptr, take);
        s->staged += take;
        ptr += take;
        left -= take;
        if (s->staged == s->stage_cap && !sink_flush(s)) {
            if (s->abort) flag_store(s->abort, 1);
            return 0;
        }
    }
    s->written += want;
    if (s->own) counter_store(s->own, s->written);
    if (s->shared) counter_add(&s->shared->aggregate, want);
    return want;
}

/* Same cancel question as cancel_xferinfo, plus: stop when a SIBLING failed, so
 * a dead range does not make the other three keep downloading bytes nobody will
 * use. */
inline int sink_xferinfo(void *userp, curl_off_t, curl_off_t, curl_off_t, curl_off_t)
{
    Sink *s = (Sink *)userp;
    if (s->abort && flag_read(s->abort)) return 1;
    if (s->cancel && flag_read(s->cancel)) return 1;
    return 0;
}

/* The probe's sink: count the body and refuse anything past the single byte a
 * "Range: 0-0" asked for. A server that ignores Range would otherwise deliver
 * the whole artifact into a bucket that is thrown away. Returning 0 aborts the
 * transfer, which curl reports back as CURLE_WRITE_ERROR -- NOT a network error.
 * probe_range reads `over_range` to tell that intentional abort apart from a real
 * drop, so a no-Range server (200 + whole body) is recognised as "single-stream
 * this route" instead of being misread as a dead route. */
struct ProbeSink {
    uint64_t bytes;
    bool over_range;   /* the body went past the one byte the probe asked for */
};

inline size_t probe_write(char *, size_t size, size_t nmemb, void *userp)
{
    ProbeSink *s = (ProbeSink *)userp;
    const size_t want = size * nmemb;
    s->bytes += want;
    if (s->bytes > 1) { s->over_range = true; return 0; }   /* abort the whole-file body */
    return want;
}

/* ---- header capture ---------------------------------------------------- */

struct HeaderCapture {
    char value[DOWNLOAD_HEADER_CAP];
    bool have;
};

inline bool header_is(const char *line, size_t n, const char *name)
{
    size_t i = 0;
    while (name[i]) {
        if (i >= n || ascii_lower(line[i]) != name[i]) return false;
        i++;
    }
    return i < n && line[i] == ':';
}

/* Capture the Content-Range of the response curl actually FINISHED on. A
 * redirect chain runs every hop's headers through this callback, so a new status
 * line clears what was captured: a Content-Range from a 302 must never be
 * mistaken for the range of the body that arrived. A value longer than the
 * capture buffer is truncated, which makes the strict parser reject it -- the
 * safe direction for a header that decides how a file is assembled. */
inline size_t header_cb(char *buffer, size_t size, size_t nitems, void *userp)
{
    const size_t n = size * nitems;
    HeaderCapture *h = (HeaderCapture *)userp;
    if (n >= 5 && memcmp(buffer, "HTTP/", 5) == 0) {
        h->have = false;
        h->value[0] = '\0';
        return n;
    }
    if (!header_is(buffer, n, "content-range")) return n;
    size_t i = 0;
    while (i < n && buffer[i] != ':') i++;
    if (i >= n) return n;
    i++;
    while (i < n && (buffer[i] == ' ' || buffer[i] == '\t')) i++;
    size_t out = 0;
    while (i < n && out + 1 < sizeof(h->value) && buffer[i] != '\r' && buffer[i] != '\n')
        h->value[out++] = buffer[i++];
    h->value[out] = '\0';
    h->have = out > 0;
    return n;
}

/* ---- classification ---------------------------------------------------- */

/* CURLE_ABORTED_BY_CALLBACK is deliberately NOT mapped to Cancelled here: the
 * same code comes back when the coordinator aborted a sibling, and only the
 * caller knows which flag was set. Callers check cancel first. */
inline Error classify_curl(CURLcode rc, long http)
{
    if (rc == CURLE_OK) {
        if (http == 200 || http == 206) return Error::Ok;
        return Error::Http;
    }
    if (rc == CURLE_SSL_CONNECT_ERROR || rc == CURLE_SSL_CACERT_BADFILE ||
        rc == CURLE_SSL_CACERT || rc == CURLE_PEER_FAILED_VERIFICATION ||
        rc == CURLE_SSL_ISSUER_ERROR || rc == CURLE_USE_SSL_FAILED)
        return Error::Tls;
    return Error::Network;
}

inline void log_curl_failure(const char *what, CURLcode rc, long http, const char *errbuf)
{
    log_line("updater: %s failed rc=%d http=%ld err=%s\n",
             what, (int)rc, http, (errbuf && errbuf[0]) ? errbuf : "(none)");
}

/* ---- the range probe --------------------------------------------------- */

struct Probe {
    Error error;              /* Ok = the range question got a usable answer */
    bool  range_supported;
    bool  range_ignored;      /* this route does not do Range -- single-stream it */
    bool  over_range;         /* body ran past the 1 byte asked for (intentional abort) */
    long  http;
    int   curl;
    uint64_t total;
    uint64_t body_bytes;
};

inline Probe probe_range(const Request &req)
{
    Probe p = {};
    struct curl_slist *headers = nullptr;
    char errbuf[CURL_ERROR_SIZE] = "";
    HeaderCapture hdr = {};
    ProbeSink sink = {};

    CURL *curl = new_transfer(req, &headers, errbuf, true);
    if (!curl) { p.error = Error::Network; return p; }
    curl_easy_setopt(curl, CURLOPT_URL, req.url);
    curl_easy_setopt(curl, CURLOPT_RANGE, "0-0");
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, header_cb);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &hdr);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, probe_write);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &sink);
    curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, cancel_xferinfo);
    curl_easy_setopt(curl, CURLOPT_XFERINFODATA, (void *)req.cancel);

    const CURLcode rc = curl_easy_perform(curl);
    long code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    p.http = code;
    p.curl = (int)rc;
    p.body_bytes = sink.bytes;
    p.over_range = sink.over_range;

    if (req.cancel && flag_read(req.cancel)) { p.error = Error::Cancelled; return p; }

    /* Classify by the HTTP status the route actually answered with, using rc only
     * to tell a real transfer failure apart from the INTENTIONAL abort probe_write
     * raises when a route ignores Range and streams the whole body (curl reports
     * that as CURLE_WRITE_ERROR, not a network error). A network or TLS failure
     * that produced no usable response is a ROUTE failure with no fallback -- the
     * caller's next route may be a live mirror, and single-streaming a route that
     * cannot carry a byte would hide a dead mirror behind a slow one. Everything
     * else that is a clean answer simply will not do ranges, and is a licence to
     * fall back to one plain GET. */

    if (code == 206) {
        uint64_t s = 0, e = 0, t = 0;
        const bool valid = hdr.have && parse_content_range(hdr.value, &s, &e, &t) &&
                           s == 0 && e == 0 && t > 0;
        if (rc == CURLE_OK && valid && sink.bytes == 1) {
            p.range_supported = true;
            p.total = t;
            p.error = Error::Ok;
            return p;
        }
        /* Not a clean 0-0/TOTAL-with-one-byte answer. If curl failed for a reason
         * OTHER than the intentional over-range abort, the transfer broke before a
         * usable response arrived -- a route failure, not a licence to fall back.
         * (probe_write only aborts with WRITE_ERROR when over_range is set, so a
         * WRITE_ERROR here always means over_range; anything else is a real drop.) */
        if (rc != CURLE_OK && !sink.over_range) {
            log_curl_failure("range probe", rc, code, errbuf);
            p.error = classify_curl(rc, code);   /* Network or Tls -- no fallback */
            return p;
        }
        /* Otherwise a 206 we cannot build a plan on: absent/malformed/unexpected
         * Content-Range, a body that is not the one byte asked for, or a 206 that
         * sent extra bytes (over_range). Single-stream the route. */
        log_line("updater: range probe 206 unusable (Content-Range '%s', %llu byte(s)%s) -- single stream\n",
                 hdr.have ? hdr.value : "(absent)", (unsigned long long)sink.bytes,
                 sink.over_range ? ", past the 1 asked" : "");
        p.range_ignored = true;
        p.error = Error::Ok;
        return p;
    }
    if (code == 200) {
        /* The route answered the whole file instead of the byte we asked for. Not
         * an error -- plenty of servers do this -- but it decides the mode: one
         * stream, no ranges. curl usually aborts with WRITE_ERROR once probe_write
         * refuses the second byte (over_range); that is the intended outcome, not
         * a failure. Only a DIFFERENT curl error here is a real drop. */
        if (rc == CURLE_OK ||
            (sink.over_range && (rc == CURLE_WRITE_ERROR || rc == CURLE_ABORTED_BY_CALLBACK))) {
            p.range_ignored = true;
            p.error = Error::Ok;
            return p;
        }
        log_curl_failure("range probe", rc, code, errbuf);
        p.error = classify_curl(rc, code);   /* Network or Tls -- no fallback */
        return p;
    }
    /* A clean HTTP answer that is neither 200 nor 206 (416 Range Not Satisfiable,
     * 405 Method Not Allowed, 400, ...): the route is alive but will not serve our
     * range request. Fall back to one plain GET, which re-derives the real status
     * (a 404/500 still fails there, honestly). A curl error with no usable status
     * is a route failure instead. */
    if (rc == CURLE_OK) {
        log_line("updater: range probe got HTTP %ld (not 200/206) -- single stream\n", code);
        p.range_ignored = true;
        p.error = Error::Ok;
        return p;
    }
    log_curl_failure("range probe", rc, code, errbuf);
    p.error = classify_curl(rc, code);   /* Network or Tls -- no fallback */
    return p;
}

/* ---- one range, one thread --------------------------------------------- */

struct Part {
    /* written by the coordinator before threadCreate, read-only for the worker */
    const Request *req;
    ByteRange  range;
    int        index;
    char       path[600];
    volatile int *abort;
    Progress  *progress;
    /* written by the worker, read by the coordinator only after threadJoin */
    int      curl_code;
    long     http;
    uint64_t written;
    bool     have_range;
    uint64_t r_start, r_end, r_total;
    bool     over_limit;
    bool     io_error;
};

inline void download_part(Part *p)
{
    const Request &req = *p->req;
    Sink sink = {};
    sink.file = fopen(p->path, "wb");
    if (!sink.file) { p->io_error = true; flag_store(p->abort, 1); return; }
    sink.stage = (char *)malloc(DOWNLOAD_STAGE_BYTES);
    if (!sink.stage) {
        fclose(sink.file); sink.file = nullptr;
        p->io_error = true; flag_store(p->abort, 1);
        return;
    }
    sink.stage_cap = DOWNLOAD_STAGE_BYTES;
    sink.limit = range_count(p->range);
    sink.abort = p->abort;
    sink.cancel = req.cancel;
    sink.own = p->progress ? &p->progress->part[p->index] : nullptr;
    sink.shared = p->progress;
    sink.digest = nullptr;   /* digests run over the reassembled file, in order */

    char range[64];
    snprintf(range, sizeof(range), "%llu-%llu",
             (unsigned long long)p->range.start, (unsigned long long)p->range.end);

    struct curl_slist *headers = nullptr;
    char errbuf[CURL_ERROR_SIZE] = "";
    HeaderCapture hdr = {};
    CURL *curl = new_transfer(req, &headers, errbuf, false);
    if (!curl) {
        free(sink.stage);
        fclose(sink.file); sink.file = nullptr;
        p->io_error = true;
        flag_store(p->abort, 1);
        return;
    }
    curl_easy_setopt(curl, CURLOPT_URL, req.url);
    curl_easy_setopt(curl, CURLOPT_RANGE, range);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, sink_write);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &sink);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, header_cb);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &hdr);
    curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, sink_xferinfo);
    curl_easy_setopt(curl, CURLOPT_XFERINFODATA, &sink);

    const CURLcode rc = curl_easy_perform(curl);
    if (rc == CURLE_OK && !sink_flush(&sink)) p->io_error = true;
    long code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    p->curl_code = (int)rc;
    p->http = code;
    p->written = sink.written;
    p->over_limit = sink.over_limit;
    if (hdr.have) p->have_range = parse_content_range(hdr.value, &p->r_start, &p->r_end, &p->r_total);

    if (rc != CURLE_OK || (code != 206 && code != 200)) log_curl_failure("range part", rc, code, errbuf);
    else
        log_line("updater: part %d bytes %llu-%llu got %llu http=%ld\n", p->index,
                 (unsigned long long)p->range.start, (unsigned long long)p->range.end,
                 (unsigned long long)p->written, code);

    free(sink.stage);
    if (sink.file) fclose(sink.file);
}

/* EVERY worker's first statement. FPSCR is per-thread and the host owns its
 * numerical mode (AGENTS.md R1) -- this must stay the first line, before any
 * curl or mbedtls frame runs on this stack. */
inline void part_entry(void *arg)
{
    updater_host_thread_init();
    download_part((Part *)arg);
}

/* Build "<temp_path>.part<index>". Returns false if the name would not fit in
 * out (snprintf truncates). A silently truncated part name could collide with
 * another part's file and interleave two byte ranges into one corrupt part, so a
 * caller must not start a range download on a path it cannot name exactly. */
inline bool part_path(const char *temp_path, int index, char *out, size_t outlen)
{
    const int n = snprintf(out, outlen, "%s.part%d", temp_path, index);
    return (n >= 0) && ((size_t)n < outlen);
}

inline void remove_parts(Part *parts, int n)
{
    for (int i = 0; i < n; i++) remove(parts[i].path);
}

inline void join_all(Thread *threads, int created)
{
    /* Join and free every thread that was created, on every path. A part thread
     * always ends: its transfer has a stall timeout and its callbacks honour
     * the abort and cancel flags, so there is nothing here to time out on. */
    for (int i = 0; i < created; i++) {
        if (threads[i]) {
            threadJoin(threads[i], U64_MAX);
            threadFree(threads[i]);
            threads[i] = nullptr;
        }
    }
}

/* Copy the parts into the temp file in order, digesting as we go, and delete
 * each part the moment it has been copied. That keeps the peak SD usage at the
 * artifact plus about one part instead of twice the artifact -- the difference
 * between fitting on a card and not. Progress stays at the total during this:
 * every byte is already counted. */
inline Error reassemble(const Request &req, const Part *parts, int n, uint64_t total, Result &out);

/* Run the concurrent ranges for one route. Returns Ok (parts assembled and
 * verified), one of the three "single-stream this route instead" errors, or a
 * route failure. */
inline Error run_parts(const Request &req, uint64_t total, Result &out)
{
    ByteRange ranges[UPDATER_MAX_DOWNLOAD_THREADS];
    const int n = plan_ranges(total, req.download_threads, ranges);
    if (n < 2) return Error::RangeUnsupported;   /* nothing to split: one stream */

    Part parts[UPDATER_MAX_DOWNLOAD_THREADS];
    memset(parts, 0, sizeof(parts));
    Thread threads[UPDATER_MAX_DOWNLOAD_THREADS] = {};
    volatile int abort_flag = 0;
    int created = 0;
    bool thread_failed = false;

    for (int i = 0; i < n; i++) {
        parts[i].req = &req;
        parts[i].range = ranges[i];
        parts[i].index = i;
        parts[i].abort = &abort_flag;
        parts[i].progress = req.progress;
        if (!part_path(req.temp_path, i, parts[i].path, sizeof(parts[i].path))) {
            /* The temp path is too long to name a part without truncation, and a
             * truncated name could collide with another part. No thread has started
             * yet, so give up on ranges cleanly and let the caller single-stream --
             * the single stream writes temp_path directly and needs no part name. */
            log_line("updater: temp path too long to name parts -- single stream\n");
            return Error::RangeUnsupported;
        }
        remove(parts[i].path);        /* a leftover part from a dead attempt */
    }

    for (int i = 0; i < n; i++) {
        threads[i] = threadCreate(part_entry, &parts[i], DOWNLOAD_STACK_SIZE, DOWNLOAD_PRIORITY, -2, false);
        if (!threads[i]) { thread_failed = true; break; }
        created = i + 1;
    }

    if (thread_failed) {
        /* Not fatal, just slower: stop what did start, clean up, and let the
         * caller pull the whole file in one stream. */
        flag_store(&abort_flag, 1);
        join_all(threads, created);
        remove_parts(parts, n);
        log_line("updater: only %d of %d download threads started -- single stream\n", created, n);
        return Error::Thread;
    }

    join_all(threads, created);
    out.parts = n;

    /* Classify. A sibling aborted because another part failed reports its own
     * abort error, so the causes are ranked: the reason the plan was abandoned
     * wins over the consequences of abandoning it. */
    if (req.cancel && flag_read(req.cancel)) {
        remove_parts(parts, n);
        return Error::Cancelled;
    }
    bool unsupported = false, invalid = false, io = false, short_read = false, curl_fail = false;
    Error curl_err = Error::Network;
    for (int i = 0; i < n; i++) {
        const Part &p = parts[i];
        if (p.http == 200 || (p.http == 206 && !p.have_range) || p.over_limit) unsupported = true;
        else if (p.http == 206 && p.have_range &&
                 (p.r_start != p.range.start || p.r_end != p.range.end || p.r_total != total))
            invalid = true;
        if (p.io_error) io = true;
        if (p.curl_code != CURLE_OK) {
            curl_fail = true;
            if (classify_curl((CURLcode)p.curl_code, p.http) == Error::Tls) curl_err = Error::Tls;
        } else if (p.http == 206 && p.written != range_count(p.range)) {
            short_read = true;
        }
        if (p.http != 0) out.http_code = p.http;
        out.curl_code = p.curl_code;
    }

    Error e = Error::Ok;
    if      (unsupported) e = Error::RangeUnsupported;
    else if (invalid)     e = Error::RangeInvalid;
    else if (io)          e = Error::Io;
    else if (curl_fail)   e = curl_err;
    else if (short_read)  e = Error::ShortRead;

    if (e != Error::Ok) {
        remove_parts(parts, n);
        return e;
    }

    e = reassemble(req, parts, n, total, out);
    remove_parts(parts, n);   /* all gone during the copy; this is the safety net */
    return e;
}

inline Error reassemble(const Request &req, const Part *parts, int n, uint64_t total, Result &out)
{
    remove(req.temp_path);
    FILE *dst = fopen(req.temp_path, "wb");
    if (!dst) return Error::Io;
    char *buf = (char *)malloc(DOWNLOAD_STAGE_BYTES);
    if (!buf) { fclose(dst); remove(req.temp_path); return Error::Io; }

    const bool want_sha = req.expected_sha256[0] != '\0';
    Digest dig;
    digest_init(&dig, req.have_crc32, want_sha);
    uint64_t copied = 0;
    bool io_ok = true;
    for (int i = 0; i < n && io_ok; i++) {
        FILE *src = fopen(parts[i].path, "rb");
        if (!src) { io_ok = false; break; }
        size_t got = 0;
        while ((got = fread(buf, 1, DOWNLOAD_STAGE_BYTES, src)) > 0) {
            if (fwrite(buf, 1, got, dst) != got) { io_ok = false; break; }
            digest_feed(&dig, buf, got);
            copied += got;
        }
        if (ferror(src)) io_ok = false;
        fclose(src);
        remove(parts[i].path);
    }
    const bool closed = (fclose(dst) == 0);
    free(buf);

    uint32_t crc = 0;
    char sha[65] = "";
    const bool digested = digest_finish(&dig, &crc, sha);
    digest_free(&dig);

    out.bytes_written = copied;
    out.got_crc32 = crc;
    memcpy(out.got_sha256, sha, sizeof(out.got_sha256));

    if (!io_ok || !closed) { remove(req.temp_path); return Error::Io; }

    const uint64_t want = (req.expected_size != 0) ? req.expected_size : total;
    if (want != 0 && copied != want) {
        log_line("updater: reassembled %llu bytes, expected %llu\n",
                 (unsigned long long)copied, (unsigned long long)want);
        remove(req.temp_path);
        return Error::SizeMismatch;
    }
    if (!digested || (req.have_crc32 && crc != req.expected_crc32) ||
        (want_sha && !sha256_hex_equal(req.expected_sha256, sha))) {
        char hex[9] = "";
        crc32_to_hex(crc, hex);
        log_line("updater: checksum mismatch crc32=%s sha256=%.16s...\n", hex, sha);
        remove(req.temp_path);
        return Error::ChecksumMismatch;
    }
    if (req.have_crc32) out.crc32_checked = true;
    if (want_sha) out.sha256_checked = true;
    if (!out.crc32_checked && !out.sha256_checked)
        log_line("updater: no checksum published -- only the size was verified (%llu bytes)\n",
                 (unsigned long long)copied);
    return Error::Ok;
}

/* One full GET, no Range anywhere. Used when the host asked for a single stream,
 * when a route ignores Range, when a part answered with something that was not
 * its range, or when a worker thread could not be created. */
inline Error run_single_stream(const Request &req, Result &out)
{
    remove(req.temp_path);
    Sink sink = {};
    sink.file = fopen(req.temp_path, "wb");
    if (!sink.file) return Error::Io;
    sink.stage = (char *)malloc(DOWNLOAD_STAGE_BYTES);
    if (!sink.stage) {
        /* fopen already created the temp file; an early return must not leave an
         * empty artifact for the next attempt to mistake for a resume. */
        fclose(sink.file); sink.file = nullptr;
        remove(req.temp_path);
        return Error::Io;
    }
    sink.stage_cap = DOWNLOAD_STAGE_BYTES;
    /* The metadata's size is a promise: a route that sends more than that is not
     * serving the artifact that was published, and stopping at the promise beats
     * filling the card with the wrong file. */
    sink.limit = req.expected_size;
    sink.cancel = req.cancel;
    sink.own = req.progress ? &req.progress->part[0] : nullptr;
    sink.shared = req.progress;

    const bool want_sha = req.expected_sha256[0] != '\0';
    Digest dig;
    digest_init(&dig, req.have_crc32, want_sha);
    sink.digest = (req.have_crc32 || want_sha) ? &dig : nullptr;

    struct curl_slist *headers = nullptr;
    char errbuf[CURL_ERROR_SIZE] = "";
    CURL *curl = new_transfer(req, &headers, errbuf, false);
    if (!curl) {
        /* No transfer could be built (curl_easy_init or the header slist failed).
         * Nothing was written, but the temp file and the digest context are already
         * live: release both so this early return leaks neither and leaves no half
         * file behind. */
        digest_free(&dig);
        free(sink.stage); sink.stage = nullptr;
        fclose(sink.file); sink.file = nullptr;
        remove(req.temp_path);
        return Error::Network;
    }
    curl_easy_setopt(curl, CURLOPT_URL, req.url);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, sink_write);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &sink);
    curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, cancel_xferinfo);
    curl_easy_setopt(curl, CURLOPT_XFERINFODATA, (void *)req.cancel);

    CURLcode rc = curl_easy_perform(curl);
    if (rc == CURLE_OK && !sink_flush(&sink)) sink.io_error = true;
    const bool closed = (fclose(sink.file) == 0);
    sink.file = nullptr;
    if (rc == CURLE_OK && !closed) sink.io_error = true;
    long code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    out.http_code = code;
    out.curl_code = (int)rc;
    out.bytes_written = sink.written;

    Error e = Error::Ok;
    if (req.cancel && flag_read(req.cancel)) e = Error::Cancelled;
    else if (sink.over_limit) e = Error::SizeMismatch;
    else if (sink.io_error) e = Error::Io;
    else if (rc != CURLE_OK) { log_curl_failure("download", rc, code, errbuf); e = classify_curl(rc, code); }
    else if (code != 200) { log_curl_failure("download", rc, code, errbuf); e = Error::Http; }
    else if (req.expected_size != 0 && sink.written != req.expected_size)
        e = (sink.written < req.expected_size) ? Error::ShortRead : Error::SizeMismatch;

    uint32_t crc = 0;
    char sha[65] = "";
    const bool digested = digest_finish(&dig, &crc, sha);
    digest_free(&dig);
    out.got_crc32 = crc;
    memcpy(out.got_sha256, sha, sizeof(out.got_sha256));

    if (e == Error::Ok) {
        if (!digested) e = Error::ChecksumMismatch;
        else if (req.have_crc32 && crc != req.expected_crc32) e = Error::ChecksumMismatch;
        else if (want_sha && !sha256_hex_equal(req.expected_sha256, sha)) e = Error::ChecksumMismatch;
        else {
            if (req.have_crc32) out.crc32_checked = true;
            if (want_sha) out.sha256_checked = true;
            if (!out.crc32_checked && !out.sha256_checked)
                log_line("updater: no checksum published -- only the size was verified (%llu bytes)\n",
                         (unsigned long long)sink.written);
        }
    }

    if (e != Error::Ok) remove(req.temp_path);
    free(sink.stage);
    return e;
}

/* ---- the entry point: one route, end to end ---------------------------- */

inline Result download_route(const Request &req_in)
{
    Request req = req_in;
    req.download_threads = clamp_download_threads(req.download_threads);

    Result out = {};
    const u64 t0 = svcGetSystemTick();
    if (req.progress) {
        progress_reset(req.progress);
        progress_set_total(req.progress, req.expected_size);
    }
    if (!req.url || !req.url[0]) { out.error = Error::NoUrl; out.elapsed_ms = ms_since(t0); return out; }

    if (req.download_threads > 1) {
        const Probe p = probe_range(req);
        out.http_code = p.http;
        out.curl_code = p.curl;
        if (p.error != Error::Ok) {
            /* Only a network or TLS probe failure reaches here -- probe_range turns
             * every clean-but-unusable answer (ignored Range, a malformed 206, a
             * non-range status) into a single-stream fallback. A probe that could
             * not get an answer at all is a route failure: the caller's next route
             * may be a live mirror, and silently single-streaming here would hide a
             * dead route behind a slow one. */
            out.error = p.error;
        } else if (p.range_supported) {
            /* The probe's total is the size of record when the metadata carried
             * none; when the metadata did carry one the two must agree, because a
             * server serving a different size than was published is serving a
             * different artifact. */
            out.remote_total = p.total;
            if (req.expected_size != 0 && p.total != req.expected_size) {
                log_line("updater: server size %llu is not the metadata size %llu\n",
                         (unsigned long long)p.total, (unsigned long long)req.expected_size);
                out.error = Error::SizeMismatch;
            } else {
                progress_set_total(req.progress, p.total);
                const Error e = run_parts(req, p.total, out);
                if (e == Error::Ok) {
                    out.used_range = true;
                    out.error = Error::Ok;
                    log_line("updater: range download ok threads=%d bytes=%llu ms=%llu\n",
                             out.parts, (unsigned long long)out.bytes_written,
                             (unsigned long long)ms_since(t0));
                    out.elapsed_ms = ms_since(t0);
                    return out;
                }
                if (e != Error::RangeUnsupported && e != Error::RangeInvalid && e != Error::Thread) {
                    out.error = e;
                    out.elapsed_ms = ms_since(t0);
                    return out;
                }
                log_line("updater: range mode gave up (%s), falling back to one stream\n",
                         error_name(e));
                out.fell_back = true;
                out.parts = 0;                 /* no ranges ended up being used */
                progress_reset(req.progress);
            }
        } else {
            /* probe_range already logged the specific reason (ignored Range, a
             * malformed 206, a non-range status). One plain GET is this route's
             * only full transfer. */
            log_line("updater: route will not range -- single stream\n");
            out.fell_back = true;
        }
    }

    if (out.error == Error::Ok || out.fell_back) {
        out.error = run_single_stream(req, out);
        out.elapsed_ms = ms_since(t0);
        if (out.error == Error::Ok)
            log_line("updater: single-stream download ok bytes=%llu ms=%llu verified=%s%s%s\n",
                     (unsigned long long)out.bytes_written, (unsigned long long)out.elapsed_ms,
                     out.crc32_checked ? "crc32" : "-",
                     out.sha256_checked ? "+sha256" : "",
                     (!out.crc32_checked && !out.sha256_checked) ? " size-only" : "");
        return out;
    }

    out.elapsed_ms = ms_since(t0);
    return out;
}

} // namespace updater_download

#endif /* THREEDS_UPDATER */
#endif /* UPDATER_DOWNLOAD_H */
