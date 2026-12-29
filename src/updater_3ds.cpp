/* updater_3ds.cpp -- in-game updater implementation for the 3DS.
 *
 * Compiled ONLY when the build finds 3ds-curl + 3ds-mbedtls (THREEDS_UPDATER,
 * see Makefile.3ds). When those portlibs are absent this file is excluded and
 * every call site in the game is compiled out, so the game is byte-identical to
 * a tree with no updater.
 *
 * What it does (never on the frame loop — AGENTS.md P5): one updater worker
 * thread drives both the check and the install. While a download runs that worker
 * acts as a coordinator: it spawns up to four short-lived download workers (one
 * per concurrent HTTP Range stream, each joined before the install proceeds) and
 * falls back to a single stream when the route will not serve ranges. On a check
 * it queries archive.org first and GitHub only as a fallback, decides whether a
 * newer build exists, and publishes the result. On the player's yes it downloads
 * the CIA to the SD card, then installs it IN PLACE over the running title
 * (plain AM_StartCiaInstall, not the Overwrite variant) and asks to relaunch.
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

#include <stdio.h>
#include <stdlib.h>
#include <malloc.h>
#include <string.h>
#include <stdint.h>
#include <sys/statvfs.h>
#include <sys/stat.h>

#include "3ds_updater/updater.h"
#include "3ds_updater/updater_ca.h"
#include "3ds_updater/updater_host.h"
#include "updater_policy.h"
#include "updater_download_policy.h"
#include "updater_download.h"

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

/* The download engine (updater_download.h) owns the HTTP policy now, so the
 * metadata fetch and the download transfers share one copy of it instead of
 * drifting apart: same socket buffers, same redirect rules, same cancel probe. */
using updater_download::apply_redirect_policy;
using updater_download::sockopt_buffers;
using updater_download::cancel_xferinfo;
using updater_download::flag_read;
using updater_download::flag_store;
using updater_dl_policy::parse_hex32;
using updater_dl_policy::parse_sha256_digest;

/* ---- configuration / endpoints ---------------------------------------- */

/* Everything host-specific arrives through updater_init()'s UpdaterHostInfo.
 * These are the library's working copies, filled once at init before any use;
 * the library holds no paths, endpoints or artifact names of its own. */
UpdaterHostInfo g_host = {};


/* Worker sizing. The TLS handshake (mbedtls X.509 + record layer) is the stack
 * hog; 128 KiB is a conservative guess that MUST be confirmed on device — a
 * worker stack overflow is silent corruption in the network path. The network
 * context buffer is the usual 4 MiB libctru socket arena. */
constexpr u32  WORKER_STACK_SIZE = 128 * 1024;
constexpr u32  SOC_BUFFER_SIZE   = 4 * 1024 * 1024;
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
    int   download_threads;        /* concurrent range streams (1..4) */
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
    /* Four streams by default; 1 is a plain single-stream download with no range
     * probe at all, which is what makes "is parallel actually faster here" a
     * config edit instead of a rebuild. */
    c->download_threads = updater_dl_policy::UPDATER_DEFAULT_DOWNLOAD_THREADS;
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
    else if (strcmp(key, "download_threads") == 0)  c->download_threads = updater_dl_policy::clamp_download_threads(atoi(val));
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
    fprintf(f, "# concurrent range streams while downloading (1 = single stream, max %d).\n",
            updater_dl_policy::UPDATER_MAX_DOWNLOAD_THREADS);
    fprintf(f, "download_threads=%d\n", c->download_threads);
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

/* ---- curl write sink (metadata only) ----------------------------------- *
 * The CIA download has its own sinks in updater_download.h (a part per thread,
 * heap staging, digest feeding); this one is only for the small JSON manifests,
 * which are buffered whole up to MANIFEST_CAP. */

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
    bool select_update_candidate(UpdaterResult *res);   /* the failover policy */
    void record_installed_artifact(u64 size, u64 mtime);
    bool write_ca_bundle();
    bool sd_has_room(u64 bytes);

    bool          initialized = false;
    bool          curl_ready = false;
    bool          soc_ready = false;
    bool          am_ready = false;
    u32          *soc_buffer = nullptr;

    UpdaterCfg    cfg_;

    Thread        thread = nullptr;
    LightLock     lock = 0;
    LightLock     cfg_lock = 0;   /* cfg_ writes + cfg_save: main thread (set_enabled) vs worker */
    /* Cross-thread request flags. Plain ints, read and written only through the
     * engine's __atomic_* helpers (flag_read/flag_store): the download workers
     * created for a range download read cancel_requested from their own threads,
     * and `volatile` alone is not synchronization (AGENTS.md P4). */
    volatile int thread_exit = 0;
    volatile int check_requested = 0;
    volatile int install_requested = 0;
    volatile int cancel_requested = 0;

    volatile UpdaterStatus status_ = UpdaterStatus::Idle;
    UpdaterResult result_ = {};
    /* Progress lives in the engine's sink so a reader sees the aggregate the
     * part threads are adding to atomically (monotonic, no torn 64-bit read on
     * a 32-bit core). Written by the worker, read by the main thread. */
    updater_download::Progress dl_progress_ = {};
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
    while (!flag_read(&thread_exit)) {
        if (flag_read(&check_requested)) {
            flag_store(&check_requested, 0);
            flag_store(&cancel_requested, 0);
            do_check();
        }
        if (flag_read(&install_requested)) {
            flag_store(&install_requested, 0);
            flag_store(&cancel_requested, 0);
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

    soc_buffer = (u32 *)memalign(0x1000, SOC_BUFFER_SIZE);
    if (!soc_buffer || socInit(soc_buffer, SOC_BUFFER_SIZE) != 0) {
        updater_host_log("updater: socInit failed (no wifi?), update checking disabled\n");
        if (soc_buffer) { free(soc_buffer); soc_buffer = nullptr; }
        curl_global_cleanup(); curl_ready = false;
        initialized = true;
        return true;
    }
    soc_ready = true;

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
            socExit(); soc_ready = false;
            free(soc_buffer); soc_buffer = nullptr;
            curl_global_cleanup(); curl_ready = false;
            initialized = true;
            return true;   /* inert, not a boot failure */
        }
        am_ready = true;
    }

    flag_store(&thread_exit, 0);
    thread = threadCreate(thread_entry, this, WORKER_STACK_SIZE, 0x28, -2, false);
    if (!thread) {
        updater_host_log("updater: threadCreate failed\n");
        socExit(); soc_ready = false;
        free(soc_buffer); soc_buffer = nullptr;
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
        flag_store(&thread_exit, 1);
        flag_store(&cancel_requested, 1);  /* unblock a running transfer's write cb */
        threadJoin(thread, U64_MAX);
        threadFree(thread);
        thread = nullptr;
    }
    if (am_ready) { amExit(); am_ready = false; }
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
    flag_store(&check_requested, 1);
}

void Updater::start_install()
{
    if (!initialized || !thread) return;
    if (status_ != UpdaterStatus::UpdateAvailable) return;
    flag_store(&install_requested, 1);
}

void Updater::cancel()
{
    flag_store(&cancel_requested, 1);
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
    /* Safe from the main thread while a download runs: every counter is read
     * with an atomic load, so a 64-bit byte count cannot be read half-updated
     * on this 32-bit core, and the aggregate only ever grows within an attempt. */
    if (done)  *done  = updater_download::progress_bytes(&dl_progress_);
    if (total) *total = updater_download::progress_total(&dl_progress_);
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
    curl_easy_setopt(curl, CURLOPT_SOCKOPTFUNCTION, sockopt_buffers);
    curl_easy_setopt(curl, CURLOPT_BUFFERSIZE, 64L * 1024L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, manifest_write);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, out);
    curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, cancel_xferinfo);
    curl_easy_setopt(curl, CURLOPT_XFERINFODATA, (void *)&cancel_requested);
    char errbuf[CURL_ERROR_SIZE] = "";
    apply_redirect_policy(curl, errbuf);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, (long)cfg_.timeout_sec);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, (long)cfg_.timeout_sec);
    /* Non-deprecated form (curl 7.85+): restricts this transfer to HTTPS only,
     * exactly as CURLOPT_PROTOCOLS/CURLPROTO_HTTPS did. */
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);   /* never disabled */
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_CAINFO, cfg_.ca_path);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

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
    if (flag_read(&cancel_requested)) {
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
    char url[512] = "", size_s[32] = "", digest[96] = "";
    if (have_asset) {
        size_t span = (size_t)(e - b);
        char *obj = (char *)malloc(span + 1);
        if (obj) {
            memcpy(obj, b, span); obj[span] = '\0';
            json_string(obj, "browser_download_url", url, sizeof(url), nullptr);
            json_string(obj, "size", size_s, sizeof(size_s), nullptr);
            /* GitHub publishes "digest": "sha256:<64 hex>" on release assets.
             * It is the only integrity statement the GitHub route offers, and it
             * is checked after the download (see do_install); a digest that is
             * not exactly that shape is dropped rather than half-trusted. */
            json_string(obj, "digest", digest, sizeof(digest), nullptr);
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
    /* Only a digest that parses cleanly is carried into the result. The helper
     * clears out on any rejection, and the explicit reset here means a value that
     * is not exactly "sha256:<64 hex>" (or a bare 64-hex digest) can never leave a
     * half-written digest in res->sha256 to be trusted at install time. */
    res->sha256[0] = '\0';
    if (!parse_sha256_digest(digest, res->sha256)) res->sha256[0] = '\0';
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
    if (flag_read(&cancel_requested)) {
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

/* ---- the engine's errors, mapped --------------------------------------- *
 * The download engine classifies more finely than the published API does -- it
 * has to, because the difference between "this route ignores Range" and "this
 * route is down" is what decides a fallback. The API stays small: every one of
 * these degrades to the same thing on screen, one line, and the game keeps
 * running. */

int32_t map_download_error(updater_download::Error e)
{
    using updater_download::Error;
    switch (e) {
    case Error::Cancelled:        return UPDATER_ERR_CANCELLED;
    case Error::Tls:              return UPDATER_ERR_TLS;
    case Error::Http:             return UPDATER_ERR_HTTP;
    case Error::ShortRead:        return UPDATER_ERR_SHORT_READ;
    case Error::SizeMismatch:     return UPDATER_ERR_INTEGRITY;
    case Error::ChecksumMismatch: return UPDATER_ERR_INTEGRITY;
    case Error::Io:               return UPDATER_ERR_INSTALL;
    case Error::NoUrl:            return UPDATER_ERR_NO_MANIFEST;
    default:                      return UPDATER_ERR_NO_NETWORK;
    }
}

const char *download_error_text(updater_download::Error e)
{
    using updater_download::Error;
    switch (e) {
    case Error::Cancelled:        return "cancelled";
    case Error::Tls:              return "TLS failed";
    case Error::Http:             return "server refused";
    case Error::ShortRead:        return "incomplete download";
    case Error::SizeMismatch:     return "size mismatch";
    case Error::ChecksumMismatch: return "checksum mismatch";
    case Error::Io:               return "cannot write temp file";
    case Error::NoUrl:            return "no download URL";
    default:                      return "download failed";
    }
}

/* ---- install pass ------------------------------------------------------ */

void Updater::do_install()
{
    UpdaterResult res = {};
    LightLock_Lock(&lock);
    res = result_;
    LightLock_Unlock(&lock);

    status_ = UpdaterStatus::Downloading;

    /* Free-space precheck against the known size (best effort). Range mode holds
     * all the parts (one whole artifact) AND the file being reassembled at the
     * same time; each part is deleted the moment it has been copied, so the peak
     * is the artifact plus about one part (a quarter of it) -- roughly 1.25x the
     * artifact -- plus the install's own working space, covered by the 64 MiB
     * headroom. Both additions are overflow-guarded so a size near UINT64_MAX asks
     * for "everything" instead of wrapping to a small number and passing. statvfs
     * on sdmc is unreliable, so an unknown "0 free" never blocks a real update --
     * the install API reports its own error instead. */
    if (res.size != 0) {
        u64 peak = res.size + res.size / 4u;          /* parts + reassembly peak */
        if (peak < res.size) peak = UINT64_MAX;       /* overflow: ask for all */
        const u64 HEADROOM = 64ull * 1024ull * 1024ull;
        u64 required = peak + HEADROOM;
        if (required < peak) required = UINT64_MAX;   /* overflow: ask for all */
        if (!sd_has_room(required)) {
            LightLock_Lock(&lock);
            result_.error = UPDATER_ERR_NO_SPACE;
            snprintf(result_.error_text, sizeof(result_.error_text), "not enough free space");
            status_ = UpdaterStatus::Failed;
            LightLock_Unlock(&lock);
            return;
        }
    }

    /* 1. Get the CIA onto the SD card and prove it is the published artifact
     *    (atomic: the title is untouched until the whole verified file is down).
     *    The engine probes for Range support, runs up to cfg_.download_threads
     *    concurrent range streams when the route has it, reassembles the parts in
     *    order while digesting them, and checks the size plus every published
     *    checksum before it returns Ok. A route that ignores Range, a part that
     *    answers with something other than the range it was given, or a worker
     *    that could not start ends up as exactly ONE full transfer instead --
     *    never a mixture of the two. Redirects stay the server's business (up to
     *    10 hops of any 3xx), and if a route still dies the other known route is
     *    tried. */
    updater_download::Request req = {};
    req.temp_path         = g_host.temp_cia_path;
    req.ca_path           = cfg_.ca_path;
    req.user_agent_header = g_host.user_agent_header;
    req.timeout_sec       = cfg_.timeout_sec;
    req.download_threads  = cfg_.download_threads;
    req.expected_size     = res.size;
    /* Integrity metadata is fail-closed. A checksum that is published but is not
     * the exact shape that checksum is cannot be verified, and quietly dropping it
     * would install the artifact against LESS than the source published -- so a
     * malformed crc32 stops the install (UPDATER_ERR_INTEGRITY) instead of
     * degrading to size-only. An EMPTY crc32 is not a rejection: GitHub publishes
     * no crc32 (it publishes a sha256), and a source may publish neither, in which
     * case the size is all there is to check and the engine logs that it verified
     * the size only. */
    req.have_crc32   = false;
    req.expected_crc32 = 0;
    if (res.crc32[0]) {
        if (!parse_hex32(res.crc32, &req.expected_crc32)) {
            char b[128];
            snprintf(b, sizeof(b), "updater: published crc32 '%.15s' is not 8 hex digits\n",
                     res.crc32);
            updater_host_log(b);
            LightLock_Lock(&lock);
            result_.error = UPDATER_ERR_INTEGRITY;
            snprintf(result_.error_text, sizeof(result_.error_text), "unusable published checksum");
            status_ = UpdaterStatus::Failed;
            LightLock_Unlock(&lock);
            return;
        }
        req.have_crc32 = true;
    }
    if (res.sha256[0]) snprintf(req.expected_sha256, sizeof(req.expected_sha256), "%s", res.sha256);
    req.cancel   = &cancel_requested;
    req.progress = &dl_progress_;
    updater_download::progress_set_total(&dl_progress_, res.size);

    /* Routes: the accepted source's URL, plus the configured archive.org
     * download URL ONLY when archive.org IS the accepted source. A GitHub
     * release must not fall back to an archive.org artifact -- that pairs one
     * source's version with another source's bytes, which is how an updater
     * installs something nobody published as that release. (The old code offered
     * the archive.org URL whatever the source had been.) */
    const char *routes[2] = { res.url, nullptr };
    int nroutes = 1;
    if (res.source == UpdaterSource::ArchiveOrg && cfg_.archive_dl[0] &&
        strcmp(cfg_.archive_dl, res.url) != 0) {
        routes[1] = cfg_.archive_dl;
        nroutes = 2;
    }

    updater_download::Result dr = {};
    bool downloaded = false;
    for (int attempt = 0; attempt < nroutes; attempt++) {
        if (!routes[attempt] || !routes[attempt][0]) continue;
        req.url = routes[attempt];
        dr = updater_download::download_route(req);
        if (dr.error == updater_download::Error::Ok) { downloaded = true; break; }
        {
            char logbuf[224];
            snprintf(logbuf, sizeof(logbuf), "updater: route %d failed (%s) http=%ld rc=%d\n",
                     attempt, updater_download::error_name(dr.error),
                     (long)dr.http_code, (int)dr.curl_code);
            updater_host_log(logbuf);
        }
        if (flag_read(&cancel_requested)) break;
        /* A size or checksum disagreement is about the artifact, not the mirror:
         * the other route serves the same bytes and would disagree the same way.
         * Retrying a corrupt artifact is not a recovery. */
        if (dr.error == updater_download::Error::SizeMismatch ||
            dr.error == updater_download::Error::ChecksumMismatch) break;
    }

    if (!downloaded) {
        remove(g_host.temp_cia_path);
        if (flag_read(&cancel_requested)) { status_ = UpdaterStatus::Cancelled; return; }
        LightLock_Lock(&lock);
        result_.error = map_download_error(dr.error);
        snprintf(result_.error_text, sizeof(result_.error_text), "%s", download_error_text(dr.error));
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
    size_t n;
    while (io_ok && (n = fread(chunk, 1, INSTALL_CHUNK, tmp)) > 0) {
        if (flag_read(&cancel_requested)) { io_ok = false; break; }
        u32 written = 0;
        Result wr = FSFILE_Write(installHandle, &written, offset, chunk, (u32)n, 0);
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
        updater_download::progress_publish(&dl_progress_, offset);
    }
    free(chunk);
    fclose(tmp);

    if (flag_read(&cancel_requested) || !io_ok) {
        AM_CancelCIAInstall(installHandle);   /* atomic: no pending title left */
        remove(g_host.temp_cia_path);
        if (flag_read(&cancel_requested)) {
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
