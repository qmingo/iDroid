// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * redwood_anisetted.mm -- NX789J native on-device loopback Anisette HTTP daemon.
 *
 * Uses clean-room MIT apple-auth (C++20 ADI provisioning/OTP) + MbedTLS crypto,
 * zero proprietary Apple binaries, zero CPU emulation, zero external PC/server.
 *
 * Design & Safety Guarantees:
 *   - Binds STRICTLY to 127.0.0.1:<port> (default 6969, INADDR_LOOPBACK only).
 *   - ZERO boot-time network I/O: provisions lazily on the first GET / request,
 *     persists encrypted ADI state under /private/var/hakios_sapd/adi/ (0600,
 *     atomic tmp+fsync+rename), and serves all subsequent OTPs offline (<0.2 ms).
 *   - NSURLSession HTTPS client (ephemeral configuration, strict .apple.com
 *     endpoint guard, verifies certificates via iOS Security.framework built-in
 *     Apple Root CA trust).
 *   - Provisions with Mac OS X 26.6 identity (required by Apple Nov 2026 GSA
 *     edge/ADI policy), intentionally OMITS raw X-MMe-Client-Info / X-Mme-Device-Id
 *     from GET / JSON so generic iOS callers (AppStore/appstored/setup.icloud.com)
 *     preserve their authentic native iPhone OS 26.6.2 headers, and exposes
 *     dedicated internal metadata keys (X-Redwood-GSA-Client-Info /
 *     X-Redwood-GSA-Device-Id) consumed exclusively by akd for
 *     https://gsa.apple.com/grandslam/... requests (prevents GsService2 ec=-22410/-80044).
 */
#import <Foundation/Foundation.h>
#include <dispatch/dispatch.h>
#include <apple_auth/core.hpp>
#include <apple_auth/session_crypto.hpp>
#include <apple_auth/srp.hpp>
#include <apple_auth/store_core.hpp>
#include <mbedtls/platform_util.h>
#include "redwood_anisette_util.h"
#include "store_logic.h"

#include <algorithm>
#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/event.h>
#endif

extern char **environ;

#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#define RW_ANI_DEFAULT_PORT        6969u
#define RW_ANI_DEFAULT_STATE_DIR   "/private/var/hakios_sapd/adi"
#define RW_ANI_PROFILE_NAME        "adi.pb"
#define RW_ANI_CFG_SESSION_TTL_MS  0LL  /* 0 = persist until server invalidation */
#define RW_ANI_CFG_IN_FLIGHT_MAX_MS 35000LL
#define RW_ANI_STORE_PROF_NAME   "adi.pb"
#define RW_ANI_PROV_CLIENT_INFO  "<MacBookPro13,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
#define RW_ANI_PROV_USER_AGENT   "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0"
#define RW_ANI_PROV_APP_NAME     "Setup"
#define RW_ANI_STORE_USER_AGENT  "Configurator/2.17 (Macintosh; OS X 15.2; 24C101) AppleWebKit/0620.1.16.11.6"
#define RW_ANI_STORE_FINISH_URL  "https://auth.itunes.apple.com/auth/v1/otp/1.5/finish"
#define RW_ANI_DEFAULT_RINFO     "17106176"

/* BEGIN RW_V55_ANISETTE_HTTP_LOGIC */
#define RW_ANI_MAX_HDR_BYTES        4096u
#define RW_ANI_MAX_BODY_BYTES       16384u
#define RW_ANI_MAX_PROV_SESSIONS    16u
#define RW_ANI_PROV_SESSION_TTL_SEC 120LL
#define RW_ANI_MAX_MD_CACHE         16u

static inline int
rw_ani_ascii_tolower(int c)
{
	return (c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c;
}

static inline bool
rw_ani_find_hdr_end(const char *buf, size_t len, size_t *hdr_end_out)
{
	if (hdr_end_out != NULL) *hdr_end_out = 0u;
	if (buf == NULL || len < 4u) return false;
	for (size_t i = 0u; i + 3u < len; i++) {
		if (buf[i] == '\r' && buf[i + 1u] == '\n' &&
		    buf[i + 2u] == '\r' && buf[i + 3u] == '\n') {
			if (hdr_end_out != NULL) *hdr_end_out = i + 4u;
			return true;
		}
	}
	return false;
}

static inline bool
rw_ani_prefix_ci(const char *s, size_t slen, const char *prefix, size_t plen)
{
	if (slen < plen) return false;
	for (size_t i = 0u; i < plen; i++) {
		if (rw_ani_ascii_tolower((unsigned char)s[i]) != rw_ani_ascii_tolower((unsigned char)prefix[i])) {
			return false;
		}
	}
	return true;
}

static inline bool
rw_ani_parse_content_length(const char *hdrs, size_t hdr_len, size_t *cl_out, int *err_status_out)
{
	if (cl_out != NULL) *cl_out = 0u;
	if (err_status_out != NULL) *err_status_out = 400;
	if (hdrs == NULL || hdr_len < 4u) return false;

	bool seen_cl = false;
	size_t cl_val = 0u;
	size_t pos = 0u;
	/* Skip request line */
	while (pos + 1u < hdr_len && !(hdrs[pos] == '\r' && hdrs[pos + 1u] == '\n')) {
		pos++;
	}
	if (pos + 1u >= hdr_len) return false;
	pos += 2u;

	while (pos < hdr_len) {
		size_t line_start = pos;
		while (pos + 1u < hdr_len && !(hdrs[pos] == '\r' && hdrs[pos + 1u] == '\n')) {
			pos++;
		}
		size_t line_len = pos - line_start;
		if (pos + 1u < hdr_len) pos += 2u;
		else break;
		if (line_len == 0u) break;

		const char *line = hdrs + line_start;
		if (rw_ani_prefix_ci(line, line_len, "transfer-encoding:", 18u)) {
			if (err_status_out != NULL) *err_status_out = 400;
			return false;
		}
		if (rw_ani_prefix_ci(line, line_len, "content-length:", 15u)) {
			size_t vpos = 15u;
			while (vpos < line_len && (line[vpos] == ' ' || line[vpos] == '\t')) vpos++;
			size_t vend = line_len;
			while (vend > vpos && (line[vend - 1u] == ' ' || line[vend - 1u] == '\t')) vend--;
			if (vend == vpos) {
				if (err_status_out != NULL) *err_status_out = 400;
				return false;
			}
			uint64_t val = 0ULL;
			for (size_t i = vpos; i < vend; i++) {
				if (line[i] < '0' || line[i] > '9') {
					if (err_status_out != NULL) *err_status_out = 400;
					return false;
				}
				uint64_t d = (uint64_t)(line[i] - '0');
				if (val > (UINT64_MAX - d) / 10ULL) {
					if (err_status_out != NULL) *err_status_out = 413;
					return false;
				}
				val = val * 10ULL + d;
			}
			if (val > (uint64_t)RW_ANI_MAX_BODY_BYTES) {
				if (err_status_out != NULL) *err_status_out = 413;
				return false;
			}
			if (seen_cl && cl_val != (size_t)val) {
				if (err_status_out != NULL) *err_status_out = 400;
				return false;
			}
			seen_cl = true;
			cl_val = (size_t)val;
		}
	}
	if (cl_out != NULL) *cl_out = cl_val;
	return true;
}

static inline bool
rw_ani_parse_positive_dsid(const char *s, size_t len, uint64_t *out)
{
	if (out != NULL) *out = 0ULL;
	if (s == NULL || len == 0u || len > 20u) return false;
	uint64_t val = 0ULL;
	for (size_t i = 0u; i < len; i++) {
		if (s[i] < '0' || s[i] > '9') return false;
		uint64_t d = (uint64_t)(s[i] - '0');
		if (val > (UINT64_MAX - d) / 10ULL) return false;
		val = val * 10ULL + d;
	}
	if (val == 0ULL || val == UINT64_MAX || val == (UINT64_MAX - 1ULL)) {
		return false;
	}
	if (out != NULL) *out = val;
	return true;
}

static inline bool
rw_ani_parse_u32_nonzero(const char *s, size_t len, uint32_t *out)
{
	if (out != NULL) *out = 0u;
	if (s == NULL || len == 0u || len > 10u) return false;
	uint64_t val = 0ULL;
	for (size_t i = 0u; i < len; i++) {
		if (s[i] < '0' || s[i] > '9') return false;
		val = val * 10ULL + (uint64_t)(s[i] - '0');
		if (val > 0x7fffffffULL) return false;
	}
	if (val == 0ULL) return false;
	if (out != NULL) *out = (uint32_t)val;
	return true;
}

typedef struct {
	uint32_t session_id;
	uint64_t dsid;
	int64_t created_at;
	bool is_store_amd;
	bool active;
} rw_prov_slot_meta_t;

static inline bool
rw_prov_slot_is_expired(const rw_prov_slot_meta_t *m, int64_t now)
{
	if (m == NULL || !m->active) return false;
	return (now < m->created_at) || ((now - m->created_at) >= RW_ANI_PROV_SESSION_TTL_SEC);
}

static inline size_t
rw_prov_sweep_expired(rw_prov_slot_meta_t *slots, size_t cap, int64_t now)
{
	size_t evicted = 0u;
	if (slots == NULL) return 0u;
	for (size_t i = 0u; i < cap; i++) {
		if (rw_prov_slot_is_expired(&slots[i], now)) {
			slots[i].active = false;
			slots[i].session_id = 0u;
			slots[i].dsid = 0ULL;
			evicted++;
		}
	}
	return evicted;
}

static inline size_t
rw_prov_pick_slot(rw_prov_slot_meta_t *slots, size_t cap, int64_t now)
{
	(void)rw_prov_sweep_expired(slots, cap, now);
	for (size_t i = 0u; i < cap; i++) {
		if (!slots[i].active) return i;
	}
	size_t oldest = 0u;
	for (size_t i = 1u; i < cap; i++) {
		if (slots[i].created_at < slots[oldest].created_at) {
			oldest = i;
		}
	}
	return oldest;
}

static inline int
rw_prov_find_slot(const rw_prov_slot_meta_t *slots, size_t cap,
    uint32_t sid, uint64_t dsid, bool is_store_amd, int64_t now)
{
	if (slots == NULL || sid == 0u) return -1;
	for (size_t i = 0u; i < cap; i++) {
		if (!slots[i].active) continue;
		if (rw_prov_slot_is_expired(&slots[i], now)) continue;
		if (slots[i].session_id == sid &&
		    slots[i].is_store_amd == is_store_amd &&
		    (is_store_amd || slots[i].dsid == dsid)) {
			return (int)i;
		}
	}
	return -1;
}

static inline uint32_t
rw_prov_next_sid(uint32_t *counter)
{
	if (counter == NULL) return 1u;
	uint32_t v = *counter;
	if (v == 0u || v >= 0x7fffffffu) {
		v = 1u;
	}
	*counter = (v >= 0x7fffffffu) ? 1u : (v + 1u);
	return v;
}

static inline __attribute__((unused)) bool
rw_ani_parse_http_status_line(const char *buf, size_t len, long *code_out)
{
	if (code_out != NULL) *code_out = 0L;
	if (buf == NULL || len < 12u) return false;
	if (memcmp(buf, "HTTP/1.", 7u) != 0 || (buf[7] != '0' && buf[7] != '1') || buf[8] != ' ') {
		return false;
	}
	size_t i = 8u;
	while (i < len && buf[i] == ' ') i++;
	if (i + 3u > len) return false;
	long code = 0L;
	for (size_t k = 0u; k < 3u; k++) {
		char c = buf[i + k];
		if (c < '0' || c > '9') return false;
		code = code * 10L + (long)(c - '0');
	}
	if (i + 3u < len && buf[i + 3u] != ' ' && buf[i + 3u] != '\r' && buf[i + 3u] != '\n') {
		return false;
	}
	if (code < 100L || code > 599L) return false;
	if (code_out != NULL) *code_out = code;
	return true;
}

static inline __attribute__((unused)) bool
rw_ani_decode_chunked_bounds(const uint8_t *src, size_t src_len,
    uint8_t *dst, size_t dst_cap, size_t *out_len)
{
	if (out_len != NULL) *out_len = 0u;
	if (src == NULL || (dst == NULL && dst_cap > 0u)) return false;
	size_t pos = 0u;
	size_t out_pos = 0u;
	while (pos < src_len) {
		size_t crlf = pos;
		while (crlf + 1u < src_len && !(src[crlf] == '\r' && src[crlf + 1u] == '\n')) {
			crlf++;
		}
		if (crlf + 1u >= src_len) return false;
		size_t hex_end = pos;
		while (hex_end < crlf && src[hex_end] != ';' && src[hex_end] != ' ' && src[hex_end] != '\t') {
			hex_end++;
		}
		if (hex_end == pos || (hex_end - pos) > 8u) return false;
		uint64_t csz = 0ULL;
		for (size_t i = pos; i < hex_end; i++) {
			uint8_t c = src[i];
			uint64_t nib = 0ULL;
			if (c >= '0' && c <= '9') nib = (uint64_t)(c - '0');
			else if (c >= 'a' && c <= 'f') nib = (uint64_t)(c - 'a' + 10);
			else if (c >= 'A' && c <= 'F') nib = (uint64_t)(c - 'A' + 10);
			else return false;
			if (csz > (UINT64_MAX >> 4)) return false;
			csz = (csz << 4) | nib;
		}
		pos = crlf + 2u;
		if (csz == 0ULL) {
			if (out_len != NULL) *out_len = out_pos;
			return true;
		}
		if (csz > (uint64_t)(src_len - pos) || csz > (uint64_t)(dst_cap - out_pos)) {
			return false;
		}
		if (dst != NULL) {
			memcpy(dst + out_pos, src + pos, (size_t)csz);
		}
		out_pos += (size_t)csz;
		pos += (size_t)csz;
		if (pos + 2u > src_len || src[pos] != '\r' || src[pos + 1u] != '\n') {
			return false;
		}
		pos += 2u;
	}
	return false;
}

static inline __attribute__((unused)) bool
rw_ani_skip_dns_name(const uint8_t *pkt, size_t pkt_len, size_t off, size_t *next_off_out)
{
	if (next_off_out != NULL) *next_off_out = off;
	if (pkt == NULL || off >= pkt_len) return false;
	for (unsigned steps = 0u; steps < 128u && off < pkt_len; steps++) {
		uint8_t tag = pkt[off];
		if (tag == 0u) {
			if (next_off_out != NULL) *next_off_out = off + 1u;
			return true;
		}
		if ((tag & 0xc0u) == 0xc0u) {
			if (off + 2u > pkt_len) return false;
			if (next_off_out != NULL) *next_off_out = off + 2u;
			return true;
		}
		if ((tag & 0xc0u) != 0u) {
			return false;
		}
		size_t adv = 1u + (size_t)tag;
		if (adv > pkt_len - off) return false;
		off += adv;
	}
	return false;
}

typedef struct {
	uint32_t fail_streak;
	int64_t  until_ms;
} rw_ani_backoff_t;

static inline __attribute__((unused)) void
rw_ani_backoff_init(rw_ani_backoff_t *b)
{
	if (b == NULL) return;
	b->fail_streak = 0u;
	b->until_ms = 0LL;
}

static inline __attribute__((unused)) bool
rw_ani_backoff_is_open(const rw_ani_backoff_t *b, int64_t now_ms)
{
	if (b == NULL || b->fail_streak == 0u || b->until_ms <= 0LL) return false;
	return now_ms < b->until_ms;
}

static inline __attribute__((unused)) int64_t
rw_ani_backoff_on_failure(rw_ani_backoff_t *b, int64_t now_ms, int64_t base_ms, int64_t max_ms)
{
	if (b == NULL || base_ms <= 0LL || max_ms < base_ms) return 0LL;
	if (b->fail_streak < 16u) b->fail_streak++;
	int64_t delay = base_ms;
	for (uint32_t i = 1u; i < b->fail_streak; i++) {
		if (delay >= max_ms / 2LL) {
			delay = max_ms;
			break;
		}
		delay *= 2LL;
	}
	if (delay > max_ms) delay = max_ms;
	b->until_ms = (now_ms <= INT64_MAX - delay) ? (now_ms + delay) : INT64_MAX;
	return delay;
}

static inline __attribute__((unused)) void
rw_ani_backoff_on_success(rw_ani_backoff_t *b)
{
	if (b == NULL) return;
	b->fail_streak = 0u;
	b->until_ms = 0LL;
}
/* END RW_V55_ANISETTE_HTTP_LOGIC */

/* BEGIN RW_V58_FPDEC_WATCH_LOGIC */
#define RW_FPDEC_CRED_DIR_DEFAULT    "/private/var/hakios/fairplay"
#define RW_FPDEC_APPS_ROOT_DEFAULT   "/private/var/containers/Bundle/Application"
#define RW_FPDEC_BIN_DEFAULT         "/usr/libexec/redwood_fpdec"
#define RW_FPDEC_LOG_PATH_DEFAULT    "/var/log/redwood_fpdec.log"
#define RW_FPDEC_DEBOUNCE_MS         1500u
#define RW_FPDEC_MAX_DEBOUNCE_MS     10000u
#define RW_FPDEC_COOLDOWN_MS         3000u
#define RW_FPDEC_LOG_MAX_BYTES       65536u
#define RW_FPDEC_LOG_TAIL_KEEP_BYTES 32768u
#define RW_FPDEC_MAX_STDOUT_BYTES    32768u
#define RW_FPDEC_MODEL_V2_SIZE       4184u
#define RW_FPDEC_ARMED_MARKER_NAME   ".rw_fpdec_armed"
#define RW_FPDEC_REQ_PREFIX          ".rw_fpdec_req_"
#define RW_FPDEC_SYNC_TIMEOUT_MS     45000LL

typedef struct {
	bool pending;
	int64_t first_event_ms;
	int64_t last_event_ms;
	int64_t last_scan_done_ms;
	bool has_scanned;
} rw_fpdec_debounce_t;

static inline __attribute__((unused)) void
rw_fpdec_debounce_init(rw_fpdec_debounce_t *d)
{
	if (d == NULL) return;
	d->pending = false;
	d->first_event_ms = 0;
	d->last_event_ms = 0;
	d->last_scan_done_ms = 0;
	d->has_scanned = false;
}

static inline __attribute__((unused)) void
rw_fpdec_debounce_on_event(rw_fpdec_debounce_t *d, int64_t now_ms)
{
	if (d == NULL) return;
	if (!d->pending || now_ms < d->first_event_ms) {
		d->pending = true;
		d->first_event_ms = now_ms;
	}
	d->last_event_ms = now_ms;
}

static inline __attribute__((unused)) void
rw_fpdec_debounce_on_scan_done(rw_fpdec_debounce_t *d, int64_t now_ms)
{
	if (d == NULL) return;
	d->pending = false;
	d->first_event_ms = 0;
	d->last_event_ms = 0;
	d->last_scan_done_ms = now_ms;
	d->has_scanned = true;
}

/* Returns -1 for zero-power infinite sleep, 0 to trigger scan now, or >0 ms remaining wait. */
static inline __attribute__((unused)) int64_t
rw_fpdec_debounce_next_timeout_ms(const rw_fpdec_debounce_t *d, int64_t now_ms)
{
	if (d == NULL || !d->pending) return -1;
	if (now_ms < 0 || d->first_event_ms < 0 || d->last_event_ms < 0) {
		return 0;
	}
	if (now_ms < d->last_event_ms || now_ms < d->first_event_ms) {
		return 0;
	}
	int64_t quiet_elapsed = now_ms - d->last_event_ms;
	int64_t quiet_rem = (quiet_elapsed >= (int64_t)RW_FPDEC_DEBOUNCE_MS)
	    ? 0 : ((int64_t)RW_FPDEC_DEBOUNCE_MS - quiet_elapsed);
	int64_t max_elapsed = now_ms - d->first_event_ms;
	int64_t max_rem = (max_elapsed >= (int64_t)RW_FPDEC_MAX_DEBOUNCE_MS)
	    ? 0 : ((int64_t)RW_FPDEC_MAX_DEBOUNCE_MS - max_elapsed);
	int64_t rem = (quiet_rem < max_rem) ? quiet_rem : max_rem;
	if (d->has_scanned && d->last_scan_done_ms >= 0 && now_ms >= d->last_scan_done_ms) {
		int64_t cool_elapsed = now_ms - d->last_scan_done_ms;
		int64_t cool_rem = (cool_elapsed >= (int64_t)RW_FPDEC_COOLDOWN_MS)
		    ? 0 : ((int64_t)RW_FPDEC_COOLDOWN_MS - cool_elapsed);
		if (cool_rem > rem) {
			rem = cool_rem;
		}
	}
	return rem;
}

static inline __attribute__((unused)) size_t
rw_fpdec_log_tail_offset(const uint8_t *buf, size_t len, size_t keep_max)
{
	if (buf == NULL || len == 0u || keep_max == 0u) return len;
	if (len <= keep_max) return 0u;
	size_t start = len - keep_max;
	for (size_t i = start; i < len; i++) {
		if (buf[i] == '\n') {
			return i + 1u;
		}
	}
	return start;
}

static inline bool
rw_fpdec_ends_with_ci(const char *s, const char *suf)
{
	if (s == NULL || suf == NULL) return false;
	size_t sl = strlen(s);
	size_t fl = strlen(suf);
	if (sl < fl) return false;
	for (size_t i = 0u; i < fl; i++) {
		int a = (unsigned char)s[sl - fl + i];
		int b = (unsigned char)suf[i];
		if (a >= 'A' && a <= 'Z') a += ('a' - 'A');
		if (b >= 'A' && b <= 'Z') b += ('a' - 'A');
		if (a != b) return false;
	}
	return true;
}

static inline bool
rw_fpdec_is_cred_filename(const char *name)
{
	if (name == NULL || name[0] == '\0' || name[0] == '.') return false;
	if (rw_fpdec_ends_with_ci(name, ".tmp")) return false;
	return rw_fpdec_ends_with_ci(name, ".cred") ||
	       rw_fpdec_ends_with_ci(name, ".bin") ||
	       rw_fpdec_ends_with_ci(name, ".hex") ||
	       rw_fpdec_ends_with_ci(name, ".fpsenr2") ||
	       rw_fpdec_ends_with_ci(name, ".fpsenr1") ||
	       rw_fpdec_ends_with_ci(name, ".model");
}

static inline bool
rw_fpdec_is_hex_char(int c)
{
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static inline bool
rw_fpdec_extract_selector_from_filename(const char *name, char out[18])
{
	if (out != NULL) out[0] = '\0';
	if (name == NULL || out == NULL || strlen(name) < 17u) return false;
	if (name[8] != '_' && name[8] != ':') return false;
	if (name[17] != '\0' && name[17] != '.') return false;
	for (size_t i = 0u; i < 17u; i++) {
		if (i == 8u) {
			out[i] = ':';
			continue;
		}
		int c = (unsigned char)name[i];
		if (!rw_fpdec_is_hex_char(c)) {
			out[0] = '\0';
			return false;
		}
		if (c >= 'A' && c <= 'F') c += ('a' - 'A');
		out[i] = (char)c;
	}
	out[17] = '\0';
	return true;
}

static inline bool
rw_fpdec_extract_fpsenr2_selector(const uint8_t *hdr56, size_t file_size, char out[18])
{
	if (out != NULL) out[0] = '\0';
	if (hdr56 == NULL || out == NULL || file_size != RW_FPDEC_MODEL_V2_SIZE) return false;
	if (memcmp(hdr56, "FPSENR2\0", 8u) != 0) return false;
	uint32_t ver = (uint32_t)hdr56[8] | ((uint32_t)hdr56[9] << 8) |
	               ((uint32_t)hdr56[10] << 16) | ((uint32_t)hdr56[11] << 24);
	uint32_t sz  = (uint32_t)hdr56[12] | ((uint32_t)hdr56[13] << 8) |
	               ((uint32_t)hdr56[14] << 16) | ((uint32_t)hdr56[15] << 24);
	if (ver != 2u || sz != RW_FPDEC_MODEL_V2_SIZE) return false;
	uint32_t uid = (uint32_t)hdr56[48] | ((uint32_t)hdr56[49] << 8) |
	               ((uint32_t)hdr56[50] << 16) | ((uint32_t)hdr56[51] << 24);
	uint32_t kid = (uint32_t)hdr56[52] | ((uint32_t)hdr56[53] << 8) |
	               ((uint32_t)hdr56[54] << 16) | ((uint32_t)hdr56[55] << 24);
	snprintf(out, 18u, "%08x:%08x", uid, kid);
	return true;
}

static inline bool
rw_fpdec_should_spawn_scan(size_t cred_count, bool bin_present)
{
	return cred_count > 0u && bin_present;
}

static inline bool
rw_fpdec_extract_json_u64_field(const char *json, const char *key, uint64_t *out)
{
	if (out != NULL) *out = 0ULL;
	if (json == NULL || key == NULL || out == NULL) return false;
	char pat[64];
	int pn = snprintf(pat, sizeof(pat), "\"%s\":", key);
	if (pn <= 0 || (size_t)pn >= sizeof(pat)) return false;
	const char *p = strstr(json, pat);
	if (p == NULL) return false;
	p += (size_t)pn;
	while (*p == ' ' || *p == '\t') p++;
	if (*p < '0' || *p > '9') return false;
	uint64_t val = 0ULL;
	while (*p >= '0' && *p <= '9') {
		uint64_t d = (uint64_t)(*p - '0');
		if (val > (UINT64_MAX - d) / 10ULL) return false;
		val = val * 10ULL + d;
		p++;
	}
	*out = val;
	return true;
}

static inline bool
rw_fpdec_sanitize_scan_summary(const char *raw, size_t raw_len, char *out, size_t cap)
{
	if (out == NULL || cap < 32u) return false;
	if (raw == NULL || raw_len < 2u) {
		snprintf(out, cap, "{\"status\":\"unavailable\"}");
		return false;
	}
	size_t s = 0u;
	size_t e = raw_len;
	while (s < e && (raw[s] == ' ' || raw[s] == '\t' || raw[s] == '\r' || raw[s] == '\n')) s++;
	while (e > s && (raw[e - 1u] == ' ' || raw[e - 1u] == '\t' || raw[e - 1u] == '\r' || raw[e - 1u] == '\n')) e--;
	size_t n = e - s;
	if (n < 2u || n + 1u > cap || raw[s] != '{' || raw[e - 1u] != '}') {
		snprintf(out, cap, "{\"status\":\"unavailable\"}");
		return false;
	}
	for (size_t i = 0u; i < n; i++) {
		unsigned char c = (unsigned char)raw[s + i];
		if (c < 0x20u || c == 0x7fu) {
			snprintf(out, cap, "{\"status\":\"unavailable\"}");
			return false;
		}
		out[i] = (char)c;
	}
	out[n] = '\0';
	return true;
}

static inline __attribute__((unused)) bool
rw_fpdec_is_req_filename(const char *name)
{
	static const size_t k_pfx = sizeof(RW_FPDEC_REQ_PREFIX) - 1u;
	if (name == NULL) return false;
	size_t n = strlen(name);
	if (n <= k_pfx || n > 96u) return false;
	if (strncmp(name, RW_FPDEC_REQ_PREFIX, k_pfx) != 0) return false;
	for (size_t i = k_pfx; i < n; i++) {
		unsigned char c = (unsigned char)name[i];
		bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
		          (c >= 'A' && c <= 'Z') || c == '_' || c == '-' || c == '.';
		if (!ok) return false;
	}
	return true;
}

static inline __attribute__((unused)) bool
rw_fpdec_normalize_bundle_path(const char *apps_root, const char *raw, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) out[0] = '\0';
	if (apps_root == NULL || apps_root[0] != '/' || raw == NULL || out == NULL || cap < 32u) {
		return false;
	}
	size_t rlen = strlen(raw);
	while (rlen > 0u && (raw[rlen - 1u] == '\n' || raw[rlen - 1u] == '\r' ||
	                     raw[rlen - 1u] == ' ' || raw[rlen - 1u] == '\t')) {
		rlen--;
	}
	while (rlen > 1u && raw[rlen - 1u] == '/') rlen--;
	if (rlen < 6u || rlen >= 1024u) return false;

	for (size_t i = 0u; i < rlen; i++) {
		unsigned char c = (unsigned char)raw[i];
		if (c < 0x20u || c == 0x7fu || c == '\\') return false;
	}

	size_t root_len = strlen(apps_root);
	while (root_len > 1u && apps_root[root_len - 1u] == '/') root_len--;

	static const char k_priv_root[] = "/private/var/containers/Bundle/Application";
	static const char k_var_pfx[]   = "/var/containers/Bundle/Application/";
	const char *rel = NULL;
	size_t rel_len = 0u;
	if (rlen > root_len + 1u && memcmp(raw, apps_root, root_len) == 0 && raw[root_len] == '/') {
		rel = raw + root_len + 1u;
		rel_len = rlen - root_len - 1u;
	} else if (root_len == sizeof(k_priv_root) - 1u &&
	           memcmp(apps_root, k_priv_root, sizeof(k_priv_root) - 1u) == 0 &&
	           rlen > sizeof(k_var_pfx) - 1u &&
	           memcmp(raw, k_var_pfx, sizeof(k_var_pfx) - 1u) == 0) {
		rel = raw + (sizeof(k_var_pfx) - 1u);
		rel_len = rlen - (sizeof(k_var_pfx) - 1u);
	} else {
		return false;
	}

	if (rel_len < 5u) return false;
	/* Reject empty segments, "." or ".." anywhere in rel */
	size_t seg_start = 0u;
	for (size_t i = 0u; i <= rel_len; i++) {
		if (i == rel_len || rel[i] == '/') {
			size_t slen = i - seg_start;
			if (slen == 0u) return false;
			if (slen == 1u && rel[seg_start] == '.') return false;
			if (slen == 2u && rel[seg_start] == '.' && rel[seg_start + 1u] == '.') return false;
			seg_start = i + 1u;
		}
	}

	if (root_len + 1u + rel_len + 1u > cap) return false;
	memcpy(out, apps_root, root_len);
	out[root_len] = '/';
	memcpy(out + root_len + 1u, rel, rel_len);
	out[root_len + 1u + rel_len] = '\0';
	if (!rw_fpdec_ends_with_ci(out, ".app")) {
		out[0] = '\0';
		return false;
	}
	return true;
}
/* END RW_V58_FPDEC_WATCH_LOGIC */

static volatile sig_atomic_t g_stop = 0;
static volatile uint64_t g_ani_tmp_seq = 0ULL;

static void
handle_signal(int sig)
{
	(void)sig;
	g_stop = 1;
}

static int64_t
rw_ani_monotonic_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
		return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
	}
	return (int64_t)time(NULL) * 1000LL;
}

static NSString *
rw_safe_nsstr(const char *s, NSString *fallback)
{
	if (s != NULL && s[0] != '\0') {
		NSString *ns = [NSString stringWithUTF8String:s];
		if (ns != nil) return ns;
	}
	return fallback != nil ? fallback : @"";
}

static std::string
rw_json_escape(const std::string &s)
{
	std::string out;
	out.reserve(s.size() + 8u);
	for (unsigned char c : s) {
		if (c == '"') out += "\\\"";
		else if (c == '\\') out += "\\\\";
		else if (c == '\n') out += "\\n";
		else if (c == '\r') out += "\\r";
		else if (c == '\t') out += "\\t";
		else if (c < 0x20u || c == 0x7fu) {
			char esc[8];
			snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
			out += esc;
		} else {
			out.push_back((char)c);
		}
	}
	return out;
}

static void
rw_set_socket_flags(int fd)
{
	if (fd < 0) return;
	(void)fcntl(fd, F_SETFD, FD_CLOEXEC);
#ifdef SO_NOSIGPIPE
	int one = 1;
	(void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
}

static std::string
iso_utc_now(void)
{
	time_t t = time(NULL);
	struct tm g;
	gmtime_r(&t, &g);
	char buf[32];
	strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &g);
	return std::string(buf);
}

static std::string
bytes_to_hex(const uint8_t *data, size_t len, bool upper)
{
	const char *hd = upper ? "0123456789ABCDEF" : "0123456789abcdef";
	std::string out;
	out.reserve(len * 2u);
	for (size_t i = 0; i < len; i++) {
		out.push_back(hd[data[i] >> 4]);
		out.push_back(hd[data[i] & 0x0fu]);
	}
	return out;
}

static bool
hex_to_bytes(const char *hex, uint8_t *out, size_t want_len)
{
	if (!hex || strlen(hex) != want_len * 2u) {
		return false;
	}
	for (size_t i = 0; i < want_len; i++) {
		unsigned v = 0;
		char pair[3] = { hex[i * 2u], hex[i * 2u + 1u], '\0' };
		char *end = NULL;
		v = (unsigned)strtoul(pair, &end, 16);
		if (end != pair + 2) {
			return false;
		}
		out[i] = (uint8_t)v;
	}
	return true;
}

static bool
atomic_write_file(const std::string &path, const void *data, size_t len, mode_t mode)
{
	uint64_t seq = __atomic_fetch_add(&g_ani_tmp_seq, 1ULL, __ATOMIC_RELAXED) + 1ULL;
	char suffix[48];
	snprintf(suffix, sizeof(suffix), ".%ld.%llu.tmp", (long)getpid(), (unsigned long long)seq);
	std::string tmp = path + suffix;
	int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
	if (fd < 0) {
		return false;
	}
	const uint8_t *p = (const uint8_t *)data;
	size_t written = 0;
	while (written < len) {
		ssize_t n = write(fd, p + written, len - written);
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) {
			close(fd);
			unlink(tmp.c_str());
			return false;
		}
		written += (size_t)n;
	}
	bool ok = (fchmod(fd, mode) == 0 && fsync(fd) == 0);
	if (close(fd) != 0) ok = false;
	if (!ok || rename(tmp.c_str(), path.c_str()) != 0) {
		unlink(tmp.c_str());
		return false;
	}
	return true;
}

static bool
read_whole_file(const std::string &path, std::vector<uint8_t> &out, size_t max_bytes)
{
	int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0) {
		return false;
	}
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || (size_t)st.st_size > max_bytes) {
		close(fd);
		return false;
	}
	out.resize((size_t)st.st_size);
	size_t got = 0;
	while (got < out.size()) {
		ssize_t n = read(fd, out.data() + got, out.size() - got);
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) {
			close(fd);
			out.clear();
			return false;
		}
		got += (size_t)n;
	}
	close(fd);
	return true;
}

/* ============================================================================
 * NSURLSession HTTPS Client (Apple Root CA Trust via Security.framework)
 * ============================================================================ */

static NSURLSession *
rw_apple_tls_session(void)
{
	static NSURLSession *sess = nil;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
		cfg.timeoutIntervalForRequest = 10.0;
		cfg.timeoutIntervalForResource = 20.0;
		cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
		cfg.HTTPShouldUsePipelining = NO;
		cfg.HTTPShouldSetCookies = NO;
		cfg.HTTPCookieStorage = nil;
		cfg.URLCache = nil;
		cfg.HTTPMaximumConnectionsPerHost = 4;
		sess = [NSURLSession sessionWithConfiguration:cfg];
	});
	return sess;
}

static pthread_mutex_t g_apple_http_mu = PTHREAD_MUTEX_INITIALIZER;

static NSData *
https_apple_ipv4(NSString *method, NSString *urlStr, NSDictionary *hdrs, NSData *body, long *statusOut)
{
	if (statusOut) *statusOut = 0;
	NSURL *u = [NSURL URLWithString:urlStr];
	NSString *scheme = u.scheme.lowercaseString;
	NSString *host = u.host;
	if (!u || ![scheme isEqualToString:@"https"] || !host.length) return nil;
	/* Strict Apple-only endpoint guard */
	if (![host.lowercaseString hasSuffix:@".apple.com"]) {
		fprintf(stderr, "[redwood_anisetted] REFUSE non-apple host: %s\n", host.UTF8String);
		return nil;
	}

	NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:u];
	req.HTTPMethod = method;
	req.HTTPBody = body;
	req.timeoutInterval = 15.0;
	if ([req respondsToSelector:@selector(setAssumesHTTP3Capable:)]) {
		req.assumesHTTP3Capable = NO;
	}
	for (NSString *k in hdrs) {
		id v = hdrs[k];
		if ([k isKindOfClass:[NSString class]] && [v isKindOfClass:[NSString class]]) {
			[req setValue:(NSString *)v forHTTPHeaderField:k];
		}
	}

	__block NSData *respData = nil;
	__block long respStatus = 0;
	__block bool timedOut = false;
	__block NSError *respErr = nil;
	dispatch_semaphore_t sem = dispatch_semaphore_create(0);
	NSURLSessionDataTask *task = [rw_apple_tls_session() dataTaskWithRequest:req
	    completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
		long st = 0;
		if ([resp isKindOfClass:[NSHTTPURLResponse class]]) {
			st = ((NSHTTPURLResponse *)resp).statusCode;
		}
		NSData *kept = (data.length > 0 && data.length <= 1048576u) ? [data copy] : nil;
		pthread_mutex_lock(&g_apple_http_mu);
		if (!timedOut) {
			respStatus = st;
			respData = kept;
			respErr = err;
		}
		pthread_mutex_unlock(&g_apple_http_mu);
		dispatch_semaphore_signal(sem);
	}];
	if (task == nil) return nil;
	[task resume];

	int64_t deadline = rw_ani_monotonic_ms() + 22000LL;
	long wait_rc = -1;
	while (!g_stop) {
		int64_t rem = deadline - rw_ani_monotonic_ms();
		if (rem <= 0) break;
		int64_t slice_ms = rem < 250LL ? rem : 250LL;
		if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, slice_ms * NSEC_PER_MSEC)) == 0) {
			wait_rc = 0;
			break;
		}
	}

	NSData *outData = nil;
	long outStatus = 0;
	NSError *outErr = nil;
	pthread_mutex_lock(&g_apple_http_mu);
	if (wait_rc != 0) {
		timedOut = true;
		respData = nil;
		respErr = nil;
	} else {
		outData = respData;
		outStatus = respStatus;
		outErr = respErr;
	}
	pthread_mutex_unlock(&g_apple_http_mu);

	if (wait_rc != 0) {
		[task cancel];
		fprintf(stderr, "[redwood_anisetted] HTTPS %s %s %s\n",
		    method.UTF8String, host.UTF8String, g_stop ? "cancelled" : "timed out");
		return nil;
	}
	if (outErr != nil && outStatus == 0) {
		fprintf(stderr, "[redwood_anisetted] HTTPS %s %s error: %s\n",
		    method.UTF8String, host.UTF8String, outErr.localizedDescription.UTF8String);
		return nil;
	}
	if (statusOut) *statusOut = outStatus;
	return outData;
}

@interface RWAniNoRedirectDelegate : NSObject <NSURLSessionTaskDelegate>
@end

@implementation RWAniNoRedirectDelegate
- (void)URLSession:(NSURLSession *)session
              task:(NSURLSessionTask *)task
willPerformHTTPRedirection:(NSHTTPURLResponse *)response
        newRequest:(NSURLRequest *)request
 completionHandler:(void (^)(NSURLRequest * _Nullable))completionHandler
{
	(void)session;
	(void)task;
	(void)response;
	(void)request;
	if (completionHandler != nil) {
		completionHandler(nil);
	}
}
@end

static NSURLSession *
rw_apple_no_redir_session(void)
{
	static NSURLSession *sess = nil;
	static RWAniNoRedirectDelegate *del = nil;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
		cfg.timeoutIntervalForRequest = 10.0;
		cfg.timeoutIntervalForResource = 20.0;
		cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
		cfg.HTTPShouldUsePipelining = NO;
		cfg.HTTPShouldSetCookies = NO;
		cfg.HTTPCookieStorage = nil;
		cfg.URLCache = nil;
		cfg.HTTPMaximumConnectionsPerHost = 4;
		del = [[RWAniNoRedirectDelegate alloc] init];
		sess = [NSURLSession sessionWithConfiguration:cfg delegate:del delegateQueue:nil];
	});
	return sess;
}

static NSData *
https_apple_ex3(NSString *method, NSString *urlStr, NSDictionary *hdrs, NSData *body,
    long *statusOut, NSDictionary *__autoreleasing *respHdrsOut, bool allow_mzstatic,
    bool fresh_session)
{
	if (statusOut) *statusOut = 0;
	if (respHdrsOut) *respHdrsOut = nil;
	NSURL *u = [NSURL URLWithString:urlStr];
	NSString *scheme = u.scheme.lowercaseString;
	NSString *host = u.host;
	if (!u || ![scheme isEqualToString:@"https"] || !host.length) return nil;
	NSString *hostL = host.lowercaseString;
	bool hostOk = [hostL hasSuffix:@".apple.com"] ||
	    (allow_mzstatic && ([hostL isEqualToString:@"mzstatic.com"] || [hostL hasSuffix:@".mzstatic.com"]));
	if (!hostOk) {
		fprintf(stderr, "[redwood_anisetted] REFUSE non-apple host: %s\n", host.UTF8String);
		return nil;
	}

	NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:u];
	req.HTTPMethod = method;
	req.HTTPBody = body;
	req.timeoutInterval = 15.0;
	if ([req respondsToSelector:@selector(setAssumesHTTP3Capable:)]) {
		req.assumesHTTP3Capable = NO;
	}
	for (NSString *k in hdrs) {
		id v = hdrs[k];
		if ([k isKindOfClass:[NSString class]] && [v isKindOfClass:[NSString class]]) {
			[req setValue:(NSString *)v forHTTPHeaderField:k];
		}
	}

	NSURLSession *oneSess = nil;
	NSURLSession *sess = nil;
	if (fresh_session) {
		NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
		cfg.timeoutIntervalForRequest = 10.0;
		cfg.timeoutIntervalForResource = 20.0;
		cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
		cfg.HTTPShouldUsePipelining = NO;
		cfg.HTTPShouldSetCookies = NO;
		cfg.HTTPCookieStorage = nil;
		cfg.URLCache = nil;
		cfg.HTTPMaximumConnectionsPerHost = 1;
		RWAniNoRedirectDelegate *oneDel = [[RWAniNoRedirectDelegate alloc] init];
		oneSess = [NSURLSession sessionWithConfiguration:cfg delegate:oneDel delegateQueue:nil];
		sess = oneSess;
	} else {
		sess = rw_apple_no_redir_session();
	}
	if (sess == nil) {
		return nil;
	}

	__block NSData *respData = nil;
	__block long respStatus = 0;
	__block NSDictionary *respHdrs = nil;
	__block bool timedOut = false;
	__block NSError *respErr = nil;
	dispatch_semaphore_t sem = dispatch_semaphore_create(0);
	NSURLSessionDataTask *task = [sess dataTaskWithRequest:req
	    completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
		long st = 0;
		NSDictionary *rh = nil;
		if ([resp isKindOfClass:[NSHTTPURLResponse class]]) {
			NSHTTPURLResponse *hr = (NSHTTPURLResponse *)resp;
			st = hr.statusCode;
			rh = hr.allHeaderFields;
		}
		NSData *kept = (data.length > 0 && data.length <= 1048576u) ? [data copy] : nil;
		pthread_mutex_lock(&g_apple_http_mu);
		if (!timedOut) {
			respStatus = st;
			respData = kept;
			respHdrs = rh;
			respErr = err;
		}
		pthread_mutex_unlock(&g_apple_http_mu);
		dispatch_semaphore_signal(sem);
	}];
	if (task == nil) {
		if (oneSess != nil) {
			[oneSess invalidateAndCancel];
		}
		return nil;
	}
	[task resume];

	int64_t deadline = rw_ani_monotonic_ms() + 22000LL;
	long wait_rc = -1;
	while (!g_stop) {
		int64_t rem = deadline - rw_ani_monotonic_ms();
		if (rem <= 0) break;
		int64_t slice_ms = rem < 250LL ? rem : 250LL;
		if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, slice_ms * NSEC_PER_MSEC)) == 0) {
			wait_rc = 0;
			break;
		}
	}

	NSData *outData = nil;
	long outStatus = 0;
	NSDictionary *outHdrs = nil;
	NSError *outErr = nil;
	pthread_mutex_lock(&g_apple_http_mu);
	if (wait_rc != 0) {
		timedOut = true;
		respData = nil;
		respHdrs = nil;
		respErr = nil;
	} else {
		outData = respData;
		outStatus = respStatus;
		outHdrs = respHdrs;
		outErr = respErr;
	}
	pthread_mutex_unlock(&g_apple_http_mu);

	if (wait_rc != 0) {
		[task cancel];
		if (oneSess != nil) {
			[oneSess invalidateAndCancel];
		}
		fprintf(stderr, "[redwood_anisetted] HTTPS %s %s %s\n",
		    method.UTF8String, host.UTF8String, g_stop ? "cancelled" : "timed out");
		return nil;
	}
	if (oneSess != nil) {
		[oneSess finishTasksAndInvalidate];
	}
	if (outErr != nil && outStatus == 0) {
		fprintf(stderr, "[redwood_anisetted] HTTPS %s %s error: %s\n",
		    method.UTF8String, host.UTF8String, outErr.localizedDescription.UTF8String);
		return nil;
	}
	if (statusOut) *statusOut = outStatus;
	if (respHdrsOut) *respHdrsOut = outHdrs;
	return outData;
}

static NSData *
https_apple_ex2(NSString *method, NSString *urlStr, NSDictionary *hdrs, NSData *body,
    long *statusOut, NSDictionary *__autoreleasing *respHdrsOut, bool allow_mzstatic)
{
	return https_apple_ex3(method, urlStr, hdrs, body, statusOut, respHdrsOut, allow_mzstatic, false);
}

static NSData *
https_apple_ex(NSString *method, NSString *urlStr, NSDictionary *hdrs, NSData *body,
    long *statusOut, NSDictionary *__autoreleasing *respHdrsOut)
{
	return https_apple_ex2(method, urlStr, hdrs, body, statusOut, respHdrsOut, false);
}

static uint64_t
rw_ani_fnv64_pair(const std::string &a, const std::string &b)
{
	uint64_t h = 14695981039346656037ULL;
	for (unsigned char c : a) {
		h ^= c;
		h *= 1099511628211ULL;
	}
	h ^= 0xffu;
	h *= 1099511628211ULL;
	for (unsigned char c : b) {
		h ^= c;
		h *= 1099511628211ULL;
	}
	return h;
}

/* AES-256-GCM encrypted Configurator cs=0 session (persisted 0600 in state_dir) */
struct CfgStoreSession {
	uint64_t dsid = 0ULL;
	std::string guid;
	std::string storefront;
	std::string purchase_url;
	std::string password_token;
	std::string cookie_header;
	int64_t created_ms = 0LL;
	int64_t created_epoch_sec = 0LL;

	void wipe() {
		created_ms = 0LL;
		created_epoch_sec = 0LL;
		if (!password_token.empty()) {
			mbedtls_platform_zeroize(password_token.data(), password_token.size());
			password_token.clear();
		}
		if (!cookie_header.empty()) {
			mbedtls_platform_zeroize(cookie_header.data(), cookie_header.size());
			cookie_header.clear();
		}
	}
};

struct CfgWipeStr {
	std::string &s;
	~CfgWipeStr() {
		if (!s.empty()) {
			mbedtls_platform_zeroize(s.data(), s.size());
			s.clear();
		}
	}
};

static void __attribute__((format(printf, 1, 2)))
rw_ani_diag_log(const char *fmt, ...)
{
	char buf[1024];
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(buf, sizeof(buf) - 1u, fmt, ap);
	va_end(ap);
	if (n <= 0) {
		return;
	}
	size_t len = ((size_t)n < sizeof(buf) - 1u) ? (size_t)n : (sizeof(buf) - 2u);
	if (buf[len - 1u] != '\n') {
		buf[len++] = '\n';
	}
	buf[len] = '\0';
	fwrite(buf, 1u, len, stderr);
	int fd = open("/private/var/tmp/appstore_diag.log",
	    O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0666);
	if (fd >= 0) {
		(void)fchmod(fd, 0666);
		size_t off = 0u;
		while (off < len) {
			ssize_t w = write(fd, buf + off, len - off);
			if (w < 0 && errno == EINTR) continue;
			if (w <= 0) break;
			off += (size_t)w;
		}
		close(fd);
	}
}

struct CfgCookie {
	std::string name;
	std::string value;
	std::string domain;
	std::string path;
	bool host_only = true;
	time_t expires = 0;

	void wipe() {
		if (!value.empty()) {
			mbedtls_platform_zeroize(value.data(), value.size());
			value.clear();
		}
	}
};

static std::string
rw_cfg_sanitize_body_snippet(NSData *body)
{
	if (body.length == 0u) {
		return "empty";
	}
	const uint8_t *p = (const uint8_t *)body.bytes;
	size_t n = body.length;
	std::string out;
	out.reserve(128u);
	unsigned digits_run = 0u;
	for (size_t i = 0u; i < n && out.size() < 120u; i++) {
		unsigned char c = p[i];
		if (c == '\r' || c == '\n' || c == '\t') {
			c = ' ';
		} else if (c < 0x20u || c >= 0x7fu) {
			continue;
		}
		if (c >= '0' && c <= '9') {
			digits_run++;
			if (digits_run > 5u) {
				continue;
			}
		} else {
			digits_run = 0u;
		}
		if (c == '"') c = '\'';
		out.push_back((char)c);
	}
	return out.empty() ? "binary" : out;
}

static bool
rw_cfg_is_apple_cookie_domain(const char *domain)
{
	if (domain == NULL || domain[0] == '\0') {
		return false;
	}
	const char *d = (domain[0] == '.') ? (domain + 1) : domain;
	if (rw_store_str_eq_ci(d, "apple.com")) {
		return true;
	}
	size_t len = strlen(d);
	static const char kSuf[] = ".apple.com";
	size_t slen = sizeof(kSuf) - 1u;
	return len > slen && rw_store_str_eq_ci(d + (len - slen), kSuf);
}

static void
rw_cfg_cookies_update(std::vector<CfgCookie> &jar, NSDictionary *respHdrs, NSURL *url)
{
	if (respHdrs == nil || url == nil || url.host.UTF8String == NULL) {
		return;
	}
	NSArray<NSHTTPCookie *> *cks = [NSHTTPCookie cookiesWithResponseHeaderFields:respHdrs forURL:url];
	if (cks.count == 0u) {
		return;
	}
	time_t now = time(NULL);
	const char *reqHost = url.host.UTF8String;
	for (NSHTTPCookie *c in cks) {
		if (!c.name.length || c.name.UTF8String == NULL || c.value == nil || c.value.UTF8String == NULL) {
			continue;
		}
		std::string nm = c.name.UTF8String;
		std::string val = c.value.UTF8String;
		std::string dom = (c.domain.length > 0u && c.domain.UTF8String != NULL)
		    ? c.domain.lowercaseString.UTF8String : reqHost;
		std::string pth = (c.path.length > 0u && c.path.UTF8String != NULL)
		    ? c.path.UTF8String : "/";
		bool host_only = !dom.empty() && dom[0] != '.';
		if (!rw_cfg_is_apple_cookie_domain(dom.c_str()) ||
		    !rw_cfg_cookie_domain_matches(reqHost, dom.c_str(), host_only)) {
			if (!val.empty()) mbedtls_platform_zeroize(val.data(), val.size());
			continue;
		}
		time_t exp = 0;
		bool expired = false;
		if (!c.isSessionOnly && c.expiresDate != nil) {
			double ts = [c.expiresDate timeIntervalSince1970];
			exp = (ts > 1.0) ? (time_t)ts : 1;
			if (exp <= now) {
				expired = true;
			}
		}
		for (auto it = jar.begin(); it != jar.end(); ) {
			if (it->name == nm && it->domain == dom && it->path == pth) {
				it->wipe();
				it = jar.erase(it);
			} else {
				++it;
			}
		}
		if (expired || jar.size() >= 256u) {
			if (!val.empty()) mbedtls_platform_zeroize(val.data(), val.size());
			continue;
		}
		CfgCookie ck;
		ck.name = std::move(nm);
		ck.value = std::move(val);
		ck.domain = std::move(dom);
		ck.path = std::move(pth);
		ck.host_only = host_only;
		ck.expires = exp;
		jar.push_back(std::move(ck));
	}
}

static NSString *
rw_cfg_cookie_header(const std::vector<CfgCookie> &jar, NSURL *url, std::string *names_out = NULL)
{
	if (names_out != NULL) {
		names_out->clear();
	}
	if (jar.empty() || url == nil || url.host.UTF8String == NULL) {
		return nil;
	}
	const char *host = url.host.UTF8String;
	const char *path = (url.path.length > 0u && url.path.UTF8String != NULL) ? url.path.UTF8String : "/";
	time_t now = time(NULL);
	std::vector<const CfgCookie *> matches;
	for (const auto &ck : jar) {
		if (ck.expires != 0 && ck.expires <= now) {
			continue;
		}
		if (rw_cfg_cookie_domain_matches(host, ck.domain.c_str(), ck.host_only) &&
		    rw_cfg_cookie_path_matches(path, ck.path.c_str())) {
			matches.push_back(&ck);
		}
	}
	if (matches.empty()) {
		return nil;
	}
	std::stable_sort(matches.begin(), matches.end(), [](const CfgCookie *a, const CfgCookie *b) {
		return a->path.size() > b->path.size();
	});
	NSMutableString *hdr = [NSMutableString string];
	for (const CfgCookie *ck : matches) {
		if (hdr.length > 0u) [hdr appendString:@"; "];
		[hdr appendFormat:@"%s=%s", ck->name.c_str(), ck->value.c_str()];
		if (names_out != NULL) {
			if (!names_out->empty()) names_out->push_back(',');
			*names_out += ck->name;
		}
	}
	return hdr.length > 0u ? hdr : nil;
}

struct CfgAuthJob {
	std::string apple_id;
	std::string password;
	std::string twofa_code;
	std::string resume_auth_url;
	std::vector<CfgCookie> seed_cookies;
	std::unique_ptr<apple_auth::SapSession> sap;
	uint64_t dsid_hint = 0ULL;
	std::string storefront_hint;
	uint64_t cred_fp = 0ULL;

	~CfgAuthJob() {
		if (!twofa_code.empty()) {
			mbedtls_platform_zeroize(twofa_code.data(), twofa_code.size());
			twofa_code.clear();
		}
		if (!password.empty()) {
			mbedtls_platform_zeroize(password.data(), password.size());
			password.clear();
		}
		if (!apple_id.empty()) {
			mbedtls_platform_zeroize(apple_id.data(), apple_id.size());
			apple_id.clear();
		}
		for (auto &ck : seed_cookies) {
			ck.wipe();
		}
		seed_cookies.clear();
	}
};

struct PendingCfg2FA {
	bool active = false;
	uint64_t dsid_hint = 0ULL;
	std::string apple_id;
	std::string password;
	std::string storefront_hint;
	std::string auth_url;
	std::vector<CfgCookie> cookies;
	std::unique_ptr<apple_auth::SapSession> sap;
	int64_t created_ms = 0LL;

	void wipe() {
		active = false;
		dsid_hint = 0ULL;
		created_ms = 0LL;
		if (!password.empty()) {
			mbedtls_platform_zeroize(password.data(), password.size());
			password.clear();
		}
		if (!apple_id.empty()) {
			mbedtls_platform_zeroize(apple_id.data(), apple_id.size());
			apple_id.clear();
		}
		for (auto &ck : cookies) {
			ck.wipe();
		}
		cookies.clear();
		storefront_hint.clear();
		auth_url.clear();
		sap.reset();
	}
};

struct Gsa2FASrpResult {
	std::string id_tok;
	std::string trusted_url;
	std::string secondary_url;
	std::string au;
	long hsc = 0L;
	long sess_status = 0L;
	bool already_sent = false;
	std::string err;
	int http_status = 503;

	void wipe() {
		if (!id_tok.empty()) {
			mbedtls_platform_zeroize(id_tok.data(), id_tok.size());
			id_tok.clear();
		}
		trusted_url.clear();
		secondary_url.clear();
		au.clear();
		hsc = 0L;
		sess_status = 0L;
		already_sent = false;
		err.clear();
		http_status = 503;
	}

	~Gsa2FASrpResult() {
		if (!id_tok.empty()) {
			mbedtls_platform_zeroize(id_tok.data(), id_tok.size());
			id_tok.clear();
		}
	}
};

/* ============================================================================
 * Persistent Clean-Room ADI State Manager
 * ============================================================================ */

struct AnisetteState {
	pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
	std::string state_dir = RW_ANI_DEFAULT_STATE_DIR;
	apple_auth::HardwareId hw{};
	std::string device_id;
	std::string local_user_hash;
	std::string store_guid;
	std::string routing_info = RW_ANI_DEFAULT_RINFO;
	std::unique_ptr<apple_auth::Profile> profile;
	std::unique_ptr<apple_auth::Profile> store_profile;
	std::unordered_map<uint64_t, std::unique_ptr<apple_auth::Profile>> md_profiles;
	std::unordered_map<uint64_t, CfgStoreSession> cfg_sessions;
	PendingCfg2FA cfg_pending_2fa;
	uint64_t cfg_latest_dsid = 0ULL;
	std::string cfg_bag_auth_url;
	std::string cfg_bag_sap_cert_url;
	std::string cfg_bag_sap_setup_url;
	bool cfg_in_flight = false;
	uint64_t cfg_in_flight_dsid = 0ULL;
	int64_t cfg_in_flight_since_ms = 0LL;
	uint64_t cfg_last_cred_fp = 0ULL;
	int64_t cfg_last_cred_ms = 0LL;
	bool cfg_last_cred_ok = false;
	std::string cfg_last_outcome = "none";
	rw_prov_slot_meta_t prov_meta[RW_ANI_MAX_PROV_SESSIONS] = {};
	std::unique_ptr<apple_auth::ProvisioningSession> prov_sessions[RW_ANI_MAX_PROV_SESSIONS];
	uint32_t next_prov_sid = 1u;
	rw_ani_backoff_t gsa_backoff = { 0u, 0LL };
	rw_ani_backoff_t store_backoff = { 0u, 0LL };

	std::string meta_path(void) const { return state_dir + "/state.json"; }
	std::string prof_path(void) const { return state_dir + "/profile.bin"; }
	std::string store_prof_path(void) const { return state_dir + "/store_profile.bin"; }
	std::string cfg_sess_key_path(void) const { return state_dir + "/cfg_sess.key"; }
	std::string cfg_sess_path(void) const { return state_dir + "/cfg_sess.enc"; }
	std::string md_prof_path(uint64_t dsid) const {
		char buf[128];
		snprintf(buf, sizeof(buf), "/md_%llu.bin", (unsigned long long)dsid);
		return state_dir + std::string(buf);
	}

	bool ensure_cfg_sess_key_locked(apple_auth::Bytes &key_out) const {
		key_out.clear();
		(void)mkdir("/private/var/hakios_sapd", 0755);
		(void)mkdir(state_dir.c_str(), 0700);
		(void)chmod(state_dir.c_str(), 0700);
		if (read_whole_file(cfg_sess_key_path(), key_out, 256u) &&
		    key_out.size() == apple_auth::session_key_size) {
			return true;
		}
		if (!key_out.empty()) {
			mbedtls_platform_zeroize(key_out.data(), key_out.size());
			key_out.clear();
		}
		key_out = apple_auth::generate_session_key();
		if (key_out.size() != apple_auth::session_key_size ||
		    !atomic_write_file(cfg_sess_key_path(), key_out.data(), key_out.size(), 0600)) {
			if (!key_out.empty()) {
				mbedtls_platform_zeroize(key_out.data(), key_out.size());
				key_out.clear();
			}
			return false;
		}
		return true;
	}

	bool save_cfg_sessions_locked(void) const {
		if (cfg_sessions.empty()) {
			unlink(cfg_sess_path().c_str());
			return true;
		}
		apple_auth::Bytes key;
		if (!ensure_cfg_sess_key_locked(key)) {
			return false;
		}
		int64_t now_ms = rw_ani_monotonic_ms();
		int64_t now_epoch = (int64_t)time(NULL);
		std::vector<uint8_t> plain;
		@autoreleasepool {
			NSMutableArray *arr = [NSMutableArray arrayWithCapacity:cfg_sessions.size()];
			for (const auto &kv : cfg_sessions) {
				const CfgStoreSession &s = kv.second;
				if (s.dsid == 0ULL || s.password_token.empty() ||
				    rw_cfg_session_is_expired(now_ms, s.created_ms, RW_ANI_CFG_SESSION_TTL_MS)) {
					continue;
				}
				int64_t ep = s.created_epoch_sec > 0LL ? s.created_epoch_sec : now_epoch;
				NSDictionary *entry = @{
					@"dsid": @(s.dsid),
					@"guid": rw_safe_nsstr(s.guid.c_str(), @""),
					@"storefront": rw_safe_nsstr(s.storefront.c_str(), @""),
					@"purchase_url": rw_safe_nsstr(s.purchase_url.c_str(), @""),
					@"passwordToken": rw_safe_nsstr(s.password_token.c_str(), @""),
					@"cookie": rw_safe_nsstr(s.cookie_header.c_str(), @""),
					@"created_epoch_sec": @(ep),
				};
				[arr addObject:entry];
			}
			if (arr.count == 0u) {
				mbedtls_platform_zeroize(key.data(), key.size());
				unlink(cfg_sess_path().c_str());
				return true;
			}
			NSDictionary *root = @{
				@"v": @1,
				@"latest_dsid": @(cfg_latest_dsid),
				@"sessions": arr,
			};
			NSData *jd = [NSJSONSerialization dataWithJSONObject:root options:0 error:nil];
			if (jd.length > 0u) {
				const uint8_t *jb = (const uint8_t *)jd.bytes;
				plain.assign(jb, jb + jd.length);
			}
		}
		if (plain.empty()) {
			mbedtls_platform_zeroize(key.data(), key.size());
			return false;
		}
		bool ok = false;
		try {
			apple_auth::Bytes enc = apple_auth::encrypt_session(
			    apple_auth::ByteView(plain.data(), plain.size()),
			    apple_auth::ByteView(key.data(), key.size()));
			if (!enc.empty()) {
				ok = atomic_write_file(cfg_sess_path(), enc.data(), enc.size(), 0600);
			}
		} catch (const std::exception &e) {
			fprintf(stderr, "[redwood_anisetted] save_cfg_sessions encrypt error: %s\n", e.what());
			ok = false;
		}
		mbedtls_platform_zeroize(plain.data(), plain.size());
		mbedtls_platform_zeroize(key.data(), key.size());
		return ok;
	}

	void load_cfg_sessions_locked(void) {
		apple_auth::Bytes key;
		std::vector<uint8_t> enc;
		if (!read_whole_file(cfg_sess_key_path(), key, 256u) ||
		    key.size() != apple_auth::session_key_size ||
		    !read_whole_file(cfg_sess_path(), enc, 524288u)) {
			if (!key.empty()) mbedtls_platform_zeroize(key.data(), key.size());
			return;
		}
		apple_auth::Bytes plain;
		try {
			plain = apple_auth::decrypt_session(
			    apple_auth::ByteView(enc.data(), enc.size()),
			    apple_auth::ByteView(key.data(), key.size()));
		} catch (const std::exception &e) {
			fprintf(stderr, "[redwood_anisetted] persisted cfg_sessions decrypt error (%s), unlinking\n", e.what());
			unlink(cfg_sess_path().c_str());
			mbedtls_platform_zeroize(key.data(), key.size());
			return;
		}
		mbedtls_platform_zeroize(key.data(), key.size());
		if (plain.empty()) {
			fprintf(stderr, "[redwood_anisetted] persisted cfg_sessions invalid/tampered, unlinking\n");
			unlink(cfg_sess_path().c_str());
			return;
		}
		int64_t now_ms = rw_ani_monotonic_ms();
		int64_t now_epoch = (int64_t)time(NULL);
		size_t loaded_cnt = 0u;
		bool any_expired = false;
		@autoreleasepool {
			NSData *jd = [NSData dataWithBytesNoCopy:plain.data() length:plain.size() freeWhenDone:NO];
			id rootObj = [NSJSONSerialization JSONObjectWithData:jd options:0 error:nil];
			if ([rootObj isKindOfClass:[NSDictionary class]]) {
				NSDictionary *root = (NSDictionary *)rootObj;
				NSArray *arr = [root[@"sessions"] isKindOfClass:[NSArray class]] ? root[@"sessions"] : nil;
				uint64_t latest = [root[@"latest_dsid"] respondsToSelector:@selector(unsignedLongLongValue)]
				    ? [root[@"latest_dsid"] unsignedLongLongValue] : 0ULL;
				for (id item in arr) {
					if (![item isKindOfClass:[NSDictionary class]]) continue;
					NSDictionary *d = (NSDictionary *)item;
					uint64_t ds = [d[@"dsid"] respondsToSelector:@selector(unsignedLongLongValue)]
					    ? [d[@"dsid"] unsignedLongLongValue] : 0ULL;
					NSString *ptok = [d[@"passwordToken"] isKindOfClass:[NSString class]] ? d[@"passwordToken"] : nil;
					int64_t savedEp = [d[@"created_epoch_sec"] respondsToSelector:@selector(longLongValue)]
					    ? [d[@"created_epoch_sec"] longLongValue] : 0LL;
					int64_t restored_ms = 0LL;
					if (ds == 0ULL || ptok.length == 0u || ptok.UTF8String == NULL) {
						continue;
					}
					if (!rw_cfg_session_restore_created_ms(savedEp, now_epoch, now_ms,
					        RW_ANI_CFG_SESSION_TTL_MS, &restored_ms)) {
						any_expired = true;
						continue;
					}
					CfgStoreSession s;
					s.dsid = ds;
					NSString *guid = [d[@"guid"] isKindOfClass:[NSString class]] ? d[@"guid"] : @"";
					NSString *sf = [d[@"storefront"] isKindOfClass:[NSString class]] ? d[@"storefront"] : @"";
					NSString *purl = [d[@"purchase_url"] isKindOfClass:[NSString class]] ? d[@"purchase_url"] : @"";
					NSString *ck = [d[@"cookie"] isKindOfClass:[NSString class]] ? d[@"cookie"] : @"";
					s.guid = (guid.UTF8String != NULL) ? guid.UTF8String : "";
					s.storefront = (sf.UTF8String != NULL) ? sf.UTF8String : "";
					s.purchase_url = (purl.UTF8String != NULL) ? purl.UTF8String : "";
					s.password_token = ptok.UTF8String;
					s.cookie_header = (ck.UTF8String != NULL) ? ck.UTF8String : "";
					s.created_ms = restored_ms;
					s.created_epoch_sec = savedEp;
					cfg_sessions[ds] = std::move(s);
					loaded_cnt++;
				}
				if (latest != 0ULL && cfg_sessions.find(latest) != cfg_sessions.end()) {
					cfg_latest_dsid = latest;
				} else if (!cfg_sessions.empty()) {
					cfg_latest_dsid = cfg_sessions.begin()->first;
				}
			}
		}
		mbedtls_platform_zeroize(plain.data(), plain.size());
		if (any_expired) {
			(void)save_cfg_sessions_locked();
		}
		if (loaded_cnt > 0u) {
			fprintf(stderr, "[redwood_anisetted] loaded %zu persisted encrypted cfg_session(s)\n", loaded_cnt);
		}
	}

	void sweep_prov_locked(int64_t now) {
		for (size_t i = 0u; i < RW_ANI_MAX_PROV_SESSIONS; i++) {
			if (rw_prov_slot_is_expired(&prov_meta[i], now)) {
				prov_meta[i].active = false;
				prov_meta[i].session_id = 0u;
				prov_meta[i].dsid = 0ULL;
				prov_sessions[i].reset();
			}
		}
	}

	void ensure_identity_locked(void) {
		if (device_id.empty() || local_user_hash.empty()) {
			arc4random_buf(hw.data(), hw.size());
			uint8_t lu_raw[32];
			arc4random_buf(lu_raw, sizeof(lu_raw));
			local_user_hash = bytes_to_hex(lu_raw, sizeof(lu_raw), true);
			device_id = [[[NSUUID UUID] UUIDString] UTF8String];
			routing_info = RW_ANI_DEFAULT_RINFO;
		}
		if (store_guid.empty()) {
			uint8_t g_raw[6];
			arc4random_buf(g_raw, sizeof(g_raw));
			store_guid = bytes_to_hex(g_raw, sizeof(g_raw), true);
		}
	}

	bool save_meta_locked(void) const {
		NSDictionary *d = @{
			@"hw_hex": rw_safe_nsstr(bytes_to_hex(hw.data(), hw.size(), false).c_str(), @""),
			@"device_id": rw_safe_nsstr(device_id.c_str(), @""),
			@"local_user_hash": rw_safe_nsstr(local_user_hash.c_str(), @""),
			@"store_guid": rw_safe_nsstr(store_guid.c_str(), @""),
			@"rinfo": rw_safe_nsstr(routing_info.c_str(), @RW_ANI_DEFAULT_RINFO),
		};
		NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
		if (!json.length) return false;
		return atomic_write_file(meta_path(), json.bytes, json.length, 0600);
	}

	void load_from_disk_locked(void) {
		load_cfg_sessions_locked();
		std::vector<uint8_t> mb;
		if (!read_whole_file(meta_path(), mb, 16384u)) {
			return;
		}
		id obj = [NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:mb.data() length:mb.size()] options:0 error:nil];
		if (![obj isKindOfClass:[NSDictionary class]]) return;
		NSDictionary *d = (NSDictionary *)obj;
		NSString *hwHex = d[@"hw_hex"];
		NSString *devId = d[@"device_id"];
		NSString *lu = d[@"local_user_hash"];
		NSString *sg = d[@"store_guid"];
		NSString *ri = d[@"rinfo"];
		if (![hwHex isKindOfClass:[NSString class]] || ![devId isKindOfClass:[NSString class]] ||
		    ![lu isKindOfClass:[NSString class]]) {
			return;
		}
		apple_auth::HardwareId parsed_hw{};
		if (!hex_to_bytes(hwHex.UTF8String, parsed_hw.data(), parsed_hw.size())) return;
		hw = parsed_hw;
		device_id = devId.UTF8String;
		local_user_hash = lu.UTF8String;
		if ([sg isKindOfClass:[NSString class]] && sg.length > 0) {
			store_guid = sg.UTF8String;
		}
		if ([ri isKindOfClass:[NSString class]] && ri.length > 0) {
			routing_info = ri.UTF8String;
		}

		std::vector<uint8_t> pb;
		if (read_whole_file(prof_path(), pb, 65536u)) {
			try {
				auto p = apple_auth::Profile::import_file(
				    apple_auth::ByteView(pb.data(), pb.size()), hw, RW_ANI_PROFILE_NAME);
				profile = std::make_unique<apple_auth::Profile>(std::move(p));
				fprintf(stderr, "[redwood_anisetted] loaded persisted ADI profile (%zu B, rinfo=%s)\n",
				    pb.size(), routing_info.c_str());
			} catch (const std::exception &e) {
				fprintf(stderr, "[redwood_anisetted] persisted profile invalid (%s), will re-provision on demand\n", e.what());
				profile.reset();
			}
		}

		std::vector<uint8_t> spb;
		if (read_whole_file(store_prof_path(), spb, 65536u)) {
			try {
				auto sp = apple_auth::Profile::import_file(
				    apple_auth::ByteView(spb.data(), spb.size()), hw, RW_ANI_STORE_PROF_NAME);
				store_profile = std::make_unique<apple_auth::Profile>(std::move(sp));
				fprintf(stderr, "[redwood_anisetted] loaded persisted Store AMD profile (%zu B)\n", spb.size());
			} catch (const std::exception &e) {
				fprintf(stderr, "[redwood_anisetted] persisted Store profile invalid (%s), will re-provision on demand\n", e.what());
				store_profile.reset();
			}
		}
	}

	bool provision_locked(bool force_reset) {
		if (force_reset) {
			profile.reset();
			unlink(prof_path().c_str());
			rw_ani_backoff_on_success(&gsa_backoff);
		}
		if (profile) return true;
		int64_t now_ms = rw_ani_monotonic_ms();
		if (!force_reset && rw_ani_backoff_is_open(&gsa_backoff, now_ms)) {
			return false;
		}

		(void)mkdir("/private/var/hakios_sapd", 0755);
		(void)mkdir(state_dir.c_str(), 0700);
		(void)chmod(state_dir.c_str(), 0700);
		ensure_identity_locked();

		NSMutableDictionary *hdrs = [@{
			@"User-Agent": @RW_ANI_PROV_USER_AGENT,
			@"Content-Type": @"application/x-www-form-urlencoded",
			@"X-Mme-Device-Id": rw_safe_nsstr(device_id.c_str(), @""),
			@"X-Apple-I-MD-LU": rw_safe_nsstr(local_user_hash.c_str(), @""),
			@"X-MMe-Client-Info": @RW_ANI_PROV_CLIENT_INFO,
			@"X-Apple-Client-App-Name": @RW_ANI_PROV_APP_NAME,
			@"X-Apple-I-Client-Time": rw_safe_nsstr(iso_utc_now().c_str(), @""),
			@"X-Apple-I-TimeZone": @"UTC",
			@"X-Apple-Locale": @"en_US",
		} mutableCopy];

		long st = 0;
		NSData *bagData = https_apple_ipv4(@"GET", @"https://gsa.apple.com/grandslam/GsService2/lookup", hdrs, nil, &st);
		if (st != 200 || !bagData.length) {
			int64_t dms = rw_ani_backoff_on_failure(&gsa_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
			fprintf(stderr, "[redwood_anisetted] lookup failed http=%ld (backoff=%lldms)\n", st, (long long)dms);
			return false;
		}
		NSDictionary *bagPl = [NSPropertyListSerialization propertyListWithData:bagData options:0 format:NULL error:nil];
		NSDictionary *urls = [bagPl isKindOfClass:[NSDictionary class]] ? bagPl[@"urls"] : nil;
		NSString *startUrl = [urls isKindOfClass:[NSDictionary class]] ? urls[@"midStartProvisioning"] : nil;
		NSString *endUrl = [urls isKindOfClass:[NSDictionary class]] ? urls[@"midFinishProvisioning"] : nil;
		if (![startUrl isKindOfClass:[NSString class]] || !startUrl.length ||
		    ![endUrl isKindOfClass:[NSString class]] || !endUrl.length) {
			(void)rw_ani_backoff_on_failure(&gsa_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
			fprintf(stderr, "[redwood_anisetted] lookup missing provisioning URLs\n");
			return false;
		}

		hdrs[@"X-Apple-I-Client-Time"] = rw_safe_nsstr(iso_utc_now().c_str(), @"");
		NSString *startXml = @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
		    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
		    "<plist version=\"1.0\"><dict><key>Header</key><dict/><key>Request</key><dict/></dict></plist>";
		NSData *spimResp = https_apple_ipv4(@"POST", startUrl, hdrs, [startXml dataUsingEncoding:NSUTF8StringEncoding], &st);
		if (st != 200 || !spimResp.length) {
			(void)rw_ani_backoff_on_failure(&gsa_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
			fprintf(stderr, "[redwood_anisetted] midStartProvisioning failed http=%ld\n", st);
			return false;
		}
		NSDictionary *spimPl = [NSPropertyListSerialization propertyListWithData:spimResp options:0 format:NULL error:nil];
		NSDictionary *spimRespDict = [spimPl isKindOfClass:[NSDictionary class]] ? spimPl[@"Response"] : nil;
		NSString *spimB64 = [spimRespDict isKindOfClass:[NSDictionary class]] ? spimRespDict[@"spim"] : nil;
		NSData *spim = [spimB64 isKindOfClass:[NSString class]] ? [[NSData alloc] initWithBase64EncodedString:spimB64 options:0] : nil;
		if (!spim.length) {
			(void)rw_ani_backoff_on_failure(&gsa_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
			fprintf(stderr, "[redwood_anisetted] missing spim\n");
			return false;
		}

		try {
			apple_auth::ProvisioningSession ps(
			    apple_auth::ByteView((const uint8_t *)spim.bytes, spim.length),
			    hw, (uint32_t)time(NULL), apple_auth::ProfilePlatform::mac);
			std::string cpimB64 = apple_auth::base64(ps.request());

			hdrs[@"X-Apple-I-Client-Time"] = rw_safe_nsstr(iso_utc_now().c_str(), @"");
			NSString *endXml = [NSString stringWithFormat:
			    @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
			    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
			    "<plist version=\"1.0\"><dict><key>Header</key><dict/><key>Request</key><dict>"
			    "<key>cpim</key><string>%s</string></dict></dict></plist>", cpimB64.c_str()];
			NSData *endResp = https_apple_ipv4(@"POST", endUrl, hdrs, [endXml dataUsingEncoding:NSUTF8StringEncoding], &st);
			if (st != 200 || !endResp.length) {
				(void)rw_ani_backoff_on_failure(&gsa_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
				fprintf(stderr, "[redwood_anisetted] midFinishProvisioning failed http=%ld\n", st);
				return false;
			}
			NSDictionary *endPl = [NSPropertyListSerialization propertyListWithData:endResp options:0 format:NULL error:nil];
			NSDictionary *er = [endPl isKindOfClass:[NSDictionary class]] ? endPl[@"Response"] : nil;
			NSString *ptmB64 = [er isKindOfClass:[NSDictionary class]] ? er[@"ptm"] : nil;
			NSString *tkB64 = [er isKindOfClass:[NSDictionary class]] ? er[@"tk"] : nil;
			NSString *ri = [er isKindOfClass:[NSDictionary class]] ? er[@"X-Apple-I-MD-RINFO"] : nil;
			NSData *ptm = [ptmB64 isKindOfClass:[NSString class]] ? [[NSData alloc] initWithBase64EncodedString:ptmB64 options:0] : nil;
			NSData *tk = [tkB64 isKindOfClass:[NSString class]] ? [[NSData alloc] initWithBase64EncodedString:tkB64 options:0] : nil;
			if (!ptm.length || tk.length != 16) {
				(void)rw_ani_backoff_on_failure(&gsa_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
				fprintf(stderr, "[redwood_anisetted] invalid ptm/tk\n");
				return false;
			}

			apple_auth::Block tkBlk{};
			memcpy(tkBlk.data(), tk.bytes, 16);
			auto p = ps.finish(apple_auth::ByteView((const uint8_t *)ptm.bytes, ptm.length), tkBlk);
			auto blob = p.export_file(hw, RW_ANI_PROFILE_NAME);

			if ([ri isKindOfClass:[NSString class]] && ri.length > 0) {
				routing_info = ri.UTF8String;
			} else {
				routing_info = RW_ANI_DEFAULT_RINFO;
			}
			(void)save_meta_locked();
			(void)atomic_write_file(prof_path(), blob.data(), blob.size(), 0600);
			profile = std::make_unique<apple_auth::Profile>(std::move(p));
			rw_ani_backoff_on_success(&gsa_backoff);
			fprintf(stderr, "[redwood_anisetted] provisioned OK (blob=%zu B, rinfo=%s)\n",
			    blob.size(), routing_info.c_str());
			return true;
		} catch (const std::exception &e) {
			(void)rw_ani_backoff_on_failure(&gsa_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
			fprintf(stderr, "[redwood_anisetted] provision exception: %s\n", e.what());
			return false;
		}
	}

	std::string build_headers_json(bool force_reprovision) {
		pthread_mutex_lock(&mu);
		bool ok = provision_locked(force_reprovision);
		std::string out;
		if (ok && profile) {
			try {
				std::string mid = profile->machine_id_header();
				std::string otp = profile->otp_header(apple_auth::time_counter(time(NULL)));
				std::string now = iso_utc_now();
				NSDictionary *d = @{
					@"X-Apple-I-MD": rw_safe_nsstr(otp.c_str(), @""),
					@"X-Apple-I-MD-M": rw_safe_nsstr(mid.c_str(), @""),
					@"X-Apple-I-MD-RINFO": rw_safe_nsstr(routing_info.c_str(), @RW_ANI_DEFAULT_RINFO),
					@"X-Apple-I-MD-LU": rw_safe_nsstr(local_user_hash.c_str(), @""),
					@"X-Apple-I-Client-Time": rw_safe_nsstr(now.c_str(), @""),
					@"X-Apple-I-TimeZone": @"UTC",
					@"X-Apple-Locale": @"en_US",
					@"X-Redwood-GSA-Client-Info": @RW_ANI_PROV_CLIENT_INFO,
					@"X-Redwood-GSA-Device-Id": rw_safe_nsstr(device_id.c_str(), @""),
				};
				NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
				if (json.length) {
					out.assign((const char *)json.bytes, json.length);
				}
			} catch (const std::exception &e) {
				fprintf(stderr, "[redwood_anisetted] otp error: %s\n", e.what());
			}
		}
		pthread_mutex_unlock(&mu);
		return out;
	}

	bool provision_store_locked(bool force_reset) {
		if (force_reset) {
			store_profile.reset();
			unlink(store_prof_path().c_str());
			rw_ani_backoff_on_success(&store_backoff);
		}
		if (store_profile) return true;
		int64_t now_ms = rw_ani_monotonic_ms();
		if (!force_reset && rw_ani_backoff_is_open(&store_backoff, now_ms)) {
			return false;
		}

		(void)mkdir("/private/var/hakios_sapd", 0755);
		(void)mkdir(state_dir.c_str(), 0700);
		(void)chmod(state_dir.c_str(), 0700);
		ensure_identity_locked();

		NSMutableDictionary *hdrs = [@{
			@"User-Agent": @RW_ANI_PROV_USER_AGENT,
			@"Content-Type": @"application/x-www-form-urlencoded",
			@"X-Mme-Device-Id": rw_safe_nsstr(device_id.c_str(), @""),
			@"X-Apple-I-MD-LU": rw_safe_nsstr(local_user_hash.c_str(), @""),
			@"X-MMe-Client-Info": @RW_ANI_PROV_CLIENT_INFO,
			@"X-Apple-Client-App-Name": @RW_ANI_PROV_APP_NAME,
			@"X-Apple-I-Client-Time": rw_safe_nsstr(iso_utc_now().c_str(), @""),
			@"X-Apple-I-TimeZone": @"UTC",
			@"X-Apple-Locale": @"en_US",
		} mutableCopy];

		long st = 0;
		NSData *bagData = https_apple_ipv4(@"GET", @"https://gsa.apple.com/grandslam/GsService2/lookup", hdrs, nil, &st);
		if (st != 200 || !bagData.length) {
			int64_t dms = rw_ani_backoff_on_failure(&store_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
			fprintf(stderr, "[redwood_anisetted] store lookup failed http=%ld (backoff=%lldms)\n", st, (long long)dms);
			return false;
		}
		NSDictionary *bagPl = [NSPropertyListSerialization propertyListWithData:bagData options:0 format:NULL error:nil];
		NSDictionary *urls = [bagPl isKindOfClass:[NSDictionary class]] ? bagPl[@"urls"] : nil;
		NSString *startUrl = [urls isKindOfClass:[NSDictionary class]] ? urls[@"midStartProvisioning"] : nil;
		if (![startUrl isKindOfClass:[NSString class]] || !startUrl.length) {
			(void)rw_ani_backoff_on_failure(&store_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
			return false;
		}

		hdrs[@"X-Apple-I-Client-Time"] = rw_safe_nsstr(iso_utc_now().c_str(), @"");
		NSString *startXml = @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
		    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
		    "<plist version=\"1.0\"><dict><key>Header</key><dict/><key>Request</key><dict/></dict></plist>";
		NSData *spimResp = https_apple_ipv4(@"POST", startUrl, hdrs, [startXml dataUsingEncoding:NSUTF8StringEncoding], &st);
		if (st != 200 || !spimResp.length) {
			(void)rw_ani_backoff_on_failure(&store_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
			fprintf(stderr, "[redwood_anisetted] store midStartProvisioning failed http=%ld\n", st);
			return false;
		}
		NSDictionary *spimPl = [NSPropertyListSerialization propertyListWithData:spimResp options:0 format:NULL error:nil];
		NSDictionary *spimRespDict = [spimPl isKindOfClass:[NSDictionary class]] ? spimPl[@"Response"] : nil;
		NSString *spimB64 = [spimRespDict isKindOfClass:[NSDictionary class]] ? spimRespDict[@"spim"] : nil;
		NSData *spim = [spimB64 isKindOfClass:[NSString class]] ? [[NSData alloc] initWithBase64EncodedString:spimB64 options:0] : nil;
		if (!spim.length) {
			(void)rw_ani_backoff_on_failure(&store_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
			return false;
		}

		try {
			apple_auth::ProvisioningSession ps(
			    apple_auth::ByteView((const uint8_t *)spim.bytes, spim.length),
			    hw, (uint32_t)time(NULL), apple_auth::ProfileKind::store);
			std::string cpimB64 = apple_auth::base64(ps.request());

			NSDictionary *storeHdrs = @{
				@"User-Agent": @RW_ANI_STORE_USER_AGENT,
				@"Content-Type": @"application/x-apple-plist",
				@"Accept-Language": @"en-US",
			};
			NSString *endXml = [NSString stringWithFormat:
			    @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
			    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
			    "<plist version=\"1.0\"><dict>"
			    "<key>clientData</key><string>%s</string>"
			    "<key>guid</key><string>%s</string>"
			    "</dict></plist>", cpimB64.c_str(), store_guid.c_str()];
			NSData *endResp = https_apple_ipv4(@"POST", @RW_ANI_STORE_FINISH_URL, storeHdrs,
			    [endXml dataUsingEncoding:NSUTF8StringEncoding], &st);
			if (st != 200 || !endResp.length) {
				(void)rw_ani_backoff_on_failure(&store_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
				fprintf(stderr, "[redwood_anisetted] store amd-finish-provisioning failed http=%ld\n", st);
				return false;
			}
			NSDictionary *endPl = [NSPropertyListSerialization propertyListWithData:endResp options:0 format:NULL error:nil];
			NSString *siB64 = [endPl isKindOfClass:[NSDictionary class]] ? endPl[@"settingInfo"] : nil;
			NSString *tkB64 = [endPl isKindOfClass:[NSDictionary class]] ? endPl[@"transportKey"] : nil;
			NSData *si = [siB64 isKindOfClass:[NSString class]] ? [[NSData alloc] initWithBase64EncodedString:siB64 options:0] : nil;
			NSData *tk = [tkB64 isKindOfClass:[NSString class]] ? [[NSData alloc] initWithBase64EncodedString:tkB64 options:0] : nil;
			if (!si.length || tk.length != 16) {
				(void)rw_ani_backoff_on_failure(&store_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
				fprintf(stderr, "[redwood_anisetted] store invalid settingInfo/transportKey\n");
				return false;
			}

			apple_auth::Block tkBlk{};
			memcpy(tkBlk.data(), tk.bytes, 16);
			auto p = ps.finish(apple_auth::ByteView((const uint8_t *)si.bytes, si.length), tkBlk);
			auto blob = p.export_file(hw, RW_ANI_STORE_PROF_NAME);
			(void)save_meta_locked();
			(void)atomic_write_file(store_prof_path(), blob.data(), blob.size(), 0600);
			store_profile = std::make_unique<apple_auth::Profile>(std::move(p));
			rw_ani_backoff_on_success(&store_backoff);
			fprintf(stderr, "[redwood_anisetted] provisioned Store AMD OK (blob=%zu B)\n", blob.size());
			return true;
		} catch (const std::exception &e) {
			(void)rw_ani_backoff_on_failure(&store_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
			fprintf(stderr, "[redwood_anisetted] store provision exception: %s\n", e.what());
			return false;
		}
	}

	std::string build_store_headers_json(bool force_reprovision) {
		pthread_mutex_lock(&mu);
		bool ok = provision_store_locked(force_reprovision);
		std::string out;
		if (ok && store_profile) {
			try {
				std::string mid = store_profile->machine_id_header();
				std::string otp = store_profile->otp_header(apple_auth::time_counter(time(NULL)));
				NSDictionary *d = @{
					@"X-Apple-AMD": rw_safe_nsstr(otp.c_str(), @""),
					@"X-Apple-AMD-M": rw_safe_nsstr(mid.c_str(), @""),
					@"X-Apple-AMD-RINFO": rw_safe_nsstr(routing_info.c_str(), @RW_ANI_DEFAULT_RINFO),
					@"store_guid": rw_safe_nsstr(store_guid.c_str(), @""),
				};
				NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
				if (json.length) {
					out.assign((const char *)json.bytes, json.length);
				}
			} catch (const std::exception &e) {
				fprintf(stderr, "[redwood_anisetted] store otp error: %s\n", e.what());
			}
		}
		pthread_mutex_unlock(&mu);
		return out;
	}

	std::string build_kbsync_json(uint64_t dsid, const std::string &hw_hex_opt) {
		if (dsid == 0ULL) return "";
		std::string guid_hex;
		pthread_mutex_lock(&mu);
		bool had_guid = !store_guid.empty();
		ensure_identity_locked();
		if (!had_guid) {
			(void)mkdir("/private/var/hakios_sapd", 0755);
			(void)mkdir(state_dir.c_str(), 0700);
			(void)chmod(state_dir.c_str(), 0700);
			(void)save_meta_locked();
		}
		guid_hex = store_guid;
		pthread_mutex_unlock(&mu);

		std::vector<uint8_t> hw_bytes;
		std::string used_hex;
		if (hw_hex_opt.size() == 12u || hw_hex_opt.size() == 40u) {
			hw_bytes.resize(hw_hex_opt.size() / 2u);
			if (hex_to_bytes(hw_hex_opt.c_str(), hw_bytes.data(), hw_bytes.size())) {
				used_hex = hw_hex_opt;
			} else {
				hw_bytes.clear();
			}
		}
		if (hw_bytes.empty()) {
			hw_bytes.resize(6u);
			if (!hex_to_bytes(guid_hex.c_str(), hw_bytes.data(), 6u)) {
				return "";
			}
			used_hex = guid_hex;
		}
		try {
			auto pkt = apple_auth::generate_kbsync(dsid, apple_auth::ByteView(hw_bytes.data(), hw_bytes.size()));
			std::string b64 = apple_auth::base64(pkt);
			NSDictionary *d = @{
				@"kbsync": rw_safe_nsstr(b64.c_str(), @""),
				@"bytes": @(pkt.size()),
				@"dsid": [NSString stringWithFormat:@"%llu", (unsigned long long)dsid],
				@"guid": rw_safe_nsstr(used_hex.c_str(), @""),
			};
			NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
			if (json.length) {
				return std::string((const char *)json.bytes, json.length);
			}
		} catch (const std::exception &e) {
			fprintf(stderr, "[redwood_anisetted] kbsync error: %s\n", e.what());
		}
		return "";
	}

	apple_auth::Profile *load_md_profile_locked(uint64_t dsid) {
		if (dsid == 0ULL || dsid == UINT64_MAX || dsid == (UINT64_MAX - 1ULL)) return nullptr;
		auto it = md_profiles.find(dsid);
		if (it != md_profiles.end() && it->second) {
			return it->second.get();
		}
		std::vector<uint8_t> mb;
		if (!read_whole_file(md_prof_path(dsid), mb, 65536u)) {
			return nullptr;
		}
		try {
			auto p = apple_auth::Profile::import_file(
			    apple_auth::ByteView(mb.data(), mb.size()), hw, RW_ANI_STORE_PROF_NAME);
			if (md_profiles.size() >= RW_ANI_MAX_MD_CACHE) {
				md_profiles.erase(md_profiles.begin());
			}
			auto up = std::make_unique<apple_auth::Profile>(std::move(p));
			apple_auth::Profile *raw = up.get();
			md_profiles[dsid] = std::move(up);
			fprintf(stderr, "[redwood_anisetted] loaded persisted MD profile (dsid=%llu, %zu B)\n",
			    (unsigned long long)dsid, mb.size());
			return raw;
		} catch (const std::exception &e) {
			fprintf(stderr, "[redwood_anisetted] persisted MD profile invalid (dsid=%llu: %s)\n",
			    (unsigned long long)dsid, e.what());
			unlink(md_prof_path(dsid).c_str());
			return nullptr;
		}
	}

	int build_md_headers_json(uint64_t dsid, std::string &out_json) {
		out_json.clear();
		pthread_mutex_lock(&mu);
		apple_auth::Profile *p = load_md_profile_locked(dsid);
		if (!p) {
			pthread_mutex_unlock(&mu);
			out_json = "{\"provisioned\":false}";
			return 404;
		}
		int status = 500;
		try {
			std::string mid = p->machine_id_header();
			std::string otp = p->otp_header(apple_auth::time_counter(time(NULL)));
			NSDictionary *d = @{
				@"X-Apple-MD": rw_safe_nsstr(otp.c_str(), @""),
				@"X-Apple-MD-M": rw_safe_nsstr(mid.c_str(), @""),
			};
			NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
			if (json.length) {
				out_json.assign((const char *)json.bytes, json.length);
				status = 200;
			}
		} catch (const std::exception &e) {
			fprintf(stderr, "[redwood_anisetted] md otp error (dsid=%llu): %s\n",
			    (unsigned long long)dsid, e.what());
			out_json = "{\"error\":\"md_otp_failed\"}";
		}
		pthread_mutex_unlock(&mu);
		return status;
	}

	int start_provisioning_json(uint64_t dsid, bool is_store_amd,
	    const std::vector<uint8_t> &req_body, std::string &out_json) {
		out_json.clear();
		std::vector<uint8_t> spim_bytes;
		if (req_body.empty()) {
			out_json = "{\"error\":\"empty_spim\"}";
			return 400;
		}
		if (req_body[0] == '{') {
			NSData *raw = [NSData dataWithBytes:req_body.data() length:req_body.size()];
			id obj = [NSJSONSerialization JSONObjectWithData:raw options:0 error:nil];
			NSString *b64 = [obj isKindOfClass:[NSDictionary class]] ? ((NSDictionary *)obj)[@"spim"] : nil;
			NSData *dec = [b64 isKindOfClass:[NSString class]]
			    ? [[NSData alloc] initWithBase64EncodedString:b64 options:NSDataBase64DecodingIgnoreUnknownCharacters] : nil;
			if (dec.length == 0) {
				out_json = "{\"error\":\"invalid_spim_json\"}";
				return 400;
			}
			spim_bytes.assign((const uint8_t *)dec.bytes, (const uint8_t *)dec.bytes + dec.length);
		} else {
			spim_bytes = req_body;
		}
		if (spim_bytes.size() < 64u || spim_bytes.size() > 4096u) {
			out_json = "{\"error\":\"invalid_spim_size\"}";
			return 400;
		}

		pthread_mutex_lock(&mu);
		(void)mkdir("/private/var/hakios_sapd", 0755);
		(void)mkdir(state_dir.c_str(), 0700);
		(void)chmod(state_dir.c_str(), 0700);
		bool had_id = !device_id.empty();
		ensure_identity_locked();
		if (!had_id) {
			(void)save_meta_locked();
		}
		int64_t now = (int64_t)time(NULL);
		sweep_prov_locked(now);
		uint64_t eff_dsid = is_store_amd ? UINT64_MAX : dsid;
		int status = 500;
		try {
			auto ps = std::make_unique<apple_auth::ProvisioningSession>(
			    apple_auth::ByteView(spim_bytes.data(), spim_bytes.size()),
			    hw, (uint32_t)now, eff_dsid);
			std::string cpim_b64 = apple_auth::base64(ps->request());
			size_t slot = rw_prov_pick_slot(prov_meta, RW_ANI_MAX_PROV_SESSIONS, now);
			uint32_t sid = rw_prov_next_sid(&next_prov_sid);
			prov_sessions[slot].reset();
			prov_sessions[slot] = std::move(ps);
			prov_meta[slot].session_id = sid;
			prov_meta[slot].dsid = eff_dsid;
			prov_meta[slot].created_at = now;
			prov_meta[slot].is_store_amd = is_store_amd;
			prov_meta[slot].active = true;

			NSDictionary *d = @{
				@"session_id": @(sid),
				@"cpim": rw_safe_nsstr(cpim_b64.c_str(), @""),
			};
			NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
			if (json.length) {
				out_json.assign((const char *)json.bytes, json.length);
				status = 200;
				fprintf(stderr, "[redwood_anisetted] %s start OK (dsid=%llu sid=%u spim=%zu B)\n",
				    is_store_amd ? "store" : "md", (unsigned long long)eff_dsid, sid, spim_bytes.size());
			}
		} catch (const std::exception &e) {
			fprintf(stderr, "[redwood_anisetted] %s start exception (dsid=%llu): %s\n",
			    is_store_amd ? "store" : "md", (unsigned long long)eff_dsid, e.what());
			NSDictionary *ed = @{
				@"error": @"start_failed",
				@"detail": rw_safe_nsstr(e.what(), @"exception"),
			};
			NSData *ej = [NSJSONSerialization dataWithJSONObject:ed options:0 error:nil];
			out_json = ej.length ? std::string((const char *)ej.bytes, ej.length) : "{\"error\":\"start_failed\"}";
			status = 400;
		}
		pthread_mutex_unlock(&mu);
		return status;
	}

	int finish_provisioning_json(uint64_t dsid, bool is_store_amd, uint32_t sid,
	    const std::vector<uint8_t> &req_body, std::string &out_json) {
		out_json.clear();
		if (req_body.empty()) {
			out_json = "{\"error\":\"empty_body\"}";
			return 400;
		}
		NSData *raw = [NSData dataWithBytes:req_body.data() length:req_body.size()];
		id obj = [NSJSONSerialization JSONObjectWithData:raw options:0 error:nil];
		if (![obj isKindOfClass:[NSDictionary class]]) {
			out_json = "{\"error\":\"invalid_json\"}";
			return 400;
		}
		NSDictionary *dict = (NSDictionary *)obj;
		NSString *siB64 = [dict[@"settingInfo"] isKindOfClass:[NSString class]] ? dict[@"settingInfo"] : nil;
		NSString *tkB64 = [dict[@"transportKey"] isKindOfClass:[NSString class]] ? dict[@"transportKey"] : nil;
		NSData *si = siB64.length ? [[NSData alloc] initWithBase64EncodedString:siB64 options:NSDataBase64DecodingIgnoreUnknownCharacters] : nil;
		NSData *tk = tkB64.length ? [[NSData alloc] initWithBase64EncodedString:tkB64 options:NSDataBase64DecodingIgnoreUnknownCharacters] : nil;
		if (!si.length || tk.length != 16) {
			out_json = "{\"error\":\"invalid_settingInfo_or_transportKey\"}";
			return 400;
		}
		apple_auth::Block tkBlk{};
		memcpy(tkBlk.data(), tk.bytes, 16);

		pthread_mutex_lock(&mu);
		int64_t now = (int64_t)time(NULL);
		sweep_prov_locked(now);
		uint64_t eff_dsid = is_store_amd ? UINT64_MAX : dsid;
		int idx = rw_prov_find_slot(prov_meta, RW_ANI_MAX_PROV_SESSIONS, sid, eff_dsid, is_store_amd, now);
		if (idx < 0 || !prov_sessions[idx]) {
			pthread_mutex_unlock(&mu);
			out_json = "{\"error\":\"session_not_found\"}";
			return 404;
		}
		int status = 500;
		try {
			auto p = prov_sessions[idx]->finish(
			    apple_auth::ByteView((const uint8_t *)si.bytes, si.length), tkBlk);
			auto blob = p.export_file(hw, RW_ANI_STORE_PROF_NAME);
			(void)save_meta_locked();
			if (is_store_amd) {
				(void)atomic_write_file(store_prof_path(), blob.data(), blob.size(), 0600);
				store_profile = std::make_unique<apple_auth::Profile>(std::move(p));
			} else {
				(void)atomic_write_file(md_prof_path(dsid), blob.data(), blob.size(), 0600);
				if (md_profiles.size() >= RW_ANI_MAX_MD_CACHE && md_profiles.find(dsid) == md_profiles.end()) {
					md_profiles.erase(md_profiles.begin());
				}
				md_profiles[dsid] = std::make_unique<apple_auth::Profile>(std::move(p));
			}
			prov_sessions[idx].reset();
			prov_meta[idx].active = false;
			prov_meta[idx].session_id = 0u;
			prov_meta[idx].dsid = 0ULL;
			fprintf(stderr, "[redwood_anisetted] %s finish OK (dsid=%llu sid=%u blob=%zu B)\n",
			    is_store_amd ? "store" : "md", (unsigned long long)eff_dsid, sid, blob.size());
			out_json = "{\"status\":\"ok\"}";
			status = 200;
		} catch (const std::exception &e) {
			fprintf(stderr, "[redwood_anisetted] %s finish exception (dsid=%llu sid=%u): %s\n",
			    is_store_amd ? "store" : "md", (unsigned long long)eff_dsid, sid, e.what());
			prov_sessions[idx].reset();
			prov_meta[idx].active = false;
			prov_meta[idx].session_id = 0u;
			prov_meta[idx].dsid = 0ULL;
			NSDictionary *ed = @{
				@"error": @"finish_failed",
				@"detail": rw_safe_nsstr(e.what(), @"exception"),
			};
			NSData *ej = [NSJSONSerialization dataWithJSONObject:ed options:0 error:nil];
			out_json = ej.length ? std::string((const char *)ej.bytes, ej.length) : "{\"error\":\"finish_failed\"}";
			status = 500;
		}
		pthread_mutex_unlock(&mu);
		return status;
	}

	void erase_md_profile(uint64_t dsid) {
		pthread_mutex_lock(&mu);
		md_profiles.erase(dsid);
		unlink(md_prof_path(dsid).c_str());
		for (size_t i = 0u; i < RW_ANI_MAX_PROV_SESSIONS; i++) {
			if (prov_meta[i].active && !prov_meta[i].is_store_amd && prov_meta[i].dsid == dsid) {
				prov_meta[i].active = false;
				prov_meta[i].session_id = 0u;
				prov_meta[i].dsid = 0ULL;
				prov_sessions[i].reset();
			}
		}
		pthread_mutex_unlock(&mu);
		fprintf(stderr, "[redwood_anisetted] erased MD profile (dsid=%llu)\n", (unsigned long long)dsid);
	}

	void erase_store_profile(void) {
		pthread_mutex_lock(&mu);
		store_profile.reset();
		unlink(store_prof_path().c_str());
		rw_ani_backoff_on_success(&store_backoff);
		for (size_t i = 0u; i < RW_ANI_MAX_PROV_SESSIONS; i++) {
			if (prov_meta[i].active && prov_meta[i].is_store_amd) {
				prov_meta[i].active = false;
				prov_meta[i].session_id = 0u;
				prov_meta[i].dsid = 0ULL;
				prov_sessions[i].reset();
			}
		}
		for (auto &kv : cfg_sessions) {
			kv.second.wipe();
		}
		cfg_sessions.clear();
		unlink(cfg_sess_path().c_str());
		cfg_pending_2fa.wipe();
		cfg_latest_dsid = 0ULL;
		cfg_last_cred_fp = 0ULL;
		cfg_last_cred_ms = 0LL;
		cfg_last_cred_ok = false;
		cfg_last_outcome = "erased";
		pthread_mutex_unlock(&mu);
		fprintf(stderr, "[redwood_anisetted] erased Store AMD profile\n");
	}

	static NSDictionary *decode_store_dict_payload(NSData *rawData) {
		if (!rawData.length) {
			return nil;
		}
		const uint8_t *bytes = (const uint8_t *)rawData.bytes;
		size_t len = (size_t)rawData.length;
		if (rw_store_is_json_payload(bytes, len)) {
			id j = [NSJSONSerialization JSONObjectWithData:rawData options:0 error:nil];
			return [j isKindOfClass:[NSDictionary class]] ? (NSDictionary *)j : nil;
		}
		size_t off = 0u, plen = 0u;
		if (rw_store_extract_plist_slice(bytes, len, &off, &plen) && plen > 0u &&
		    (off != 0u || plen != len)) {
			NSData *slice = [NSData dataWithBytesNoCopy:(void *)(bytes + off)
			                                     length:(NSUInteger)plen
			                               freeWhenDone:NO];
			if (slice.length > 0u) {
				id pl = [NSPropertyListSerialization propertyListWithData:slice
				                                                    options:0
				                                                     format:NULL
				                                                      error:nil];
				if ([pl isKindOfClass:[NSDictionary class]]) {
					return (NSDictionary *)pl;
				}
			}
		}
		id pl = [NSPropertyListSerialization propertyListWithData:rawData
		                                                    options:0
		                                                     format:NULL
		                                                      error:nil];
		return [pl isKindOfClass:[NSDictionary class]] ? (NSDictionary *)pl : nil;
	}

	bool load_cfg_bag_urls(const std::string &guid_hex,
	    std::string &auth_url_out, std::string &sap_cert_url_out, std::string &sap_setup_url_out,
	    std::string &reason_out) {
		reason_out.clear();
		pthread_mutex_lock(&mu);
		if (!cfg_bag_auth_url.empty() && !cfg_bag_sap_cert_url.empty() && !cfg_bag_sap_setup_url.empty()) {
			auth_url_out = cfg_bag_auth_url;
			sap_cert_url_out = cfg_bag_sap_cert_url;
			sap_setup_url_out = cfg_bag_sap_setup_url;
			pthread_mutex_unlock(&mu);
			return true;
		}
		pthread_mutex_unlock(&mu);

		NSString *curBagURL = [NSString stringWithFormat:@"https://init.itunes.apple.com/bag.xml?guid=%s",
		    guid_hex.c_str()];
		NSDictionary *hdrs = @{
			@"User-Agent": @RW_AUTH_NATIVE_CONFIGURATOR_UA_STR,
			@"Content-Type": @"application/x-www-form-urlencoded; charset=utf-8",
			@"X-Apple-Client-Application": @RW_AUTH_NATIVE_CONFIGURATOR_APP_STR,
			@"Accept-Language": @"en",
		};
		long st = 0L;
		NSData *bagData = nil;
		for (unsigned redir = 0u; redir <= 2u; redir++) {
			NSDictionary *rh = nil;
			bagData = https_apple_ex(@"GET", curBagURL, hdrs, nil, &st, &rh);
			if ((st == 301L || st == 302L || st == 303L || st == 307L || st == 308L) && redir < 2u) {
				NSString *loc = nil;
				for (id k in rh) {
					if ([k isKindOfClass:[NSString class]] &&
					    [(NSString *)k caseInsensitiveCompare:@"Location"] == NSOrderedSame &&
					    [rh[k] isKindOfClass:[NSString class]]) {
						loc = (NSString *)rh[k];
						break;
					}
				}
				NSURL *curU = [NSURL URLWithString:curBagURL];
				NSURL *nextU = (loc.length > 0u && curU != nil)
				    ? [NSURL URLWithString:loc relativeToURL:curU].absoluteURL : nil;
				if (nextU.absoluteString.UTF8String != NULL &&
				    rw_store_url_is_apple_https(nextU.absoluteString.UTF8String)) {
					curBagURL = nextU.absoluteString;
					continue;
				}
			}
			break;
		}
		if (st != 200L) {
			char rbuf[40];
			snprintf(rbuf, sizeof(rbuf), "bag_http_%ld", st);
			reason_out = rbuf;
			fprintf(stderr, "[redwood_anisetted] cfg bag lookup failed http=%ld\n", st);
			return false;
		}
		if (!bagData.length) {
			reason_out = "bag_empty";
			fprintf(stderr, "[redwood_anisetted] cfg bag lookup empty body\n");
			return false;
		}
		NSDictionary *root = decode_store_dict_payload(bagData);
		if (root == nil) {
			reason_out = "bag_parse_fail";
			fprintf(stderr, "[redwood_anisetted] cfg bag parse failed len=%lu\n",
			    (unsigned long)bagData.length);
			return false;
		}
		if ([root[@"urlBag"] isKindOfClass:[NSDictionary class]]) {
			root = (NSDictionary *)root[@"urlBag"];
		}
		NSString *authStr = [root[@"authenticateAccount"] isKindOfClass:[NSString class]]
		    ? (NSString *)root[@"authenticateAccount"] : nil;
		NSString *certStr = [root[@"sign-sap-setup-cert"] isKindOfClass:[NSString class]]
		    ? (NSString *)root[@"sign-sap-setup-cert"] : nil;
		if (!authStr.length || !certStr.length || authStr.UTF8String == NULL || certStr.UTF8String == NULL) {
			reason_out = "bag_missing_keys";
			fprintf(stderr, "[redwood_anisetted] cfg bag missing authenticateAccount/sap cert\n");
			return false;
		}
		std::string auth_u(authStr.UTF8String);
		if (!auth_u.empty() && auth_u.back() != '/') {
			auth_u.push_back('/');
		}
		if (!rw_auth_configurator_redirect_allowed(auth_u.c_str())) {
			reason_out = "bag_bad_auth_host";
			fprintf(stderr, "[redwood_anisetted] cfg bag disallowed authenticateAccount host\n");
			return false;
		}
		std::string cert_u(certStr.UTF8String);
		std::string setup_u = "https://fpinit.itunes.apple.com/v1/signSapSetup/legacy";

		pthread_mutex_lock(&mu);
		cfg_bag_auth_url = auth_u;
		cfg_bag_sap_cert_url = cert_u;
		cfg_bag_sap_setup_url = setup_u;
		pthread_mutex_unlock(&mu);

		auth_url_out = std::move(auth_u);
		sap_cert_url_out = std::move(cert_u);
		sap_setup_url_out = std::move(setup_u);
		return true;
	}


	static NSMutableDictionary<NSString *, NSString *> *rw_gsa_make_base_hdrs(
	    const std::string &mid, const std::string &otp, const std::string &rinfo,
	    const std::string &lu, const std::string &dev_id) {
		NSString *nowStr = rw_safe_nsstr(iso_utc_now().c_str(), @"");
		return [NSMutableDictionary dictionaryWithDictionary:@{
			@"X-Apple-I-MD": rw_safe_nsstr(otp.c_str(), @""),
			@"X-Apple-I-MD-M": rw_safe_nsstr(mid.c_str(), @""),
			@"X-Apple-I-MD-LU": rw_safe_nsstr(lu.c_str(), @""),
			@"X-Apple-I-MD-RINFO": rw_safe_nsstr(rinfo.c_str(), @RW_ANI_DEFAULT_RINFO),
			@"X-Mme-Device-Id": rw_safe_nsstr(dev_id.c_str(), @""),
			@"X-MMe-Client-Info": @RW_ANI_PROV_CLIENT_INFO,
			@"X-Apple-I-Client-Time": nowStr,
			@"X-Apple-I-TimeZone": @"UTC",
			@"X-Apple-Locale": @"en_US",
		}];
	}

	bool gsa_run_srp_for_2fa(std::string &aid, std::string &pw,
	    const std::string &mid, const std::string &otp, const std::string &rinfo,
	    const std::string &lu, const std::string &dev_id, const char *log_tag,
	    Gsa2FASrpResult &out) {
		out.wipe();
		const char *tag = (log_tag != NULL && log_tag[0] != '\0') ? log_tag : "cfg_gsa_2fa";

		auto wipe_creds = [&]() {
			if (!pw.empty()) {
				mbedtls_platform_zeroize(pw.data(), pw.size());
				pw.clear();
			}
			if (!aid.empty()) {
				mbedtls_platform_zeroize(aid.data(), aid.size());
				aid.clear();
			}
		};

		@autoreleasepool {
			auto makePlistHdrs = [&]() -> NSMutableDictionary<NSString *, NSString *> * {
				NSMutableDictionary<NSString *, NSString *> *h = rw_gsa_make_base_hdrs(
				    mid, otp, rinfo, lu, dev_id);
				h[@"Content-Type"] = @"text/x-xml-plist";
				h[@"Accept"] = @"*/*";
				h[@"User-Agent"] = @"iCloud/7.4";
				return h;
			};

			auto makeCpd = [&](NSDictionary *h) -> NSDictionary * {
				return @{
					@"bootstrap": @YES,
					@"icscrec": @YES,
					@"loc": @"en_US",
					@"pbe": @NO,
					@"prkgen": @YES,
					@"svct": @"iCloud",
					@"X-Apple-I-MD": h[@"X-Apple-I-MD"] ?: @"",
					@"X-Apple-I-MD-M": h[@"X-Apple-I-MD-M"] ?: @"",
					@"X-Apple-I-MD-LU": h[@"X-Apple-I-MD-LU"] ?: @"",
					@"X-Apple-I-MD-RINFO": h[@"X-Apple-I-MD-RINFO"] ?: @"",
					@"X-Mme-Device-Id": h[@"X-Mme-Device-Id"] ?: @"",
					@"X-MMe-Client-Info": h[@"X-MMe-Client-Info"] ?: @"",
					@"X-Apple-I-Client-Time": h[@"X-Apple-I-Client-Time"] ?: @"",
					@"X-Apple-I-TimeZone": @"UTC",
					@"X-Apple-Locale": @"en_US",
				};
			};

			long st = 0L;
			NSData *lkpData = https_apple_ex(@"GET", @"https://gsa.apple.com/grandslam/GsService2/lookup",
			    makePlistHdrs(), nil, &st, NULL);
			NSDictionary *lkpPl = (st == 200L && lkpData.length > 0u) ? decode_store_dict_payload(lkpData) : nil;
			NSDictionary *urls = [lkpPl[@"urls"] isKindOfClass:[NSDictionary class]] ? (NSDictionary *)lkpPl[@"urls"] : nil;
			NSString *gsURL = [urls[@"gsService"] isKindOfClass:[NSString class]] ? (NSString *)urls[@"gsService"] : nil;
			NSString *trustedURL = [urls[@"trustedDeviceSecondaryAuth"] isKindOfClass:[NSString class]]
			    ? (NSString *)urls[@"trustedDeviceSecondaryAuth"] : nil;
			NSString *secURL = [urls[@"secondaryAuth"] isKindOfClass:[NSString class]]
			    ? (NSString *)urls[@"secondaryAuth"] : nil;
			if (!gsURL.length) {
				rw_ani_diag_log("[redwood_anisetted] %s lookup failed http=%ld\n", tag, st);
				wipe_creds();
				out.err = "gsa_lookup_failed";
				out.http_status = 503;
				return false;
			}
			if (trustedURL.UTF8String != NULL) {
				out.trusted_url = trustedURL.UTF8String;
			}
			if (secURL.UTF8String != NULL) {
				out.secondary_url = secURL.UTF8String;
			}

			NSString *aidNs = [[NSString alloc] initWithBytes:aid.data() length:aid.size() encoding:NSUTF8StringEncoding];
			if (!aidNs.length) {
				wipe_creds();
				out.err = "invalid_credentials";
				out.http_status = 400;
				return false;
			}

			apple_auth::SrpHandshake srp;
			auto a2k = srp.public_key();
			NSMutableDictionary *initHdrs = makePlistHdrs();
			NSDictionary *initBodyDict = @{
				@"Header": @{ @"Version": @"1.0.1" },
				@"Request": @{
					@"A2k": [NSData dataWithBytes:a2k.data() length:a2k.size()],
					@"o": @"init",
					@"ps": @[ @"s2k", @"s2k_fo" ],
					@"u": aidNs,
					@"cpd": makeCpd(initHdrs),
				},
			};
			NSData *initXml = [NSPropertyListSerialization dataWithPropertyList:initBodyDict
			                                                           format:NSPropertyListXMLFormat_v1_0
			                                                          options:0 error:nil];
			NSData *initResp = https_apple_ex(@"POST", gsURL, initHdrs, initXml, &st, NULL);
			NSDictionary *initPl = (st == 200L && initResp.length > 0u) ? decode_store_dict_payload(initResp) : nil;
			NSDictionary *initR = [initPl[@"Response"] isKindOfClass:[NSDictionary class]] ? (NSDictionary *)initPl[@"Response"] : nil;
			NSDictionary *initS = [initR[@"Status"] isKindOfClass:[NSDictionary class]] ? (NSDictionary *)initR[@"Status"] : nil;
			long initEc = [initS[@"ec"] respondsToSelector:@selector(longValue)] ? [initS[@"ec"] longValue] : -1L;
			NSData *saltD = [initR[@"s"] isKindOfClass:[NSData class]] ? (NSData *)initR[@"s"] : nil;
			NSData *srvB = [initR[@"B"] isKindOfClass:[NSData class]] ? (NSData *)initR[@"B"] : nil;
			NSString *spStr = [initR[@"sp"] isKindOfClass:[NSString class]] ? (NSString *)initR[@"sp"] : nil;
			NSString *cStr = [initR[@"c"] isKindOfClass:[NSString class]] ? (NSString *)initR[@"c"] : nil;
			long iters = [initR[@"i"] respondsToSelector:@selector(longValue)] ? [initR[@"i"] longValue] : 0L;
			if (st != 200L || initEc != 0L || !saltD.length || !srvB.length ||
			    !spStr.length || spStr.UTF8String == NULL || !cStr.length || iters <= 0L) {
				rw_ani_diag_log("[redwood_anisetted] %s gsa init failed http=%ld ec=%ld\n", tag, st, initEc);
				wipe_creds();
				out.err = "gsa_init_failed";
				out.http_status = 503;
				return false;
			}

			try {
				auto proof = srp.complete(aid, pw,
				    apple_auth::ByteView((const uint8_t *)saltD.bytes, saltD.length),
				    apple_auth::ByteView((const uint8_t *)srvB.bytes, srvB.length),
				    (int)iters, spStr.UTF8String);
				mbedtls_platform_zeroize(pw.data(), pw.size());
				pw.clear();

				NSMutableDictionary *cmpHdrs = makePlistHdrs();
				NSDictionary *cmpBodyDict = @{
					@"Header": @{ @"Version": @"1.0.1" },
					@"Request": @{
						@"M1": [NSData dataWithBytes:proof.m1.data() length:proof.m1.size()],
						@"c": cStr,
						@"o": @"complete",
						@"u": aidNs,
						@"cpd": makeCpd(cmpHdrs),
					},
				};
				mbedtls_platform_zeroize(aid.data(), aid.size());
				aid.clear();

				NSData *cmpXml = [NSPropertyListSerialization dataWithPropertyList:cmpBodyDict
				                                                          format:NSPropertyListXMLFormat_v1_0
				                                                         options:0 error:nil];
				NSData *cmpResp = https_apple_ex(@"POST", gsURL, cmpHdrs, cmpXml, &st, NULL);
				NSDictionary *cmpPl = (st == 200L && cmpResp.length > 0u) ? decode_store_dict_payload(cmpResp) : nil;
				NSDictionary *cmpR = [cmpPl[@"Response"] isKindOfClass:[NSDictionary class]] ? (NSDictionary *)cmpPl[@"Response"] : nil;
				NSDictionary *cmpS = [cmpR[@"Status"] isKindOfClass:[NSDictionary class]] ? (NSDictionary *)cmpR[@"Status"] : nil;
				long cmpEc = [cmpS[@"ec"] respondsToSelector:@selector(longValue)] ? [cmpS[@"ec"] longValue] : -1L;
				NSString *auStr = [cmpS[@"au"] isKindOfClass:[NSString class]] ? (NSString *)cmpS[@"au"] : nil;
				long cmpHsc = [cmpS[@"hsc"] respondsToSelector:@selector(longValue)] ? [cmpS[@"hsc"] longValue] : 0L;
				NSData *m2D = [cmpR[@"M2"] isKindOfClass:[NSData class]] ? (NSData *)cmpR[@"M2"] : nil;
				NSData *spdD = [cmpR[@"spd"] isKindOfClass:[NSData class]] ? (NSData *)cmpR[@"spd"] : nil;
				if (st != 200L || cmpEc != 0L || !m2D.length || !spdD.length) {
					rw_ani_diag_log("[redwood_anisetted] %s gsa complete failed http=%ld ec=%ld\n", tag, st, cmpEc);
					out.err = "gsa_complete_failed";
					out.http_status = 503;
					return false;
				}
				auto clear = proof.decrypt_session(
				    apple_auth::ByteView((const uint8_t *)m2D.bytes, m2D.length),
				    apple_auth::ByteView((const uint8_t *)spdD.bytes, spdD.length));
				NSMutableData *wrapped = [NSMutableData dataWithBytes:clear.data() length:clear.size()];
				mbedtls_platform_zeroize(clear.data(), clear.size());
				NSString *rawClear = [[NSString alloc] initWithData:wrapped encoding:NSUTF8StringEncoding];
				NSDictionary *sessPl = nil;
				if (rawClear != nil) {
					NSString *trimmed = [rawClear stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
					if ([trimmed hasPrefix:@"<dict>"]) {
						NSString *full = [NSString stringWithFormat:@"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\">%@</plist>", trimmed];
						sessPl = decode_store_dict_payload([full dataUsingEncoding:NSUTF8StringEncoding]);
					} else {
						sessPl = decode_store_dict_payload(wrapped);
					}
				}
				mbedtls_platform_zeroize(wrapped.mutableBytes, wrapped.length);
				NSString *adsid = [sessPl[@"adsid"] isKindOfClass:[NSString class]] ? (NSString *)sessPl[@"adsid"] : nil;
				NSString *gsTok = [sessPl[@"GsIdmsToken"] isKindOfClass:[NSString class]] ? (NSString *)sessPl[@"GsIdmsToken"] : nil;
				if (!adsid.length || !gsTok.length || adsid.UTF8String == NULL || gsTok.UTF8String == NULL) {
					rw_ani_diag_log("[redwood_anisetted] %s missing adsid/GsIdmsToken\n", tag);
					out.err = "gsa_missing_identity_token";
					out.http_status = 503;
					return false;
				}
				long sessStatus = [sessPl[@"status-code"] respondsToSelector:@selector(longValue)]
				    ? [sessPl[@"status-code"] longValue] : 0L;
				std::string rawPair = std::string(adsid.UTF8String) + ":" + std::string(gsTok.UTF8String);
				CfgWipeStr wipe_pair{rawPair};
				out.id_tok = apple_auth::base64(apple_auth::ByteView((const uint8_t *)rawPair.data(), rawPair.size()));
				out.au = (auStr.UTF8String != NULL) ? auStr.UTF8String : "";
				out.hsc = cmpHsc;
				out.sess_status = sessStatus;
				out.already_sent = rw_gsa_trusted_device_already_sent(
				    out.au.c_str(), out.sess_status, out.hsc);
				out.http_status = 200;
				return true;
			} catch (const std::exception &e) {
				wipe_creds();
				rw_ani_diag_log("[redwood_anisetted] %s srp exc: %s\n", tag, e.what());
				out.err = "gsa_srp_failed";
				out.http_status = 503;
				return false;
			}
		}
	}

	int gsa_trigger_trusted_device_push(std::string &aid, std::string &pw,
	    uint64_t eff_dsid, bool &out_already_sent, std::string &out_err) {
		out_already_sent = false;
		out_err.clear();
		if (aid.empty() || pw.empty()) {
			out_err = "missing_credentials";
			return 404;
		}
		std::string mid, otp, rinfo, lu, dev_id;
		pthread_mutex_lock(&mu);
		bool prov_ok = provision_locked(false);
		if (prov_ok && profile) {
			try {
				mid = profile->machine_id_header();
				otp = profile->otp_header(apple_auth::time_counter(time(NULL)));
				rinfo = routing_info.empty() ? RW_ANI_DEFAULT_RINFO : routing_info;
				lu = local_user_hash;
				dev_id = device_id;
			} catch (const std::exception &) {
				prov_ok = false;
			}
		}
		pthread_mutex_unlock(&mu);

		if (!prov_ok || mid.empty() || otp.empty() || lu.empty() || dev_id.empty()) {
			if (!pw.empty()) mbedtls_platform_zeroize(pw.data(), pw.size());
			if (!aid.empty()) mbedtls_platform_zeroize(aid.data(), aid.size());
			rw_ani_diag_log("[redwood_anisetted] cfg_auth_push failed: adi_unprovisioned\n");
			out_err = "adi_unprovisioned";
			return 503;
		}

		Gsa2FASrpResult srp_res;
		if (!gsa_run_srp_for_2fa(aid, pw, mid, otp, rinfo, lu, dev_id, "cfg_auth_push", srp_res)) {
			out_err = srp_res.err.empty() ? "gsa_srp_failed" : srp_res.err;
			return srp_res.http_status > 0 ? srp_res.http_status : 503;
		}

		out_already_sent = srp_res.already_sent;
		long trigSt = 0L;
		if (!srp_res.already_sent) {
			if (srp_res.trusted_url.empty()) {
				rw_ani_diag_log("[redwood_anisetted] cfg_auth_push missing trustedDeviceSecondaryAuth url\n");
				out_err = "missing_trusted_url";
				return 503;
			}
			std::string otp_now = otp;
			pthread_mutex_lock(&mu);
			if (profile) {
				try {
					otp_now = profile->otp_header(apple_auth::time_counter(time(NULL)));
				} catch (const std::exception &) {
				}
			}
			pthread_mutex_unlock(&mu);
			@autoreleasepool {
				NSMutableDictionary<NSString *, NSString *> *trigHdrs = rw_gsa_make_base_hdrs(
				    mid, otp_now, rinfo, lu, dev_id);
				trigHdrs[@"X-Apple-Identity-Token"] = rw_safe_nsstr(srp_res.id_tok.c_str(), @"");
				trigHdrs[@"X-Apple-App-Info"] = @"com.apple.gs.xcode.auth";
				trigHdrs[@"User-Agent"] = @"Xcode";
				trigHdrs[@"X-Xcode-Version"] = @"27.2 (27B52)";
				trigHdrs[@"Accept"] = @"text/x-xml-plist";
				(void)https_apple_ex(@"GET", rw_safe_nsstr(srp_res.trusted_url.c_str(), @""),
				    trigHdrs, nil, &trigSt, NULL);
			}
			if (trigSt < 200L || trigSt >= 300L) {
				rw_ani_diag_log("[redwood_anisetted] cfg_auth_push trustedDeviceSecondaryAuth failed http=%ld\n",
				    trigSt);
				out_err = "push_trigger_failed";
				return 503;
			}
		}

		rw_ani_diag_log("[redwood_anisetted] cfg_auth_push OK dsid_hint=%llu already=%d http=%ld au=%.32s hsc=%ld sst=%ld\n",
		    (unsigned long long)eff_dsid, srp_res.already_sent ? 1 : 0, trigSt,
		    srp_res.au.empty() ? "none" : srp_res.au.c_str(),
		    srp_res.hsc, srp_res.sess_status);
		return 200;
	}

	void run_cfg_auth_job(CfgAuthJob *raw_job) {
		std::unique_ptr<CfgAuthJob> job(raw_job);
		if (!job || g_stop) {
			pthread_mutex_lock(&mu);
			cfg_in_flight = false;
			cfg_in_flight_dsid = 0ULL;
			pthread_mutex_unlock(&mu);
			return;
		}

		@autoreleasepool {
			std::string guid_hex;
			pthread_mutex_lock(&mu);
			bool had_guid = !store_guid.empty();
			ensure_identity_locked();
			if (!had_guid) {
				(void)mkdir("/private/var/hakios_sapd", 0755);
				(void)mkdir(state_dir.c_str(), 0700);
				(void)chmod(state_dir.c_str(), 0700);
				(void)save_meta_locked();
			}
			guid_hex = store_guid;
			pthread_mutex_unlock(&mu);

			bool ok_stored = false;
			std::string auth_url, sap_cert_url, sap_setup_url, bag_reason;
			bool has_resume_ctx = (job->sap != nullptr && !job->resume_auth_url.empty() &&
			    rw_auth_configurator_redirect_allowed(job->resume_auth_url.c_str()));
			if (!has_resume_ctx &&
			    !load_cfg_bag_urls(guid_hex, auth_url, sap_cert_url, sap_setup_url, bag_reason)) {
				pthread_mutex_lock(&mu);
				cfg_last_outcome = bag_reason.empty() ? "bag_fail" : bag_reason;
				cfg_in_flight = false;
				cfg_in_flight_dsid = 0ULL;
				pthread_mutex_unlock(&mu);
				return;
			}

			NSDictionary *commonHdrs = @{
				@"User-Agent": @RW_AUTH_NATIVE_CONFIGURATOR_UA_STR,
				@"Content-Type": @"application/x-www-form-urlencoded; charset=utf-8",
				@"X-Apple-Client-Application": @RW_AUTH_NATIVE_CONFIGURATOR_APP_STR,
				@"Accept-Language": @"en",
			};

			std::unique_ptr<apple_auth::SapSession> sap = std::move(job->sap);
			bool is_attempt1 = job->twofa_code.empty();
			std::string aid_keep = is_attempt1 ? job->apple_id : std::string();
			std::string pw_keep = is_attempt1 ? job->password : std::string();
			CfgWipeStr wipe_aid_keep{aid_keep};
			CfgWipeStr wipe_pw_keep{pw_keep};

			if (!sap) {
				long stCert = 0L;
				NSData *certPlistData = https_apple_ex2(@"GET", rw_safe_nsstr(sap_cert_url.c_str(), @""),
				    commonHdrs, nil, &stCert, NULL, true);
				NSData *certBytes = nil;
				if (stCert == 200L && certPlistData.length > 0u) {
					NSDictionary *cpl = decode_store_dict_payload(certPlistData);
					id cv = cpl[@"sign-sap-setup-cert"];
					if ([cv isKindOfClass:[NSData class]]) {
						certBytes = (NSData *)cv;
					}
				}
				if (!certBytes.length) {
					fprintf(stderr, "[redwood_anisetted] cfg_auth sap cert failed http=%ld\n", stCert);
					char obuf[48];
					snprintf(obuf, sizeof(obuf), "sap_cert_http_%ld", stCert);
					pthread_mutex_lock(&mu);
					cfg_pending_2fa.wipe();
					cfg_last_outcome = obuf;
					cfg_in_flight = false;
					cfg_in_flight_dsid = 0ULL;
					pthread_mutex_unlock(&mu);
					return;
				}

				try {
					sap = std::make_unique<apple_auth::SapSession>(
					    apple_auth::ByteView((const uint8_t *)certBytes.bytes, certBytes.length),
					    apple_auth::SapPlatform::macos);
					NSData *sapReqBuf = [NSData dataWithBytes:sap->request().data() length:sap->request().size()];
					NSData *sapReqPlist = [NSPropertyListSerialization
					    dataWithPropertyList:@{ @"sign-sap-setup-buffer": sapReqBuf }
					                  format:NSPropertyListXMLFormat_v1_0
					                 options:0
					                   error:nil];
					NSMutableDictionary *setupHdrs = [commonHdrs mutableCopy];
					setupHdrs[@"Content-Type"] = @"application/x-plist";
					long stSetup = 0L;
					NSData *setupResp = https_apple_ex(@"POST", rw_safe_nsstr(sap_setup_url.c_str(), @""),
					    setupHdrs, sapReqPlist, &stSetup, NULL);
					NSData *replyBuf = nil;
					if (stSetup == 200L && setupResp.length > 0u) {
						NSDictionary *spl = decode_store_dict_payload(setupResp);
						id rv = spl[@"sign-sap-setup-buffer"];
						if ([rv isKindOfClass:[NSData class]]) {
							replyBuf = (NSData *)rv;
						}
					}
					if (!replyBuf.length) {
						fprintf(stderr, "[redwood_anisetted] cfg_auth sap setup failed http=%ld\n", stSetup);
						char obuf[48];
						snprintf(obuf, sizeof(obuf), "sap_setup_http_%ld", stSetup);
						pthread_mutex_lock(&mu);
						cfg_pending_2fa.wipe();
						cfg_last_outcome = obuf;
						cfg_in_flight = false;
						cfg_in_flight_dsid = 0ULL;
						pthread_mutex_unlock(&mu);
						return;
					}
					sap->finish(apple_auth::ByteView((const uint8_t *)replyBuf.bytes, replyBuf.length));
				} catch (const std::exception &e) {
					fprintf(stderr, "[redwood_anisetted] cfg_auth sap exception: %s\n", e.what());
					pthread_mutex_lock(&mu);
					cfg_pending_2fa.wipe();
					cfg_last_outcome = "sap_exc";
					cfg_in_flight = false;
					cfg_in_flight_dsid = 0ULL;
					pthread_mutex_unlock(&mu);
					return;
				}
			}

			NSMutableData *xmlMut = nil;
			@autoreleasepool {
				NSString *idNs = [[NSString alloc] initWithBytes:job->apple_id.data()
				                                          length:job->apple_id.size()
				                                        encoding:NSUTF8StringEncoding];
				std::string combined_pw = is_attempt1 ? job->password : (job->password + job->twofa_code);
				CfgWipeStr wipe_combined{combined_pw};
				NSString *pwNs = [[NSString alloc] initWithBytes:combined_pw.data()
				                                          length:combined_pw.size()
				                                        encoding:NSUTF8StringEncoding];
				if (idNs.length > 0u && pwNs.length > 0u) {
					NSDictionary *payload = @{
						@"attempt": is_attempt1 ? @"1" : @"2",
						@"appleId": idNs,
						@"password": pwNs,
						@"rmp": @"0",
						@"createSession": @YES,
						@"why": @"signIn",
						@"guid": rw_safe_nsstr(guid_hex.c_str(), @""),
						@"credentialSource": @0,
						@"deviceOffersCheck": @"true",
						@"isSilentAuthentication": @NO,
						@"passwordSettings": @{ @"free": @"always", @"paid": @"always" },
					};
					NSData *xmlData = [NSPropertyListSerialization dataWithPropertyList:payload
					                                                             format:NSPropertyListXMLFormat_v1_0
					                                                            options:0
					                                                              error:nil];
					if (xmlData.length > 0u) {
						xmlMut = [xmlData mutableCopy];
					}
				}
			}
			/* Immediately wipe job credentials in RAM once serialized into xmlMut */
			if (!job->twofa_code.empty()) {
				mbedtls_platform_zeroize(job->twofa_code.data(), job->twofa_code.size());
				job->twofa_code.clear();
			}
			if (!job->password.empty()) {
				mbedtls_platform_zeroize(job->password.data(), job->password.size());
				job->password.clear();
			}
			if (!job->apple_id.empty()) {
				mbedtls_platform_zeroize(job->apple_id.data(), job->apple_id.size());
				job->apple_id.clear();
			}
			if (!xmlMut.length) {
				pthread_mutex_lock(&mu);
				cfg_pending_2fa.wipe();
				cfg_last_outcome = "xml_fail";
				cfg_in_flight = false;
				cfg_in_flight_dsid = 0ULL;
				pthread_mutex_unlock(&mu);
				return;
			}

			NSString *reqSf = (!job->storefront_hint.empty() && rw_storefront_is_valid(job->storefront_hint.c_str()))
			    ? rw_safe_nsstr(job->storefront_hint.c_str(), @"143478-2,13")
			    : @"143478-2,13";
			std::vector<CfgCookie> jar = std::move(job->seed_cookies);
			NSString *curURL = (!job->resume_auth_url.empty() &&
			    rw_auth_configurator_redirect_allowed(job->resume_auth_url.c_str()))
			    ? rw_safe_nsstr(job->resume_auth_url.c_str(), @"")
			    : rw_safe_nsstr(auth_url.c_str(), @"");
			NSData *finalBody = nil;
			NSDictionary *finalRespHdrs = nil;
			long finalStatus = 0L;
			NSString *finalURL = curURL;

			for (unsigned redir = 0u, decoy = 0u, hop = 0u; redir <= 4u && hop < 16u; hop++) {
				NSString *sigB64 = nil;
				try {
					auto sigBytes = sap->sign(apple_auth::ByteView(
					    (const uint8_t *)xmlMut.bytes, (size_t)xmlMut.length));
					std::string b64 = apple_auth::base64(sigBytes);
					sigB64 = rw_safe_nsstr(b64.c_str(), @"");
				} catch (const std::exception &e) {
					mbedtls_platform_zeroize(xmlMut.mutableBytes, xmlMut.length);
					xmlMut = nil;
					for (auto &ck : jar) {
						ck.wipe();
					}
					jar.clear();
					fprintf(stderr, "[redwood_anisetted] cfg_auth sap sign exception: %s\n", e.what());
					pthread_mutex_lock(&mu);
					cfg_pending_2fa.wipe();
					cfg_last_outcome = "sap_sign_exc";
					cfg_in_flight = false;
					cfg_in_flight_dsid = 0ULL;
					pthread_mutex_unlock(&mu);
					return;
				}
				NSURL *curNSURL = [NSURL URLWithString:curURL];
				const char *hopSfC = rw_cfg_auth_select_hop_storefront(
				    reqSf.UTF8String, decoy);
				NSString *hopSf = rw_safe_nsstr(hopSfC, @"143478-2,13");
				NSMutableDictionary<NSString *, NSString *> *hdrs = [NSMutableDictionary dictionaryWithDictionary:@{
					@"User-Agent": @RW_AUTH_NATIVE_CONFIGURATOR_UA_STR,
					@"Content-Type": @"application/x-www-form-urlencoded; charset=utf-8",
					@"X-Apple-Client-Application": @RW_AUTH_NATIVE_CONFIGURATOR_APP_STR,
					@"Accept-Language": @"en",
					@"X-Apple-Store-Front": hopSf,
					@"X-Apple-Tz": @"0",
					@"X-Apple-ActionSignature": sigB64,
				}];
				if (decoy > 0u) {
					hdrs[@"Connection"] = @"close";
				}
				std::string sentCkNames;
				NSString *ckHdr = rw_cfg_cookie_header(jar, curNSURL, &sentCkNames);
				if (ckHdr.length > 0u) {
					hdrs[@"Cookie"] = ckHdr;
				}
				long st = 0L;
				NSDictionary *rh = nil;
				NSData *resp = https_apple_ex3(@"POST", curURL, hdrs, xmlMut, &st, &rh, false, true);
				rw_cfg_cookies_update(jar, rh, curNSURL);
				NSString *respInst = nil;
				NSString *loc = nil;
				for (id k in rh) {
					if (![k isKindOfClass:[NSString class]]) continue;
					if ([(NSString *)k caseInsensitiveCompare:@"x-responding-instance"] == NSOrderedSame) {
						respInst = [rh[k] isKindOfClass:[NSString class]] ? (NSString *)rh[k] : nil;
					} else if ([(NSString *)k caseInsensitiveCompare:@"Location"] == NSOrderedSame) {
						loc = [rh[k] isKindOfClass:[NSString class]] ? (NSString *)rh[k] : nil;
					}
				}
				bool hasLoc = (loc.length > 0u);
				NSURL *locU = hasLoc ? [NSURL URLWithString:loc relativeToURL:curNSURL].absoluteURL : nil;
				rw_ani_diag_log("[redwood_anisetted] cfg_hop att=%d hop=%u decoy=%u host=%.48s path=%.48s sf=%.16s http=%ld ri=%d loc_host=%.48s ck_sent=[%.96s] jar=%zu len=%lu\n",
				    is_attempt1 ? 1 : 2, hop, decoy,
				    curNSURL.host.UTF8String ?: "none", curNSURL.path.UTF8String ?: "/",
				    hopSf.UTF8String ?: "none", st, respInst.length > 0u ? 1 : 0,
				    locU.host.UTF8String ?: "none",
				    sentCkNames.empty() ? "none" : sentCkNames.c_str(),
				    jar.size(), (unsigned long)resp.length);
				if (decoy < 8u && rw_auth_configurator_is_shield_decoy(st, respInst.length > 0u, hasLoc)) {
					decoy++;
					usleep((useconds_t)((decoy <= 2u) ? 300000 : ((decoy <= 5u) ? 500000 : 750000)));
					continue;
				}
				if ((st == 302L || st == 307L) && hasLoc && redir < 4u) {
					if (locU.absoluteString.UTF8String != NULL &&
					    rw_auth_configurator_redirect_allowed(locU.absoluteString.UTF8String)) {
						char norm[1024];
						if (rw_auth_configurator_normalize_redirect_url(
						        locU.absoluteString.UTF8String, norm, sizeof(norm))) {
							curURL = [NSString stringWithUTF8String:norm];
						} else {
							curURL = locU.absoluteString;
						}
						redir++;
						continue;
					}
				}
				finalStatus = st;
				finalBody = resp;
				finalRespHdrs = rh;
				finalURL = curURL;
				break;
			}

			/* Wipe xmlMut (which held plaintext password) immediately after HTTP exchange */
			mbedtls_platform_zeroize(xmlMut.mutableBytes, xmlMut.length);
			xmlMut = nil;

			std::string outcome_tag = "unknown_fail";
			if (finalStatus == 200L && finalBody.length > 0u) {
				NSDictionary *rd = decode_store_dict_payload(finalBody);
				if (rd != nil) {
					long plistSt = -1L;
					if ([rd[@"status"] respondsToSelector:@selector(longValue)]) {
						plistSt = [rd[@"status"] longValue];
					}
					uint64_t ds = 0ULL;
					id dsObj = rd[@"dsPersonId"];
					if ([dsObj isKindOfClass:[NSNumber class]]) {
						ds = [(NSNumber *)dsObj unsignedLongLongValue];
					} else if ([dsObj isKindOfClass:[NSString class]] && ((NSString *)dsObj).UTF8String != NULL) {
						(void)rw_dsid_parse_strict(((NSString *)dsObj).UTF8String, &ds);
					}
					NSString *ptok = [rd[@"passwordToken"] isKindOfClass:[NSString class]]
					    ? (NSString *)rd[@"passwordToken"] : nil;
					if (rw_cfg_auth_is_success(plistSt, rw_dsid_is_valid(ds), ptok.length > 0u)) {
						NSString *sfOut = nil;
						for (id k in finalRespHdrs) {
							if ([k isKindOfClass:[NSString class]] &&
							    [(NSString *)k caseInsensitiveCompare:@"x-set-apple-store-front"] == NSOrderedSame &&
							    [finalRespHdrs[k] isKindOfClass:[NSString class]]) {
								sfOut = (NSString *)finalRespHdrs[k];
								break;
							}
						}
						if (!sfOut.length) {
							sfOut = reqSf;
						}
						NSURL *fURL = [NSURL URLWithString:finalURL];
						NSString *host = fURL.host.length > 0u ? fURL.host : @"buy.itunes.apple.com";
						NSString *purURL = [NSString stringWithFormat:@"https://%@/WebObjects/MZFinance.woa/wa/buyProduct", host];
						NSURL *purNSURL = [NSURL URLWithString:purURL];
						std::string rootNames;
						NSMutableString *ckStr = [NSMutableString string];
						for (const auto &ck : jar) {
							if ((ck.domain == ".apple.com" || ck.domain == "apple.com") &&
							    ck.path == "/" && (ck.expires == 0 || ck.expires > time(NULL))) {
								if (ckStr.length > 0u) [ckStr appendString:@"; "];
								[ckStr appendFormat:@"%s=%s", ck.name.c_str(), ck.value.c_str()];
								if (!rootNames.empty()) rootNames.push_back(',');
								rootNames += ck.name;
							}
						}
						if (!ckStr.length && purNSURL != nil) {
							NSString *fb = rw_cfg_cookie_header(jar, purNSURL, &rootNames);
							if (fb.length > 0u) {
								[ckStr setString:fb];
							}
						}

						CfgStoreSession sess;
						sess.dsid = ds;
						sess.guid = guid_hex;
						sess.storefront = (sfOut.UTF8String != NULL) ? sfOut.UTF8String : "143478-2,13";
						sess.purchase_url = (purURL.UTF8String != NULL) ? purURL.UTF8String : "";
						sess.password_token = (ptok.UTF8String != NULL) ? ptok.UTF8String : "";
						sess.cookie_header = (ckStr.UTF8String != NULL) ? ckStr.UTF8String : "";
						sess.created_ms = rw_ani_monotonic_ms();
						sess.created_epoch_sec = (int64_t)time(NULL);

						pthread_mutex_lock(&mu);
						if (cfg_sessions.size() >= 8u && cfg_sessions.find(ds) == cfg_sessions.end()) {
							auto oldest = cfg_sessions.begin();
							for (auto it = cfg_sessions.begin(); it != cfg_sessions.end(); ++it) {
								if (it->second.created_ms < oldest->second.created_ms) {
									oldest = it;
								}
							}
							oldest->second.wipe();
							cfg_sessions.erase(oldest);
						}
						auto oldIt = cfg_sessions.find(ds);
						if (oldIt != cfg_sessions.end()) {
							oldIt->second.wipe();
						}
						cfg_sessions[ds] = std::move(sess);
						cfg_latest_dsid = ds;
						cfg_pending_2fa.wipe();
						bool persisted = save_cfg_sessions_locked();
						ok_stored = true;
						cfg_last_outcome = "ok";
						cfg_last_cred_fp = job->cred_fp;
						cfg_last_cred_ms = rw_ani_monotonic_ms();
						cfg_last_cred_ok = true;
						cfg_in_flight = false;
						cfg_in_flight_dsid = 0ULL;
						pthread_mutex_unlock(&mu);

						rw_ani_diag_log("[redwood_anisetted] cfg_auth OK dsid=%llu persisted=%d host=%.48s cookies=[%.96s]\n",
						    (unsigned long long)ds, persisted ? 1 : 0, host.UTF8String ?: "none",
						    rootNames.empty() ? "none" : rootNames.c_str());
					} else {
						long ec = [rd[@"errorCode"] respondsToSelector:@selector(longValue)]
						    ? [rd[@"errorCode"] longValue] : 0L;
						NSString *ft = [rd[@"failureType"] respondsToSelector:@selector(description)]
						    ? [rd[@"failureType"] description] : nil;
						NSString *cm = [rd[@"customerMessage"] isKindOfClass:[NSString class]]
						    ? (NSString *)rd[@"customerMessage"] : nil;
						bool need2fa = rw_cfg_auth_is_2fa_required(ec,
						    ft.UTF8String, cm.UTF8String);
						char obuf[64];
						if (need2fa) {
							snprintf(obuf, sizeof(obuf), "needs_2fa");
						} else {
							snprintf(obuf, sizeof(obuf), "rejected_st_%ld_ec_%ld", plistSt, ec);
						}
						outcome_tag = obuf;
						if (need2fa && is_attempt1 && !aid_keep.empty() && !pw_keep.empty()) {
							std::string resume_u = (finalURL.UTF8String != NULL) ? finalURL.UTF8String : auth_url;
							int64_t now2fa_ms = rw_ani_monotonic_ms();
							pthread_mutex_lock(&mu);
							cfg_pending_2fa.wipe();
							cfg_pending_2fa.active = true;
							cfg_pending_2fa.dsid_hint = job->dsid_hint;
							cfg_pending_2fa.storefront_hint = job->storefront_hint;
							cfg_pending_2fa.auth_url = std::move(resume_u);
							cfg_pending_2fa.cookies = std::move(jar);
							cfg_pending_2fa.sap = std::move(sap);
							cfg_pending_2fa.created_ms = now2fa_ms;
							cfg_pending_2fa.apple_id = std::move(aid_keep);
							cfg_pending_2fa.password = std::move(pw_keep);
							pthread_mutex_unlock(&mu);
						}
						rw_ani_diag_log("[redwood_anisetted] cfg_auth %s att=%d dsid_hint=%llu st=%ld ec=%ld ft=%.24s cm=%.48s\n",
						    need2fa ? "needs_2fa" : "rejected", is_attempt1 ? 1 : 2,
						    (unsigned long long)job->dsid_hint, plistSt, ec,
						    ft.UTF8String != NULL ? ft.UTF8String : "none",
						    cm.UTF8String != NULL ? cm.UTF8String : "none");
					}
				} else {
					outcome_tag = "bad_plist";
					rw_ani_diag_log("[redwood_anisetted] cfg_auth bad_plist att=%d body=\"%s\"\n",
					    is_attempt1 ? 1 : 2, rw_cfg_sanitize_body_snippet(finalBody).c_str());
				}
			} else {
				char obuf[48];
				snprintf(obuf, sizeof(obuf), "http_%ld", finalStatus);
				outcome_tag = obuf;
				rw_ani_diag_log("[redwood_anisetted] cfg_auth HTTP failed att=%d http=%ld dsid_hint=%llu body=\"%s\"\n",
				    is_attempt1 ? 1 : 2, finalStatus, (unsigned long long)job->dsid_hint,
				    rw_cfg_sanitize_body_snippet(finalBody).c_str());
			}
			for (auto &ck : jar) {
				ck.wipe();
			}
			jar.clear();

			if (!ok_stored) {
				pthread_mutex_lock(&mu);
				if (outcome_tag != "needs_2fa") {
					cfg_pending_2fa.wipe();
				}
				cfg_last_outcome = outcome_tag;
				cfg_last_cred_fp = is_attempt1 ? job->cred_fp : 0ULL;
				cfg_last_cred_ms = rw_ani_monotonic_ms();
				cfg_last_cred_ok = false;
				cfg_in_flight = false;
				cfg_in_flight_dsid = 0ULL;
				pthread_mutex_unlock(&mu);
			}
		}
	}

	static dispatch_queue_t cfg_auth_queue(void) {
		static dispatch_queue_t q = nil;
		static dispatch_once_t onceToken;
		dispatch_once(&onceToken, ^{
			q = dispatch_queue_create("dev.idroid.redwood.cfg_auth", DISPATCH_QUEUE_SERIAL);
		});
		return q;
	}

	int submit_cfg_auth_json(std::vector<uint8_t> &req_body, std::string &out_json) {
		out_json.clear();
		if (req_body.empty() || req_body.size() > RW_ANI_MAX_BODY_BYTES) {
			if (!req_body.empty()) {
				mbedtls_platform_zeroize(req_body.data(), req_body.size());
			}
			out_json = "{\"error\":\"invalid_body\"}";
			return 400;
		}
		std::string apple_id, password, sf;
		uint64_t dsid_hint = 0ULL;
		bool parse_ok = false;
		@autoreleasepool {
			NSData *d = [NSData dataWithBytes:req_body.data() length:req_body.size()];
			id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
			if ([obj isKindOfClass:[NSDictionary class]]) {
				NSDictionary *dict = (NSDictionary *)obj;
				id aid = dict[@"apple_id"];
				id pw = dict[@"password"];
				id dsidObj = dict[@"dsid"];
				id sfObj = dict[@"storefront"];
				if ([aid isKindOfClass:[NSString class]] && ((NSString *)aid).UTF8String != NULL) {
					apple_id = ((NSString *)aid).UTF8String;
				}
				if ([pw isKindOfClass:[NSString class]] && ((NSString *)pw).UTF8String != NULL) {
					password = ((NSString *)pw).UTF8String;
				}
				if ([dsidObj isKindOfClass:[NSNumber class]]) {
					dsid_hint = [(NSNumber *)dsidObj unsignedLongLongValue];
				} else if ([dsidObj isKindOfClass:[NSString class]] && ((NSString *)dsidObj).UTF8String != NULL) {
					(void)rw_dsid_parse_strict(((NSString *)dsidObj).UTF8String, &dsid_hint);
				}
				if ([sfObj isKindOfClass:[NSString class]] && ((NSString *)sfObj).UTF8String != NULL) {
					sf = ((NSString *)sfObj).UTF8String;
				}
				parse_ok = true;
			}
		}
		mbedtls_platform_zeroize(req_body.data(), req_body.size());

		if (!parse_ok || !rw_cfg_auth_should_submit_cred(apple_id.c_str(), password.c_str(), 0L, false)) {
			if (!password.empty()) mbedtls_platform_zeroize(password.data(), password.size());
			if (!apple_id.empty()) mbedtls_platform_zeroize(apple_id.data(), apple_id.size());
			out_json = "{\"error\":\"invalid_credentials\"}";
			return 400;
		}

		uint64_t fp = rw_ani_fnv64_pair(apple_id, password);
		int64_t now_ms = rw_ani_monotonic_ms();
		pthread_mutex_lock(&mu);
		if (cfg_in_flight && (now_ms - cfg_in_flight_since_ms) < RW_ANI_CFG_IN_FLIGHT_MAX_MS) {
			pthread_mutex_unlock(&mu);
			mbedtls_platform_zeroize(password.data(), password.size());
			mbedtls_platform_zeroize(apple_id.data(), apple_id.size());
			out_json = "{\"status\":\"pending\"}";
			return 202;
		}
		if (dsid_hint != 0ULL) {
			auto sit = cfg_sessions.find(dsid_hint);
			if (sit != cfg_sessions.end() &&
			    !rw_cfg_session_is_expired(now_ms, sit->second.created_ms, RW_ANI_CFG_SESSION_TTL_MS)) {
				pthread_mutex_unlock(&mu);
				mbedtls_platform_zeroize(password.data(), password.size());
				mbedtls_platform_zeroize(apple_id.data(), apple_id.size());
				out_json = "{\"status\":\"cached\"}";
				return 200;
			}
		}
		if (cfg_last_cred_fp == fp && (now_ms - cfg_last_cred_ms) < 2000LL) {
			bool cached_ok = cfg_last_cred_ok;
			pthread_mutex_unlock(&mu);
			mbedtls_platform_zeroize(password.data(), password.size());
			mbedtls_platform_zeroize(apple_id.data(), apple_id.size());
			out_json = cached_ok ? "{\"status\":\"cached\"}" : "{\"status\":\"recent_fail\"}";
			return cached_ok ? 200 : 409;
		}
		cfg_pending_2fa.wipe();
		cfg_in_flight = true;
		cfg_in_flight_dsid = dsid_hint;
		cfg_in_flight_since_ms = now_ms;
		pthread_mutex_unlock(&mu);

		CfgAuthJob *job = new CfgAuthJob();
		job->apple_id = std::move(apple_id);
		job->password = std::move(password);
		job->dsid_hint = dsid_hint;
		job->storefront_hint = std::move(sf);
		job->cred_fp = fp;

		dispatch_async(cfg_auth_queue(), ^{
			this->run_cfg_auth_job(job);
		});
		out_json = "{\"status\":\"pending\"}";
		return 202;
	}

	int submit_cfg_auth_2fa_json(std::vector<uint8_t> &req_body, std::string &out_json) {
		out_json.clear();
		if (req_body.empty() || req_body.size() > 4096u) {
			if (!req_body.empty()) {
				mbedtls_platform_zeroize(req_body.data(), req_body.size());
			}
			out_json = "{\"error\":\"invalid_body\"}";
			return 400;
		}
		std::string raw_code;
		uint64_t dsid_hint = 0ULL;
		bool parse_ok = false;
		@autoreleasepool {
			NSData *d = [NSData dataWithBytes:req_body.data() length:req_body.size()];
			id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
			if ([obj isKindOfClass:[NSDictionary class]]) {
				NSDictionary *dict = (NSDictionary *)obj;
				id codeObj = dict[@"code"];
				id dsidObj = dict[@"dsid"];
				if ([codeObj isKindOfClass:[NSString class]] && ((NSString *)codeObj).UTF8String != NULL) {
					raw_code = ((NSString *)codeObj).UTF8String;
				}
				if ([dsidObj isKindOfClass:[NSNumber class]]) {
					dsid_hint = [(NSNumber *)dsidObj unsignedLongLongValue];
				} else if ([dsidObj isKindOfClass:[NSString class]] && ((NSString *)dsidObj).UTF8String != NULL) {
					(void)rw_dsid_parse_strict(((NSString *)dsidObj).UTF8String, &dsid_hint);
				}
				parse_ok = true;
			}
		}
		mbedtls_platform_zeroize(req_body.data(), req_body.size());

		char code6[8] = "";
		bool valid_code = parse_ok && rw_cfg_auth_normalize_2fa_code(raw_code.c_str(), code6, sizeof(code6));
		if (!raw_code.empty()) {
			mbedtls_platform_zeroize(raw_code.data(), raw_code.size());
			raw_code.clear();
		}
		if (!valid_code) {
			mbedtls_platform_zeroize(code6, sizeof(code6));
			out_json = "{\"error\":\"invalid_2fa_code\"}";
			return 400;
		}

		int64_t now_ms = rw_ani_monotonic_ms();
		pthread_mutex_lock(&mu);
		if (cfg_in_flight && (now_ms - cfg_in_flight_since_ms) < RW_ANI_CFG_IN_FLIGHT_MAX_MS) {
			pthread_mutex_unlock(&mu);
			mbedtls_platform_zeroize(code6, sizeof(code6));
			out_json = "{\"status\":\"pending\"}";
			return 202;
		}
		if (!cfg_pending_2fa.active || (now_ms - cfg_pending_2fa.created_ms) > 180000LL ||
		    (dsid_hint != 0ULL && cfg_pending_2fa.dsid_hint != 0ULL && cfg_pending_2fa.dsid_hint != dsid_hint)) {
			cfg_pending_2fa.wipe();
			pthread_mutex_unlock(&mu);
			mbedtls_platform_zeroize(code6, sizeof(code6));
			out_json = "{\"error\":\"no_pending_2fa\"}";
			return 404;
		}
		CfgAuthJob *job = new CfgAuthJob();
		job->apple_id = std::move(cfg_pending_2fa.apple_id);
		job->password = std::move(cfg_pending_2fa.password);
		job->twofa_code.assign(code6, 6u);
		job->dsid_hint = (dsid_hint != 0ULL) ? dsid_hint : cfg_pending_2fa.dsid_hint;
		job->storefront_hint = std::move(cfg_pending_2fa.storefront_hint);
		job->resume_auth_url = std::move(cfg_pending_2fa.auth_url);
		job->seed_cookies = std::move(cfg_pending_2fa.cookies);
		job->sap = std::move(cfg_pending_2fa.sap);
		job->cred_fp = cfg_last_cred_fp;
		cfg_pending_2fa.wipe();
		cfg_in_flight = true;
		cfg_in_flight_dsid = job->dsid_hint;
		cfg_in_flight_since_ms = now_ms;
		cfg_last_outcome = "pending_2fa";
		pthread_mutex_unlock(&mu);
		mbedtls_platform_zeroize(code6, sizeof(code6));

		dispatch_async(cfg_auth_queue(), ^{
			this->run_cfg_auth_job(job);
		});
		out_json = "{\"status\":\"pending\"}";
		return 202;
	}

	static uint64_t rw_cfg_parse_dsid_and_wipe(std::vector<uint8_t> &req_body) {
		uint64_t dsid_hint = 0ULL;
		if (!req_body.empty()) {
			if (req_body.size() <= 4096u) {
				@autoreleasepool {
					NSData *d = [NSData dataWithBytes:req_body.data() length:req_body.size()];
					id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
					if ([obj isKindOfClass:[NSDictionary class]]) {
						id dsidObj = ((NSDictionary *)obj)[@"dsid"];
						if ([dsidObj isKindOfClass:[NSNumber class]]) {
							dsid_hint = [(NSNumber *)dsidObj unsignedLongLongValue];
						} else if ([dsidObj isKindOfClass:[NSString class]] && ((NSString *)dsidObj).UTF8String != NULL) {
							(void)rw_dsid_parse_strict(((NSString *)dsidObj).UTF8String, &dsid_hint);
						}
					}
				}
			}
			mbedtls_platform_zeroize(req_body.data(), req_body.size());
		}
		return dsid_hint;
	}

	int submit_cfg_auth_push_json(std::vector<uint8_t> &req_body, std::string &out_json) {
		out_json.clear();
		uint64_t dsid_hint = rw_cfg_parse_dsid_and_wipe(req_body);

		std::string aid, pw;
		CfgWipeStr wipe_aid{aid}, wipe_pw{pw};
		int64_t now_ms = rw_ani_monotonic_ms();
		pthread_mutex_lock(&mu);
		if (!cfg_pending_2fa.active || (now_ms - cfg_pending_2fa.created_ms) > 180000LL ||
		    (dsid_hint != 0ULL && cfg_pending_2fa.dsid_hint != 0ULL && cfg_pending_2fa.dsid_hint != dsid_hint)) {
			pthread_mutex_unlock(&mu);
			out_json = "{\"error\":\"no_pending_2fa\"}";
			return 404;
		}
		aid = cfg_pending_2fa.apple_id;
		pw = cfg_pending_2fa.password;
		uint64_t eff_dsid = (dsid_hint != 0ULL) ? dsid_hint : cfg_pending_2fa.dsid_hint;
		cfg_pending_2fa.created_ms = now_ms;
		pthread_mutex_unlock(&mu);

		bool already_sent = false;
		std::string err;
		int st = gsa_trigger_trusted_device_push(aid, pw, eff_dsid, already_sent, err);
		if (st != 200) {
			@autoreleasepool {
				const char *ec = err.empty() ? "push_failed" : err.c_str();
				NSData *ej = [NSJSONSerialization dataWithJSONObject:@{
					@"error": rw_safe_nsstr(ec, @"push_failed"),
				} options:0 error:nil];
				if (ej.length > 0u) {
					out_json.assign((const char *)ej.bytes, ej.length);
				} else {
					out_json = "{\"error\":\"push_failed\"}";
				}
			}
			return st;
		}

		@autoreleasepool {
			NSDictionary *respDict = @{
				@"status": @"pushed",
				@"already_sent": already_sent ? @YES : @NO,
			};
			NSData *rj = [NSJSONSerialization dataWithJSONObject:respDict options:0 error:nil];
			if (rj.length > 0u) {
				out_json.assign((const char *)rj.bytes, rj.length);
			} else {
				out_json = "{\"status\":\"pushed\"}";
			}
		}
		return 200;
	}

	int submit_cfg_auth_sms_json(std::vector<uint8_t> &req_body, std::string &out_json) {
		out_json.clear();
		uint64_t dsid_hint = rw_cfg_parse_dsid_and_wipe(req_body);

		std::string aid, pw, mid, otp, rinfo, lu, dev_id;
		CfgWipeStr wipe_aid{aid}, wipe_pw{pw};
		int64_t now_ms = rw_ani_monotonic_ms();
		pthread_mutex_lock(&mu);
		if (!cfg_pending_2fa.active || (now_ms - cfg_pending_2fa.created_ms) > 180000LL ||
		    (dsid_hint != 0ULL && cfg_pending_2fa.dsid_hint != 0ULL && cfg_pending_2fa.dsid_hint != dsid_hint)) {
			pthread_mutex_unlock(&mu);
			out_json = "{\"error\":\"no_pending_2fa\"}";
			return 404;
		}
		aid = cfg_pending_2fa.apple_id;
		pw = cfg_pending_2fa.password;
		uint64_t eff_dsid = (dsid_hint != 0ULL) ? dsid_hint : cfg_pending_2fa.dsid_hint;
		cfg_pending_2fa.created_ms = now_ms;
		bool prov_ok = provision_locked(false);
		if (prov_ok && profile) {
			try {
				mid = profile->machine_id_header();
				otp = profile->otp_header(apple_auth::time_counter(time(NULL)));
				rinfo = routing_info.empty() ? RW_ANI_DEFAULT_RINFO : routing_info;
				lu = local_user_hash;
				dev_id = device_id;
			} catch (const std::exception &) {
				prov_ok = false;
			}
		}
		pthread_mutex_unlock(&mu);

		if (aid.empty() || pw.empty()) {
			out_json = "{\"error\":\"missing_credentials\"}";
			return 404;
		}
		if (!prov_ok || mid.empty() || otp.empty() || lu.empty() || dev_id.empty()) {
			rw_ani_diag_log("[redwood_anisetted] cfg_auth_sms failed: adi_unprovisioned\n");
			out_json = "{\"error\":\"adi_unprovisioned\"}";
			return 503;
		}

		Gsa2FASrpResult srp_res;
		if (!gsa_run_srp_for_2fa(aid, pw, mid, otp, rinfo, lu, dev_id, "cfg_auth_sms", srp_res)) {
			const char *ec = srp_res.err.empty() ? "gsa_srp_failed" : srp_res.err.c_str();
			out_json = std::string("{\"error\":\"") + ec + "\"}";
			return srp_res.http_status > 0 ? srp_res.http_status : 503;
		}
		if (srp_res.secondary_url.empty()) {
			rw_ani_diag_log("[redwood_anisetted] cfg_auth_sms missing secondaryAuth url\n");
			out_json = "{\"error\":\"gsa_lookup_failed\"}";
			return 503;
		}

		@autoreleasepool {
			auto makeSmsHdrs = [&](NSString *idTok) -> NSMutableDictionary<NSString *, NSString *> * {
				NSMutableDictionary<NSString *, NSString *> *h = rw_gsa_make_base_hdrs(
				    mid, otp, rinfo, lu, dev_id);
				h[@"X-Apple-Identity-Token"] = idTok ?: @"";
				h[@"X-Apple-App-Info"] = @"com.apple.gs.xcode.auth";
				h[@"User-Agent"] = @"Xcode";
				h[@"X-Xcode-Version"] = @"27.2 (27B52)";
				h[@"Content-Type"] = @"application/json";
				h[@"Accept"] = @"application/json";
				return h;
			};

			NSString *secURL = rw_safe_nsstr(srp_res.secondary_url.c_str(), @"");
			NSString *idTokNs = rw_safe_nsstr(srp_res.id_tok.c_str(), @"");
			long st = 0L;
			NSData *secResp = https_apple_ex(@"GET", secURL, makeSmsHdrs(idTokNs), nil, &st, NULL);
			if ((st != 200L && st != 201L && st != 202L) || !secResp.length) {
				rw_ani_diag_log("[redwood_anisetted] cfg_auth_sms secondaryAuth GET http=%ld\n", st);
				out_json = "{\"error\":\"sms_config_failed\"}";
				return 503;
			}
			id secJson = [NSJSONSerialization JSONObjectWithData:secResp options:0 error:nil];
			NSDictionary *secRoot = [secJson isKindOfClass:[NSDictionary class]] ? (NSDictionary *)secJson : nil;
			NSDictionary *pnv = [secRoot[@"phoneNumberVerification"] isKindOfClass:[NSDictionary class]]
			    ? (NSDictionary *)secRoot[@"phoneNumberVerification"] : secRoot;
			NSArray *phones = [pnv[@"trustedPhoneNumbers"] isKindOfClass:[NSArray class]]
			    ? (NSArray *)pnv[@"trustedPhoneNumbers"]
			    : ([secRoot[@"trustedPhoneNumbers"] isKindOfClass:[NSArray class]] ? (NSArray *)secRoot[@"trustedPhoneNumbers"] : nil);
			NSDictionary *selPhone = [pnv[@"phoneNumber"] isKindOfClass:[NSDictionary class]]
			    ? (NSDictionary *)pnv[@"phoneNumber"]
			    : ([secRoot[@"phoneNumber"] isKindOfClass:[NSDictionary class]] ? (NSDictionary *)secRoot[@"phoneNumber"] : nil);

			long long chosenId = 0LL;
			NSString *chosenDisplay = @"受信任手机号";
			auto pickPhone = [&](NSDictionary *ph) {
				if (![ph isKindOfClass:[NSDictionary class]]) return;
				long long pid = [ph[@"id"] respondsToSelector:@selector(longLongValue)] ? [ph[@"id"] longLongValue] : 0LL;
				if (pid <= 0LL) return;
				chosenId = pid;
				for (NSString *k in @[ @"numberWithDialCode", @"obfuscatedNumber", @"lastTwoDigits" ]) {
					id dv = ph[k];
					if ([dv isKindOfClass:[NSString class]] && [(NSString *)dv length] > 0u) {
						chosenDisplay = [k isEqualToString:@"lastTwoDigits"]
						    ? [@"**" stringByAppendingString:(NSString *)dv]
						    : (NSString *)dv;
						break;
					}
				}
			};
			for (id item in phones) {
				if ([item isKindOfClass:[NSDictionary class]]) {
					pickPhone((NSDictionary *)item);
					if (chosenId > 0LL) break;
				}
			}
			if (chosenId <= 0LL && selPhone != nil) {
				pickPhone(selPhone);
			}
			if (chosenId <= 0LL) {
				rw_ani_diag_log("[redwood_anisetted] cfg_auth_sms no trusted phone found\n");
				out_json = "{\"error\":\"no_trusted_phone\"}";
				return 404;
			}

			bool alreadySent = (st == 201L);
			if (!alreadySent) {
				NSString *putURL = [secURL hasSuffix:@"/"]
				    ? [secURL stringByAppendingString:@"verify/phone"]
				    : [secURL stringByAppendingString:@"/verify/phone"];
				NSDictionary *putDict = @{
					@"phoneNumber": @{ @"id": @(chosenId) },
					@"mode": @"sms",
				};
				NSData *putBody = [NSJSONSerialization dataWithJSONObject:putDict options:0 error:nil];
				long putSt = 0L;
				(void)https_apple_ex(@"PUT", putURL, makeSmsHdrs(idTokNs), putBody, &putSt, NULL);
				if (putSt < 200L || putSt >= 300L) {
					rw_ani_diag_log("[redwood_anisetted] cfg_auth_sms PUT verify/phone failed http=%ld\n", putSt);
					out_json = "{\"error\":\"sms_send_failed\"}";
					return 503;
				}
			}
			rw_ani_diag_log("[redwood_anisetted] cfg_auth_sms OK dsid_hint=%llu phone=%.32s already=%d\n",
			    (unsigned long long)eff_dsid, chosenDisplay.UTF8String ?: "none", alreadySent ? 1 : 0);

			NSDictionary *respDict = @{
				@"status": @"sent",
				@"phone": chosenDisplay ?: @"",
				@"phone_id": @(chosenId),
			};
			NSData *rj = [NSJSONSerialization dataWithJSONObject:respDict options:0 error:nil];
			if (rj.length > 0u) {
				out_json.assign((const char *)rj.bytes, rj.length);
			} else {
				out_json = "{\"status\":\"sent\"}";
			}
			return 200;
		}
	}

	void erase_cfg_session_json(uint64_t dsid_hint) {
		pthread_mutex_lock(&mu);
		if (dsid_hint != 0ULL) {
			auto it = cfg_sessions.find(dsid_hint);
			if (it != cfg_sessions.end()) {
				it->second.wipe();
				cfg_sessions.erase(it);
			}
			if (cfg_latest_dsid == dsid_hint) {
				cfg_latest_dsid = 0ULL;
			}
		} else {
			for (auto &kv : cfg_sessions) {
				kv.second.wipe();
			}
			cfg_sessions.clear();
			cfg_latest_dsid = 0ULL;
		}
		cfg_pending_2fa.wipe();
		cfg_last_cred_fp = 0ULL;
		cfg_last_cred_ms = 0LL;
		cfg_last_cred_ok = false;
		cfg_last_outcome = "erased";
		(void)save_cfg_sessions_locked();
		pthread_mutex_unlock(&mu);
	}

	int get_cfg_session_json(uint64_t dsid_hint, std::string &out_json) {
		out_json.clear();
		int64_t now_ms = rw_ani_monotonic_ms();
		pthread_mutex_lock(&mu);
		uint64_t lookup = (dsid_hint != 0ULL) ? dsid_hint : cfg_latest_dsid;
		auto it = (lookup != 0ULL) ? cfg_sessions.find(lookup) : cfg_sessions.end();
		if (it != cfg_sessions.end()) {
			if (rw_cfg_session_is_expired(now_ms, it->second.created_ms, RW_ANI_CFG_SESSION_TTL_MS)) {
				it->second.wipe();
				cfg_sessions.erase(it);
				if (cfg_latest_dsid == lookup) {
					cfg_latest_dsid = cfg_sessions.empty() ? 0ULL : cfg_sessions.begin()->first;
				}
				(void)save_cfg_sessions_locked();
			} else {
				const CfgStoreSession &s = it->second;
				@autoreleasepool {
					NSDictionary *d = @{
						@"dsid": @(s.dsid),
						@"guid": rw_safe_nsstr(s.guid.c_str(), @""),
						@"storefront": rw_safe_nsstr(s.storefront.c_str(), @""),
						@"purchase_url": rw_safe_nsstr(s.purchase_url.c_str(), @""),
						@"passwordToken": rw_safe_nsstr(s.password_token.c_str(), @""),
						@"cookie": rw_safe_nsstr(s.cookie_header.c_str(), @""),
					};
					NSData *jd = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
					if (jd.length > 0u) {
						out_json.assign((const char *)jd.bytes, jd.length);
					}
				}
				pthread_mutex_unlock(&mu);
				if (!out_json.empty()) {
					return 200;
				}
				out_json = "{\"error\":\"encode_failed\"}";
				return 500;
			}
		}
		std::string reason_copy = cfg_last_outcome.empty() ? "none" : cfg_last_outcome;
		bool pending = (cfg_in_flight && (now_ms - cfg_in_flight_since_ms) < RW_ANI_CFG_IN_FLIGHT_MAX_MS &&
		    (dsid_hint == 0ULL || cfg_in_flight_dsid == 0ULL || cfg_in_flight_dsid == dsid_hint));
		pthread_mutex_unlock(&mu);
		@autoreleasepool {
			NSDictionary *rd = @{
				@"status": pending ? @"pending" : @"none",
				@"reason": rw_safe_nsstr(reason_copy.c_str(), @"none"),
			};
			NSData *jd = [NSJSONSerialization dataWithJSONObject:rd options:0 error:nil];
			if (jd.length > 0u) {
				out_json.assign((const char *)jd.bytes, jd.length);
			} else {
				out_json = pending ? "{\"status\":\"pending\"}" : "{\"status\":\"none\"}";
			}
		}
		return pending ? 202 : 404;
	}

	std::string build_health_json(void) {
		pthread_mutex_lock(&mu);
		bool prov = (profile != nullptr);
		bool sprov = (store_profile != nullptr);
		size_t md_cnt = md_profiles.size();
		std::string ri = rw_json_escape(routing_info);
		pthread_mutex_unlock(&mu);
		std::string ver = rw_json_escape(apple_auth::version() ? apple_auth::version() : "unknown");
		std::string out;
		out.reserve(256u + ri.size() + ver.size());
		char head[160];
		snprintf(head, sizeof(head),
		    "{\"status\":\"ok\",\"provisioned\":%s,\"store_provisioned\":%s,\"md_v1\":true,\"md_count\":%zu,\"kbsync\":true,\"rinfo\":\"",
		    prov ? "true" : "false", sprov ? "true" : "false", md_cnt);
		out += head;
		out += ri;
		out += "\",\"version\":\"";
		out += ver;
		out += "\"}";
		return out;
	}
};

static AnisetteState g_state;

/* ============================================================================
 * Zero-Power Event-Driven FairPlay Auto-Decryptor (kqueue EVFILT_VNODE)
 * ============================================================================ */

struct FairPlayAutoDecrypt {
	pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
	pthread_mutex_t scan_mu = PTHREAD_MUTEX_INITIALIZER;
	pthread_mutex_t log_mu = PTHREAD_MUTEX_INITIALIZER;
	std::string cred_dir = RW_FPDEC_CRED_DIR_DEFAULT;
	std::string apps_root = RW_FPDEC_APPS_ROOT_DEFAULT;
	std::string fpdec_bin = RW_FPDEC_BIN_DEFAULT;
	std::string log_path = RW_FPDEC_LOG_PATH_DEFAULT;

	bool watcher_active = false;
	bool thread_started = false;
	pthread_t watch_tid{};
	int kq_fd = -1;

	uint64_t scans_total = 0ULL;
	int64_t last_scan_ts = 0;
	int last_scan_rc = 0;
	std::string last_summary = "{\"status\":\"idle\"}";

	void ensure_cred_dir(void) {
		size_t sl = cred_dir.rfind('/');
		if (sl != std::string::npos && sl > 0u) {
			std::string parent = cred_dir.substr(0, sl);
			(void)mkdir(parent.c_str(), 0755);
		}
		(void)mkdir(cred_dir.c_str(), 0700);
		struct stat st;
		if (lstat(cred_dir.c_str(), &st) == 0 && !S_ISLNK(st.st_mode) && S_ISDIR(st.st_mode)) {
			(void)chmod(cred_dir.c_str(), 0700);
		}
	}

	size_t list_credentials(std::vector<std::string> &selectors_out) {
		selectors_out.clear();
		struct stat dst;
		if (lstat(cred_dir.c_str(), &dst) != 0 || S_ISLNK(dst.st_mode) || !S_ISDIR(dst.st_mode)) {
			return 0u;
		}
		DIR *d = opendir(cred_dir.c_str());
		if (d == NULL) return 0u;
		size_t count = 0u;
		struct dirent *de;
		while ((de = readdir(d)) != NULL && count < 32u) {
			if (!rw_fpdec_is_cred_filename(de->d_name)) continue;
			std::string full = cred_dir + "/" + de->d_name;
			struct stat fst;
			if (lstat(full.c_str(), &fst) != 0 || S_ISLNK(fst.st_mode) || !S_ISREG(fst.st_mode) ||
			    fst.st_size <= 0 || fst.st_size > 8192) {
				continue;
			}
			count++;
			char sel[18] = "";
			bool got_sel = false;
			if (fst.st_size == (off_t)RW_FPDEC_MODEL_V2_SIZE) {
				int fd = open(full.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
				if (fd >= 0) {
					uint8_t hdr56[56];
					ssize_t nr = pread(fd, hdr56, sizeof(hdr56), 0);
					close(fd);
					if (nr == (ssize_t)sizeof(hdr56)) {
						got_sel = rw_fpdec_extract_fpsenr2_selector(hdr56, (size_t)fst.st_size, sel);
					}
				}
			}
			if (!got_sel) {
				got_sel = rw_fpdec_extract_selector_from_filename(de->d_name, sel);
			}
			std::string s = got_sel ? std::string(sel) : std::string("any");
			bool dup = false;
			for (const auto &ex : selectors_out) {
				if (ex == s) { dup = true; break; }
			}
			if (!dup) selectors_out.push_back(s);
		}
		closedir(d);
		return count;
	}

	void append_summary_log(const char *line, size_t len) {
		if (line == NULL || len == 0u) return;
		if (len > RW_FPDEC_LOG_MAX_BYTES) len = RW_FPDEC_LOG_MAX_BYTES;
		int cfd = open("/dev/console", O_WRONLY | O_APPEND | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
		if (cfd >= 0) {
			(void)write(cfd, line, len);
			close(cfd);
		}
		pthread_mutex_lock(&log_mu);
		int lfd = open(log_path.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0644);
		if (lfd >= 0) {
			struct stat st;
			if (fstat(lfd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 0) {
				size_t cur = (size_t)st.st_size;
				if (cur > RW_FPDEC_LOG_MAX_BYTES || len > RW_FPDEC_LOG_MAX_BYTES - cur) {
					size_t keep_cap = (len < RW_FPDEC_LOG_TAIL_KEEP_BYTES)
					    ? (RW_FPDEC_LOG_TAIL_KEEP_BYTES - len) : 0u;
					size_t read_sz = (cur <= RW_FPDEC_LOG_MAX_BYTES) ? cur : RW_FPDEC_LOG_MAX_BYTES;
					off_t read_off = (off_t)(cur - read_sz);
					size_t kept_len = 0u;
					if (keep_cap > 0u && read_sz > 0u) {
						std::vector<uint8_t> tmp(read_sz);
						size_t got = 0u;
						while (got < read_sz) {
							ssize_t nr = pread(lfd, tmp.data() + got, read_sz - got, read_off + (off_t)got);
							if (nr < 0 && errno == EINTR) continue;
							if (nr <= 0) break;
							got += (size_t)nr;
						}
						if (got > 0u) {
							size_t tail_off = rw_fpdec_log_tail_offset(tmp.data(), got, keep_cap);
							size_t tail_len = got - tail_off;
							size_t written = 0u;
							while (written < tail_len) {
								ssize_t nw = pwrite(lfd, tmp.data() + tail_off + written,
								    tail_len - written, (off_t)written);
								if (nw < 0 && errno == EINTR) continue;
								if (nw <= 0) break;
								written += (size_t)nw;
							}
							if (written == tail_len) {
								kept_len = tail_len;
							}
						}
					}
					if (ftruncate(lfd, (off_t)kept_len) != 0) {
						(void)ftruncate(lfd, 0);
						kept_len = 0u;
					}
					(void)lseek(lfd, (off_t)kept_len, SEEK_SET);
				} else {
					(void)lseek(lfd, 0, SEEK_END);
				}
				size_t w = 0u;
				while (w < len) {
					ssize_t nw = write(lfd, line + w, len - w);
					if (nw < 0 && errno == EINTR) continue;
					if (nw <= 0) break;
					w += (size_t)nw;
				}
			}
			close(lfd);
		}
		pthread_mutex_unlock(&log_mu);
	}

	void sync_armed_marker(size_t cred_cnt, bool bin_ok) {
		std::string marker = apps_root + "/" + RW_FPDEC_ARMED_MARKER_NAME;
		if (rw_fpdec_should_spawn_scan(cred_cnt, bin_ok)) {
			int fd = open(marker.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
			if (fd >= 0) {
				struct stat st;
				if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
					(void)fchmod(fd, 0644);
					const char body[] = "1\n";
					ssize_t ignored = write(fd, body, sizeof(body) - 1u);
					(void)ignored;
				}
				close(fd);
			}
		} else {
			(void)unlink(marker.c_str());
		}
	}

	std::string run_fpdec_argv_sync(const char *trigger, char *const argv_cmd[], bool single_bundle) {
		pthread_mutex_lock(&scan_mu);
		std::vector<std::string> sels;
		size_t cred_cnt = list_credentials(sels);
		bool bin_ok = (access(fpdec_bin.c_str(), X_OK) == 0);
		sync_armed_marker(cred_cnt, bin_ok);

		if (!rw_fpdec_should_spawn_scan(cred_cnt, bin_ok)) {
			pthread_mutex_unlock(&scan_mu);
			if (cred_cnt == 0u) {
				return "{\"status\":\"ok\",\"skipped\":\"no_credentials\",\"cred_count\":0}";
			}
			return "{\"status\":\"error\",\"error\":\"fpdec_binary_missing\"}";
		}

		int pfd[2] = { -1, -1 };
		if (pipe(pfd) != 0) {
			pthread_mutex_unlock(&scan_mu);
			return "{\"status\":\"error\",\"error\":\"pipe_failed\"}";
		}
		(void)fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
		(void)fcntl(pfd[1], F_SETFD, FD_CLOEXEC);
		int fl = fcntl(pfd[0], F_GETFL, 0);
		if (fl >= 0) (void)fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);

		posix_spawn_file_actions_t fa;
		if (posix_spawn_file_actions_init(&fa) != 0) {
			close(pfd[0]);
			close(pfd[1]);
			pthread_mutex_unlock(&scan_mu);
			return "{\"status\":\"error\",\"error\":\"spawn_init_failed\"}";
		}
		int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
		if (devnull >= 0) {
			(void)posix_spawn_file_actions_adddup2(&fa, devnull, STDIN_FILENO);
			(void)posix_spawn_file_actions_adddup2(&fa, devnull, STDERR_FILENO);
		}
		(void)posix_spawn_file_actions_adddup2(&fa, pfd[1], STDOUT_FILENO);
		(void)posix_spawn_file_actions_addclose(&fa, pfd[0]);

		pid_t pid = -1;
		int sp = posix_spawn(&pid, fpdec_bin.c_str(), &fa, NULL, argv_cmd, environ);
		posix_spawn_file_actions_destroy(&fa);
		if (devnull >= 0) close(devnull);
		close(pfd[1]);

		if (sp != 0 || pid <= 0) {
			close(pfd[0]);
			pthread_mutex_unlock(&scan_mu);
			return "{\"status\":\"error\",\"error\":\"spawn_failed\"}";
		}

		std::string cap_out;
		cap_out.reserve(2048u);
		int64_t deadline_ms = rw_ani_monotonic_ms() + 120000LL;
		bool timed_out = false;
		char buf[1024];
		for (;;) {
			if (g_stop) {
				timed_out = true;
				break;
			}
			int64_t now_ms = rw_ani_monotonic_ms();
			if (now_ms >= deadline_ms) {
				timed_out = true;
				break;
			}
			int64_t rem_ms = deadline_ms - now_ms;
			int poll_ms = (rem_ms < 500LL) ? (int)rem_ms : 500;
			struct pollfd rpf;
			rpf.fd = pfd[0];
			rpf.events = POLLIN;
			rpf.revents = 0;
			int pr = poll(&rpf, 1, poll_ms);
			if (pr > 0) {
				if ((rpf.revents & (POLLERR | POLLNVAL)) != 0 && (rpf.revents & POLLIN) == 0) {
					break;
				}
				ssize_t nr = read(pfd[0], buf, sizeof(buf));
				if (nr > 0) {
					if (cap_out.size() < RW_FPDEC_MAX_STDOUT_BYTES) {
						size_t take = (size_t)nr;
						if (cap_out.size() + take > RW_FPDEC_MAX_STDOUT_BYTES) {
							take = RW_FPDEC_MAX_STDOUT_BYTES - cap_out.size();
						}
						cap_out.append(buf, take);
					}
				} else if (nr == 0) {
					break;
				} else if (errno != EAGAIN && errno != EINTR) {
					break;
				}
			} else if (pr < 0 && errno != EINTR) {
				break;
			}
		}
		close(pfd[0]);
		if (timed_out) {
			(void)kill(pid, SIGKILL);
		}
		int status = 0;
		bool waited = false;
		for (;;) {
			pid_t wr = waitpid(pid, &status, 0);
			if (wr == pid) {
				waited = true;
				break;
			}
			if (wr < 0 && errno == EINTR) continue;
			break;
		}
		int exit_rc = (waited && !timed_out && WIFEXITED(status)) ? WEXITSTATUS(status) : -1;

		char clean[RW_FPDEC_MAX_STDOUT_BYTES + 64u];
		(void)rw_fpdec_sanitize_scan_summary(cap_out.data(), cap_out.size(), clean, sizeof(clean));

		uint64_t b_scan = single_bundle ? 1ULL : 0ULL;
		uint64_t b_dec = 0ULL, bin_dec = 0ULL, pg_dec = 0ULL, errs = 0ULL;
		if (!single_bundle) {
			(void)rw_fpdec_extract_json_u64_field(clean, "bundles_scanned", &b_scan);
			(void)rw_fpdec_extract_json_u64_field(clean, "bundles_decrypted", &b_dec);
		}
		(void)rw_fpdec_extract_json_u64_field(clean, "binaries_decrypted", &bin_dec);
		(void)rw_fpdec_extract_json_u64_field(clean, "pages_decrypted", &pg_dec);
		(void)rw_fpdec_extract_json_u64_field(clean, "errors", &errs);
		if (single_bundle && bin_dec > 0ULL) {
			b_dec = 1ULL;
		}

		pthread_mutex_lock(&mu);
		scans_total++;
		last_scan_ts = (int64_t)time(NULL);
		last_scan_rc = exit_rc;
		last_summary = clean;
		pthread_mutex_unlock(&mu);

		char logln[256];
		int ln = snprintf(logln, sizeof(logln),
		    "redwood_fpdec[auto]: trigger=%s rc=%d bundles=%llu decrypted_bundles=%llu binaries=%llu pages=%llu errors=%llu\n",
		    trigger ? trigger : "auto", exit_rc,
		    (unsigned long long)b_scan, (unsigned long long)b_dec,
		    (unsigned long long)bin_dec, (unsigned long long)pg_dec, (unsigned long long)errs);
		if (ln > 0) {
			append_summary_log(logln, (size_t)ln < sizeof(logln) ? (size_t)ln : sizeof(logln) - 1u);
		}

		pthread_mutex_unlock(&scan_mu);
		return std::string(clean);
	}

	std::string run_scan_sync(const char *trigger) {
		char *argv_scan[8] = {
			(char *)fpdec_bin.c_str(),
			(char *)"--scan-installed",
			(char *)"--apps-root", (char *)apps_root.c_str(),
			(char *)"--cred-dir",  (char *)cred_dir.c_str(),
			(char *)"--json",
			NULL,
		};
		return run_fpdec_argv_sync(trigger, argv_scan, false);
	}

	std::string run_bundle_sync(const char *trigger, const std::string &raw_bundle_path) {
		char norm[1024];
		if (!rw_fpdec_normalize_bundle_path(apps_root.c_str(), raw_bundle_path.c_str(), norm, sizeof(norm))) {
			return "{\"status\":\"error\",\"error\":\"invalid_bundle_path\"}";
		}
		struct stat bst;
		if (lstat(norm, &bst) != 0 || S_ISLNK(bst.st_mode) || !S_ISDIR(bst.st_mode)) {
			return "{\"status\":\"error\",\"error\":\"bundle_not_found\"}";
		}
		char root_real[PATH_MAX];
		char bun_real[PATH_MAX];
		if (realpath(apps_root.c_str(), root_real) == NULL || realpath(norm, bun_real) == NULL) {
			return "{\"status\":\"error\",\"error\":\"realpath_failed\"}";
		}
		size_t rlen = strlen(root_real);
		if (strncmp(bun_real, root_real, rlen) != 0 || bun_real[rlen] != '/') {
			return "{\"status\":\"error\",\"error\":\"bundle_outside_root\"}";
		}
		char *argv_bun[8] = {
			(char *)fpdec_bin.c_str(),
			(char *)"--bundle",   bun_real,
			(char *)"--cred-dir", (char *)cred_dir.c_str(),
			(char *)"--json",
			NULL,
		};
		return run_fpdec_argv_sync(trigger, argv_bun, true);
	}

	bool process_pending_requests(void) {
		DIR *d = opendir(apps_root.c_str());
		if (d == NULL) return false;
		std::vector<std::string> req_files;
		struct dirent *de;
		while ((de = readdir(d)) != NULL && req_files.size() < 16u) {
			if (rw_fpdec_is_req_filename(de->d_name)) {
				req_files.emplace_back(de->d_name);
			}
		}
		closedir(d);
		if (req_files.empty()) return false;

		for (const auto &fn : req_files) {
			std::string full = apps_root + "/" + fn;
			char buf[1024];
			size_t got = 0u;
			int fd = open(full.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
			if (fd >= 0) {
				struct stat st;
				if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size < (off_t)sizeof(buf)) {
					ssize_t nr = read(fd, buf, sizeof(buf) - 1u);
					if (nr > 0) got = (size_t)nr;
				}
				close(fd);
			}
			if (got > 0u) {
				buf[got] = '\0';
				(void)run_bundle_sync("installd_req", std::string(buf));
			}
			(void)unlink(full.c_str());
		}
		return true;
	}

	std::string build_status_json(void) {
		std::vector<std::string> sels;
		size_t cred_cnt = list_credentials(sels);
		bool bin_ok = (access(fpdec_bin.c_str(), X_OK) == 0);

		pthread_mutex_lock(&mu);
		bool active = watcher_active;
		uint64_t scans = scans_total;
		int64_t ts = last_scan_ts;
		int rc = last_scan_rc;
		std::string summary = last_summary;
		pthread_mutex_unlock(&mu);

		std::string esc_dir = rw_json_escape(cred_dir);
		std::string out;
		out.reserve(512u + esc_dir.size() + summary.size());
		out += "{\"status\":\"ok\",\"cred_dir\":\"";
		out += esc_dir;
		char head[128];
		snprintf(head, sizeof(head),
		    "\",\"fpdec_bin_present\":%s,\"cred_count\":%zu,\"selectors\":[",
		    bin_ok ? "true" : "false", cred_cnt);
		out += head;
		for (size_t i = 0u; i < sels.size(); i++) {
			if (i > 0u) out += ",";
			out += "\"";
			out += rw_json_escape(sels[i]);
			out += "\"";
		}
		char tail[256];
		snprintf(tail, sizeof(tail),
		    "],\"watcher_active\":%s,\"scans_total\":%llu,\"last_scan_ts\":%lld,"
		    "\"last_scan_rc\":%d,\"last_summary\":",
		    active ? "true" : "false", (unsigned long long)scans,
		    (long long)ts, rc);
		out += tail;
		out += summary;
		out += "}";
		return out;
	}

#ifdef __APPLE__
	static int open_evtonly_dir(const std::string &path) {
		struct stat st;
		if (lstat(path.c_str(), &st) != 0 || S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
			return -1;
		}
		int fd = open(path.c_str(), O_EVTONLY | O_NOFOLLOW | O_CLOEXEC);
		if (fd < 0) {
			return -1;
		}
		struct stat fst;
		if (fstat(fd, &fst) != 0 || !S_ISDIR(fst.st_mode)) {
			close(fd);
			return -1;
		}
		return fd;
	}

	static void register_vnode_watch(int kq, int fd, void *udata) {
		if (kq < 0 || fd < 0) return;
		struct kevent kev;
		EV_SET(&kev, (uintptr_t)fd, EVFILT_VNODE, EV_ADD | EV_CLEAR,
		    NOTE_WRITE | NOTE_RENAME | NOTE_EXTEND | NOTE_LINK | NOTE_DELETE | NOTE_REVOKE,
		    0, udata);
		(void)kevent(kq, &kev, 1, NULL, 0, NULL);
	}

	static void *watcher_entry(void *arg) {
		FairPlayAutoDecrypt *self = (FairPlayAutoDecrypt *)arg;
		self->watcher_loop();
		return NULL;
	}

	void watcher_loop(void) {
		pthread_mutex_lock(&mu);
		int kq = kq_fd;
		pthread_mutex_unlock(&mu);
		if (kq < 0) return;

		int cred_fd = open_evtonly_dir(cred_dir);
		int apps_fd = open_evtonly_dir(apps_root);
		register_vnode_watch(kq, cred_fd, (void *)1);
		register_vnode_watch(kq, apps_fd, (void *)2);

		pthread_mutex_lock(&mu);
		watcher_active = true;
		pthread_mutex_unlock(&mu);

		rw_fpdec_debounce_t deb;
		rw_fpdec_debounce_init(&deb);

		/* One-shot startup marker sync + pending installd reqs + startup scan ONLY if credentials exist */
		{
			std::vector<std::string> sels;
			size_t ccnt = list_credentials(sels);
			bool bok = (access(fpdec_bin.c_str(), X_OK) == 0);
			sync_armed_marker(ccnt, bok);
			(void)process_pending_requests();
			if (rw_fpdec_should_spawn_scan(ccnt, bok)) {
				(void)run_scan_sync("boot");
				rw_fpdec_debounce_on_scan_done(&deb, rw_ani_monotonic_ms());
			}
		}

		while (!g_stop) {
			int64_t wait_ms = rw_fpdec_debounce_next_timeout_ms(&deb, rw_ani_monotonic_ms());
			if (wait_ms == 0) {
				if (cred_fd < 0) {
					ensure_cred_dir();
					cred_fd = open_evtonly_dir(cred_dir);
					register_vnode_watch(kq, cred_fd, (void *)1);
				}
				if (apps_fd < 0) {
					apps_fd = open_evtonly_dir(apps_root);
					register_vnode_watch(kq, apps_fd, (void *)2);
				}
				(void)run_scan_sync("kqueue");
				rw_fpdec_debounce_on_scan_done(&deb, rw_ani_monotonic_ms());
				continue;
			}
			struct timespec wait_ts;
			const struct timespec *ts_ptr = NULL;
			if (wait_ms > 0) {
				wait_ts.tv_sec = (time_t)(wait_ms / 1000LL);
				wait_ts.tv_nsec = (long)((wait_ms % 1000LL) * 1000000LL);
				ts_ptr = &wait_ts;
			}
			struct kevent evs[4];
			/* Zero-power idle: infinite timeout (NULL) when no debounce window is active */
			int n = kevent(kq, NULL, 0, evs, 4, ts_ptr);
			if (g_stop) break;
			if (n < 0) {
				if (errno == EINTR) continue;
				break;
			}
			if (n == 0) {
				continue;
			}
			int64_t ev_now_ms = rw_ani_monotonic_ms();
			for (int i = 0; i < n; i++) {
				if ((evs[i].flags & EV_ERROR) != 0u) {
					continue;
				}
				if (evs[i].filter == EVFILT_USER) {
					continue;
				}
				if (evs[i].filter == EVFILT_VNODE) {
					if ((evs[i].fflags & (NOTE_DELETE | NOTE_REVOKE)) != 0u) {
						if (evs[i].udata == (void *)1) {
							if (cred_fd >= 0) close(cred_fd);
							ensure_cred_dir();
							cred_fd = open_evtonly_dir(cred_dir);
							register_vnode_watch(kq, cred_fd, (void *)1);
						} else if (evs[i].udata == (void *)2) {
							if (apps_fd >= 0) close(apps_fd);
							apps_fd = open_evtonly_dir(apps_root);
							register_vnode_watch(kq, apps_fd, (void *)2);
						}
					}
					if (evs[i].udata == (void *)1) {
						std::vector<std::string> sels;
						sync_armed_marker(list_credentials(sels), access(fpdec_bin.c_str(), X_OK) == 0);
					}
					if (evs[i].udata == (void *)2) {
						if (process_pending_requests()) {
							rw_fpdec_debounce_on_scan_done(&deb, rw_ani_monotonic_ms());
							continue;
						}
						std::vector<std::string> sels;
						if (list_credentials(sels) == 0u) {
							continue;
						}
					}
					rw_fpdec_debounce_on_event(&deb, ev_now_ms);
				}
			}
		}

		pthread_mutex_lock(&mu);
		watcher_active = false;
		pthread_mutex_unlock(&mu);

		if (cred_fd >= 0) close(cred_fd);
		if (apps_fd >= 0) close(apps_fd);
	}

	void start(void) {
		ensure_cred_dir();
		int kq = kqueue();
		if (kq < 0) return;
		(void)fcntl(kq, F_SETFD, FD_CLOEXEC);
		struct kevent uev;
		EV_SET(&uev, 1u, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
		(void)kevent(kq, &uev, 1, NULL, 0, NULL);
		pthread_mutex_lock(&mu);
		kq_fd = kq;
		pthread_mutex_unlock(&mu);
		if (pthread_create(&watch_tid, NULL, watcher_entry, this) == 0) {
			thread_started = true;
		} else {
			pthread_mutex_lock(&mu);
			kq_fd = -1;
			pthread_mutex_unlock(&mu);
			close(kq);
		}
	}

	void stop(void) {
		pthread_mutex_lock(&mu);
		int kq = kq_fd;
		pthread_mutex_unlock(&mu);
		if (kq >= 0) {
			struct kevent trig;
			EV_SET(&trig, 1u, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
			(void)kevent(kq, &trig, 1, NULL, 0, NULL);
		}
		if (thread_started) {
			(void)pthread_join(watch_tid, NULL);
			thread_started = false;
		}
		pthread_mutex_lock(&mu);
		if (kq_fd >= 0) {
			close(kq_fd);
			kq_fd = -1;
		}
		pthread_mutex_unlock(&mu);
	}
#else
	void start(void) { ensure_cred_dir(); }
	void stop(void) {}
#endif
};

static FairPlayAutoDecrypt g_fpdec;

static void
send_all(int fd, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	size_t sent = 0;
	while (sent < len) {
		ssize_t n = send(fd, p + sent, len - sent, 0);
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) break;
		sent += (size_t)n;
	}
}

static void
send_http_json(int cfd, int status, const char *reason, const std::string &body)
{
	char hdr[256];
	int n = snprintf(hdr, sizeof(hdr),
	    "HTTP/1.1 %d %s\r\n"
	    "Content-Type: application/json\r\n"
	    "Content-Length: %zu\r\n"
	    "Cache-Control: no-store\r\n"
	    "Connection: close\r\n\r\n",
	    status, reason, body.size());
	if (n > 0) {
		send_all(cfd, hdr, (size_t)n);
	}
	if (!body.empty()) {
		send_all(cfd, body.data(), body.size());
	}
}

static const char *
http_reason(int status)
{
	switch (status) {
	case 200: return "OK";
	case 202: return "Accepted";
	case 400: return "Bad Request";
	case 403: return "Forbidden";
	case 404: return "Not Found";
	case 405: return "Method Not Allowed";
	case 409: return "Conflict";
	case 413: return "Payload Too Large";
	case 500: return "Internal Server Error";
	case 503: return "Service Unavailable";
	default: return "Error";
	}
}

static bool
recv_http_request(int cfd, std::string &method_out, std::string &path_out,
    std::vector<uint8_t> &body_out, int &err_status_out)
{
	method_out.clear();
	path_out.clear();
	body_out.clear();
	err_status_out = 400;

	std::vector<uint8_t> raw;
	raw.reserve(1024u);
	size_t hdr_end = 0u;
	char chunk[2048];

	/* Phase 1: loop recv() until \r\n\r\n header boundary arrives */
	while (!rw_ani_find_hdr_end((const char *)raw.data(), raw.size(), &hdr_end)) {
		if (raw.size() >= RW_ANI_MAX_HDR_BYTES) {
			err_status_out = 400;
			return false;
		}
		size_t want = sizeof(chunk);
		if (raw.size() + want > RW_ANI_MAX_HDR_BYTES) {
			want = RW_ANI_MAX_HDR_BYTES - raw.size();
		}
		ssize_t n = recv(cfd, chunk, want, 0);
		if (n < 0 && errno == EINTR) {
			if (g_stop) {
				err_status_out = 0;
				return false;
			}
			continue;
		}
		if (n <= 0) {
			/* Clean EOF before any request bytes (probe / disconnected short connection): skip useless reply */
			err_status_out = (n == 0 && raw.empty()) ? 0 : 400;
			return false;
		}
		raw.insert(raw.end(), (const uint8_t *)chunk, (const uint8_t *)chunk + n);
	}

	/* Parse request line safely inside [0, hdr_end): reject NUL/control bytes & truncated paths */
	size_t rl_end = 0u;
	while (rl_end + 1u < hdr_end && !(raw[rl_end] == '\r' && raw[rl_end + 1u] == '\n')) {
		unsigned char c = raw[rl_end];
		if (c < 0x20u || c == 0x7fu) {
			err_status_out = 400;
			return false;
		}
		rl_end++;
	}
	const char *rl = (const char *)raw.data();
	size_t sp1 = 0u;
	while (sp1 < rl_end && rl[sp1] != ' ') sp1++;
	if (sp1 == 0u || sp1 > 15u || sp1 + 1u >= rl_end) {
		err_status_out = 400;
		return false;
	}
	size_t pstart = sp1 + 1u;
	size_t sp2 = pstart;
	while (sp2 < rl_end && rl[sp2] != ' ') sp2++;
	size_t plen = sp2 - pstart;
	if (plen == 0u || plen > 255u || rl[pstart] != '/') {
		err_status_out = 400;
		return false;
	}
	if (sp2 < rl_end) {
		size_t vstart = sp2 + 1u;
		if (rl_end - vstart < 7u || memcmp(rl + vstart, "HTTP/1.", 7u) != 0) {
			err_status_out = 400;
			return false;
		}
	}
	method_out.assign(rl, sp1);
	path_out.assign(rl + pstart, plen);

	size_t content_len = 0u;
	if (!rw_ani_parse_content_length((const char *)raw.data(), hdr_end, &content_len, &err_status_out)) {
		return false;
	}

	/* Phase 2: loop recv() until exact Content-Length body bytes are assembled */
	size_t total_need = hdr_end + content_len;
	while (raw.size() < total_need) {
		size_t remain = total_need - raw.size();
		size_t want = remain < sizeof(chunk) ? remain : sizeof(chunk);
		ssize_t n = recv(cfd, chunk, want, 0);
		if (n < 0 && errno == EINTR) {
			if (g_stop) {
				err_status_out = 0;
				return false;
			}
			continue;
		}
		if (n <= 0) {
			/* Clean EOF before any request bytes (probe / disconnected short connection): skip useless reply */
			err_status_out = (n == 0 && raw.empty()) ? 0 : 400;
			return false;
		}
		raw.insert(raw.end(), (const uint8_t *)chunk, (const uint8_t *)chunk + n);
	}
	if (content_len > 0u) {
		body_out.assign(raw.begin() + (ptrdiff_t)hdr_end, raw.begin() + (ptrdiff_t)total_need);
	}
	return true;
}

static bool
parse_query_params(const char *path, uint64_t *dsid_out, uint32_t *sid_out, std::string *hw_out)
{
	if (dsid_out != NULL) *dsid_out = 0ULL;
	if (sid_out != NULL) *sid_out = 0u;
	if (hw_out != NULL) hw_out->clear();
	const char *q = strchr(path, '?');
	if (q == NULL) return true;
	q++;
	while (*q != '\0') {
		const char *amp = strchr(q, '&');
		size_t plen = amp != NULL ? (size_t)(amp - q) : strlen(q);
		if (plen > 5u && strncmp(q, "dsid=", 5u) == 0 && dsid_out != NULL) {
			uint64_t v = 0ULL;
			if (rw_ani_parse_positive_dsid(q + 5u, plen - 5u, &v)) {
				*dsid_out = v;
			}
		} else if (plen > 11u && strncmp(q, "session_id=", 11u) == 0 && sid_out != NULL) {
			uint32_t s = 0u;
			if (rw_ani_parse_u32_nonzero(q + 11u, plen - 11u, &s)) {
				*sid_out = s;
			}
		} else if (plen > 3u && strncmp(q, "hw=", 3u) == 0 && hw_out != NULL) {
			size_t vlen = plen - 3u;
			if (vlen == 12u || vlen == 40u) {
				hw_out->assign(q + 3u, vlen);
			}
		}
		if (!amp) break;
		q = amp + 1;
	}
	return true;
}

static bool
path_is_endpoint(const char *path, const char *ep)
{
	size_t n = strlen(ep);
	return strncmp(path, ep, n) == 0 && (path[n] == '\0' || path[n] == '?');
}

static void
handle_client(int cfd)
{
	@autoreleasepool {
		struct timeval tv = { 3, 0 };
		(void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
		(void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

		std::string method_str, path_str;
		std::vector<uint8_t> req_body;
		int err_st = 400;
		if (!recv_http_request(cfd, method_str, path_str, req_body, err_st)) {
			if (err_st != 0) {
				send_http_json(cfd, err_st, http_reason(err_st),
				    err_st == 413 ? "{\"error\":\"payload_too_large\"}" : "{\"error\":\"bad_request\"}");
			}
			close(cfd);
			return;
		}
		const char *method = method_str.c_str();
		const char *path = path_str.c_str();

		if (strcmp(path, "/health") == 0) {
			send_http_json(cfd, 200, "OK", g_state.build_health_json());
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/v1/fairplay/status")) {
			if (strcmp(method, "GET") != 0) {
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			send_http_json(cfd, 200, "OK", g_fpdec.build_status_json());
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/v1/fairplay/scan")) {
			if (strcmp(method, "POST") != 0) {
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			send_http_json(cfd, 200, "OK", g_fpdec.run_scan_sync("http"));
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/v1/fairplay/decrypt")) {
			if (strcmp(method, "POST") != 0) {
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			std::string bun_req((const char *)req_body.data(), req_body.size());
			char norm[1024];
			if (!rw_fpdec_normalize_bundle_path(g_fpdec.apps_root.c_str(), bun_req.c_str(), norm, sizeof(norm))) {
				send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_bundle_path\"}");
				close(cfd);
				return;
			}
			struct timeval stv = { 10, 0 };
			(void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));
			send_http_json(cfd, 200, "OK", g_fpdec.run_bundle_sync("installd_http", std::string(norm)));
			close(cfd);
			return;
		}
		if (strcmp(path, "/shutdown") == 0) {
			/* Security gate: only honor loopback /shutdown after anisette_url.txt has been removed */
			if (g_state.state_dir == RW_ANI_DEFAULT_STATE_DIR &&
			    access("/private/var/hakios_sapd/anisette_url.txt", F_OK) != 0) {
				send_http_json(cfd, 200, "OK", "{\"status\":\"stopping\"}");
				g_stop = 1;
			} else {
				send_http_json(cfd, 403, "Forbidden", "{\"error\":\"still_enabled\"}");
			}
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/kbsync")) {
			uint64_t dsid = 0ULL;
			std::string hw_opt;
			(void)parse_query_params(path, &dsid, NULL, &hw_opt);
			if (dsid == 0ULL) {
				send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_dsid\"}");
				close(cfd);
				return;
			}
			std::string body = g_state.build_kbsync_json(dsid, hw_opt);
			if (!body.empty()) {
				send_http_json(cfd, 200, "OK", body);
			} else {
				send_http_json(cfd, 500, "Internal Server Error", "{\"error\":\"kbsync_failed\"}");
			}
			close(cfd);
			return;
		}
		/* Store V1 MD (per-DSID) endpoints */
		if (path_is_endpoint(path, "/md")) {
			uint64_t dsid = 0ULL;
			(void)parse_query_params(path, &dsid, NULL, NULL);
			if (dsid == 0ULL) {
				send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_dsid\"}");
				close(cfd);
				return;
			}
			if (strcmp(method, "DELETE") == 0) {
				g_state.erase_md_profile(dsid);
				send_http_json(cfd, 200, "OK", "{\"status\":\"erased\"}");
				close(cfd);
				return;
			}
			std::string body;
			int st = g_state.build_md_headers_json(dsid, body);
			send_http_json(cfd, st, http_reason(st), body);
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/md/start")) {
			if (strcmp(method, "POST") != 0) {
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			uint64_t dsid = 0ULL;
			(void)parse_query_params(path, &dsid, NULL, NULL);
			if (dsid == 0ULL) {
				send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_dsid\"}");
				close(cfd);
				return;
			}
			std::string body;
			int st = g_state.start_provisioning_json(dsid, false, req_body, body);
			send_http_json(cfd, st, http_reason(st), body);
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/md/finish")) {
			if (strcmp(method, "POST") != 0) {
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			uint64_t dsid = 0ULL;
			uint32_t sid = 0u;
			(void)parse_query_params(path, &dsid, &sid, NULL);
			if (dsid == 0ULL || sid == 0u) {
				send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_dsid_or_session\"}");
				close(cfd);
				return;
			}
			std::string body;
			int st = g_state.finish_provisioning_json(dsid, false, sid, req_body, body);
			send_http_json(cfd, st, http_reason(st), body);
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/md/erase")) {
			uint64_t dsid = 0ULL;
			(void)parse_query_params(path, &dsid, NULL, NULL);
			if (dsid == 0ULL) {
				send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_dsid\"}");
				close(cfd);
				return;
			}
			g_state.erase_md_profile(dsid);
			send_http_json(cfd, 200, "OK", "{\"status\":\"erased\"}");
			close(cfd);
			return;
		}
		/* Store V1.5 AMD (dsid=-1) server-driven provisioning & erase endpoints */
		if (path_is_endpoint(path, "/store/start")) {
			if (strcmp(method, "POST") != 0) {
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			std::string body;
			int st = g_state.start_provisioning_json(UINT64_MAX, true, req_body, body);
			send_http_json(cfd, st, http_reason(st), body);
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/store/finish")) {
			if (strcmp(method, "POST") != 0) {
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			uint32_t sid = 0u;
			(void)parse_query_params(path, NULL, &sid, NULL);
			if (sid == 0u) {
				send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_session\"}");
				close(cfd);
				return;
			}
			std::string body;
			int st = g_state.finish_provisioning_json(UINT64_MAX, true, sid, req_body, body);
			send_http_json(cfd, st, http_reason(st), body);
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/store/erase")) {
			g_state.erase_store_profile();
			send_http_json(cfd, 200, "OK", "{\"status\":\"erased\"}");
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/store/cfg_auth")) {
			if (strcmp(method, "POST") != 0) {
				if (!req_body.empty()) {
					mbedtls_platform_zeroize(req_body.data(), req_body.size());
				}
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			std::string body;
			int st = g_state.submit_cfg_auth_json(req_body, body);
			send_http_json(cfd, st, http_reason(st), body);
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/store/cfg_session")) {
			if (strcmp(method, "GET") != 0) {
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			uint64_t dsid = 0ULL;
			(void)parse_query_params(path, &dsid, NULL, NULL);
			std::string body;
			int st = g_state.get_cfg_session_json(dsid, body);
			send_http_json(cfd, st, http_reason(st), body);
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/store/cfg_auth_2fa")) {
			if (strcmp(method, "POST") != 0) {
				if (!req_body.empty()) {
					mbedtls_platform_zeroize(req_body.data(), req_body.size());
				}
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			std::string body;
			int st = g_state.submit_cfg_auth_2fa_json(req_body, body);
			send_http_json(cfd, st, http_reason(st), body);
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/store/cfg_auth_sms")) {
			if (strcmp(method, "POST") != 0) {
				if (!req_body.empty()) {
					mbedtls_platform_zeroize(req_body.data(), req_body.size());
				}
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			std::string body;
			int st = g_state.submit_cfg_auth_sms_json(req_body, body);
			send_http_json(cfd, st, http_reason(st), body);
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/store/cfg_auth_push")) {
			if (strcmp(method, "POST") != 0) {
				if (!req_body.empty()) {
					mbedtls_platform_zeroize(req_body.data(), req_body.size());
				}
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			std::string body;
			int st = g_state.submit_cfg_auth_push_json(req_body, body);
			send_http_json(cfd, st, http_reason(st), body);
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/store/cfg_erase")) {
			if (strcmp(method, "POST") != 0) {
				if (!req_body.empty()) {
					mbedtls_platform_zeroize(req_body.data(), req_body.size());
				}
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			uint64_t dsid = 0ULL;
			(void)parse_query_params(path, &dsid, NULL, NULL);
			g_state.erase_cfg_session_json(dsid);
			send_http_json(cfd, 200, "OK", "{\"status\":\"erased\"}");
			close(cfd);
			return;
		}
		bool reprov = (strcmp(path, "/reprovision") == 0 || strstr(path, "reprovision=1") != NULL);
		if (path_is_endpoint(path, "/store")) {
			std::string body = g_state.build_store_headers_json(reprov);
			if (!body.empty()) {
				send_http_json(cfd, 200, "OK", body);
			} else {
				send_http_json(cfd, 503, "Service Unavailable", "{\"error\":\"store_provision_failed\"}");
			}
			close(cfd);
			return;
		}
		if (strcmp(path, "/") == 0 || strcmp(path, "/v1/headers") == 0 || reprov) {
			std::string body = g_state.build_headers_json(reprov);
			if (!body.empty()) {
				send_http_json(cfd, 200, "OK", body);
			} else {
				send_http_json(cfd, 503, "Service Unavailable", "{\"error\":\"provision_failed\"}");
			}
			close(cfd);
			return;
		}
		send_http_json(cfd, 404, "Not Found", "{\"error\":\"not_found\"}");
		close(cfd);
	}
}

int
main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	setvbuf(stderr, NULL, _IONBF, 0);
	signal(SIGPIPE, SIG_IGN);
	/* Use sigaction without SA_RESTART so SIGTERM/SIGINT immediately wakes infinite poll(-1) */
	struct sigaction sa_term;
	memset(&sa_term, 0, sizeof(sa_term));
	sa_term.sa_handler = handle_signal;
	sa_term.sa_flags = 0;
	(void)sigaction(SIGTERM, &sa_term, NULL);
	(void)sigaction(SIGINT, &sa_term, NULL);

	uint16_t port = RW_ANI_DEFAULT_PORT;
	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
			unsigned long p = strtoul(argv[++i], NULL, 10);
			if (p > 0 && p <= 65535) port = (uint16_t)p;
		} else if (strcmp(argv[i], "--state-dir") == 0 && i + 1 < argc) {
			g_state.state_dir = argv[++i];
		}
	}

	@autoreleasepool {
		pthread_mutex_lock(&g_state.mu);
		g_state.load_from_disk_locked();
		pthread_mutex_unlock(&g_state.mu);
	}

	int lfd = socket(AF_INET, SOCK_STREAM, 0);
	if (lfd < 0) {
		perror("socket");
		return 1;
	}
	rw_set_socket_flags(lfd);
	int one = 1;
	(void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
		fprintf(stderr, "[redwood_anisetted] bind 127.0.0.1:%u failed: %s\n", (unsigned)port, strerror(errno));
		close(lfd);
		return 2;
	}
	if (listen(lfd, 16) != 0) {
		perror("listen");
		close(lfd);
		return 3;
	}
	fprintf(stderr, "[redwood_anisetted] listening on 127.0.0.1:%u state_dir=%s (apple-auth %s)\n",
	    (unsigned)port, g_state.state_dir.c_str(), apple_auth::version());

	g_fpdec.start();

	while (!g_stop) {
		struct pollfd pfd;
		pfd.fd = lfd;
		pfd.events = POLLIN;
		pfd.revents = 0;
		/* Zero idle dark-standby timer wakeups (0.000/s): sleep indefinitely until request or SIGTERM */
		int pr = poll(&pfd, 1, -1);
		if (pr <= 0) continue;
		if ((pfd.revents & (POLLERR | POLLNVAL)) != 0 && (pfd.revents & POLLIN) == 0) {
			break;
		}
		int cfd = accept(lfd, NULL, NULL);
		if (cfd < 0) {
			if (errno == EMFILE || errno == ENFILE) {
				struct timespec nap = { 0, 50000000L };
				(void)nanosleep(&nap, NULL);
			}
			continue;
		}
		rw_set_socket_flags(cfd);
		handle_client(cfd);
	}

	g_fpdec.stop();
	close(lfd);
	fprintf(stderr, "[redwood_anisetted] clean shutdown\n");
	return 0;
}
