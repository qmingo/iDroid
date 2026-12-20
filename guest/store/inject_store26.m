// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * inject_store26.m -- NX789J iOS 26.6.2 (23G90) Media Services / Weather / Store compatibility dylib.
 *
 * Strictly scoped by process name & loaded ObjC classes:
 *   1. AMS signing bridge -> local loopback sapd (http://127.0.0.1:8099/sign) for Weather & Store;
 *      also fast-returns NSPPrivateAccessTokenFetcher error when PAT proxy is unavailable (removes 30s stall).
 *   2. Store catalog & accountsd compatibility (AppStore / appstored / amsaccountsd / jetpackassetd /
 *      accountsd / itunesstored):
 *      - accountsd: one-shot ACDDatabaseInitializer _addiTunesStoreAccountType on daemon queue.
 *      - Storefront default fallback (143465-19,29 CN zh-Hans or /private/var/hakios_sapd/storefront.txt).
 *      - Deadlock guards for local account / storefront update / cookie sync / device type query.
 *      - CFNetwork AppSSO opt-out + HTTP/3 opt-out for amp-api/mzstatic TCP reliability.
 *      - Storefront apiToken capture + condvar-backed fetchMediaToken (AppStore only, zero timer spam).
 *      - Placeholder.mill iconArtwork -> sibling real artwork URL mapper on AMSURLResult data.
 *      - ISAMSBagShim absinthe-requests fallback rules for 2FA compatibility.
 *   3. akd compatibility: DYLD_INTERPOSE + fishhook protection-class mapping (akpu/SecAccessControl -> cku)
 *      strictly limited to akd so local keychain writes succeed without hardware passcode wrapping.
 *   4. passd compatibility (strictly scoped to passd only):
 *      - Prevents FinanceKit/CoreDataProvider.swift:34 SIGTRAP(5) crash when com.apple.financed
 *        is disabled under v56 CloudKit storm remediation (FKPaymentTransactionProcessor,
 *        PDMerchantTokenMetadataCache, PDFinanceSyncManager).
 *      - Disables PDCloudStoreContainer initialization via Apple's built-in
 *        _queue_canInitializeContainer gate (zero CKError 4097 storm against sunk cloudd).
 */
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <execinfo.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <netinet/in.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__APPLE__) && defined(__aarch64__)
#include <sys/ucontext.h>
#endif
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#ifndef ENOATTR
#define ENOATTR 93
#endif

#include "redwood_anisette_util.h"
#include "fishhook.h"
#include "store_logic.h"

#define RW_DYLD_INTERPOSE(_replacement, _replacee) \
    __attribute__((used)) static struct { \
        const void *replacement; \
        const void *replacee; \
    } _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = { \
        (const void *)(uintptr_t)&_replacement, \
        (const void *)(uintptr_t)&_replacee \
    };

#define SAPD_SIGN_URL "http://127.0.0.1:8099/sign"
#define DEFAULT_STOREFRONT "143465-19,29"
#define RW_RUNTIME_STOREFRONT_PATH "/private/var/tmp/rw_storefront.txt"

static const char *const kAbsintheRequestsJSON =
    "[{\"criteria\":{\"path\":\"/buyProduct\",\"buyParams\":{\"addFunds\":\"true\"},\"host\":\"buy.itunes.apple.com\"},\"body\":true},"
    "{\"headers\":[\"X-Apple-I-Client-Time\"],\"criteria\":{\"regex\":\"^https://.*-?buy[.]itunes[.]apple[.]com.*/offers/device($|[?].*)\"},\"body\":true},"
    "{\"criteria\":{\"regex\":\"^(http|https)://.*-?buy[.]itunes[.]apple[.]com/commerce/adoption/eligibility.*\"},\"body\":true},"
    "{\"criteria\":{\"regex\":\"^(http|https)://.*-?buy[.]itunes[.]apple[.]com/WebObjects/MZFinance[.]woa/wa((/com[.]apple[.]jingle[.]app[.]finance[.]DirectAction)?)/adopt.*\"},\"body\":false,\"params\":[\"udid\",\"serial-no\"]},"
    "{\"criteria\":{\"regex\":\"^(http|https)://play[.]itunes[.]apple[.]com/WebObjects/MZPlay[.]woa/wa/eligibility/deviceAccountCheck.*\"},\"body\":true},"
    "{\"criteria\":{\"regex\":\"^(http|https)://musicstatus[.]itunes[.]apple[.]com/v1/eligibility/deviceAccountCheck.*\"},\"body\":true},"
    "{\"criteria\":{\"regex\":\"^(http|https)://mzstorekit(-sb)?[.]itunes[.]apple[.]com/inApps/v1/refund.*\"},\"body\":false,\"params\":[\"guid\"]},"
    "{\"criteria\":{\"path\":\"/v1/owl/signToken\",\"host\":\"news-client.apple.com\",\"params\":[\"udid\",\"serial-no\"]},\"body\":true},"
    "{\"criteria\":{\"path\":\"/account/reengagement/token/evaluate\"},\"body\":true},"
    "{\"criteria\":{\"path\":\"/adAttribution/reengagement/token/evaluate\"},\"body\":true},"
    "{\"criteria\":{\"regex\":\"^(http|https)://amp-api[.]apps-marketplace[.]apple[.]com/report/2/xp_app_install\"},\"body\":true}]";

static char g_proc[64] = "unknown";
static pthread_mutex_t g_storefront_mu = PTHREAD_MUTEX_INITIALIZER;
static NSString *g_storefront = nil;
static bool g_storefront_synced = false;
static bool g_is_appstore = false;
static bool g_is_appstored = false;
static bool g_is_fileproviderd = false;
static bool g_is_ams_ui_proc = false;
static bool g_is_authkit_ui = false;
static bool g_is_store_proc = false;
static bool g_is_accountsd = false;
static bool g_is_appleaccountd = false;
static bool g_is_preferences = false;
static bool g_is_passd = false;
static bool g_is_itunescloudd = false;
static bool g_is_fp_guard_only = false;
static bool g_is_akd = false;
static bool g_is_mad = false;
static bool g_is_installd = false;
static bool g_is_cdpd = false;
static bool g_is_cloudd = false;
static bool g_is_icloud_kc_only = false;
static bool g_is_apsd = false;
static bool g_is_fp_diag_only = false;
static bool g_needs_kc_compat = false;
static bool g_fp_force_probe = false;
static volatile int g_itunescloudd_all_done = 0;
static volatile int g_fp_guard_only_all_done = 0;

/* BEGIN RW_V54_AUTH_LOGIC */
typedef enum {
	RW_APS_ACTION_PASSTHROUGH = 0,
	RW_APS_ACTION_FAST_NIL = 1,
} rw_aps_action_t;

typedef enum {
	RW_AA_PROV_PASSTHROUGH = 0,
	RW_AA_PROV_NIL_NO_DSID = 1,
	RW_AA_PROV_RELAY_DICT = 2,
} rw_aa_prov_action_t;

typedef enum {
	RW_AMS_ANI_PASSTHROUGH = 0,
	RW_AMS_ANI_TYPE1_MD = 1,
	RW_AMS_ANI_TYPE2_AMD = 2,
} rw_ams_ani_mode_t;

typedef enum {
	RW_AMS_MD_PASSTHROUGH = 0,
	RW_AMS_MD_RETURN_HEADERS = 1,
	RW_AMS_MD_RETURN_EMPTY = 2,
} rw_ams_md_http_action_t;

static inline rw_aps_action_t
rw_akd_aps_token_decide(bool in_probe, bool has_ivars, bool has_queue, bool has_conn, bool has_token)
{
	if (in_probe || !has_ivars || !has_queue) {
		return RW_APS_ACTION_PASSTHROUGH;
	}
	if (has_conn && has_token) {
		return RW_APS_ACTION_PASSTHROUGH;
	}
	return RW_APS_ACTION_FAST_NIL;
}

static inline rw_aa_prov_action_t
rw_aa_dev_prov_decide(bool anisette_enabled, bool has_dsid_ivar, bool dsid_nonnil,
    size_t mid_len, size_t otp_len)
{
	if (!anisette_enabled) {
		return RW_AA_PROV_PASSTHROUGH;
	}
	if (has_dsid_ivar && !dsid_nonnil) {
		return RW_AA_PROV_NIL_NO_DSID;
	}
	if (mid_len > 0 && otp_len > 0) {
		return RW_AA_PROV_RELAY_DICT;
	}
	return RW_AA_PROV_PASSTHROUGH;
}

static inline bool
rw_aa_should_skip_absinthe(bool anisette_enabled, bool has_completion)
{
	return anisette_enabled && has_completion;
}

static inline bool
rw_proc_wants_aa_hooks(const char *proc)
{
	if (proc == NULL) {
		return false;
	}
	return strcmp(proc, "Preferences") == 0 ||
	    strcmp(proc, "appleaccountd") == 0 ||
	    strcmp(proc, "accountsd") == 0 ||
	    strcmp(proc, "ind") == 0 ||
	    strcmp(proc, "familycircled") == 0;
}

static inline bool
rw_proc_is_preferences_only(const char *proc)
{
	return proc != NULL && strcmp(proc, "Preferences") == 0;
}

static inline bool
rw_proc_is_passd_only(const char *proc)
{
	return proc != NULL && strcmp(proc, "passd") == 0;
}

static inline __attribute__((unused)) bool
rw_proc_is_itunescloudd_only(const char *proc)
{
	return proc != NULL && strcmp(proc, "itunescloudd") == 0;
}

static inline rw_ams_ani_mode_t
rw_ams_anisette_decide(bool anisette_enabled, long type)
{
	if (!anisette_enabled) {
		return RW_AMS_ANI_PASSTHROUGH;
	}
	if (type == 2L) {
		return RW_AMS_ANI_TYPE2_AMD;
	}
	if (type == 1L) {
		return RW_AMS_ANI_TYPE1_MD;
	}
	return RW_AMS_ANI_PASSTHROUGH;
}

static inline bool
rw_fp_should_accept_verify(bool is_stub)
{
	return is_stub;
}

static inline rw_ams_md_http_action_t
rw_ams_md_http_decide(long http_status, bool has_mid, bool has_otp)
{
	if (http_status == 200L && has_mid && has_otp) {
		return RW_AMS_MD_RETURN_HEADERS;
	}
	if (http_status == 404L) {
		return RW_AMS_MD_RETURN_EMPTY;
	}
	return RW_AMS_MD_PASSTHROUGH;
}

static inline bool
rw_ams_rp_rate_allow(int64_t last_ts, int64_t now_ts, int64_t window_sec)
{
	if (window_sec <= 0) {
		return true;
	}
	if (last_ts == 0) {
		return true;
	}
	if (now_ts < last_ts) {
		return true;
	}
	return (now_ts - last_ts) >= window_sec;
}

static inline bool
rw_ams_prov_task_should_relay(bool loopback_enabled, long type, uint64_t dsid, size_t data_len)
{
	if (!loopback_enabled || data_len == 0u) {
		return false;
	}
	if (type == 2L) {
		return true;
	}
	if (type == 1L && dsid > 0ULL && dsid != UINT64_MAX && dsid != (UINT64_MAX - 1ULL)) {
		return true;
	}
	return false;
}

typedef enum {
	RW_LOCAL_ACCT_PASSTHROUGH = 0,
	RW_LOCAL_ACCT_PROMISE_LOCAL = 1,
} rw_local_acct_action_t;

static inline rw_local_acct_action_t
rw_store_acct_for_media_decide(bool has_local_acct, bool has_promise_cls)
{
	return (has_local_acct && has_promise_cls)
	    ? RW_LOCAL_ACCT_PROMISE_LOCAL
	    : RW_LOCAL_ACCT_PASSTHROUGH;
}

static inline bool
rw_kbsync_sanitize_hw_guid(const char *raw, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (raw == NULL || out == NULL || cap < 41u) {
		return false;
	}
	size_t n = 0u;
	for (size_t i = 0u; raw[i] != '\0'; i++) {
		if (i >= 64u) {
			out[0] = '\0';
			return false;
		}
		unsigned char c = (unsigned char)raw[i];
		if (c == '-' || c == ':') {
			continue;
		}
		if (c >= '0' && c <= '9') {
			if (n >= 40u) {
				out[0] = '\0';
				return false;
			}
			out[n++] = (char)c;
		} else if (c >= 'a' && c <= 'f') {
			if (n >= 40u) {
				out[0] = '\0';
				return false;
			}
			out[n++] = (char)c;
		} else if (c >= 'A' && c <= 'F') {
			if (n >= 40u) {
				out[0] = '\0';
				return false;
			}
			out[n++] = (char)(c + ('a' - 'A'));
		} else {
			out[0] = '\0';
			return false;
		}
	}
	if (n != 12u && n != 40u) {
		out[0] = '\0';
		return false;
	}
	out[n] = '\0';
	return true;
}

/*
 * passd CoreData financed XPC store redirect decision:
 * Strictly matches g_is_passd && store_type == "NSXPCStore" &&
 * xpc_service_name has prefix "com.apple.financed." (e.g. "com.apple.financed.service.coredatastore").
 * Never touches passd's own SQLite stores or any non-passd process.
 */
static inline bool
rw_passd_should_redirect_xpc_store(bool is_passd, const char *store_type, const char *xpc_service_name)
{
	static const char k_xpc_type[] = "NSXPCStore";
	static const char k_fin_prefix[] = "com.apple.financed.";
	if (!is_passd || store_type == NULL || xpc_service_name == NULL) {
		return false;
	}
	if (strcmp(store_type, k_xpc_type) != 0) {
		return false;
	}
	return strncmp(xpc_service_name, k_fin_prefix, sizeof(k_fin_prefix) - 1u) == 0;
}

/*
 * v58-wave4: Reverse Push (APSR) disable + synchronous NSBundle post-load rehook helpers.
 * - 23G90 -[AMSURLProtocolHandler shouldEnableReversePushForTask:] (0x1933ac410) checks
 *   +[AMSDefaults reversePushEnabled] == 2 (AMSDefaultsReversePushDisabled) and immediately
 *   returns [AMSPromise promiseWithResult:[AMSBoolean booleanWithBool:NO]], avoiding the
 *   35.34s Connection APSR timeout against unprovisioned apsd on buyProduct.
 * - On iOS 26.6.2 dyld4, _dyld_register_func_for_add_image fires for lazily dlopen'd
 *   AppleMediaServices BEFORE libobjc map_images registers its ObjC classes. Bumping an
 *   atomic image epoch in rw_image_added and re-running rw_install_all_objc_hooks()
 *   synchronously after NSBundle -load / -loadAndReturnError: / -principalClass guarantees
 *   accountsd hooks install before a single line of AMSAccountAuthenticationPlugin executes.
 */
#define RW_AMS_REVERSE_PUSH_DISABLED 2L

static inline bool
rw_ams_should_disable_reverse_push(bool is_store_proc)
{
	return is_store_proc;
}

static inline long
rw_ams_reverse_push_override(bool is_store_proc)
{
	return is_store_proc ? RW_AMS_REVERSE_PUSH_DISABLED : 0L;
}

static inline bool
rw_bundle_load_needs_rehook(bool load_ok, uint32_t epoch_before, uint32_t epoch_after)
{
	return load_ok && (epoch_before != epoch_after);
}

static inline bool
rw_image_base_wants_rehook(bool is_passd, bool is_preferences, const char *base)
{
	if (base == NULL || base[0] == '\0') {
		return false;
	}
	if (is_passd) {
		return strcmp(base, "CoreData") == 0 ||
		    strcmp(base, "FinanceKit") == 0 ||
		    strcmp(base, "FinanceDaemon") == 0;
	}
	if (is_preferences) {
		return strcmp(base, "AppleAccount") == 0 ||
		    strcmp(base, "AuthKit") == 0 ||
		    strcmp(base, "AppleAccountUI") == 0 ||
		    strcmp(base, "AppleAccountSettings") == 0 ||
		    strcmp(base, "AppleIDSettings") == 0 ||
		    strcmp(base, "AccountsUI") == 0 ||
		    strcmp(base, "FindMyDevice") == 0 ||
		    strcmp(base, "ManagedConfiguration") == 0 ||
		    strcmp(base, "Preferences") == 0 ||
		    strcmp(base, "Network") == 0;
	}
	return strcmp(base, "NetworkServiceProxy") == 0 ||
	    strcmp(base, "AppleMediaServices") == 0 ||
	    strcmp(base, "AppleMediaServicesUI") == 0 ||
	    strcmp(base, "AMSAccountAuthenticationPlugin") == 0 ||
	    strcmp(base, "AMSAccountNotificationPlugin") == 0 ||
	    strcmp(base, "AppStoreDaemon") == 0 ||
	    strcmp(base, "AccountsDaemon") == 0 ||
	    strcmp(base, "AuthKit") == 0 ||
	    strcmp(base, "AuthKitUI") == 0 ||
	    strcmp(base, "AuthKitDaemon") == 0 ||
	    strcmp(base, "AppleIDAuthSupport") == 0 ||
	    strcmp(base, "AppleAccount") == 0 ||
	    strcmp(base, "StoreServices") == 0 ||
	    strcmp(base, "iTunesStore") == 0 ||
	    strcmp(base, "FileProvider") == 0 ||
	    strcmp(base, "FileProviderDaemon") == 0 ||
	    strcmp(base, "DocumentManager") == 0 ||
	    strcmp(base, "CoreServices") == 0 ||
	    strcmp(base, "PlugInKit") == 0 ||
	    rw_proc_wants_store_image_rehook(base);
}

/*
 * v58-wave6a: appstored DownloadDispatch plaintext IPA fallback helpers (Path B).
 * 23G90 iOS buyProduct returns FairPlay-wrapped dpInfo v1 ("hi32", 112B/512B encrypted
 * blocks) which cannot be decrypted without hardware FairPlay silicon. Querying
 * downloaddispatch.itunes.apple.com (Configurator/2.18 UA + paired kbsync/guid6/serial)
 * yields the exact same IPA without dpInfo so appstored skips DecryptDataConsumer and
 * StreamingUnzipService extracts cleanly via non-streamable ZIP passthrough.
 */
static inline int
rw_dd_ascii_tolower(int c)
{
	return (c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c;
}

static inline bool
rw_dd_has_suffix_ci(const char *s, size_t slen, const char *suffix)
{
	size_t suflen;
	if (s == NULL || suffix == NULL) {
		return false;
	}
	suflen = strlen(suffix);
	if (slen < suflen) {
		return false;
	}
	for (size_t i = 0u; i < suflen; i++) {
		if (rw_dd_ascii_tolower((unsigned char)s[slen - suflen + i]) !=
		    rw_dd_ascii_tolower((unsigned char)suffix[i])) {
			return false;
		}
	}
	return true;
}

static inline bool
rw_dd_str_eq_ci(const char *a, const char *b)
{
	if (a == NULL || b == NULL) {
		return false;
	}
	while (*a != '\0' && *b != '\0') {
		if (rw_dd_ascii_tolower((unsigned char)*a) !=
		    rw_dd_ascii_tolower((unsigned char)*b)) {
			return false;
		}
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

static inline int
rw_dd_hex_nibble(unsigned char c)
{
	if (c >= '0' && c <= '9') return (int)(c - '0');
	if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
	if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
	return -1;
}

static inline bool
rw_dd_parse_guid6_hex(const char *raw, uint8_t hw6_out[6], char upper12_out[13])
{
	static const char k_hex[] = "0123456789ABCDEF";
	uint8_t nibbles[12];
	size_t n = 0u;

	if (upper12_out != NULL) {
		upper12_out[0] = '\0';
	}
	if (raw == NULL) {
		return false;
	}
	for (size_t i = 0u; raw[i] != '\0'; i++) {
		unsigned char c = (unsigned char)raw[i];
		if (i >= 32u) {
			return false;
		}
		if (c == ':' || c == '-') {
			continue;
		}
		int v = rw_dd_hex_nibble(c);
		if (v < 0 || n >= 12u) {
			return false;
		}
		nibbles[n++] = (uint8_t)v;
	}
	if (n != 12u) {
		return false;
	}
	for (size_t i = 0u; i < 6u; i++) {
		uint8_t b = (uint8_t)((nibbles[i * 2u] << 4) | nibbles[i * 2u + 1u]);
		if (hw6_out != NULL) {
			hw6_out[i] = b;
		}
		if (upper12_out != NULL) {
			upper12_out[i * 2u] = k_hex[b >> 4];
			upper12_out[i * 2u + 1u] = k_hex[b & 0x0fu];
		}
	}
	if (upper12_out != NULL) {
		upper12_out[12] = '\0';
	}
	return true;
}

static inline void
rw_dd_build_serial_bytes(const uint8_t hw6[6], uint8_t out9[9])
{
	static const uint8_t k_prefix[5] = { 0x54u, 0xc8u, 0xb0u, 0xa9u, 0x88u };
	if (hw6 == NULL || out9 == NULL) {
		return;
	}
	memcpy(out9, k_prefix, 5u);
	memcpy(out9 + 5u, hw6 + 2u, 4u);
}

static inline bool
rw_kbsync_select_hw_mode(const char *raw_guid, bool force_store_guid, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (force_store_guid) {
		return false;
	}
	return rw_kbsync_sanitize_hw_guid(raw_guid, out, cap);
}

static inline bool
rw_dd_should_rewrite_package(bool is_appstored, bool loopback_enabled,
    size_t dp_info_len, uint64_t item_id)
{
	return is_appstored && loopback_enabled && dp_info_len > 0u && item_id > 0ULL;
}

static inline bool
rw_dd_header_value_safe(const char *val, size_t max_len)
{
	size_t len = 0u;
	if (val == NULL || val[0] == '\0' || max_len == 0u) {
		return false;
	}
	for (; val[len] != '\0'; len++) {
		unsigned char c = (unsigned char)val[len];
		if (len >= max_len || c < 0x20u || c == 0x7fu) {
			return false;
		}
	}
	return len > 0u;
}

static inline bool
rw_dd_cookie_host_allowed(const char *host)
{
	size_t len;
	if (!rw_dd_header_value_safe(host, 255u)) {
		return false;
	}
	len = strlen(host);
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)host[i];
		if (c == ' ' || c == '@' || c == ':' || c == '/' || c == '?' || c == '#') {
			return false;
		}
	}
	if (rw_dd_str_eq_ci(host, "itunes.apple.com") ||
	    rw_dd_str_eq_ci(host, "apps.apple.com")) {
		return true;
	}
	return (len > 17u && rw_dd_has_suffix_ci(host, len, ".itunes.apple.com")) ||
	    (len > 15u && rw_dd_has_suffix_ci(host, len, ".apps.apple.com"));
}

static inline bool
rw_dd_is_buy_host(const char *host)
{
	size_t len;
	if (!rw_dd_cookie_host_allowed(host)) {
		return false;
	}
	len = strlen(host);
	if (rw_dd_str_eq_ci(host, "buy.itunes.apple.com")) {
		return true;
	}
	/* Allow pod-prefixed pXX-buy.itunes.apple.com (alnum prefix only) */
	if (len <= 21u || len > 64u || !rw_dd_has_suffix_ci(host, len, "-buy.itunes.apple.com")) {
		return false;
	}
	size_t pfx_len = len - 21u;
	for (size_t i = 0u; i < pfx_len; i++) {
		unsigned char c = (unsigned char)host[i];
		bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9');
		if (!ok) {
			return false;
		}
	}
	return true;
}

static inline bool
rw_dd_validate_asset(const char *url, size_t dp_info_len, uint64_t file_size)
{
	size_t len;
	const char *host_start;
	const char *host_end;
	size_t host_len;

	(void)file_size;
	if (dp_info_len != 0u || url == NULL) {
		return false;
	}
	if (strncmp(url, "https://", 8u) != 0) {
		return false;
	}
	len = strlen(url);
	if (len <= 10u || len > 16384u) {
		return false;
	}
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)url[i];
		if (c < 0x20u || c == 0x7fu || c == '\\' || c == '#') {
			return false;
		}
	}
	host_start = url + 8u;
	host_end = host_start;
	while (*host_end != '\0' && *host_end != '/' && *host_end != '?') {
		unsigned char c = (unsigned char)*host_end;
		if (c == '@' || c == ':' || c == ' ' || c == '%') {
			return false;
		}
		host_end++;
	}
	host_len = (size_t)(host_end - host_start);
	if (host_len == 0u || host_len > 255u) {
		return false;
	}
	return (host_len > 10u && rw_dd_has_suffix_ci(host_start, host_len, ".apple.com")) ||
	    (host_len > 14u && rw_dd_has_suffix_ci(host_start, host_len, ".cdn-apple.com")) ||
	    (host_len > 12u && rw_dd_has_suffix_ci(host_start, host_len, ".mzstatic.com"));
}

/*
 * v58-wave13: Realistic disk_usage estimator (1.5x compressed IPA or Apple uncompressedSize,
 * preserving monotonicity against existing_disk_usage & overflow safety). Avoids 3x phantom
 * inflation (823.6 MB for a 274.5 MB IPA) triggering false "insufficient storage" on 5.5 GiB /var.
 */
static inline uint64_t
rw_dd_compute_disk_usage_ex(uint64_t existing_disk_usage, uint64_t file_size, uint64_t uncompressed_size)
{
	uint64_t half = file_size / 2ULL;
	uint64_t est = (file_size <= (UINT64_MAX - half)) ? (file_size + half) : UINT64_MAX;
	uint64_t need = (uncompressed_size > est) ? uncompressed_size : est;
	return existing_disk_usage > need ? existing_disk_usage : need;
}

static inline uint64_t
rw_dd_compute_disk_usage(uint64_t existing_disk_usage, uint64_t file_size)
{
	return rw_dd_compute_disk_usage_ex(existing_disk_usage, file_size, 0ULL);
}

#define RW_STORE_LOG_MAX_BYTES 65536u
#define RW_STORE_LOG_TAIL_KEEP_BYTES 32768u

typedef enum {
	RW_STORE_LOG_SKIP = 0,
	RW_STORE_LOG_APPEND = 1,
	RW_STORE_LOG_ROTATE_KEEP_TAIL = 2,
} rw_store_log_action_t;

static inline bool
rw_store_log_should_tee(bool is_appstored, size_t cur_size, size_t line_len, size_t max_bytes)
{
	return is_appstored && line_len > 0u && max_bytes > 0u &&
	    cur_size <= max_bytes && line_len <= (max_bytes - cur_size);
}

static inline __attribute__((unused)) rw_store_log_action_t
rw_store_log_plan_write(bool is_appstored, size_t cur_size, size_t line_len, size_t max_bytes)
{
	if (!is_appstored || line_len == 0u || max_bytes == 0u || line_len > max_bytes) {
		return RW_STORE_LOG_SKIP;
	}
	if (cur_size <= max_bytes && line_len <= (max_bytes - cur_size)) {
		return RW_STORE_LOG_APPEND;
	}
	return RW_STORE_LOG_ROTATE_KEEP_TAIL;
}

static inline __attribute__((unused)) size_t
rw_store_log_tail_offset(const uint8_t *buf, size_t len, size_t keep_max)
{
	if (buf == NULL || len == 0u || keep_max == 0u) {
		return len;
	}
	if (len <= keep_max) {
		return 0u;
	}
	size_t start = len - keep_max;
	for (size_t i = start; i < len; i++) {
		if (buf[i] == '\n') {
			return i + 1u;
		}
	}
	return start;
}

static inline bool
rw_store_log_should_reset_on_init(bool is_appstored, int64_t file_mtime, int64_t boot_sec,
    size_t file_size, size_t max_bytes)
{
	if (!is_appstored) {
		return false;
	}
	if (max_bytes == 0u || file_size >= max_bytes) {
		return true;
	}
	if (boot_sec <= 0 || file_mtime <= 0) {
		return true;
	}
	return file_mtime < boot_sec;
}

/*
 * v58-wave9: Pod host derivation, cookie domain matching, strict redirect allowlist,
 * and zero-PII diagnostic key/message sanitizers for appstored Path B plaintext IPA fallback.
 */
static inline bool
rw_dd_build_pod_buy_host(const char *pod_raw, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (pod_raw == NULL || out == NULL || cap < 26u) {
		return false;
	}
	while (*pod_raw == ' ' || *pod_raw == '\t') {
		pod_raw++;
	}
	if (*pod_raw == 'p' || *pod_raw == 'P') {
		pod_raw++;
	}
	char digits[6];
	size_t nd = 0u;
	while (*pod_raw >= '0' && *pod_raw <= '9') {
		if (nd >= 4u) {
			return false;
		}
		digits[nd++] = *pod_raw++;
	}
	while (*pod_raw == ' ' || *pod_raw == '\t') {
		pod_raw++;
	}
	if (nd == 0u || digits[0] == '0' || *pod_raw != '\0') {
		return false;
	}
	digits[nd] = '\0';
	static const char k_sfx[] = "-buy.itunes.apple.com";
	size_t need = 1u + nd + sizeof(k_sfx);
	if (need > cap) {
		return false;
	}
	out[0] = 'p';
	memcpy(out + 1u, digits, nd);
	memcpy(out + 1u + nd, k_sfx, sizeof(k_sfx));
	return rw_dd_is_buy_host(out);
}

static inline void
rw_dd_extract_pod_tag(const char *buy_host, char *out, size_t cap)
{
	if (out == NULL || cap == 0u) {
		return;
	}
	out[0] = '\0';
	if (buy_host == NULL || !rw_dd_is_buy_host(buy_host)) {
		if (cap >= 5u) {
			memcpy(out, "none", 5u);
		}
		return;
	}
	if (rw_dd_str_eq_ci(buy_host, "buy.itunes.apple.com")) {
		if (cap >= 4u) {
			memcpy(out, "buy", 4u);
		}
		return;
	}
	size_t len = strlen(buy_host);
	size_t pfx_len = (len > 21u) ? (len - 21u) : 0u;
	if (pfx_len == 0u || pfx_len >= cap || pfx_len > 12u) {
		if (cap >= 5u) {
			memcpy(out, "none", 5u);
		}
		return;
	}
	for (size_t i = 0u; i < pfx_len; i++) {
		out[i] = (char)rw_dd_ascii_tolower((unsigned char)buy_host[i]);
	}
	out[pfx_len] = '\0';
}

static inline bool
rw_dd_cookie_domain_matches_host(const char *cookie_domain, const char *target_host)
{
	if (cookie_domain == NULL || target_host == NULL) {
		return false;
	}
	if (*cookie_domain == '.') {
		cookie_domain++;
	}
	if (!rw_dd_header_value_safe(cookie_domain, 255u) ||
	    !rw_dd_cookie_host_allowed(target_host)) {
		return false;
	}
	size_t dlen = strlen(cookie_domain);
	size_t hlen = strlen(target_host);
	/* Restrict cookie domains to apple.com / *.apple.com */
	bool is_apple = rw_dd_str_eq_ci(cookie_domain, "apple.com") ||
	    (dlen > 10u && rw_dd_has_suffix_ci(cookie_domain, dlen, ".apple.com"));
	if (!is_apple || hlen < dlen) {
		return false;
	}
	if (hlen == dlen) {
		return rw_dd_str_eq_ci(target_host, cookie_domain);
	}
	return target_host[hlen - dlen - 1u] == '.' &&
	    rw_dd_has_suffix_ci(target_host, hlen, cookie_domain);
}

static inline bool
rw_dd_redirect_url_allowed(const char *url, char *host_out, size_t host_cap)
{
	if (host_out != NULL && host_cap > 0u) {
		host_out[0] = '\0';
	}
	if (url == NULL || strncmp(url, "https://", 8u) != 0) {
		return false;
	}
	size_t len = strlen(url);
	if (len <= 12u || len > 2048u) {
		return false;
	}
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)url[i];
		if (c <= 0x20u || c == 0x7fu || c == '\\' || c == '#') {
			return false;
		}
	}
	const char *h0 = url + 8u;
	const char *h1 = h0;
	while (*h1 != '\0' && *h1 != '/' && *h1 != '?') {
		unsigned char c = (unsigned char)*h1;
		if (c == '@' || c == ':' || c == '%') {
			return false;
		}
		h1++;
	}
	size_t hlen = (size_t)(h1 - h0);
	if (hlen == 0u || hlen >= 256u || *h1 != '/') {
		return false;
	}
	char host[256];
	for (size_t i = 0u; i < hlen; i++) {
		host[i] = (char)rw_dd_ascii_tolower((unsigned char)h0[i]);
	}
	host[hlen] = '\0';

	const char *p0 = h1;
	const char *p1 = p0;
	while (*p1 != '\0' && *p1 != '?') {
		if (*p1 == '%') {
			return false;
		}
		p1++;
	}
	size_t plen = (size_t)(p1 - p0);
	if (plen == 0u || plen >= 256u) {
		return false;
	}
	char path[256];
	memcpy(path, p0, plen);
	path[plen] = '\0';

	bool ok = false;
	if (strcmp(host, "downloaddispatch.itunes.apple.com") == 0) {
		ok = strcmp(path, "/WebObjects/DownloadDispatch.woa/wa/ent/download") == 0 ||
		    strcmp(path, "/ent/download") == 0 ||
		    strcmp(path, "/r/redownload") == 0 ||
		    strcmp(path, "/up/updateProduct") == 0;
	} else if (rw_dd_is_buy_host(host)) {
		ok = strcmp(path, "/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct") == 0 ||
		    strcmp(path, "/WebObjects/MZFinance.woa/wa/redownloadProduct") == 0 ||
		    strcmp(path, "/WebObjects/MZFinance.woa/wa/buyProduct") == 0 ||
		    strcmp(path, "/WebObjects/MZBuy.woa/wa/buyProduct") == 0;
	}
	if (ok && host_out != NULL && host_cap > hlen) {
		memcpy(host_out, host, hlen + 1u);
	}
	return ok;
}

static inline bool
rw_dd_is_mzat_cookie_name(const char *name)
{
	if (name == NULL) {
		return false;
	}
	size_t len = strlen(name);
	size_t dpos = 0u;
	if (len >= 8u &&
	    rw_dd_ascii_tolower((unsigned char)name[0]) == 'm' &&
	    rw_dd_ascii_tolower((unsigned char)name[1]) == 'z' &&
	    name[2] == '_' &&
	    rw_dd_ascii_tolower((unsigned char)name[3]) == 'a' &&
	    rw_dd_ascii_tolower((unsigned char)name[4]) == 't') {
		if (name[5] == '0' && name[6] == '-') {
			dpos = 7u;
		} else if (len >= 11u && name[5] == '_' &&
		    rw_dd_ascii_tolower((unsigned char)name[6]) == 's' &&
		    rw_dd_ascii_tolower((unsigned char)name[7]) == 's' &&
		    rw_dd_ascii_tolower((unsigned char)name[8]) == 'l' &&
		    name[9] == '-') {
			dpos = 10u;
		}
	}
	if (dpos == 0u || dpos >= len) {
		return false;
	}
	for (size_t i = dpos; i < len; i++) {
		if (name[i] < '0' || name[i] > '9') {
			return false;
		}
	}
	return true;
}

static inline bool
rw_dd_is_safe_diag_key(const char *key)
{
	static const char *const k_safe[] = {
		"failureType", "customerMessage", "status", "jingleDocType",
		"songList", "downloads", "dialog", "action", "metrics",
		"errorNumber", "cancel-purchase-batch", "pings",
		"is-purchased-redownload", "dsPersonId", "keybag",
		"m-allowed", "subscriptions", "page-data",
	};
	if (key == NULL || key[0] == '\0') {
		return false;
	}
	for (size_t i = 0u; i < sizeof(k_safe) / sizeof(k_safe[0]); i++) {
		if (strcmp(key, k_safe[i]) == 0) {
			return true;
		}
	}
	return false;
}

static inline void
rw_dd_sanitize_customer_msg(const char *raw, char *out, size_t cap)
{
	rw_dd_sanitize_utf8_msg(raw, out, cap, 120u);
}

/*
 * v58-wave11: Session-bound GUID (12-hex MAC or 40-hex iOS deviceGUID) parser,
 * winning buyProduct auth-header & structural body-key allowlists (zero PII).
 */
static inline bool
rw_dd_parse_hw_tail4_hex(const char *raw, uint8_t tail4_out[4], char clean_out[41], size_t *hex_len_out)
{
	static const char k_hex[] = "0123456789ABCDEF";
	uint8_t nibbles[40];
	size_t n = 0u;

	if (clean_out != NULL) {
		clean_out[0] = '\0';
	}
	if (hex_len_out != NULL) {
		*hex_len_out = 0u;
	}
	if (raw == NULL) {
		return false;
	}
	for (size_t i = 0u; raw[i] != '\0'; i++) {
		unsigned char c = (unsigned char)raw[i];
		if (i >= 64u) {
			return false;
		}
		if (c == ':' || c == '-') {
			continue;
		}
		int v = rw_dd_hex_nibble(c);
		if (v < 0 || n >= 40u) {
			return false;
		}
		nibbles[n++] = (uint8_t)v;
	}
	if (n != 12u && n != 24u && n != 32u && n != 40u) {
		return false;
	}
	size_t nbytes = n / 2u;
	for (size_t i = 0u; i < nbytes; i++) {
		uint8_t b = (uint8_t)((nibbles[i * 2u] << 4) | nibbles[i * 2u + 1u]);
		if (clean_out != NULL) {
			clean_out[i * 2u] = k_hex[b >> 4];
			clean_out[i * 2u + 1u] = k_hex[b & 0x0fu];
		}
		if (tail4_out != NULL && i >= (nbytes - 4u)) {
			tail4_out[i - (nbytes - 4u)] = b;
		}
	}
	if (clean_out != NULL) {
		clean_out[n] = '\0';
	}
	if (hex_len_out != NULL) {
		*hex_len_out = n;
	}
	return true;
}

static inline void
rw_dd_build_serial_bytes_tail4(const uint8_t tail4[4], uint8_t out9[9])
{
	static const uint8_t k_prefix[5] = { 0x54u, 0xc8u, 0xb0u, 0xa9u, 0x88u };
	if (tail4 == NULL || out9 == NULL) {
		return;
	}
	memcpy(out9, k_prefix, 5u);
	memcpy(out9 + 5u, tail4, 4u);
}

static inline bool
rw_dd_is_buy_product_path(const char *path)
{
	if (path == NULL) {
		return false;
	}
	return strcmp(path, "/WebObjects/MZBuy.woa/wa/buyProduct") == 0 ||
	    strcmp(path, "/WebObjects/MZFinance.woa/wa/buyProduct") == 0;
}

static inline bool
rw_dd_is_cloneable_auth_header(const char *name)
{
	static const char *const k_allowed[] = {
		"X-Token",
		"X-Dsid",
		"iCloud-DSID",
		"X-Apple-ADSID",
		"X-Apple-GS-Token",
		"X-Apple-GS-Token-Identifier",
		"X-Apple-Store-Front",
		"X-Apple-Tz",
		"X-Apple-Client-Versions",
		"X-Apple-Client-Application",
		"X-Apple-I-MD",
		"X-Apple-I-MD-M",
		"X-Apple-I-MD-RINFO",
		"X-Apple-I-MD-LU",
		"X-Apple-I-SRL-NO",
		"X-MMe-Client-Info",
		"X-Mme-Device-Id",
		"Accept-Language",
		"X-Apple-Requesting-Process",
		"X-Apple-Issuing-Process",
	};
	if (name == NULL || name[0] == '\0') {
		return false;
	}
	for (size_t i = 0u; i < sizeof(k_allowed) / sizeof(k_allowed[0]); i++) {
		if (rw_dd_str_eq_ci(name, k_allowed[i])) {
			return true;
		}
	}
	return false;
}

static inline bool
rw_dd_is_safe_req_body_key(const char *key)
{
	static const char *const k_safe[] = {
		"salableAdamId", "pricingParameters", "productType", "needDiv",
		"guid", "kbsync", "sbsync", "serialNumber",
		"buyWithoutAuthorization", "hasDoneAgeCheck", "hasAskedToFulfillPreorder",
		"appExtVrsId", "externalVersionId", "creditDisplay", "price",
		"origPage", "origPageLocation", "mtEventTime", "isRedownload",
		"ageCheck", "deviceId", "machineName", "vid",
		"hasAppThinning", "clientCorrelationKey", "pg", "quantity",
		"bid", "bvrs", "appName", "offerName",
		"hasConfirmedDownload", "requestType", "isFree", "isUpdate", "isInApp",
	};
	if (key == NULL || key[0] == '\0') {
		return false;
	}
	for (size_t i = 0u; i < sizeof(k_safe) / sizeof(k_safe[0]); i++) {
		if (strcmp(key, k_safe[i]) == 0) {
			return true;
		}
	}
	return false;
}

/*
 * v58-wave12: 23G90 appstored thinning-header strip (X-Apple-TA-Device / X-Apple-TA-OS-Version),
 * full buyProduct header cloning filter, zero-PII key-name sanitizer, Mescal sign strategy,
 * and self-contained RFC 3174 SHA-1 (zero deprecated CommonCrypto warnings, zero PrivateFrameworks).
 */
typedef enum {
	RW_DD_SIGN_NONE = 0,
	RW_DD_SIGN_AMS_BAG = 1,
	RW_DD_SIGN_SHA1_20 = 2,
} rw_dd_sign_mode_t;

static inline bool
rw_dd_has_prefix_ci(const char *s, const char *pfx)
{
	if (s == NULL || pfx == NULL) {
		return false;
	}
	while (*pfx != '\0') {
		if (*s == '\0' ||
		    rw_dd_ascii_tolower((unsigned char)*s) != rw_dd_ascii_tolower((unsigned char)*pfx)) {
			return false;
		}
		s++;
		pfx++;
	}
	return true;
}

static inline bool
rw_dd_is_thinning_header(const char *name)
{
	if (name == NULL || name[0] == '\0') {
		return false;
	}
	return rw_dd_str_eq_ci(name, "X-Apple-TA-Device") ||
	    rw_dd_str_eq_ci(name, "X-Apple-TA-OS-Version") ||
	    rw_dd_has_prefix_ci(name, "X-Apple-TA-") ||
	    rw_dd_has_prefix_ci(name, "X-Apple-Thinning") ||
	    rw_dd_has_prefix_ci(name, "X-Apple-Asset-Thinning");
}

static inline bool
rw_dd_sanitize_key_name(const char *name, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (name == NULL || name[0] == '\0' || out == NULL || cap < 2u) {
		return false;
	}
	size_t len = 0u;
	while (name[len] != '\0') {
		unsigned char c = (unsigned char)name[len];
		bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
		if (!ok || len >= 48u || len + 1u >= cap) {
			out[0] = '\0';
			return false;
		}
		out[len] = (char)c;
		len++;
	}
	out[len] = '\0';
	return len > 0u;
}

static inline bool
rw_dd_is_cloneable_buy_header(const char *name)
{
	static const char *const k_deny[] = {
		"Host", "Content-Length", "Content-Type", "Connection",
		"Keep-Alive", "Transfer-Encoding", "Proxy-Connection",
		"TE", "Trailer", "Upgrade", "Accept-Encoding",
		"Cookie", "User-Agent", "X-Apple-ActionSignature",
		"X-Apple-AMD", "X-Apple-AMD-M", "X-Apple-AMD-RINFO",
		"X-Apple-MD", "X-Apple-MD-M",
		"X-Apple-I-MD", "X-Apple-I-MD-M", "X-Apple-I-MD-RINFO", "X-Apple-I-MD-LU",
	};
	char clean[64];
	if (!rw_dd_sanitize_key_name(name, clean, sizeof(clean))) {
		return false;
	}
	if (rw_dd_is_thinning_header(clean)) {
		return false;
	}
	for (size_t i = 0u; i < sizeof(k_deny) / sizeof(k_deny[0]); i++) {
		if (rw_dd_str_eq_ci(clean, k_deny[i])) {
			return false;
		}
	}
	return true;
}

static inline rw_dd_sign_mode_t
rw_dd_select_sign_mode(bool has_bag, int attempt)
{
	if (attempt <= 0) {
		return has_bag ? RW_DD_SIGN_AMS_BAG : RW_DD_SIGN_SHA1_20;
	}
	if (attempt == 1) {
		return has_bag ? RW_DD_SIGN_SHA1_20 : RW_DD_SIGN_NONE;
	}
	return RW_DD_SIGN_NONE;
}

static inline uint32_t
rw_dd_rotl32(uint32_t x, unsigned n)
{
	return (x << n) | (x >> (32u - n));
}

static inline void
rw_dd_sha1_block(uint32_t state[5], const uint8_t blk[64])
{
	uint32_t w[80];
	for (unsigned i = 0u; i < 16u; i++) {
		w[i] = ((uint32_t)blk[i * 4u] << 24) |
		    ((uint32_t)blk[i * 4u + 1u] << 16) |
		    ((uint32_t)blk[i * 4u + 2u] << 8) |
		    (uint32_t)blk[i * 4u + 3u];
	}
	for (unsigned i = 16u; i < 80u; i++) {
		w[i] = rw_dd_rotl32(w[i - 3u] ^ w[i - 8u] ^ w[i - 14u] ^ w[i - 16u], 1u);
	}
	uint32_t a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
	for (unsigned i = 0u; i < 80u; i++) {
		uint32_t f, k;
		if (i < 20u) {
			f = (b & c) | ((~b) & d);
			k = 0x5A827999u;
		} else if (i < 40u) {
			f = b ^ c ^ d;
			k = 0x6ED9EBA1u;
		} else if (i < 60u) {
			f = (b & c) | (b & d) | (c & d);
			k = 0x8F1BBCDCu;
		} else {
			f = b ^ c ^ d;
			k = 0xCA62C1D6u;
		}
		uint32_t tmp = rw_dd_rotl32(a, 5u) + f + e + k + w[i];
		e = d;
		d = c;
		c = rw_dd_rotl32(b, 30u);
		b = a;
		a = tmp;
	}
	state[0] += a;
	state[1] += b;
	state[2] += c;
	state[3] += d;
	state[4] += e;
}

static inline void
rw_dd_sha1(const uint8_t *data, size_t len, uint8_t out20[20])
{
	uint32_t state[5] = {
		0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u
	};
	if (out20 == NULL) {
		return;
	}
	if (data == NULL) {
		len = 0u;
	}
	size_t off = 0u;
	while (len - off >= 64u) {
		rw_dd_sha1_block(state, data + off);
		off += 64u;
	}
	uint8_t tail[128];
	memset(tail, 0, sizeof(tail));
	size_t rem = len - off;
	if (rem > 0u) {
		memcpy(tail, data + off, rem);
	}
	tail[rem] = 0x80u;
	size_t padded = (rem < 56u) ? 64u : 128u;
	uint64_t bitlen = (uint64_t)len * 8ULL;
	for (unsigned i = 0u; i < 8u; i++) {
		tail[padded - 1u - i] = (uint8_t)((bitlen >> (i * 8u)) & 0xffu);
	}
	rw_dd_sha1_block(state, tail);
	if (padded == 128u) {
		rw_dd_sha1_block(state, tail + 64u);
	}
	for (unsigned i = 0u; i < 5u; i++) {
		out20[i * 4u] = (uint8_t)((state[i] >> 24) & 0xffu);
		out20[i * 4u + 1u] = (uint8_t)((state[i] >> 16) & 0xffu);
		out20[i * 4u + 2u] = (uint8_t)((state[i] >> 8) & 0xffu);
		out20[i * 4u + 3u] = (uint8_t)(state[i] & 0xffu);
	}
}

/*
 * v58-wave16: Monotonic exponential backoff / circuit breaker (shared for loopback
 * sapd/anisetted recovery and native fairplayd negative-cache storm suppression) +
 * main-thread synchronous timeout cap.
 */
typedef struct {
	uint32_t fail_streak;
	int64_t  until_ms;
} rw_backoff_state_t;

static inline __attribute__((unused)) bool
rw_backoff_is_open(const rw_backoff_state_t *b, int64_t now_ms)
{
	if (b == NULL || b->fail_streak == 0u || b->until_ms <= 0LL) {
		return false;
	}
	return now_ms < b->until_ms;
}

static inline __attribute__((unused)) int64_t
rw_backoff_record_failure(rw_backoff_state_t *b, int64_t now_ms, int64_t base_ms, int64_t max_ms)
{
	if (b == NULL || base_ms <= 0LL || max_ms < base_ms) {
		return 0LL;
	}
	if (b->fail_streak < 16u) {
		b->fail_streak++;
	}
	int64_t delay = base_ms;
	for (uint32_t i = 1u; i < b->fail_streak; i++) {
		if (delay >= max_ms / 2LL) {
			delay = max_ms;
			break;
		}
		delay *= 2LL;
	}
	if (delay > max_ms) {
		delay = max_ms;
	}
	b->until_ms = (now_ms <= INT64_MAX - delay) ? (now_ms + delay) : INT64_MAX;
	return delay;
}

static inline __attribute__((unused)) void
rw_backoff_record_success(rw_backoff_state_t *b)
{
	if (b == NULL) {
		return;
	}
	b->fail_streak = 0u;
	b->until_ms = 0LL;
}

static inline __attribute__((unused)) int64_t
rw_sync_effective_timeout_sec(int64_t requested_sec, bool is_main_thread)
{
	if (requested_sec <= 0LL) {
		return 0LL;
	}
	if (requested_sec > 60LL) {
		requested_sec = 60LL;
	}
	if (is_main_thread && requested_sec > 3LL) {
		return 3LL;
	}
	return requested_sec;
}

/*
 * v58-wave17: Startup console log coalescer, dyld add_image replay/filetype gate,
 * and routine-vs-error console verbosity decision helpers (zero heap, pure C).
 */
#define RW_STORE_MH_BUNDLE          8u
#define RW_STORE_IMG_ACT_NONE       0u
#define RW_STORE_IMG_ACT_PROBE_VFX  1u
#define RW_STORE_IMG_ACT_REHOOK     2u

typedef enum {
	RW_GRP_PAT = 0,
	RW_GRP_MESCAL,
	RW_GRP_SSV,
	RW_GRP_FP,
	RW_GRP_ACD,
	RW_GRP_ACD_AMS,
	RW_GRP_RP,
	RW_GRP_AMS,
	RW_GRP_ASD,
	RW_GRP_KC,
	RW_GRP_AK_APS,
	RW_GRP_AA,
	RW_GRP_AK_NAT,
	RW_GRP_AK_SVC,
	RW_GRP_AK_APC,
	RW_GRP_AK_REQ,
	RW_GRP_AMS_ANI,
	RW_GRP_AMS_KB,
	RW_GRP_IPA,
	RW_GRP_PASSD,
	RW_GRP_MAD,
	RW_GRP_VFX,
	RW_GRP_COUNT
} rw_store_hook_group_t;

typedef struct {
	uint16_t counts[RW_GRP_COUNT];
	uint32_t total_hooks;
} rw_store_boot_summary_t;

static inline __attribute__((unused)) bool
rw_store_verbose_enabled(const char *env_val)
{
	if (env_val == NULL || env_val[0] == '\0') {
		return false;
	}
	return strcmp(env_val, "1") == 0 ||
	       strcmp(env_val, "true") == 0 || strcmp(env_val, "TRUE") == 0 ||
	       strcmp(env_val, "yes") == 0 || strcmp(env_val, "YES") == 0 ||
	       strcmp(env_val, "on") == 0 || strcmp(env_val, "ON") == 0;
}

static inline __attribute__((unused)) bool
rw_store_should_emit_routine_console(bool verbose, bool is_error)
{
	return is_error || verbose;
}

static inline __attribute__((unused)) uint32_t
rw_store_add_image_decide(bool in_register, bool is_passd, bool is_preferences,
    bool metal_vfx_hooked, uint32_t filetype, bool has_dylib_id, const char *base_name)
{
	if (in_register) {
		return RW_STORE_IMG_ACT_NONE;
	}
	uint32_t act = RW_STORE_IMG_ACT_NONE;
	if (!is_passd && !is_preferences && !metal_vfx_hooked && filetype == RW_STORE_MH_BUNDLE) {
		act |= RW_STORE_IMG_ACT_PROBE_VFX;
	}
	if (has_dylib_id && base_name != NULL &&
	    rw_image_base_wants_rehook(is_passd, is_preferences, base_name)) {
		act |= RW_STORE_IMG_ACT_REHOOK;
	}
	return act;
}

static inline __attribute__((unused)) void
rw_store_boot_summary_init(rw_store_boot_summary_t *s)
{
	if (s != NULL) {
		memset(s, 0, sizeof(*s));
	}
}

static inline __attribute__((unused)) void
rw_store_boot_summary_record(rw_store_boot_summary_t *s, rw_store_hook_group_t grp, int cnt)
{
	if (s == NULL || cnt <= 0 || (unsigned)grp >= (unsigned)RW_GRP_COUNT) {
		return;
	}
	uint32_t add = (uint32_t)cnt;
	uint32_t cur = (uint32_t)s->counts[grp];
	if (cur + add > 65535u) {
		add = 65535u - cur;
	}
	s->counts[grp] = (uint16_t)(cur + add);
	if (s->total_hooks <= UINT32_MAX - add) {
		s->total_hooks += add;
	} else {
		s->total_hooks = UINT32_MAX;
	}
}

static inline __attribute__((unused)) size_t
rw_store_boot_summary_format(const rw_store_boot_summary_t *s, char *out, size_t cap)
{
	static const char *const k_names[RW_GRP_COUNT] = {
		"pat", "mescal", "ssv", "fp", "acd", "acd_ams", "rp", "ams", "asd", "kc",
		"ak_aps", "aa", "ak_nat", "ak_svc", "ak_apc", "ak_req", "ams_ani", "ams_kb",
		"ipa", "passd", "mad", "vfx"
	};
	if (out == NULL || cap == 0u) {
		return 0u;
	}
	out[0] = '\0';
	if (s == NULL || s->total_hooks == 0u) {
		if (cap >= 5u) {
			memcpy(out, "none", 5u);
			return 4u;
		}
		return 0u;
	}
	size_t pos = 0u;
	for (unsigned i = 0u; i < (unsigned)RW_GRP_COUNT; i++) {
		uint16_t c = s->counts[i];
		if (c == 0u) {
			continue;
		}
		const char *nm = k_names[i];
		size_t nlen = strlen(nm);
		char num[8];
		size_t dlen = 0u;
		uint16_t v = c;
		do {
			num[dlen++] = (char)('0' + (v % 10u));
			v = (uint16_t)(v / 10u);
		} while (v != 0u && dlen < sizeof(num));
		size_t need = (pos > 0u ? 1u : 0u) + nlen + 1u + dlen;
		if (pos + need >= cap) {
			break;
		}
		if (pos > 0u) {
			out[pos++] = ',';
		}
		memcpy(out + pos, nm, nlen);
		pos += nlen;
		out[pos++] = ':';
		while (dlen > 0u) {
			out[pos++] = num[--dlen];
		}
	}
	out[pos] = '\0';
	return pos;
}

/*
 * v58-wave20: Mach-O header bounds, quiet background boot banners, on-demand
 * storefront/VFX scoping, and skip-late-registration when daemon hooks are complete.
 */
#define RW_STORE_MH_MAGIC_64         0xfeedfacfu
#define RW_STORE_MAX_NCMDS           4096u
#define RW_STORE_MAX_SIZEOFCMDS      (4u * 1024u * 1024u)
#define RW_STORE_MIN_DYLIB_NAME_OFF  24u

static inline __attribute__((unused)) bool
rw_store_macho_header_valid(uint32_t magic, uint32_t ncmds, uint32_t sizeofcmds)
{
	if (magic != RW_STORE_MH_MAGIC_64) {
		return false;
	}
	if (ncmds == 0u || ncmds > RW_STORE_MAX_NCMDS) {
		return false;
	}
	if (sizeofcmds < 8u || sizeofcmds > RW_STORE_MAX_SIZEOFCMDS) {
		return false;
	}
	return true;
}

static inline __attribute__((unused)) bool
rw_store_dylib_name_offset_valid(uint32_t name_off, uint32_t cmdsize)
{
	return name_off >= RW_STORE_MIN_DYLIB_NAME_OFF && name_off < cmdsize;
}

static inline __attribute__((unused)) bool
rw_store_should_log_boot_banner(bool is_appstored, bool is_appstore, bool verbose)
{
	return is_appstored || is_appstore || verbose;
}

static inline __attribute__((unused)) bool
rw_store_should_log_fp_backoff(bool is_appstored, bool verbose)
{
	return is_appstored || verbose;
}

static inline __attribute__((unused)) bool
rw_store_proc_needs_storefront(bool is_store_proc)
{
	return is_store_proc;
}

static inline __attribute__((unused)) bool
rw_store_proc_wants_vfx(const char *proc)
{
	if (proc == NULL || proc[0] == '\0') {
		return false;
	}
	return strcmp(proc, "Weather") == 0 ||
	       strcmp(proc, "WeatherWidget") == 0 ||
	       strcmp(proc, "weatherd") == 0 ||
	       strcmp(proc, "AppStore") == 0 ||
	       strcmp(proc, "WeatherPoster") == 0 ||
	       strcmp(proc, "SpringBoard") == 0;
}

static inline __attribute__((unused)) bool
rw_store_should_register_late_hooks(
    bool is_passd,
    bool is_preferences,
    bool is_akd,
    bool passd_all_done,
    bool pref_all_done,
    bool akd_all_done)
{
	if (is_passd && passd_all_done) {
		return false;
	}
	if (is_preferences && pref_all_done) {
		return false;
	}
	if (is_akd && akd_all_done) {
		return false;
	}
	return true;
}

static inline __attribute__((unused)) uint32_t
rw_store_add_image_decide_v20(
    bool in_register,
    bool is_passd,
    bool is_preferences,
    bool wants_vfx,
    bool metal_vfx_hooked,
    bool hooks_complete,
    uint32_t filetype,
    bool has_dylib_id,
    const char *base_name)
{
	if (in_register) {
		return RW_STORE_IMG_ACT_NONE;
	}
	uint32_t act = RW_STORE_IMG_ACT_NONE;
	if (wants_vfx && !is_passd && !is_preferences && !metal_vfx_hooked &&
	    filetype == RW_STORE_MH_BUNDLE) {
		act |= RW_STORE_IMG_ACT_PROBE_VFX;
	}
	if (!hooks_complete && has_dylib_id && base_name != NULL &&
	    rw_image_base_wants_rehook(is_passd, is_preferences, base_name)) {
		act |= RW_STORE_IMG_ACT_REHOOK;
	}
	return act;
}

/*
 * v58-wave21: Zero-IPC fairplayd daemon presence gate, narrow FairPlay XPC lookup
 * suppression (com.apple.fairplayd.{xpc,versioned,} only; never touches active
 * com.apple.fairplaydeviceidentityd), passd/itunescloudd FairPlay negative-cache
 * scoping, and AMSKeybag dsid==0 short-circuit when fairplayd is absent.
 */
static inline __attribute__((unused)) bool
rw_store_force_fp_probe_enabled(const char *env_val)
{
	return rw_store_verbose_enabled(env_val);
}

static inline __attribute__((unused)) bool
rw_fp_should_probe_native(bool daemon_files_present, bool force_probe, bool cb_open)
{
	if (!daemon_files_present && !force_probe) {
		return false;
	}
	return !cb_open;
}

static inline __attribute__((unused)) bool
rw_store_is_blocked_fairplay_xpc(bool fp_unavailable, const char *service_name)
{
	if (!fp_unavailable || service_name == NULL || service_name[0] == '\0') {
		return false;
	}
	return strcmp(service_name, "com.apple.fairplayd.xpc") == 0 ||
	       strcmp(service_name, "com.apple.fairplayd.versioned") == 0 ||
	       strcmp(service_name, "com.apple.fairplayd") == 0;
}

static inline __attribute__((unused)) bool
rw_store_proc_wants_fp_guard(bool is_store_proc, bool is_passd, bool is_itunescloudd)
{
	return is_store_proc || is_passd || is_itunescloudd;
}

static inline __attribute__((unused)) bool
rw_store_kb_should_call_orig(bool fp_can_probe)
{
	return fp_can_probe;
}

static inline __attribute__((unused)) bool
rw_store_image_wants_rehook_w21(
    bool is_passd,
    bool is_preferences,
    bool is_itunescloudd,
    const char *base)
{
	if (base == NULL || base[0] == '\0') {
		return false;
	}
	if (is_itunescloudd) {
		return strcmp(base, "AppleMediaServices") == 0 ||
		       strcmp(base, "StoreServices") == 0 ||
		       strcmp(base, "iTunesStore") == 0;
	}
	if (is_passd) {
		if (strcmp(base, "AppleMediaServices") == 0 ||
		    strcmp(base, "StoreServices") == 0 ||
		    strcmp(base, "PassKitCore") == 0) {
			return true;
		}
	}
	return rw_image_base_wants_rehook(is_passd, is_preferences, base);
}

static inline __attribute__((unused)) bool
rw_store_should_register_late_hooks_w21(
    bool is_passd,
    bool is_preferences,
    bool is_akd,
    bool is_itunescloudd,
    bool passd_all_done,
    bool pref_all_done,
    bool akd_all_done,
    bool itunescloudd_all_done)
{
	if (is_itunescloudd && itunescloudd_all_done) {
		return false;
	}
	return rw_store_should_register_late_hooks(
	    is_passd, is_preferences, is_akd,
	    passd_all_done, pref_all_done, akd_all_done);
}

/*
 * v58-wave22: LaunchDaemon-plist-only presence gate (stock APFS still retains
 * /usr/sbin/fairplayd* binaries even when LaunchDaemon plists are absent) +
 * C-level libxpc FairPlay IPC interception (bootstrap_look_up / bootstrap_look_up2 /
 * xpc_connection_create_mach_service) + expanded fp_guard_only process roster.
 */
#define RW_FP_BOOTSTRAP_UNKNOWN_SERVICE 1102

static inline __attribute__((unused)) bool
rw_proc_is_fp_guard_only(const char *proc)
{
	static const char *const k_procs[] = {
		"itunescloudd",
		"amsondevicestoraged",
		"adprivacyd",
		"promotedcontentd",
		"absd",
	};
	if (proc == NULL || proc[0] == '\0') {
		return false;
	}
	for (size_t i = 0u; i < sizeof(k_procs) / sizeof(k_procs[0]); i++) {
		if (strcmp(proc, k_procs[i]) == 0) {
			return true;
		}
	}
	return false;
}

static inline __attribute__((unused)) bool
rw_store_proc_wants_fp_guard_w22(bool is_store_proc, bool is_passd, bool is_fp_guard_only)
{
	return rw_store_proc_wants_fp_guard(is_store_proc, is_passd, is_fp_guard_only);
}

static inline __attribute__((unused)) bool
rw_store_should_install_fp_ipc_hooks(
    bool is_store_proc,
    bool is_passd,
    bool is_fp_guard_only,
    bool fp_plist_present,
    bool force_probe)
{
	if (!rw_store_proc_wants_fp_guard_w22(is_store_proc, is_passd, is_fp_guard_only)) {
		return false;
	}
	return !fp_plist_present && !force_probe;
}

static inline __attribute__((unused)) bool
rw_store_should_short_circuit_bootstrap(bool fp_unavailable, const char *service_name)
{
	if (!fp_unavailable || service_name == NULL || service_name[0] != 'c') {
		return false;
	}
	return rw_store_is_blocked_fairplay_xpc(true, service_name);
}

static inline __attribute__((unused)) bool
rw_store_image_wants_rehook_w22(
    bool is_passd,
    bool is_preferences,
    bool is_fp_guard_only,
    const char *base)
{
	return rw_store_image_wants_rehook_w21(is_passd, is_preferences, is_fp_guard_only, base);
}

static inline __attribute__((unused)) bool
rw_store_should_register_late_hooks_w22(
    bool is_passd,
    bool is_preferences,
    bool is_akd,
    bool is_fp_guard_only,
    bool passd_all_done,
    bool pref_all_done,
    bool akd_all_done,
    bool fp_guard_only_all_done)
{
	return rw_store_should_register_late_hooks_w21(
	    is_passd, is_preferences, is_akd, is_fp_guard_only,
	    passd_all_done, pref_all_done, akd_all_done, fp_guard_only_all_done);
}

/*
 * FairPlay Route 3 SINF propagation helpers (pure C, zero heap):
 * AppInstallDownloadTask mutates pkg->_propertyValues in memory only without persisting
 * the rewritten Variant B SINF back to storeSystem.db, so AppInstallInstallTask reloads
 * Variant A's stale SINF from SQLite. We propagate the rewritten SINF via a bounded
 * in-memory cache plus a 0600 atomic disk fallback under /private/var/tmp (or appstored's
 * Caches dir) to survive daemon restarts between download and install.
 */
#define RW_DD_SINF_MIN_BYTES         64u
#define RW_DD_SINF_MAX_BYTES         65536u
#define RW_DD_SINF_CACHE_MAX_ENTRIES 32u
#define RW_DD_SINF_FILE_MAX_AGE_SEC  3600LL
#define RW_DD_SINF_DIR_PRIMARY       "/private/var/tmp"
#define RW_DD_SINF_DIR_FALLBACK      "/private/var/mobile/Library/Caches/com.apple.appstored"

static inline __attribute__((unused)) bool
rw_dd_sinf_size_valid(size_t len)
{
	return len >= RW_DD_SINF_MIN_BYTES && len <= RW_DD_SINF_MAX_BYTES;
}

static inline __attribute__((unused)) bool
rw_dd_sinf_format_path(const char *dir, uint64_t item_id, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (dir == NULL || dir[0] != '/' || item_id == 0ULL || out == NULL || cap < 32u) {
		return false;
	}
	size_t dlen = strlen(dir);
	while (dlen > 1u && dir[dlen - 1u] == '/') {
		dlen--;
	}
	int n = snprintf(out, cap, "%.*s/rw_sinf_%llu.bin",
	    (int)dlen, dir, (unsigned long long)item_id);
	if (n <= 0 || (size_t)n >= cap) {
		out[0] = '\0';
		return false;
	}
	return true;
}

static inline __attribute__((unused)) bool
rw_dd_sinf_file_fresh(int64_t file_mtime, int64_t now_sec, int64_t max_age_sec)
{
	if (max_age_sec <= 0 || now_sec <= 0 || file_mtime <= 0) {
		return true;
	}
	int64_t delta = (now_sec >= file_mtime) ? (now_sec - file_mtime) : (file_mtime - now_sec);
	return delta <= max_age_sec;
}

/*
 * App Store capability compatibility toggle helpers (pure C, host-testable):
 * When /private/var/hakios_sapd/store_compat_all.txt enables high-tier reporting,
 * AppStore and appstored see A19 Pro (0x8150) + full gaming/Metal/camera/sensor
 * capabilities without altering global loader device-tree chip-id (0x8015), which
 * Camera/ARKit calibration in inject_torch26.c relies on.
 */
#define RW_STORE_COMPAT_FLAG_PATH "/private/var/hakios_sapd/store_compat_all.txt"
#define RW_STORE_COMPAT_CHIP_ID   0x8150LL

static inline __attribute__((unused)) bool
rw_store_compat_parse_flag(const char *s, size_t len)
{
	if (s == NULL || len == 0u) {
		return false;
	}
	size_t i = 0u;
	while (i < len && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) {
		i++;
	}
	size_t j = len;
	while (j > i && (s[j - 1u] == ' ' || s[j - 1u] == '\t' || s[j - 1u] == '\r' || s[j - 1u] == '\n' || s[j - 1u] == '\0')) {
		j--;
	}
	size_t n = j - i;
	if (n == 1u && s[i] == '1') {
		return true;
	}
	if (n == 2u && (s[i] == 'o' || s[i] == 'O') && (s[i + 1u] == 'n' || s[i + 1u] == 'N')) {
		return true;
	}
	if (n == 3u && (s[i] == 'y' || s[i] == 'Y') && (s[i + 1u] == 'e' || s[i + 1u] == 'E') && (s[i + 2u] == 's' || s[i + 2u] == 'S')) {
		return true;
	}
	if (n == 4u && (s[i] == 't' || s[i] == 'T') && (s[i + 1u] == 'r' || s[i + 1u] == 'R') && (s[i + 2u] == 'u' || s[i + 2u] == 'U') && (s[i + 3u] == 'e' || s[i + 3u] == 'E')) {
		return true;
	}
	return false;
}

static inline __attribute__((unused)) bool
rw_store_compat_bool_override(const char *key, bool *out_val)
{
	static const char *const kTrueCaps[] = {
		"iphone-performance-gaming-tier",
		"iphone-ipad-minimum-performance-a12",
		"DeviceSupportsRaytracing",
		"DeviceSupportsMeshShaders",
		"DeviceSupportsMetalFX",
		"DeviceSupports10BitHDR",
		"DeviceSupportsHDR",
		"arm64",
		"arm64e",
		"64-bit-arm",
		"metal",
		"opengles-1",
		"opengles-2",
		"opengles-3",
		"arkit",
		"gamekit",
		"gyroscope",
		"accelerometer",
		"magnetometer",
		"front-facing-camera",
		"rear-facing-camera",
		"still-camera",
		"auto-focus-camera",
		"video-camera",
		"camera-flash",
		"wifi",
		"bluetooth",
		"bluetooth-le",
		"location-services",
		"gps",
		"nfc",
		"healthkit",
		"telephony",
		"sms",
		"microphone",
		"speaker",
		"peer-peer",
	};
	if (key == NULL || key[0] == '\0') {
		return false;
	}
	for (size_t i = 0u; i < sizeof(kTrueCaps) / sizeof(kTrueCaps[0]); i++) {
		if (strcmp(key, kTrueCaps[i]) == 0) {
			if (out_val != NULL) {
				*out_val = true;
			}
			return true;
		}
	}
	return false;
}

static inline __attribute__((unused)) bool
rw_store_compat_i64_override(const char *key, int64_t *out_val)
{
	if (key == NULL || key[0] == '\0') {
		return false;
	}
	if (strcmp(key, "ChipID") == 0) {
		if (out_val != NULL) {
			*out_val = RW_STORE_COMPAT_CHIP_ID;
		}
		return true;
	}
	return false;
}

/*
 * Stage 1 non-SEP iCloud auth helpers:
 *   - Process scoping for BAA exclusion/fill (akd/Preferences/appleaccountd/accountsd)
 *     and AAAbsintheSigner diagnostics/bridge (Preferences/appleaccountd).
 *   - Strict APNs device token hex validator (64..128 even hex chars -> lowercase).
 *   - Optional loopback-only NAC signer config parser (/private/var/hakios_sapd/nac_signer.conf).
 */
#define RW_APNS_TOKEN_PATH            "/private/var/hakios_sapd/apns_token.txt"
#define RW_APNS_TOKEN_MIN_HEX         64u
#define RW_APNS_TOKEN_MAX_HEX         128u
#define RW_APNS_TOKEN_MAX_FILE_BYTES  256LL
#define RW_APNS_TOKEN_CACHE_TTL_MS    5000LL

#define RW_NAC_SIGNER_CONF_PATH       "/private/var/hakios_sapd/nac_signer.conf"
#define RW_NAC_SIGNER_CONF_MAX_BYTES  512LL
#define RW_NAC_SIGNER_CONF_CACHE_MS   5000LL
#define RW_NAC_SIGNER_MAX_BODY_BYTES  (1024u * 1024u)
#define RW_NAC_SIGNER_MAX_REPLY_BYTES 32768u
#define RW_NAC_SIGNER_NONCE_MIN_LEN   8u
#define RW_NAC_SIGNER_NONCE_MAX_LEN   128u

#define RW_POSIX_MODE_IFMT            0170000u
#define RW_POSIX_MODE_IFREG           0100000u
#define RW_POSIX_MODE_IWGRP           0000020u
#define RW_POSIX_MODE_IROTH           0000004u
#define RW_POSIX_MODE_IWOTH           0000002u

static inline __attribute__((unused)) bool
rw_proc_wants_baa_hooks(const char *proc)
{
	if (proc == NULL || proc[0] == '\0') {
		return false;
	}
	return strcmp(proc, "akd") == 0 ||
	       strcmp(proc, "Preferences") == 0 ||
	       strcmp(proc, "appleaccountd") == 0 ||
	       strcmp(proc, "accountsd") == 0 ||
	       strcmp(proc, "ind") == 0 ||
	       strcmp(proc, "familycircled") == 0;
}

static inline __attribute__((unused)) bool
rw_proc_wants_nac_signer_hooks(const char *proc)
{
	if (proc == NULL || proc[0] == '\0') {
		return false;
	}
	return strcmp(proc, "Preferences") == 0 ||
	       strcmp(proc, "appleaccountd") == 0 ||
	       strcmp(proc, "accountsd") == 0 ||
	       strcmp(proc, "ind") == 0;
}

static inline __attribute__((unused)) bool
rw_baa_should_exclude(bool is_baa_proc, bool anisette_enabled)
{
	return is_baa_proc && anisette_enabled;
}

typedef enum {
	RW_BAA_HDRS_PASSTHROUGH = 0,
	RW_BAA_HDRS_USE_SNAPSHOT = 1,
	RW_BAA_HDRS_MERGE_SNAPSHOT = 2,
} rw_baa_hdrs_action_t;

static inline __attribute__((unused)) rw_baa_hdrs_action_t
rw_baa_all_headers_decide(
    bool anisette_enabled,
    bool orig_is_dict,
    bool orig_has_md,
    bool orig_has_mdm,
    bool orig_has_rinfo,
    bool has_snapshot)
{
	if (!anisette_enabled || !has_snapshot) {
		return RW_BAA_HDRS_PASSTHROUGH;
	}
	if (!orig_is_dict) {
		return RW_BAA_HDRS_USE_SNAPSHOT;
	}
	if (!orig_has_md || !orig_has_mdm || !orig_has_rinfo) {
		return RW_BAA_HDRS_MERGE_SNAPSHOT;
	}
	return RW_BAA_HDRS_PASSTHROUGH;
}

static inline __attribute__((unused)) bool
rw_aa_should_skip_absinthe_ex(bool anisette_enabled, bool has_completion, bool nac_bridge_active)
{
	if (nac_bridge_active) {
		return false;
	}
	return rw_aa_should_skip_absinthe(anisette_enabled, has_completion);
}

/*
 * 23G90 ind directly invokes -[AAAbsintheSigner signatureForData:completion:]
 * behind a semaphore (0x10001eba4..0x10001ed9c) instead of going through
 * AAURLSessionContext, and cleanly skips attaching an Absinthe header when
 * sig == nil (0x10001ed68: cbz x1, 0x10001ed9c). When no loopback NAC bridge
 * is active, short-circuiting local Absinthe in ind avoids in-process NAC
 * _KxmB0CKvgWt -42184 / AAError -4403 errors.
 */
static inline __attribute__((unused)) bool
rw_aa_absinthe_signer_should_skip_local(
    const char *proc,
    bool anisette_enabled,
    bool has_completion,
    bool nac_bridge_active)
{
	if (proc == NULL || strcmp(proc, "ind") != 0) {
		return false;
	}
	return rw_aa_should_skip_absinthe_ex(anisette_enabled, has_completion, nac_bridge_active);
}

static inline __attribute__((unused)) bool
rw_anisette_should_retry_connect(bool is_loopback, long status, int attempt)
{
	return is_loopback && status == 0L && attempt >= 0 && attempt < 2;
}

static inline __attribute__((unused)) bool
rw_cache_is_fresh(int64_t cached_at_ms, int64_t now_ms, int64_t ttl_ms)
{
	if (cached_at_ms <= 0LL || ttl_ms <= 0LL || now_ms < cached_at_ms) {
		return false;
	}
	return (now_ms - cached_at_ms) < ttl_ms;
}

static inline __attribute__((unused)) bool
rw_apns_token_validate_stat(uint32_t st_mode, int64_t st_size)
{
	if ((st_mode & RW_POSIX_MODE_IFMT) != RW_POSIX_MODE_IFREG) {
		return false;
	}
	if ((st_mode & (RW_POSIX_MODE_IWGRP | RW_POSIX_MODE_IWOTH)) != 0u) {
		return false;
	}
	if (st_size < (int64_t)RW_APNS_TOKEN_MIN_HEX || st_size > RW_APNS_TOKEN_MAX_FILE_BYTES) {
		return false;
	}
	return true;
}

/*
 * Strictly validate an APNs device token hex string:
 *   - 64..128 even hex characters, normalized to lowercase.
 *   - Rejects leading/embedded/trailing spaces/tabs, non-hex characters, odd lengths,
 *     multi-line payloads, or out-of-range lengths.
 *   - Allows at most a single trailing LF or CRLF line terminator (POSIX text file).
 */
static inline __attribute__((unused)) bool
rw_apns_parse_token_hex(const char *raw, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (raw == NULL || out == NULL || cap <= RW_APNS_TOKEN_MAX_HEX) {
		return false;
	}
	size_t n = 0u;
	size_t i = 0u;
	for (; raw[i] != '\0'; i++) {
		unsigned char c = (unsigned char)raw[i];
		if (c == '\r' || c == '\n') {
			if (c == '\r') {
				if (raw[i + 1u] != '\n' || raw[i + 2u] != '\0') {
					out[0] = '\0';
					return false;
				}
			} else if (raw[i + 1u] != '\0') {
				out[0] = '\0';
				return false;
			}
			break;
		}
		if (n >= RW_APNS_TOKEN_MAX_HEX) {
			out[0] = '\0';
			return false;
		}
		if (c >= '0' && c <= '9') {
			out[n++] = (char)c;
		} else if (c >= 'a' && c <= 'f') {
			out[n++] = (char)c;
		} else if (c >= 'A' && c <= 'F') {
			out[n++] = (char)(c + ('a' - 'A'));
		} else {
			out[0] = '\0';
			return false;
		}
	}
	if (n < RW_APNS_TOKEN_MIN_HEX || n > RW_APNS_TOKEN_MAX_HEX || (n & 1u) != 0u) {
		out[0] = '\0';
		return false;
	}
	out[n] = '\0';
	return true;
}

typedef struct {
	bool bridge_enabled;
	bool diag_enabled;
	uint16_t port;
	char nonce[RW_NAC_SIGNER_NONCE_MAX_LEN + 1u];
} rw_nac_signer_conf_t;

static inline __attribute__((unused)) bool
rw_nac_conf_validate_stat(uint32_t st_mode, uint32_t st_uid, int64_t st_size)
{
	if ((st_mode & RW_POSIX_MODE_IFMT) != RW_POSIX_MODE_IFREG) {
		return false;
	}
	if (st_uid != 0u) {
		return false;
	}
	if ((st_mode & (RW_POSIX_MODE_IWGRP | RW_POSIX_MODE_IWOTH)) != 0u) {
		return false;
	}
	if (st_size <= 0LL || st_size > RW_NAC_SIGNER_CONF_MAX_BYTES) {
		return false;
	}
	return true;
}

static inline __attribute__((unused)) bool
rw_nac_parse_loopback_endpoint(const char *val, size_t len, uint16_t *port_out)
{
	static const char k_lo[] = "127.0.0.1:";
	const size_t k_lo_len = sizeof(k_lo) - 1u;
	if (port_out != NULL) {
		*port_out = 0u;
	}
	if (val == NULL || port_out == NULL || len <= k_lo_len || len > k_lo_len + 5u) {
		return false;
	}
	if (memcmp(val, k_lo, k_lo_len) != 0) {
		return false;
	}
	uint32_t port = 0u;
	for (size_t i = k_lo_len; i < len; i++) {
		unsigned char c = (unsigned char)val[i];
		if (c < '0' || c > '9') {
			return false;
		}
		port = port * 10u + (uint32_t)(c - '0');
		if (port > 65535u) {
			return false;
		}
	}
	if (port == 0u || port > 65535u) {
		return false;
	}
	*port_out = (uint16_t)port;
	return true;
}

static inline __attribute__((unused)) bool
rw_nac_validate_nonce(const char *val, size_t len, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (val == NULL || out == NULL || cap <= RW_NAC_SIGNER_NONCE_MAX_LEN) {
		return false;
	}
	if (len < RW_NAC_SIGNER_NONCE_MIN_LEN || len > RW_NAC_SIGNER_NONCE_MAX_LEN) {
		return false;
	}
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)val[i];
		bool ok = (c >= '0' && c <= '9') ||
		    (c >= 'a' && c <= 'z') ||
		    (c >= 'A' && c <= 'Z') ||
		    c == '-' || c == '_' || c == '.';
		if (!ok) {
			out[0] = '\0';
			return false;
		}
		out[i] = (char)c;
	}
	out[len] = '\0';
	return true;
}

static inline __attribute__((unused)) bool
rw_nac_parse_bool_tok(const char *val, size_t len, bool *out_val)
{
	if (val == NULL || out_val == NULL || len == 0u || len > 5u) {
		return false;
	}
	if (len == 1u && val[0] == '1') {
		*out_val = true;
		return true;
	}
	if (len == 1u && val[0] == '0') {
		*out_val = false;
		return true;
	}
	char lo[8];
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)val[i];
		lo[i] = (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : (char)c;
	}
	lo[len] = '\0';
	if (strcmp(lo, "on") == 0 || strcmp(lo, "true") == 0 || strcmp(lo, "yes") == 0) {
		*out_val = true;
		return true;
	}
	if (strcmp(lo, "off") == 0 || strcmp(lo, "false") == 0 || strcmp(lo, "no") == 0) {
		*out_val = false;
		return true;
	}
	return false;
}

/*
 * Parse /private/var/hakios_sapd/nac_signer.conf:
 *   Supported key=value lines (comments start with '#', blank lines ignored):
 *     endpoint=127.0.0.1:<port>
 *     nonce=<8..128 safe ASCII token>
 *     diag=0|1|on|off|true|false
 *     enabled=0|1|on|off|true|false  (optional; defaults to enabled when endpoint+nonce present)
 *   Also accepts a single-line shorthand: "127.0.0.1:<port> <nonce>"
 *   Bridge activates ONLY when a valid 127.0.0.1:<port> AND a valid nonce are both configured
 *   and enabled is not explicitly false. Any malformed endpoint/nonce disables bridge safely.
 */
static inline __attribute__((unused)) bool
rw_nac_signer_parse_conf(const char *raw, size_t raw_len, rw_nac_signer_conf_t *out)
{
	if (out == NULL) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	if (raw == NULL || raw_len == 0u || raw_len > (size_t)RW_NAC_SIGNER_CONF_MAX_BYTES) {
		return false;
	}
	bool has_endpoint = false;
	bool has_nonce = false;
	bool explicitly_disabled = false;
	bool invalid_bridge_field = false;
	uint16_t parsed_port = 0u;
	char parsed_nonce[RW_NAC_SIGNER_NONCE_MAX_LEN + 1u];
	parsed_nonce[0] = '\0';

	size_t pos = 0u;
	while (pos < raw_len) {
		size_t line_start = pos;
		while (pos < raw_len && raw[pos] != '\n') {
			if (raw[pos] == '\0') {
				memset(out, 0, sizeof(*out));
				return false;
			}
			pos++;
		}
		size_t line_end = pos;
		if (pos < raw_len && raw[pos] == '\n') {
			pos++;
		}
		if (line_end > line_start && raw[line_end - 1u] == '\r') {
			line_end--;
		}
		while (line_start < line_end && (raw[line_start] == ' ' || raw[line_start] == '\t')) {
			line_start++;
		}
		while (line_end > line_start && (raw[line_end - 1u] == ' ' || raw[line_end - 1u] == '\t')) {
			line_end--;
		}
		if (line_start >= line_end || raw[line_start] == '#') {
			continue;
		}
		const char *line = raw + line_start;
		size_t llen = line_end - line_start;

		const char *eq = (const char *)memchr(line, '=', llen);
		if (eq != NULL) {
			size_t klen = (size_t)(eq - line);
			while (klen > 0u && (line[klen - 1u] == ' ' || line[klen - 1u] == '\t')) {
				klen--;
			}
			const char *val = eq + 1;
			size_t vlen = llen - (size_t)(val - line);
			while (vlen > 0u && (*val == ' ' || *val == '\t')) {
				val++;
				vlen--;
			}
			while (vlen > 0u && (val[vlen - 1u] == ' ' || val[vlen - 1u] == '\t')) {
				vlen--;
			}
			if (klen == 8u && memcmp(line, "endpoint", 8u) == 0) {
				if (rw_nac_parse_loopback_endpoint(val, vlen, &parsed_port)) {
					has_endpoint = true;
				} else {
					invalid_bridge_field = true;
				}
			} else if (klen == 5u && memcmp(line, "nonce", 5u) == 0) {
				if (rw_nac_validate_nonce(val, vlen, parsed_nonce, sizeof(parsed_nonce))) {
					has_nonce = true;
				} else {
					invalid_bridge_field = true;
				}
			} else if (klen == 4u && memcmp(line, "diag", 4u) == 0) {
				bool dv = false;
				if (rw_nac_parse_bool_tok(val, vlen, &dv)) {
					out->diag_enabled = dv;
				}
			} else if (klen == 7u && memcmp(line, "enabled", 7u) == 0) {
				bool ev = false;
				if (rw_nac_parse_bool_tok(val, vlen, &ev)) {
					if (!ev) {
						explicitly_disabled = true;
					}
				} else {
					invalid_bridge_field = true;
				}
			}
		} else {
			/* Shorthand: "127.0.0.1:<port> <nonce>" */
			size_t sp = 0u;
			while (sp < llen && line[sp] != ' ' && line[sp] != '\t') {
				sp++;
			}
			if (sp == 0u || sp >= llen) {
				bool ev = false;
				if (rw_nac_parse_bool_tok(line, llen, &ev) && !ev) {
					explicitly_disabled = true;
				} else {
					invalid_bridge_field = true;
				}
				continue;
			}
			size_t nstart = sp;
			while (nstart < llen && (line[nstart] == ' ' || line[nstart] == '\t')) {
				nstart++;
			}
			if (rw_nac_parse_loopback_endpoint(line, sp, &parsed_port) &&
			    rw_nac_validate_nonce(line + nstart, llen - nstart, parsed_nonce, sizeof(parsed_nonce))) {
				has_endpoint = true;
				has_nonce = true;
			} else {
				invalid_bridge_field = true;
			}
		}
	}

	if (!explicitly_disabled && !invalid_bridge_field && has_endpoint && has_nonce) {
		out->bridge_enabled = true;
		out->port = parsed_port;
		memcpy(out->nonce, parsed_nonce, strlen(parsed_nonce) + 1u);
	}
	return out->bridge_enabled || out->diag_enabled;
}

/*
 * Stage 1B cdpd non-SEP guard helpers (/private/var/hakios_sapd/cdpd_guard.txt).
 * Default ON when file is absent; writing "0"/"off"/"false"/"no" disables the guard
 * for 100% native passthrough. Never blocks sign-out, FollowUp clear, or non-interactive queries.
 */
#define RW_CDPD_GUARD_PATH            "/private/var/hakios_sapd/cdpd_guard.txt"
#define RW_CDPD_GUARD_MAX_BYTES       64LL
#define RW_CDPD_GUARD_CACHE_TTL_MS    5000LL

typedef enum {
	RW_CDPD_OP_HANDLE_STATE = 0,
	RW_CDPD_OP_REPAIR_CDP = 1,
	RW_CDPD_OP_REPAIR_PDP = 2,
	RW_CDPD_OP_SHOULD_REPAIR = 3,
	RW_CDPD_OP_SHOULD_AUTH_REPAIR = 4,
	RW_CDPD_OP_SHOULD_SILENT_ESCROW = 5,
	RW_CDPD_OP_POST_FOLLOWUP = 6,
	RW_CDPD_OP_ALLOW_ENROLLMENT = 7,
	RW_CDPD_OP_CLEAR_FOLLOWUP = 8,
	RW_CDPD_OP_SIGN_OUT_CLEANUP = 9,
} rw_cdpd_op_t;

static inline __attribute__((unused)) bool
rw_proc_is_cdpd_only(const char *proc)
{
	return proc != NULL && strcmp(proc, "cdpd") == 0;
}

/*
 * Stage 2B/2C Tier-1 non-ADP iCloud & PCS MasterKey daemons requiring ONLY
 * akpu->cku keychain compat (zero AppStore/Mescal/FairPlay/Anisette/VFX/rehook overhead).
 */
static inline __attribute__((unused)) bool
rw_proc_is_icloud_kc_only(const char *proc)
{
	if (proc == NULL || proc[0] == '\0') {
		return false;
	}
	return strcmp(proc, "cloudd") == 0 ||
	       strcmp(proc, "bird") == 0 ||
	       strcmp(proc, "cloudphotod") == 0 ||
	       strcmp(proc, "photolibraryd") == 0 ||
	       strcmp(proc, "dataaccessd") == 0 ||
	       strcmp(proc, "calaccessd") == 0 ||
	       strcmp(proc, "com.apple.sbd") == 0 ||
	       strcmp(proc, "ProtectedCloudKeySyncing") == 0 ||
	       strcmp(proc, "iCloudDriveFileProvider") == 0;
}

static inline __attribute__((unused)) bool
rw_cdpd_guard_validate_stat(uint32_t st_mode, int64_t st_size)
{
	if ((st_mode & RW_POSIX_MODE_IFMT) != RW_POSIX_MODE_IFREG) {
		return false;
	}
	if ((st_mode & (RW_POSIX_MODE_IWGRP | RW_POSIX_MODE_IWOTH)) != 0u) {
		return false;
	}
	if (st_size < 0LL || st_size > RW_CDPD_GUARD_MAX_BYTES) {
		return false;
	}
	return true;
}

/*
 * Parse /private/var/hakios_sapd/cdpd_guard.txt:
 *   - Default ON (true) when missing/empty/comment-only/unrecognized.
 *   - Explicit "0" / "off" / "false" / "no" (case-insensitive) -> OFF (false).
 *   - Explicit "1" / "on" / "true" / "yes" -> ON (true).
 */
static inline __attribute__((unused)) bool
rw_cdpd_guard_parse_flag(const char *raw, size_t len)
{
	if (raw == NULL || len == 0u) {
		return true;
	}
	size_t s = 0u;
	while (s < len && (raw[s] == ' ' || raw[s] == '\t' || raw[s] == '\r' || raw[s] == '\n')) {
		s++;
	}
	if (s >= len || raw[s] == '#') {
		return true;
	}
	size_t e = s;
	while (e < len && raw[e] != '\r' && raw[e] != '\n' && raw[e] != ' ' && raw[e] != '\t') {
		e++;
	}
	bool val = true;
	if (rw_nac_parse_bool_tok(raw + s, e - s, &val)) {
		return val;
	}
	return true;
}

/*
 * Decide whether cdpd guard should short-circuit an operation:
 *   - Strictly limited to cdpd when guard_enabled == true.
 *   - Interactive state/repair ops (HANDLE_STATE, REPAIR_CDP, REPAIR_PDP) short-circuit
 *     ONLY when has_ui_provider == true; non-interactive (uiProvider == nil) ALWAYS pass through.
 *   - Repair-check / silent-escrow / post-followup / enrollment ops short-circuit to prevent
 *     Octagon interactive prompts and background repair storms.
 *   - Sign-out, cleanup, and clearFollowUp ops NEVER short-circuit.
 */
static inline __attribute__((unused)) bool
rw_cdpd_should_short_circuit(bool is_cdpd, bool guard_enabled, rw_cdpd_op_t op, bool has_ui_provider)
{
	if (!is_cdpd || !guard_enabled) {
		return false;
	}
	switch (op) {
	case RW_CDPD_OP_HANDLE_STATE:
	case RW_CDPD_OP_REPAIR_CDP:
	case RW_CDPD_OP_REPAIR_PDP:
		return has_ui_provider;
	case RW_CDPD_OP_SHOULD_REPAIR:
	case RW_CDPD_OP_SHOULD_AUTH_REPAIR:
	case RW_CDPD_OP_SHOULD_SILENT_ESCROW:
	case RW_CDPD_OP_POST_FOLLOWUP:
	case RW_CDPD_OP_ALLOW_ENROLLMENT:
		return true;
	case RW_CDPD_OP_CLEAR_FOLLOWUP:
	case RW_CDPD_OP_SIGN_OUT_CLEANUP:
	default:
		return false;
	}
}

/*
 * Stage 2D cloudd compatibility helpers (strictly scoped to cloudd only):
 *   1. Dual-persona normalization: maps libredwood26 legacy synthetic persona UUID
 *      (11111111-1111-4111-8111-000000000501) used by group-0 user apps to the real
 *      kernel Personal Persona (queried dynamically from launchPersona/currentPersona/
 *      UMUserPersonaAttributes, fallback FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5) so
 *      CKPersona / CKDAppContainerTuple / CKDAccountStore / _CKPersonasAreEquivalent
 *      never reject MobileNotes & third-party apps with "Invalid persona for container".
 *   2. C2 / CFNetwork HTTP/3 opt-out for icloud-content.com: forces HTTP/2 over TCP
 *      TLSv1.3 (which enjoys PPPoE TCP MSS clamping) on MMCS upload sessions so
 *      nsurlsessiond does not hit the IPv6 PPPoE 1492 B PMTU black hole over UDP/443 QUIC.
 */
#define RW_LEGACY_SYNTH_PERSONA_UUID        "11111111-1111-4111-8111-000000000501"
#define RW_REAL_PERSONAL_PERSONA_FALLBACK   "FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5"

static inline __attribute__((unused)) bool
rw_proc_is_cloudd_only(const char *proc)
{
	return proc != NULL && strcmp(proc, "cloudd") == 0;
}

static inline __attribute__((unused)) bool
rw_cloudd_is_legacy_synth_persona(const char *persona_str)
{
	static const char k_legacy[] = RW_LEGACY_SYNTH_PERSONA_UUID;
	if (persona_str == NULL) {
		return false;
	}
	size_t n = strlen(persona_str);
	if (n != sizeof(k_legacy) - 1u) {
		return false;
	}
	return rw_dd_str_eq_ci(persona_str, k_legacy);
}

static inline __attribute__((unused)) bool
rw_cloudd_normalize_persona_str(
    const char *in_persona,
    const char *real_personal,
    char *out,
    size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (!rw_cloudd_is_legacy_synth_persona(in_persona) || out == NULL || cap == 0u) {
		return false;
	}
	const char *target = RW_REAL_PERSONAL_PERSONA_FALLBACK;
	if (real_personal != NULL && real_personal[0] != '\0' &&
	    !rw_cloudd_is_legacy_synth_persona(real_personal)) {
		target = real_personal;
	}
	size_t tlen = strlen(target);
	if (tlen == 0u || tlen >= cap) {
		out[0] = '\0';
		return false;
	}
	memcpy(out, target, tlen + 1u);
	return true;
}

static inline __attribute__((unused)) bool
rw_cloudd_host_should_disable_http3(const char *host)
{
	static const char k_suffix[] = "icloud-content.com";
	const size_t k_suf_len = sizeof(k_suffix) - 1u;
	if (host == NULL || host[0] == '\0') {
		return false;
	}
	size_t len = strlen(host);
	if (len > 255u) {
		return false;
	}
	/* Trim at most one trailing FQDN dot. */
	if (len > 0u && host[len - 1u] == '.') {
		len--;
	}
	if (len < k_suf_len) {
		return false;
	}
	/* Reject leading dot, double dots, or non-hostname delimiters. */
	if (host[0] == '.') {
		return false;
	}
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)host[i];
		bool ok = (c >= 'a' && c <= 'z') ||
		          (c >= 'A' && c <= 'Z') ||
		          (c >= '0' && c <= '9') ||
		          c == '-' || c == '.';
		if (!ok) {
			return false;
		}
		if (c == '.' && i + 1u < len && host[i + 1u] == '.') {
			return false;
		}
	}
	size_t off = len - k_suf_len;
	for (size_t i = 0u; i < k_suf_len; i++) {
		if (rw_dd_ascii_tolower((unsigned char)host[off + i]) != (unsigned char)k_suffix[i]) {
			return false;
		}
	}
	if (off == 0u) {
		return true;
	}
	return host[off - 1u] == '.';
}

/*
 * Parse C2RequestOptions sessionConfigurationName ("route=<host>:outOfProcess=T:...")
 * and match only the route host against icloud-content.com.
 */
static inline __attribute__((unused)) bool
rw_cloudd_c2_cfg_name_should_disable_http3(const char *cfg_name)
{
	if (cfg_name == NULL || cfg_name[0] == '\0') {
		return false;
	}
	const char *p = cfg_name;
	while (*p != '\0') {
		if ((p == cfg_name || p[-1] == ':' || p[-1] == ';') &&
		    rw_dd_has_prefix_ci(p, "route=")) {
			const char *h = p + 6;
			size_t hlen = 0u;
			while (h[hlen] != '\0' && h[hlen] != ':' && h[hlen] != ';') {
				if (hlen >= 255u) {
					return false;
				}
				hlen++;
			}
			if (hlen > 0u) {
				char host_buf[256];
				memcpy(host_buf, h, hlen);
				host_buf[hlen] = '\0';
				if (rw_cloudd_host_should_disable_http3(host_buf)) {
					return true;
				}
			}
			p = h + hlen;
			continue;
		}
		p++;
	}
	return false;
}

static inline __attribute__((unused)) bool
rw_cloudd_image_wants_rehook(const char *base)
{
	if (base == NULL || base[0] == '\0') {
		return false;
	}
	return strcmp(base, "CloudKit") == 0 ||
	       strcmp(base, "CloudKitDaemon") == 0 ||
	       strcmp(base, "C2") == 0 ||
	       strcmp(base, "UserManagement") == 0;
}

/*
 * Stage 3 native standalone apsd P12 client identity helpers (strictly apsd only).
 * Loads an on-device PKCS#12 push activation identity (cert + RSA private key) into
 * memory via SecPKCS12Import so 23G90 apsd connects directly to courier.push.apple.com:5223
 * without a VM forwarding daemon and without SEP/BAA hardware attestation.
 */
#define RW_APSD_IDENTITY_P12_PRIMARY   "/private/var/hakios_sapd/apns_identity.p12"
#define RW_APSD_IDENTITY_P12_FALLBACK  "/private/var/mobile/Library/ApplePushService/apns_identity.p12"
#define RW_APSD_IDENTITY_PASS_PRIMARY  "/private/var/hakios_sapd/apns_identity.pass"
#define RW_APSD_IDENTITY_PASS_FALLBACK "/private/var/mobile/Library/ApplePushService/apns_identity.pass"
#define RW_APSD_P12_MIN_BYTES          128LL
#define RW_APSD_P12_MAX_BYTES          65536LL
#define RW_APSD_PASS_MAX_BYTES         256LL
#define RW_APSD_RETRY_TTL_MS           5000LL

static inline __attribute__((unused)) bool
rw_proc_is_apsd_only(const char *proc)
{
	return proc != NULL && strcmp(proc, "apsd") == 0;
}

static inline __attribute__((unused)) bool
rw_apsd_p12_validate_stat(uint32_t st_mode, int64_t st_size)
{
	if ((st_mode & RW_POSIX_MODE_IFMT) != RW_POSIX_MODE_IFREG) {
		return false;
	}
	/* Reject group-writable, world-readable, or world-writable private-key P12 files. */
	if ((st_mode & (RW_POSIX_MODE_IWGRP | RW_POSIX_MODE_IROTH | RW_POSIX_MODE_IWOTH)) != 0u) {
		return false;
	}
	if (st_size < RW_APSD_P12_MIN_BYTES || st_size > RW_APSD_P12_MAX_BYTES) {
		return false;
	}
	return true;
}

static inline __attribute__((unused)) bool
rw_apsd_pass_validate_stat(uint32_t st_mode, int64_t st_size)
{
	if ((st_mode & RW_POSIX_MODE_IFMT) != RW_POSIX_MODE_IFREG) {
		return false;
	}
	if ((st_mode & (RW_POSIX_MODE_IWGRP | RW_POSIX_MODE_IROTH | RW_POSIX_MODE_IWOTH)) != 0u) {
		return false;
	}
	if (st_size < 0LL || st_size > RW_APSD_PASS_MAX_BYTES) {
		return false;
	}
	return true;
}

/*
 * Parse optional single-line PKCS#12 passphrase file (empty passphrase allowed).
 * Strips at most one trailing LF or CRLF; rejects embedded NUL/CR/LF or overflow.
 */
static inline __attribute__((unused)) bool
rw_apsd_parse_passphrase(const char *raw, size_t len, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (out == NULL || cap == 0u) {
		return false;
	}
	if (raw == NULL || len == 0u) {
		return true;
	}
	size_t n = len;
	if (n > 0u && raw[n - 1u] == '\n') {
		n--;
		if (n > 0u && raw[n - 1u] == '\r') {
			n--;
		}
	}
	if (n >= cap) {
		out[0] = '\0';
		return false;
	}
	for (size_t i = 0u; i < n; i++) {
		if (raw[i] == '\0' || raw[i] == '\r' || raw[i] == '\n') {
			out[0] = '\0';
			return false;
		}
		out[i] = raw[i];
	}
	out[n] = '\0';
	return true;
}

static inline __attribute__((unused)) bool
rw_apsd_should_override_identity(bool is_apsd, bool has_loaded_identity)
{
	return is_apsd && has_loaded_identity;
}

/*
 * GSA GsService2 identity alignment & Anisette reprovision helpers.
 * Strictly scopes Mac OS X provisioning Client-Info / Device-Id alignment to
 * https://gsa.apple.com/grandslam/... inside akd while keeping native iOS headers
 * intact for AppStore, appstored, and setup.icloud.com.
 */
static inline __attribute__((unused)) bool
rw_url_is_gsa_host(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return false;
	}
	size_t len = 0u;
	for (; url[len] != '\0'; len++) {
		unsigned char c = (unsigned char)url[len];
		if (len >= 2048u || c <= 0x20u || c >= 0x7fu || c == '\\' || c == '@' || c == '#') {
			return false;
		}
	}
	static const char k_scheme[] = "https://";
	const size_t slen = sizeof(k_scheme) - 1u;
	if (len < slen + 13u) {
		return false;
	}
	for (size_t i = 0u; i < slen; i++) {
		if (rw_dd_ascii_tolower((unsigned char)url[i]) != (unsigned char)k_scheme[i]) {
			return false;
		}
	}
	const char *p = url + slen;
	static const char *const k_hosts[] = { "gsa.apple.com", "gsas.apple.com", "idmsa.apple.com" };
	bool host_ok = false;
	for (size_t hi = 0u; hi < sizeof(k_hosts) / sizeof(k_hosts[0]); hi++) {
		size_t hlen = strlen(k_hosts[hi]);
		if (len < slen + hlen) {
			continue;
		}
		bool eq = true;
		for (size_t i = 0u; i < hlen; i++) {
			if (rw_dd_ascii_tolower((unsigned char)p[i]) != (unsigned char)k_hosts[hi][i]) {
				eq = false;
				break;
			}
		}
		if (eq) {
			const char *after = p + hlen;
			if (after[0] == ':' && after[1] == '4' && after[2] == '4' && after[3] == '3') {
				after += 4;
			}
			if (after[0] == '/' || after[0] == '?' || after[0] == '\0') {
				host_ok = true;
				break;
			}
		}
	}
	return host_ok;
}

static inline __attribute__((unused)) const char *
rw_gsa_safe_op_name(const char *op)
{
	if (op == NULL || op[0] == '\0') {
		return "none";
	}
	static const char *const k_ops[] = {
		"init", "complete", "apptokens", "fetch", "rc", "validate", "lookup", "teardown",
	};
	for (size_t i = 0u; i < sizeof(k_ops) / sizeof(k_ops[0]); i++) {
		if (strcmp(op, k_ops[i]) == 0) {
			return k_ops[i];
		}
	}
	return "other";
}

static inline __attribute__((unused)) void
rw_gsa_format_safe_path(const char *url, char *out, size_t cap)
{
	if (out == NULL || cap == 0u) {
		return;
	}
	out[0] = '\0';
	if (url == NULL || url[0] == '\0') {
		return;
	}
	const char *p = strstr(url, "://");
	p = (p != NULL) ? (p + 3) : url;
	size_t n = 0u;
	size_t lim = cap - 1u;
	if (lim > 96u) {
		lim = 96u;
	}
	while (*p != '\0' && *p != '?' && *p != '#' && n < lim) {
		unsigned char c = (unsigned char)*p;
		if (c <= 0x20u || c >= 0x7fu) {
			break;
		}
		out[n++] = (char)c;
		p++;
	}
	out[n] = '\0';
	/* Strip trailing altDSID path segment on /lookup/v2/<altDSID> to preserve zero-PII logs. */
	char *lv2 = strstr(out, "/lookup/v2/");
	if (lv2 != NULL) {
		lv2[10] = '\0';
		return;
	}
	/* Redact any path segment carrying an email, >=7-digit DSID, or UUID/long hex ID. */
	char *slash = strchr(out, '/');
	if (slash == NULL) {
		return;
	}
	char cleaned[104];
	size_t w = (size_t)(slash - out);
	if (w >= sizeof(cleaned) - 1u) {
		return;
	}
	memcpy(cleaned, out, w);
	const char *seg = slash;
	while (*seg != '\0' && w + 1u < sizeof(cleaned)) {
		if (*seg == '/') {
			cleaned[w++] = *seg++;
			continue;
		}
		const char *end = seg;
		bool has_at = false;
		size_t digs = 0u;
		size_t hex_chars = 0u;
		bool all_hex_dash = true;
		while (*end != '\0' && *end != '/') {
			unsigned char ch = (unsigned char)*end;
			if (ch == '@') {
				has_at = true;
			}
			if (ch >= '0' && ch <= '9') {
				digs++;
				hex_chars++;
			} else if ((ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
				hex_chars++;
			} else if (ch != '-') {
				all_hex_dash = false;
			}
			end++;
		}
		size_t slen = (size_t)(end - seg);
		bool redact = has_at || digs >= 7u || (all_hex_dash && hex_chars >= 12u);
		if (redact) {
			if (w + 1u < sizeof(cleaned)) {
				cleaned[w++] = '*';
			}
		} else {
			for (size_t k = 0u; k < slen && w + 1u < sizeof(cleaned); k++) {
				cleaned[w++] = seg[k];
			}
		}
		seg = end;
	}
	cleaned[w] = '\0';
	size_t out_n = w < lim ? w : lim;
	memcpy(out, cleaned, out_n);
	out[out_n] = '\0';
}

static inline __attribute__((unused)) bool
rw_proc_wants_aa_login_delegates_align(const char *proc)
{
	if (proc == NULL || proc[0] == '\0') {
		return false;
	}
	return strcmp(proc, "accountsd") == 0 ||
	       strcmp(proc, "appleaccountd") == 0 ||
	       strcmp(proc, "Preferences") == 0;
}

static inline __attribute__((unused)) bool
rw_proc_wants_icloud_identity_align(const char *proc)
{
	if (proc == NULL || proc[0] == '\0') {
		return false;
	}
	return strcmp(proc, "accountsd") == 0 ||
	       strcmp(proc, "appleaccountd") == 0 ||
	       strcmp(proc, "Preferences") == 0 ||
	       strcmp(proc, "ind") == 0 ||
	       strcmp(proc, "familycircled") == 0 ||
	       strcmp(proc, "cloudd") == 0;
}

/*
 * Strict HTTPS-only matcher for *.icloud.com (and exact icloud.com).
 * Rejects non-HTTPS, credentials, control/whitespace, double dots, invalid DNS
 * labels, and lookalike suffixes like evilicloud.com or apple.com.
 */
static inline __attribute__((unused)) bool
rw_url_is_icloud_host(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return false;
	}
	static const char k_https[] = "https://";
	const size_t slen = sizeof(k_https) - 1u;
	for (size_t i = 0u; i < slen; i++) {
		if (url[i] == '\0' ||
		    rw_dd_ascii_tolower((unsigned char)url[i]) != (unsigned char)k_https[i]) {
			return false;
		}
	}
	const char *p = url + slen;
	size_t hlen = 0u;
	char host[128];
	while (p[hlen] != '\0' && p[hlen] != '/' && p[hlen] != '?' && p[hlen] != ':') {
		unsigned char c = (unsigned char)p[hlen];
		if (hlen + 1u >= sizeof(host)) {
			return false;
		}
		bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		          (c >= '0' && c <= '9') || c == '.' || c == '-';
		if (!ok) {
			return false;
		}
		host[hlen++] = (char)rw_dd_ascii_tolower(c);
	}
	host[hlen] = '\0';
	if (hlen < 10u || host[0] == '.' || host[0] == '-' ||
	    host[hlen - 1u] == '.' || host[hlen - 1u] == '-') {
		return false;
	}
	for (size_t i = 1u; i < hlen; i++) {
		if (host[i] == '.' && host[i - 1u] == '.') {
			return false;
		}
	}
	const char *rest = p + hlen;
	if (rest[0] == ':') {
		if (strncmp(rest, ":443", 4u) != 0) {
			return false;
		}
		rest += 4;
	}
	if (rest[0] != '\0' && rest[0] != '/' && rest[0] != '?') {
		return false;
	}
	for (size_t i = 0u; rest[i] != '\0'; i++) {
		unsigned char c = (unsigned char)rest[i];
		if (i >= 2048u || c <= 0x20u || c >= 0x7fu || c == '\\' || c == '#') {
			return false;
		}
	}
	if (strcmp(host, "icloud.com") == 0) {
		return true;
	}
	static const char k_suf[] = ".icloud.com";
	const size_t suflen = sizeof(k_suf) - 1u;
	return hlen > suflen && strcmp(host + (hlen - suflen), k_suf) == 0;
}

static inline __attribute__((unused)) bool
rw_url_is_aa_login_delegates(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return false;
	}
	size_t len = 0u;
	for (; url[len] != '\0'; len++) {
		unsigned char c = (unsigned char)url[len];
		if (len >= 2048u || c <= 0x20u || c >= 0x7fu || c == '\\' || c == '@' || c == '#') {
			return false;
		}
	}
	static const char k_pfx[] = "https://setup.icloud.com";
	const size_t plen = sizeof(k_pfx) - 1u;
	if (len < plen + 30u) {
		return false;
	}
	for (size_t i = 0u; i < plen; i++) {
		if (rw_dd_ascii_tolower((unsigned char)url[i]) != (unsigned char)k_pfx[i]) {
			return false;
		}
	}
	const char *p = url + plen;
	if (p[0] == ':' && p[1] == '4' && p[2] == '4' && p[3] == '3') {
		p += 4;
	}
	static const char k_path[] = "/setup/iosbuddy/loginDelegates";
	const size_t path_len = sizeof(k_path) - 1u;
	if (strncmp(p, k_path, path_len) != 0) {
		return false;
	}
	return p[path_len] == '\0' || p[path_len] == '?' || p[path_len] == '/';
}

static inline __attribute__((unused)) bool
rw_url_is_aa_signin_login(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return false;
	}
	size_t len = 0u;
	for (; url[len] != '\0'; len++) {
		unsigned char c = (unsigned char)url[len];
		if (len >= 2048u || c <= 0x20u || c >= 0x7fu || c == '\\' || c == '@' || c == '#') {
			return false;
		}
	}
	static const char k_pfx[] = "https://setup.icloud.com";
	const size_t plen = sizeof(k_pfx) - 1u;
	if (len < plen + 22u) {
		return false;
	}
	for (size_t i = 0u; i < plen; i++) {
		if (rw_dd_ascii_tolower((unsigned char)url[i]) != (unsigned char)k_pfx[i]) {
			return false;
		}
	}
	const char *p = url + plen;
	if (p[0] == ':' && p[1] == '4' && p[2] == '4' && p[3] == '3') {
		p += 4;
	}
	static const char k_path[] = "/setup/signin/v2/login";
	const size_t path_len = sizeof(k_path) - 1u;
	if (strncmp(p, k_path, path_len) != 0) {
		return false;
	}
	return p[path_len] == '\0' || p[path_len] == '?' || p[path_len] == '/';
}

static inline __attribute__((unused)) bool
rw_url_is_aa_login_or_create(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return false;
	}
	size_t len = 0u;
	for (; url[len] != '\0'; len++) {
		unsigned char c = (unsigned char)url[len];
		if (len >= 2048u || c <= 0x20u || c >= 0x7fu || c == '\\' || c == '@' || c == '#') {
			return false;
		}
	}
	static const char k_pfx[] = "https://setup.icloud.com";
	const size_t plen = sizeof(k_pfx) - 1u;
	if (len < plen + 29u) {
		return false;
	}
	for (size_t i = 0u; i < plen; i++) {
		if (rw_dd_ascii_tolower((unsigned char)url[i]) != (unsigned char)k_pfx[i]) {
			return false;
		}
	}
	const char *p = url + plen;
	if (p[0] == ':' && p[1] == '4' && p[2] == '4' && p[3] == '3') {
		p += 4;
	}
	static const char k_path[] = "/setup/login_or_create_account";
	const size_t path_len = sizeof(k_path) - 1u;
	if (strncmp(p, k_path, path_len) != 0) {
		return false;
	}
	return p[path_len] == '\0' || p[path_len] == '?' || p[path_len] == '/';
}

static inline __attribute__((unused)) bool
rw_url_is_aa_token_exchange(const char *url)
{
	return rw_url_is_aa_login_delegates(url) ||
	       rw_url_is_aa_signin_login(url) ||
	       rw_url_is_aa_login_or_create(url);
}

static inline __attribute__((unused)) const char *
rw_aa_login_safe_endpoint(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return "none";
	}
	static const char k_pfx[] = "https://setup.icloud.com/";
	const size_t plen = sizeof(k_pfx) - 1u;
	for (size_t i = 0u; i < plen; i++) {
		if (url[i] == '\0' ||
		    rw_dd_ascii_tolower((unsigned char)url[i]) != (unsigned char)k_pfx[i]) {
			return "other";
		}
	}
	const char *path = url + plen;
	if (strncmp(path, "setup/signin/v2/login", 21u) == 0 &&
	    (path[21] == '\0' || path[21] == '?' || path[21] == '/')) {
		return "signin_v2_login";
	}
	if (strncmp(path, "setup/iosbuddy/loginDelegates", 29u) == 0 &&
	    (path[29] == '\0' || path[29] == '?' || path[29] == '/')) {
		return "loginDelegates";
	}
	if (strncmp(path, "setup/login_or_create_account", 29u) == 0 &&
	    (path[29] == '\0' || path[29] == '?' || path[29] == '/')) {
		return "login_or_create";
	}
	if (strncmp(path, "setup/register/", 15u) == 0) {
		return "register";
	}
	return "other";
}

/*
 * Strict zero-PII diagnostic text sanitizer for AppleAccount HTTP error bodies/messages.
 * Replaces any email-like token ('@'), long digit run (>=7 digits), or long opaque
 * alnum/hex/base64 token (>=20 chars) with '*', collapses whitespace, and caps output.
 */
static inline __attribute__((unused)) void
rw_aa_sanitize_diag_text(const char *in, size_t in_len, char *out, size_t cap)
{
	if (out == NULL || cap == 0u) {
		return;
	}
	out[0] = '\0';
	if (in == NULL || in_len == 0u || cap < 2u) {
		return;
	}
	size_t w = 0u;
	size_t i = 0u;
	bool prev_sp = true;
	while (i < in_len && w + 1u < cap) {
		unsigned char c = (unsigned char)in[i];
		if (c == '\0') {
			break;
		}
		if (c <= 0x20u || c >= 0x7fu) {
			if (!prev_sp && w + 1u < cap) {
				out[w++] = ' ';
				prev_sp = true;
			}
			i++;
			continue;
		}
		/* Scan contiguous non-whitespace word to check for email / long ID / token */
		size_t ws = i;
		bool has_at = false;
		size_t max_dig = 0u;
		size_t cur_dig = 0u;
		size_t max_tok = 0u;
		size_t cur_tok = 0u;
		while (i < in_len) {
			unsigned char ch = (unsigned char)in[i];
			if (ch <= 0x20u || ch >= 0x7fu) {
				break;
			}
			if (ch == '@') {
				has_at = true;
			}
			if (ch >= '0' && ch <= '9') {
				cur_dig++;
				if (cur_dig > max_dig) {
					max_dig = cur_dig;
				}
			} else {
				cur_dig = 0u;
			}
			bool is_tok = (ch >= '0' && ch <= '9') ||
			    (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			    ch == '+' || ch == '/' || ch == '=' || ch == '_' || ch == '-';
			if (is_tok) {
				cur_tok++;
				if (cur_tok > max_tok) {
					max_tok = cur_tok;
				}
			} else {
				cur_tok = 0u;
			}
			i++;
		}
		size_t wlen = i - ws;
		if (has_at || max_dig >= 7u || max_tok >= 20u) {
			if (w + 1u < cap) {
				out[w++] = '*';
				prev_sp = false;
			}
		} else {
			for (size_t k = 0u; k < wlen && w + 1u < cap; k++) {
				char ch = in[ws + k];
				if (ch == '<' || ch == '>' || ch == '"' || ch == '\'') {
					ch = ' ';
				}
				if (ch == ' ') {
					if (!prev_sp) {
						out[w++] = ' ';
						prev_sp = true;
					}
				} else {
					out[w++] = ch;
					prev_sp = false;
				}
			}
		}
	}
	while (w > 0u && out[w - 1u] == ' ') {
		w--;
	}
	out[w] = '\0';
}

/*
 * Irreversible 24-bit FNV-1a token fingerprint (6 hex chars) strictly for zero-PII
 * change/equality tracking across loginDelegates / signin/v2/login / cloudd / Quota.
 */
static inline __attribute__((unused)) uint32_t
rw_diag_fnv24(const char *s, size_t n)
{
	if (s == NULL || n == 0u) {
		return 0u;
	}
	uint32_t h = 2166136261u;
	for (size_t i = 0u; i < n; i++) {
		h ^= (uint8_t)s[i];
		h *= 16777619u;
	}
	h = (h ^ (h >> 24)) & 0x00ffffffu;
	return h == 0u ? 1u : h;
}

#define RW_AK_PUSH_CMD_LOGIN_CODE 100ULL /* 0x64: AKPushMessageCommandShowLoginCode -> ADIGenerateOTPCode */

static inline __attribute__((unused)) bool
rw_ak_push_should_suppress_cmd(bool anisette_enabled, uint64_t cmd)
{
	return anisette_enabled && cmd == RW_AK_PUSH_CMD_LOGIN_CODE;
}

static inline __attribute__((unused)) bool
rw_url_is_gsa_grandslam(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return false;
	}
	size_t len = 0u;
	for (; url[len] != '\0'; len++) {
		unsigned char c = (unsigned char)url[len];
		if (len >= 2048u || c <= 0x20u || c >= 0x7fu || c == '\\' || c == '@' || c == '#') {
			return false;
		}
	}
	static const char k_scheme[] = "https://";
	static const char k_host[] = "gsa.apple.com";
	const size_t slen = sizeof(k_scheme) - 1u;
	const size_t hlen = sizeof(k_host) - 1u;
	if (len < slen + hlen + 10u) {
		return false;
	}
	for (size_t i = 0u; i < slen; i++) {
		if (rw_dd_ascii_tolower((unsigned char)url[i]) != (unsigned char)k_scheme[i]) {
			return false;
		}
	}
	const char *p = url + slen;
	for (size_t i = 0u; i < hlen; i++) {
		if (rw_dd_ascii_tolower((unsigned char)p[i]) != (unsigned char)k_host[i]) {
			return false;
		}
	}
	p += hlen;
	if (p[0] == ':' && p[1] == '4' && p[2] == '4' && p[3] == '3') {
		p += 4;
	}
	if (strncmp(p, "/grandslam", 10u) != 0) {
		return false;
	}
	return p[10] == '/' || p[10] == '?' || p[10] == '\0';
}

static inline __attribute__((unused)) bool
rw_gsa_prov_headers_valid(const char *ci, const char *did)
{
	if (ci == NULL || did == NULL || ci[0] == '\0' || did[0] == '\0') {
		return false;
	}
	size_t ci_len = 0u;
	for (; ci[ci_len] != '\0'; ci_len++) {
		unsigned char c = (unsigned char)ci[ci_len];
		if (ci_len >= 256u || c < 0x20u || c >= 0x7fu) {
			return false;
		}
	}
	if (strstr(ci, "<macOS;") != NULL) {
		return false;
	}
	size_t did_len = 0u;
	for (; did[did_len] != '\0'; did_len++) {
		unsigned char c = (unsigned char)did[did_len];
		if (did_len >= 128u || c <= 0x20u || c >= 0x7fu) {
			return false;
		}
	}
	return true;
}

static inline __attribute__((unused)) bool
rw_hdr_is_redwood_internal(const char *key)
{
	static const char k_pfx[] = "x-redwood-";
	if (key == NULL) {
		return false;
	}
	for (size_t i = 0u; i < sizeof(k_pfx) - 1u; i++) {
		if (key[i] == '\0' || rw_dd_ascii_tolower((unsigned char)key[i]) != (unsigned char)k_pfx[i]) {
			return false;
		}
	}
	return true;
}

static inline __attribute__((unused)) bool
rw_anisette_reprov_cooldown_allow(int64_t now_ms, int64_t last_ms, int64_t cooldown_ms)
{
	if (cooldown_ms <= 0LL || last_ms <= 0LL || now_ms < last_ms) {
		return true;
	}
	return (now_ms - last_ms) >= cooldown_ms;
}
/* END RW_V54_AUTH_LOGIC */

#define RW_STORE_CONSOLE_LOG_PRIMARY "/private/var/tmp/store_console.log"
#define RW_STORE_CONSOLE_LOG_FALLBACK "/private/var/mobile/Library/Caches/com.apple.appstored/redwood_store.log"

static int64_t
rw_store_log_get_boot_sec(void)
{
	int mib[2] = { CTL_KERN, KERN_BOOTTIME };
	struct timeval bt;
	size_t sz = sizeof(bt);
	memset(&bt, 0, sizeof(bt));
	if (sysctl(mib, 2, &bt, &sz, NULL, 0) == 0 && bt.tv_sec > 0) {
		return (int64_t)bt.tv_sec;
	}
	return 0;
}

static int
rw_open_retry(const char *path, int flags, mode_t mode)
{
	int fd;
	do {
		fd = open(path, flags, mode);
	} while (fd < 0 && errno == EINTR);
	return fd;
}

static void
rw_store_log_reset_on_boot(void)
{
	if (!g_is_appstored) {
		return;
	}
	static const char *const k_paths[2] = {
		RW_STORE_CONSOLE_LOG_PRIMARY,
		RW_STORE_CONSOLE_LOG_FALLBACK,
	};
	int64_t boot_sec = rw_store_log_get_boot_sec();
	for (size_t i = 0u; i < 2u; i++) {
		/* Open without O_TRUNC first, validate regular file via fstat(fd), then ftruncate(fd, 0). */
		int fd = rw_open_retry(k_paths[i],
		    O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0644);
		if (fd >= 0) {
			struct stat fst;
			bool ok = (fstat(fd, &fst) == 0 && S_ISREG(fst.st_mode));
			if (ok) {
				size_t cur_sz = (fst.st_size > 0) ? (size_t)fst.st_size : 0u;
				bool need_trunc = rw_store_log_should_reset_on_init(true,
				    (int64_t)fst.st_mtime, boot_sec, cur_sz, RW_STORE_LOG_MAX_BYTES);
				if (need_trunc) {
					(void)ftruncate(fd, 0);
				}
			}
			close(fd);
			if (ok) {
				return;
			}
		}
	}
}

static pthread_mutex_t g_store_log_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_boot_summary_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_store_boot_summary_t g_boot_summary;
static bool g_store_verbose = false;

static void
rw_record_boot_hooks(rw_store_hook_group_t grp, int cnt)
{
	if (cnt <= 0) {
		return;
	}
	pthread_mutex_lock(&g_boot_summary_mu);
	rw_store_boot_summary_record(&g_boot_summary, grp, cnt);
	pthread_mutex_unlock(&g_boot_summary_mu);
}

static size_t
rw_format_boot_hooks(char *out, size_t cap)
{
	pthread_mutex_lock(&g_boot_summary_mu);
	size_t n = rw_store_boot_summary_format(&g_boot_summary, out, cap);
	pthread_mutex_unlock(&g_boot_summary_mu);
	return n;
}

static int64_t
rw_monotonic_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
		return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
	}
	struct timeval tv;
	gettimeofday(&tv, NULL);
	return (int64_t)tv.tv_sec * 1000LL + (int64_t)(tv.tv_usec / 1000L);
}

static void
rw_write_all_fd(int fd, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	size_t off = 0u;
	while (off < len) {
		ssize_t nw = write(fd, p + off, len - off);
		if (nw < 0 && errno == EINTR) {
			continue;
		}
		if (nw <= 0) {
			break;
		}
		off += (size_t)nw;
	}
}

static void
rw_log_tee_appstored(const char *line, size_t len)
{
	if (!g_is_appstored || line == NULL || len == 0u) {
		return;
	}
	if (len > RW_STORE_LOG_MAX_BYTES) {
		len = RW_STORE_LOG_MAX_BYTES;
	}
	static const char *const k_paths[2] = {
		RW_STORE_CONSOLE_LOG_PRIMARY,
		RW_STORE_CONSOLE_LOG_FALLBACK,
	};
	pthread_mutex_lock(&g_store_log_mu);
	for (size_t i = 0u; i < 2u; i++) {
		int fd = rw_open_retry(k_paths[i], O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0644);
		if (fd < 0) {
			continue;
		}
		struct stat st;
		if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
			close(fd);
			continue;
		}
		size_t cur_sz = (size_t)st.st_size;
		rw_store_log_action_t act = rw_store_log_plan_write(true, cur_sz, len, RW_STORE_LOG_MAX_BYTES);
		if (act == RW_STORE_LOG_APPEND) {
			if (lseek(fd, 0, SEEK_END) >= 0) {
				rw_write_all_fd(fd, line, len);
			}
		} else if (act == RW_STORE_LOG_ROTATE_KEEP_TAIL) {
			size_t keep_cap = (len < RW_STORE_LOG_TAIL_KEEP_BYTES)
			    ? (RW_STORE_LOG_TAIL_KEEP_BYTES - len) : 0u;
			size_t read_sz = (cur_sz <= RW_STORE_LOG_MAX_BYTES) ? cur_sz : RW_STORE_LOG_MAX_BYTES;
			off_t read_off = (off_t)(cur_sz - read_sz);
			size_t kept_len = 0u;
			if (keep_cap > 0u && read_sz > 0u) {
				uint8_t *tmp = (uint8_t *)malloc(read_sz);
				if (tmp != NULL) {
					size_t got = 0u;
					while (got < read_sz) {
						ssize_t nr = pread(fd, tmp + got, read_sz - got, read_off + (off_t)got);
						if (nr < 0 && errno == EINTR) continue;
						if (nr <= 0) break;
						got += (size_t)nr;
					}
					if (got > 0u) {
						size_t tail_off = rw_store_log_tail_offset(tmp, got, keep_cap);
						size_t tail_len = got - tail_off;
						size_t written = 0u;
						while (written < tail_len) {
							ssize_t nw = pwrite(fd, tmp + tail_off + written,
							    tail_len - written, (off_t)written);
							if (nw < 0 && errno == EINTR) continue;
							if (nw <= 0) break;
							written += (size_t)nw;
						}
						if (written == tail_len) {
							kept_len = tail_len;
						}
					}
					free(tmp);
				}
			}
			if (ftruncate(fd, (off_t)kept_len) != 0) {
				(void)ftruncate(fd, 0);
				kept_len = 0u;
			}
			if (lseek(fd, (off_t)kept_len, SEEK_SET) >= 0) {
				rw_write_all_fd(fd, line, len);
			}
		}
		close(fd);
		pthread_mutex_unlock(&g_store_log_mu);
		return;
	}
	pthread_mutex_unlock(&g_store_log_mu);
}

#define RW_APPSTORE_DIAG_LOG_PATH "/private/var/tmp/appstore_diag.log"
#define RW_PREF_DIAG_LOG_PATH "/private/var/tmp/pref_diag.log"
#define RW_APPSTORE_DIAG_MAX_BYTES 524288u
#define RW_APPSTORE_DIAG_KEEP_BYTES 262144u

static pthread_mutex_t g_appstore_diag_mu = PTHREAD_MUTEX_INITIALIZER;
static NSUncaughtExceptionHandler *g_prev_uncaught_handler = NULL;
static volatile int g_uncaught_installed = 0;

static bool
rw_store_should_tee_appstore_diag(void)
{
	return g_is_appstore || g_is_appstored || g_is_ams_ui_proc || g_is_authkit_ui ||
	    g_is_fp_diag_only || g_is_accountsd || g_is_akd ||
	    g_is_preferences || g_is_appleaccountd ||
	    g_is_cloudd || g_is_cdpd ||
	    strcmp(g_proc, "bird") == 0 ||
	    strcmp(g_proc, "com.apple.sbd") == 0 ||
	    strcmp(g_proc, "ProtectedCloudKeySyncing") == 0 ||
	    strcmp(g_proc, "iCloudDriveFileProvider") == 0 ||
	    strcmp(g_proc, "com.apple.CloudDocs.iCloudDriveFileProvider") == 0 ||
	    strcmp(g_proc, "familycircled") == 0 ||
	    strcmp(g_proc, "amsaccountsd") == 0 ||
	    strcmp(g_proc, "amsengagementd") == 0 ||
	    strcmp(g_proc, "storekitd") == 0 ||
	    strcmp(g_proc, "itunesstored") == 0;
}

static void
rw_append_log_rotating(const char *path, const char *line, size_t len, size_t max_bytes, size_t keep_bytes)
{
	if (path == NULL || line == NULL || len == 0u || max_bytes == 0u) {
		return;
	}
	if (len > max_bytes) {
		len = max_bytes;
	}
	int fd = rw_open_retry(path,
	    O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0666);
	if (fd < 0) {
		return;
	}
	(void)fchmod(fd, 0666);
	(void)flock(fd, LOCK_EX);
	struct stat st;
	if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 0) {
		size_t cur_sz = (size_t)st.st_size;
		rw_store_log_action_t act = rw_store_log_plan_write(true, cur_sz, len, max_bytes);
		if (act == RW_STORE_LOG_APPEND) {
			if (lseek(fd, 0, SEEK_END) >= 0) {
				rw_write_all_fd(fd, line, len);
			}
		} else if (act == RW_STORE_LOG_ROTATE_KEEP_TAIL) {
			size_t keep_cap = (len < keep_bytes) ? (keep_bytes - len) : 0u;
			size_t read_sz = (cur_sz <= max_bytes) ? cur_sz : max_bytes;
			off_t read_off = (off_t)(cur_sz - read_sz);
			size_t kept_len = 0u;
			if (keep_cap > 0u && read_sz > 0u) {
				uint8_t *tmp = (uint8_t *)malloc(read_sz);
				if (tmp != NULL) {
					size_t got = 0u;
					while (got < read_sz) {
						ssize_t nr = pread(fd, tmp + got, read_sz - got, read_off + (off_t)got);
						if (nr < 0 && errno == EINTR) continue;
						if (nr <= 0) break;
						got += (size_t)nr;
					}
					if (got > 0u) {
						size_t tail_off = rw_store_log_tail_offset(tmp, got, keep_cap);
						size_t tail_len = got - tail_off;
						size_t written = 0u;
						while (written < tail_len) {
							ssize_t nw = pwrite(fd, tmp + tail_off + written,
							    tail_len - written, (off_t)written);
							if (nw < 0 && errno == EINTR) continue;
							if (nw <= 0) break;
							written += (size_t)nw;
						}
						if (written == tail_len) {
							kept_len = tail_len;
						}
					}
					free(tmp);
				}
			}
			if (ftruncate(fd, (off_t)kept_len) != 0) {
				(void)ftruncate(fd, 0);
				kept_len = 0u;
			}
			if (lseek(fd, (off_t)kept_len, SEEK_SET) >= 0) {
				rw_write_all_fd(fd, line, len);
			}
		}
	}
	(void)flock(fd, LOCK_UN);
	close(fd);
}

static void
rw_appstore_diag_append(const char *line, size_t len)
{
	if (!rw_store_should_tee_appstore_diag() || line == NULL || len == 0u) {
		return;
	}
	pthread_mutex_lock(&g_appstore_diag_mu);
	rw_append_log_rotating(RW_APPSTORE_DIAG_LOG_PATH, line, len,
	    RW_APPSTORE_DIAG_MAX_BYTES, RW_APPSTORE_DIAG_KEEP_BYTES);
	if (g_is_preferences) {
		rw_append_log_rotating(RW_PREF_DIAG_LOG_PATH, line, len, 65536u, 32768u);
	}
	pthread_mutex_unlock(&g_appstore_diag_mu);
}

static void
rw_log(const char *fmt, ...)
{
	char line[1024];
	va_list ap;
	int n;
	int fd;

	va_start(ap, fmt);
	n = vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	if (n <= 0) {
		return;
	}
	if (n > (int)sizeof(line) - 1) {
		n = (int)sizeof(line) - 1;
	}
	if (line[n - 1] != '\n') {
		if (n >= (int)sizeof(line) - 1) {
			line[n - 1] = '\n';
		} else {
			line[n++] = '\n';
			line[n] = '\0';
		}
	}
	fd = rw_open_retry("/dev/console", O_WRONLY | O_APPEND | O_NOCTTY | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd >= 0) {
		ssize_t wr;
		do {
			wr = write(fd, line, (size_t)n);
		} while (wr < 0 && errno == EINTR);
		(void)wr;
		close(fd);
	}
	if (g_is_appstored) {
		rw_log_tee_appstored(line, (size_t)n);
	}
	rw_appstore_diag_append(line, (size_t)n);
}

static void
rw_store_uncaught_exception(NSException *exception)
{
	const char *ename = (exception != nil && exception.name.UTF8String != NULL)
	    ? exception.name.UTF8String : "(nil)";
	const char *ereason = (exception != nil && exception.reason.UTF8String != NULL)
	    ? exception.reason.UTF8String : "(nil)";
	rw_log("redwood_store[%s]: UNCAUGHT NSException name=%.80s reason=%.240s\n",
	    g_proc, ename, ereason);
	NSArray<NSString *> *syms = exception != nil ? exception.callStackSymbols : nil;
	NSUInteger cnt = syms.count;
	if (cnt > 12u) {
		cnt = 12u;
	}
	for (NSUInteger i = 0u; i < cnt; i++) {
		const char *s = syms[i].UTF8String != NULL ? syms[i].UTF8String : "";
		rw_log("redwood_store[%s]:   frame[%lu]=%.240s\n", g_proc, (unsigned long)i, s);
	}
	if (g_prev_uncaught_handler != NULL) {
		g_prev_uncaught_handler(exception);
	}
}

static const int kDiagSignals[] = {SIGABRT, SIGTRAP, SIGILL, SIGSEGV, SIGBUS};
static struct sigaction g_prev_sigact[sizeof(kDiagSignals) / sizeof(kDiagSignals[0])];
static volatile int g_in_sig_diag = 0;

static void
rw_sig_write_str(int fd, const char *s)
{
	if (s == NULL) {
		return;
	}
	size_t len = 0u;
	while (s[len] != '\0') {
		len++;
	}
	if (len > 0u) {
		(void)write(fd, s, len);
	}
}

static void
rw_sig_write_u64(int fd, uint64_t v, int base, bool prefix)
{
	char buf[32];
	int i = 0;
	if (prefix && base == 16) {
		rw_sig_write_str(fd, "0x");
	}
	if (v == 0u) {
		(void)write(fd, "0", 1);
		return;
	}
	while (v != 0u && i < (int)sizeof(buf)) {
		uint64_t d = v % (uint64_t)base;
		buf[i++] = (char)(d < 10u ? ('0' + d) : ('a' + (d - 10u)));
		v /= (uint64_t)base;
	}
	while (i > 0) {
		i--;
		(void)write(fd, &buf[i], 1);
	}
}

static void
rw_store_signal_handler(int sig, siginfo_t *info, void *uctx)
{
	int idx = -1;
	for (size_t i = 0u; i < sizeof(kDiagSignals) / sizeof(kDiagSignals[0]); i++) {
		if (kDiagSignals[i] == sig) {
			idx = (int)i;
			break;
		}
	}
	if (__atomic_exchange_n(&g_in_sig_diag, 1, __ATOMIC_ACQ_REL) == 0) {
		int fd = open("/private/var/tmp/appstore_diag.log",
		    O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
		if (fd < 0) {
			fd = open("/tmp/appstore_diag.log",
			    O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
		}
		if (fd >= 0) {
			(void)fchmod(fd, 0666);
		}
		if (fd >= 0) {
			uint64_t addr = info != NULL ? (uint64_t)(uintptr_t)info->si_addr : 0u;
			uint64_t pc = 0u, lr = 0u, sp = 0u;
#if defined(__APPLE__) && defined(__aarch64__)
			if (uctx != NULL) {
				ucontext_t *uc = (ucontext_t *)uctx;
				if (uc->uc_mcontext != NULL) {
					pc = (uint64_t)__darwin_arm_thread_state64_get_pc(uc->uc_mcontext->__ss);
					lr = (uint64_t)__darwin_arm_thread_state64_get_lr(uc->uc_mcontext->__ss);
					sp = (uint64_t)__darwin_arm_thread_state64_get_sp(uc->uc_mcontext->__ss);
				}
			}
#else
			(void)uctx;
#endif
			rw_sig_write_str(fd, "redwood_store[");
			rw_sig_write_str(fd, g_proc);
			rw_sig_write_str(fd, "]: FATAL sig=");
			rw_sig_write_u64(fd, (uint64_t)(sig >= 0 ? sig : 0), 10, false);
			rw_sig_write_str(fd, " code=");
			rw_sig_write_u64(fd, (uint64_t)(info != NULL ? (uint32_t)info->si_code : 0u), 10, false);
			rw_sig_write_str(fd, " addr=");
			rw_sig_write_u64(fd, addr, 16, true);
			rw_sig_write_str(fd, " pc=");
			rw_sig_write_u64(fd, pc, 16, true);
			rw_sig_write_str(fd, " lr=");
			rw_sig_write_u64(fd, lr, 16, true);
			rw_sig_write_str(fd, " sp=");
			rw_sig_write_u64(fd, sp, 16, true);
			rw_sig_write_str(fd, "\n");
			void *frames[16];
			int nframes = backtrace(frames, 16);
			if (nframes > 0) {
				backtrace_symbols_fd(frames, nframes, fd);
			}
			close(fd);
		}
	}
	if (idx >= 0) {
		sigaction(sig, &g_prev_sigact[idx], NULL);
	} else {
		signal(sig, SIG_DFL);
	}
	raise(sig);
}

static void
rw_install_store_crash_diag(void)
{
	if (!(g_is_appstore || g_is_ams_ui_proc || g_is_authkit_ui || g_is_fp_diag_only ||
	    strcmp(g_proc, "bird") == 0)) {
		return;
	}
	if (__atomic_exchange_n(&g_uncaught_installed, 1, __ATOMIC_ACQ_REL) == 0) {
		g_prev_uncaught_handler = NSGetUncaughtExceptionHandler();
		NSSetUncaughtExceptionHandler(rw_store_uncaught_exception);
		for (size_t i = 0u; i < sizeof(kDiagSignals) / sizeof(kDiagSignals[0]); i++) {
			struct sigaction sa;
			memset(&sa, 0, sizeof(sa));
			sa.sa_sigaction = rw_store_signal_handler;
			sigemptyset(&sa.sa_mask);
			sa.sa_flags = SA_SIGINFO | SA_RESETHAND;
			sigaction(kDiagSignals[i], &sa, &g_prev_sigact[i]);
		}
	}
}

#define RW_FP_BIG_STACK_MIN (4u << 20)
#define RW_FP_BIG_STACK (24u << 20)

static bool
rw_is_fp_stack_boost_proc(void)
{
	static int cached = -1;
	int val = __atomic_load_n(&cached, __ATOMIC_RELAXED);
	if (val >= 0) {
		return val != 0;
	}
	const char *pn = getprogname();
	bool hit = rw_fp_diag_proc_match(pn) || (pn != NULL && strcmp(pn, "bird") == 0);
	__atomic_store_n(&cached, hit ? 1 : 0, __ATOMIC_RELAXED);
	return hit;
}

static int
rw_interpose_pthread_create(pthread_t *thread, const pthread_attr_t *attr,
    void *(*start_routine)(void *), void *arg)
{
	if (rw_is_fp_stack_boost_proc()) {
		if (attr == NULL) {
			pthread_attr_t local_attr;
			if (pthread_attr_init(&local_attr) == 0) {
				size_t sz = 0;
				(void)pthread_attr_getstacksize(&local_attr, &sz);
				if (sz < RW_FP_BIG_STACK_MIN) {
					(void)pthread_attr_setstacksize(&local_attr, RW_FP_BIG_STACK);
				}
				int rc = pthread_create(thread, &local_attr, start_routine, arg);
				pthread_attr_destroy(&local_attr);
				return rc;
			}
		} else {
			void *stackaddr = NULL;
			size_t sz = 0;
			if (pthread_attr_getstack(attr, &stackaddr, &sz) == 0 &&
			    stackaddr == NULL && sz < RW_FP_BIG_STACK_MIN) {
				static pthread_mutex_t attr_mu = PTHREAD_MUTEX_INITIALIZER;
				pthread_attr_t *mut = (pthread_attr_t *)(uintptr_t)attr;
				pthread_mutex_lock(&attr_mu);
				size_t orig_sz = 0;
				(void)pthread_attr_getstacksize(attr, &orig_sz);
				(void)pthread_attr_setstacksize(mut, RW_FP_BIG_STACK);
				int rc = pthread_create(thread, attr, start_routine, arg);
				if (orig_sz > 0) {
					(void)pthread_attr_setstacksize(mut, orig_sz);
				}
				pthread_mutex_unlock(&attr_mu);
				return rc;
			}
		}
	}
	return pthread_create(thread, attr, start_routine, arg);
}
RW_DYLD_INTERPOSE(rw_interpose_pthread_create, pthread_create);

static bool
rw_hook_method(const char *cls_name, const char *sel_name, bool is_class_method, IMP replacement, IMP *orig_out)
{
	if (cls_name == NULL || sel_name == NULL || replacement == NULL) {
		return false;
	}
	Class cls = objc_getClass(cls_name);
	SEL sel = sel_registerName(sel_name);
	Method m;

	if (cls == Nil) {
		return false;
	}
	if (is_class_method) {
		m = class_getClassMethod(cls, sel);
		if (m == NULL) {
			return false;
		}
		IMP cur = method_getImplementation(m);
		if (cur == replacement) {
			return true;
		}
		Class meta = object_getClass((id)cls);
		if (meta == Nil) {
			return false;
		}
		Class super_meta = class_getSuperclass(meta);
		if (super_meta != Nil && class_getInstanceMethod(super_meta, sel) == m) {
			/* Do not mutate superclass method directly; add on subclass metaclass */
			if (orig_out != NULL) {
				__atomic_store_n(orig_out, cur, __ATOMIC_RELEASE);
			}
			return class_addMethod(meta, sel, replacement, method_getTypeEncoding(m));
		}
		if (orig_out != NULL) {
			__atomic_store_n(orig_out, cur, __ATOMIC_RELEASE);
		}
		method_setImplementation(m, replacement);
		return true;
	}
	m = class_getInstanceMethod(cls, sel);
	if (m == NULL) {
		return false;
	}
	IMP cur = method_getImplementation(m);
	if (cur == replacement) {
		return true;
	}
	Class super_cls = class_getSuperclass(cls);
	if (super_cls != Nil && class_getInstanceMethod(super_cls, sel) == m) {
		if (orig_out != NULL) {
			__atomic_store_n(orig_out, cur, __ATOMIC_RELEASE);
		}
		return class_addMethod(cls, sel, replacement, method_getTypeEncoding(m));
	}
	if (orig_out != NULL) {
		__atomic_store_n(orig_out, cur, __ATOMIC_RELEASE);
	}
	method_setImplementation(m, replacement);
	return true;
}

static bool
rw_fpd_is_var_mnt(const struct statfs *st)
{
	if (st == NULL) {
		return false;
	}
	return strcmp(st->f_mntonname, "/private/var") == 0 ||
	    strcmp(st->f_mntonname, "/var") == 0 ||
	    strncmp(st->f_mntonname, "/private/var/", 13) == 0;
}

typedef id (*rw_fpd_init_statfs_fn_t)(__attribute__((ns_consumed)) id, SEL,
    const struct statfs *, unsigned int, id) __attribute__((ns_returns_retained));
static rw_fpd_init_statfs_fn_t orig_fpd_init_with_statfs = NULL;
static unsigned int (*orig_fpd_vol_role)(id, SEL, const struct statfs *);
static void (*orig_fp_get_domains)(id, SEL, id);

__attribute__((ns_returns_retained))
static id
hook_fpd_init_with_statfs(__attribute__((ns_consumed)) id self, SEL _cmd,
    const struct statfs *st, unsigned int known_role, id volume_manager)
{
	rw_fpd_init_statfs_fn_t orig = orig_fpd_init_with_statfs;
	if (orig == NULL) {
		return nil;
	}
	if (rw_fpd_is_var_mnt(st)) {
		struct statfs fake = *st;
		strlcpy(fake.f_fstypename, "apfs", sizeof(fake.f_fstypename));
		unsigned int eff = (known_role == 0u) ? 1u : known_role;
		rw_log("redwood_store[%s]: FPDVolume initWithStatFS fs=%s mnt=%s known=%u -> eff=%u\n",
		    g_proc, st->f_fstypename, st->f_mntonname, known_role, eff);
		return orig(self, _cmd, &fake, eff, volume_manager);
	}
	return orig(self, _cmd, st, known_role, volume_manager);
}

static unsigned int
hook_fpd_vol_role(id self, SEL _cmd, const struct statfs *st)
{
	unsigned int r = orig_fpd_vol_role != NULL ? orig_fpd_vol_role(self, _cmd, st) : 0u;
	if (rw_fpd_is_var_mnt(st)) {
		unsigned int ret = (r == 0u) ? 1u : r;
		rw_log("redwood_store[%s]: FPDVolume volumeRoleForStatFS fs=%s mnt=%s orig=%u -> %u\n",
		    g_proc, st->f_fstypename, st->f_mntonname, r, ret);
		return ret;
	}
	return r;
}

static void
hook_fp_get_domains(id self, SEL _cmd, id completion)
{
	if (orig_fp_get_domains == NULL) {
		return;
	}
	if (completion == nil) {
		orig_fp_get_domains(self, _cmd, completion);
		return;
	}
	void (^origCb)(id, id) = [(void (^)(id, id))completion copy];
	void (^wrapped)(id, id) = ^(id domains, id error) {
		NSUInteger cnt = [domains isKindOfClass:[NSArray class]] ? [(NSArray *)domains count] : 0u;
		NSError *errObj = [error isKindOfClass:[NSError class]] ? (NSError *)error : nil;
		rw_log("redwood_store[%s]: NSFileProviderManager getDomains count=%lu err=%s:%ld %.120s\n",
		    g_proc, (unsigned long)cnt,
		    errObj != nil && errObj.domain.UTF8String != NULL ? errObj.domain.UTF8String : "none",
		    errObj != nil ? (long)errObj.code : 0L,
		    errObj != nil && errObj.localizedDescription.UTF8String != NULL
		        ? errObj.localizedDescription.UTF8String : "");
		origCb(domains, error);
	};
	orig_fp_get_domains(self, _cmd, wrapped);
}

static volatile int g_fpd_all_done = 0;
static void rw_install_nserror_diag_hooks(void);
static void rw_format_caller_frame(void *retaddr, char *out, size_t cap);

static id (*orig_fp_pd_begin_mon)(id, SEL, id);
static void (*orig_fp_pd_domain_with_id)(id, SEL, id, id);
static void (*orig_fp_pd_fetch_url)(id, SEL, id, id);
static id (*orig_fpd_ext_prov_with_id)(id, SEL, id, uintptr_t);
static id (*orig_fpd_ext_dom_with_id)(id, SEL, id, uintptr_t);
static id (*orig_fp_json_obj)(id, SEL, id, NSUInteger, NSError *__autoreleasing *);
static void (*orig_fp_add_domain)(id, SEL, id, id);
typedef id (*rw_ls_ext_init_fn_t)(__attribute__((ns_consumed)) id, SEL, id, NSError *__autoreleasing *)
    __attribute__((ns_returns_retained));
static rw_ls_ext_init_fn_t orig_ls_ext_init_bid = NULL;
static uint32_t g_fp_ext_diag_cnt = 0u;
static uint32_t g_fp_json_diag_cnt = 0u;
static _Thread_local int t_in_fp_json_diag = 0;

static void
rw_fp_log_err(const char *tag, const char *subj, id obj, NSError *err)
{
	if (__atomic_fetch_add(&g_fp_ext_diag_cnt, 1u, __ATOMIC_RELAXED) >= 64u) {
		return;
	}
	const char *ed = (err != nil && err.domain.UTF8String != NULL) ? err.domain.UTF8String : "none";
	long ec = err != nil ? (long)err.code : 0L;
	const char *el = (err != nil && err.localizedDescription.UTF8String != NULL)
	    ? err.localizedDescription.UTF8String : "";
	rw_log("redwood_store[%s]: %s subj=%.100s ok=%d err=%s:%ld %.120s\n",
	    g_proc, tag, subj != NULL ? subj : "(null)", obj != nil ? 1 : 0, ed, ec, el);
}

static id
hook_fp_pd_begin_mon(id self, SEL _cmd, id handler)
{
	if (orig_fp_pd_begin_mon == NULL) {
		return nil;
	}
	if (handler == nil) {
		return orig_fp_pd_begin_mon(self, _cmd, handler);
	}
	void (^origCb)(id, id) = [(void (^)(id, id))handler copy];
	void (^wrapped)(id, id) = ^(id domainsByID, id error) {
		if (__atomic_fetch_add(&g_fp_ext_diag_cnt, 1u, __ATOMIC_RELAXED) < 64u) {
			NSDictionary *dict = [domainsByID isKindOfClass:[NSDictionary class]]
			    ? (NSDictionary *)domainsByID : nil;
			NSError *errObj = [error isKindOfClass:[NSError class]] ? (NSError *)error : nil;
			NSMutableString *keys = [NSMutableString string];
			if (dict != nil) {
				NSArray *allK = [dict allKeys];
				NSUInteger lim = allK.count < 8u ? allK.count : 8u;
				for (NSUInteger i = 0u; i < lim; i++) {
					if (i > 0u) [keys appendString:@","];
					[keys appendFormat:@"%@", allK[i]];
				}
			}
			rw_log("redwood_store[%s]: FPProviderDomain monitor cnt=%lu keys=[%.140s] err=%s:%ld\n",
			    g_proc, (unsigned long)(dict != nil ? dict.count : 0u),
			    keys.UTF8String != NULL ? keys.UTF8String : "",
			    errObj != nil && errObj.domain.UTF8String != NULL ? errObj.domain.UTF8String : "none",
			    errObj != nil ? (long)errObj.code : 0L);
		}
		origCb(domainsByID, error);
	};
	return orig_fp_pd_begin_mon(self, _cmd, wrapped);
}

static void
hook_fp_pd_domain_with_id(id self, SEL _cmd, id domainID, id completion)
{
	if (orig_fp_pd_domain_with_id == NULL) {
		return;
	}
	if (completion == nil) {
		orig_fp_pd_domain_with_id(self, _cmd, domainID, completion);
		return;
	}
	NSString *dstr = [domainID description];
	void (^origCb)(id, id) = [(void (^)(id, id))completion copy];
	void (^wrapped)(id, id) = ^(id dom, id error) {
		NSError *errObj = [error isKindOfClass:[NSError class]] ? (NSError *)error : nil;
		rw_fp_log_err("FPProviderDomain.domainWithID",
		    dstr.UTF8String != NULL ? dstr.UTF8String : "?", dom, errObj);
		origCb(dom, error);
	};
	orig_fp_pd_domain_with_id(self, _cmd, domainID, wrapped);
}

static void
hook_fp_pd_fetch_url(id self, SEL _cmd, id url, id completion)
{
	if (orig_fp_pd_fetch_url == NULL) {
		return;
	}
	if (completion == nil) {
		orig_fp_pd_fetch_url(self, _cmd, url, completion);
		return;
	}
	NSString *ustr = [url isKindOfClass:[NSURL class]] ? [(NSURL *)url path] : [url description];
	void (^origCb)(id, id) = [(void (^)(id, id))completion copy];
	void (^wrapped)(id, id) = ^(id dom, id error) {
		NSError *errObj = [error isKindOfClass:[NSError class]] ? (NSError *)error : nil;
		rw_fp_log_err("FPProviderDomain.fetchURL",
		    ustr.UTF8String != NULL ? ustr.UTF8String : "?", dom, errObj);
		origCb(dom, error);
	};
	orig_fp_pd_fetch_url(self, _cmd, url, wrapped);
}

static id
hook_fpd_ext_prov_with_id(id self, SEL _cmd, id ident, uintptr_t reason)
{
	if (orig_fpd_ext_prov_with_id == NULL) {
		return nil;
	}
	id res = orig_fpd_ext_prov_with_id(self, _cmd, ident, reason);
	const char *s = [ident isKindOfClass:[NSString class]] ? [(NSString *)ident UTF8String] : NULL;
	if (res == nil ||
	    (s != NULL && (strstr(s, "LocalStorage") != NULL || strstr(s, "CloudDocs") != NULL ||
	     strstr(s, "bird") != NULL))) {
		rw_fp_log_err("FPDExtensionManager.providerWithID", s, res, nil);
		static int probed_icloud_ext = 0;
		if (res == nil && s != NULL &&
		    (strstr(s, "CloudDocs") != NULL || strstr(s, "bird") != NULL) &&
		    __atomic_exchange_n(&probed_icloud_ext, 1, __ATOMIC_RELAXED) == 0) {
			Class lsCls = objc_getClass("LSApplicationExtensionRecord");
			NSError *__autoreleasing lsErr = nil;
			id lsRec = nil;
			if (lsCls != Nil) {
				id allocObj = ((id (*)(id, SEL))objc_msgSend)((id)lsCls, sel_registerName("alloc"));
				if (allocObj != nil) {
					lsRec = ((id (*)(id, SEL, id, NSError *__autoreleasing *))objc_msgSend)(
					    allocObj, sel_registerName("initWithBundleIdentifier:error:"),
					    @"com.apple.CloudDocs.iCloudDriveFileProvider", &lsErr);
				}
			}
			id ap = [self respondsToSelector:sel_registerName("allProviders")]
			    ? ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("allProviders")) : nil;
			NSMutableString *apNames = [NSMutableString string];
			unsigned long ap_cnt = 0UL;
			if ([ap respondsToSelector:sel_registerName("count")]) {
				ap_cnt = (unsigned long)((NSUInteger (*)(id, SEL))objc_msgSend)(ap, sel_registerName("count"));
			}
			id apList = [ap isKindOfClass:[NSSet class]] ? [(NSSet *)ap allObjects]
			    : ([ap isKindOfClass:[NSArray class]] ? ap : nil);
			if ([apList isKindOfClass:[NSArray class]]) {
				for (id p in (NSArray *)apList) {
					id pid = [p respondsToSelector:sel_registerName("identifier")]
					    ? ((id (*)(id, SEL))objc_msgSend)(p, sel_registerName("identifier")) : [p description];
					if (apNames.length > 0) [apNames appendString:@","];
					[apNames appendFormat:@"%@", pid];
				}
			}
			Class extCls = objc_getClass("NSExtension");
			NSError *__autoreleasing extErr = nil;
			id exts = extCls != Nil ? ((id (*)(id, SEL, id, NSError *__autoreleasing *))objc_msgSend)(
			    (id)extCls, sel_registerName("extensionsWithMatchingAttributes:error:"),
			    @{@"NSExtensionPointName": @"com.apple.fileprovider-nonui"}, &extErr) : nil;
			NSMutableString *extNames = [NSMutableString string];
			if ([exts isKindOfClass:[NSArray class]]) {
				for (id e in (NSArray *)exts) {
					id eid = [e respondsToSelector:sel_registerName("identifier")]
					    ? ((id (*)(id, SEL))objc_msgSend)(e, sel_registerName("identifier")) : [e description];
					if (extNames.length > 0) [extNames appendString:@","];
					[extNames appendFormat:@"%@", eid];
				}
			}
			id lsUrl = (lsRec != nil && [lsRec respondsToSelector:sel_registerName("URL")])
			    ? ((id (*)(id, SEL))objc_msgSend)(lsRec, sel_registerName("URL")) : nil;
			NSString *lsPath = [lsUrl isKindOfClass:[NSURL class]] ? [(NSURL *)lsUrl path] : nil;
			unsigned long ext_cnt = [exts isKindOfClass:[NSArray class]] ? (unsigned long)[(NSArray *)exts count] : 0UL;
			rw_log("redwood_store[%s]: FPD probe iCloudExt req=%.64s reason=%#llx ls_ok=%d ls_err=%s:%ld ls_url=%.120s allProviders=%lu [%.140s] nsExt=%lu [%.240s] err=%s:%ld\n",
			    g_proc, s, (unsigned long long)reason, lsRec != nil ? 1 : 0,
			    (lsErr != nil && lsErr.domain.UTF8String != NULL) ? lsErr.domain.UTF8String : "none",
			    lsErr != nil ? (long)lsErr.code : 0L,
			    lsPath.UTF8String != NULL ? lsPath.UTF8String : "",
			    ap_cnt, apNames.UTF8String != NULL ? apNames.UTF8String : "",
			    ext_cnt, extNames.UTF8String != NULL ? extNames.UTF8String : "",
			    (extErr != nil && extErr.domain.UTF8String != NULL) ? extErr.domain.UTF8String : "none",
			    extErr != nil ? (long)extErr.code : 0L);
			NSFileManager *fm = [NSFileManager defaultManager];
			NSURL *grpIcloud = [fm containerURLForSecurityApplicationGroupIdentifier:@"group.com.apple.iCloudDrive"];
			NSURL *grpLocal = [fm containerURLForSecurityApplicationGroupIdentifier:@"group.com.apple.FileProvider.LocalStorage"];
			id lsGrps = (lsRec != nil && [lsRec respondsToSelector:sel_registerName("groupContainerURLs")])
			    ? ((id (*)(id, SEL))objc_msgSend)(lsRec, sel_registerName("groupContainerURLs")) : nil;
			unsigned long ls_grp_cnt = [lsGrps isKindOfClass:[NSDictionary class]]
			    ? (unsigned long)[(NSDictionary *)lsGrps count] : 0UL;
			NSMutableString *fpdMethods = [NSMutableString string];
			const char *k_fpd_classes[2] = { "FPDExtensionManager", "FPDVolume" };
			for (int ci = 0; ci < 2; ci++) {
				Class mc = objc_getClass(k_fpd_classes[ci]);
				if (mc == Nil) continue;
				unsigned int mcnt = 0;
				Method *ml = class_copyMethodList(mc, &mcnt);
				for (unsigned int mi = 0; mi < mcnt; mi++) {
					const char *sn = sel_getName(method_getName(ml[mi]));
					if (sn == NULL) continue;
					if (strstr(sn, "provider") != NULL || strstr(sn, "Provider") != NULL ||
					    strstr(sn, "domain") != NULL || strstr(sn, "Domain") != NULL ||
					    strstr(sn, "support") != NULL || strstr(sn, "Support") != NULL ||
					    strstr(sn, "eligible") != NULL || strstr(sn, "role") != NULL ||
					    strstr(sn, "Role") != NULL || strstr(sn, "load") != NULL ||
					    strstr(sn, "Load") != NULL || strstr(sn, "group") != NULL ||
					    strstr(sn, "Group") != NULL) {
						if (fpdMethods.length > 0) [fpdMethods appendString:@","];
						[fpdMethods appendFormat:@"%s.%s", ci == 0 ? "M" : "V", sn];
						if (fpdMethods.length >= 600) break;
					}
				}
				if (ml != NULL) free(ml);
			}
			rw_log("redwood_store[%s]: FPD probe grp icloud=%.96s local=%.96s ls_grps=%lu methods=[%.600s]\n",
			    g_proc,
			    (grpIcloud != nil && grpIcloud.path.UTF8String != NULL) ? grpIcloud.path.UTF8String : "nil",
			    (grpLocal != nil && grpLocal.path.UTF8String != NULL) ? grpLocal.path.UTF8String : "nil",
			    ls_grp_cnt,
			    fpdMethods.UTF8String != NULL ? fpdMethods.UTF8String : "");
		}
	}
	return res;
}

static id
hook_fpd_ext_dom_with_id(id self, SEL _cmd, id ident, uintptr_t reason)
{
	if (orig_fpd_ext_dom_with_id == NULL) {
		return nil;
	}
	id res = orig_fpd_ext_dom_with_id(self, _cmd, ident, reason);
	const char *s = [ident isKindOfClass:[NSString class]] ? [(NSString *)ident UTF8String] : NULL;
	if (res == nil ||
	    (s != NULL && (strstr(s, "LocalStorage") != NULL || strstr(s, "CloudDocs") != NULL ||
	     strstr(s, "bird") != NULL))) {
		rw_fp_log_err("FPDExtensionManager.domainForID", s, res, nil);
	}
	return res;
}

static id (*orig_fp_json_reader)(id, SEL, id, NSUInteger, NSError *__autoreleasing *);

static void
rw_fp_log_json_fail(NSData *d, NSError *e, void *retaddr, const char *srcTag)
{
	if (!g_is_fp_diag_only || t_in_fp_json_diag != 0 ||
	    __atomic_fetch_add(&g_fp_json_diag_cnt, 1u, __ATOMIC_RELAXED) >= 16u) {
		return;
	}
	t_in_fp_json_diag++;
	char head[96] = "nil";
	unsigned long dlen = 0UL;
	if ([d isKindOfClass:[NSData class]]) {
		dlen = (unsigned long)d.length;
		if (d.length > 0u && d.bytes != NULL) {
			rw_diag_sanitize_ascii_head((const uint8_t *)d.bytes, (size_t)d.length,
			    head, sizeof(head), 64u);
		} else {
			strlcpy(head, "empty", sizeof(head));
		}
	}
	char caller_loc[256] = "";
	rw_format_caller_frame(retaddr, caller_loc, sizeof(caller_loc));
	rw_log("redwood_store[%s]: FP JSON fail (%s) len=%lu head=%s err=%s:%ld%s\n",
	    g_proc, srcTag, dlen, head,
	    (e != nil && e.domain.UTF8String != NULL) ? e.domain.UTF8String : "none",
	    e != nil ? (long)e.code : 0L, caller_loc);
	t_in_fp_json_diag--;
}

static bool rw_fp_xattr_should_log(uint32_t tag, uintptr_t caller);
static void rw_fp_install_c_rebinds(void);

static id
hook_fp_json_obj(id self, SEL _cmd, id data, NSUInteger opt, NSError *__autoreleasing *error)
{
	if (orig_fp_json_obj == NULL) {
		return nil;
	}
	void *retaddr = __builtin_return_address(0);
	NSError *__autoreleasing localErr = nil;
	NSError *__autoreleasing *effErr = (error != NULL) ? error : &localErr;
	id res = orig_fp_json_obj(self, _cmd, data, opt, effErr);
	if (res == nil) {
		rw_fp_log_json_fail([data isKindOfClass:[NSData class]] ? (NSData *)data : nil,
		    *effErr, retaddr, "NSJSONSerialization");
	}
	return res;
}

static id
hook_fp_json_reader(id self, SEL _cmd, id data, NSUInteger opt, NSError *__autoreleasing *error)
{
	if (orig_fp_json_reader == NULL) {
		return nil;
	}
	void *retaddr = __builtin_return_address(0);
	NSError *__autoreleasing localErr = nil;
	NSError *__autoreleasing *effErr = (error != NULL) ? error : &localErr;
	id res = orig_fp_json_reader(self, _cmd, data, opt, effErr);
	if (res == nil) {
		rw_fp_log_json_fail([data isKindOfClass:[NSData class]] ? (NSData *)data : nil,
		    *effErr, retaddr, "_NSJSONReader");
	}
	return res;
}

static void
rw_fp_atexit_cb(void)
{
	rw_log("redwood_store[%s]: process atexit pid=%d\n", g_proc, (int)getpid());
}

static void
hook_fp_add_domain(id self, SEL _cmd, id domain, id completion)
{
	if (orig_fp_add_domain == NULL) {
		return;
	}
	if (completion == nil) {
		orig_fp_add_domain(self, _cmd, domain, completion);
		return;
	}
	NSString *ident = [domain respondsToSelector:sel_registerName("identifier")]
	    ? [[domain valueForKey:@"identifier"] description] : [domain description];
	void (^origCb)(id) = [(void (^)(id))completion copy];
	void (^wrapped)(id) = ^(id error) {
		NSError *errObj = [error isKindOfClass:[NSError class]] ? (NSError *)error : nil;
		rw_fp_log_err("NSFileProviderManager.addDomain",
		    ident.UTF8String != NULL ? ident.UTF8String : "?", errObj == nil ? domain : nil, errObj);
		origCb(error);
	};
	orig_fp_add_domain(self, _cmd, domain, wrapped);
}

__attribute__((ns_returns_retained))
static id
hook_ls_ext_init_bid(__attribute__((ns_consumed)) id self, SEL _cmd,
    id bundleID, NSError *__autoreleasing *out_err)
{
	rw_ls_ext_init_fn_t orig = orig_ls_ext_init_bid;
	if (orig == NULL) {
		return nil;
	}
	NSError *__autoreleasing localErr = nil;
	id res = orig(self, _cmd, bundleID, out_err != NULL ? out_err : &localErr);
	NSError *effErr = (out_err != NULL) ? *out_err : localErr;
	const char *s = [bundleID isKindOfClass:[NSString class]] ? [(NSString *)bundleID UTF8String] : NULL;
	if (effErr != nil ||
	    (s != NULL && (strstr(s, "FileProvider") != NULL ||
	     strstr(s, "CloudDocs") != NULL || strstr(s, "LocalStorage") != NULL))) {
		rw_fp_log_err("LSAppExtRecord.initBID", s, res, effErr);
	}
	return res;
}

static void
rw_install_fpd_hooks(void)
{
	static bool done_fpd = false;
	static bool done_fpm = false;
	static bool done_fp_pd = false;
	static bool done_fpd_ext = false;
	static bool done_ls_ext = false;
	static bool done_fp_json = false;
	static bool done_fp_reader = false;
	static bool done_fp_exit = false;
	if (!g_is_fp_diag_only) {
		return;
	}
	if (!done_fp_exit && strcmp(g_proc, "fileproviderd") == 0) {
		done_fp_exit = true;
		(void)atexit(rw_fp_atexit_cb);
	}
	rw_install_nserror_diag_hooks();
	if (!done_fpd && objc_getClass("FPDVolume") != Nil) {
		int cnt = 0;
		cnt += rw_hook_method("FPDVolume", "initWithStatFS:knownRole:volumeManager:", false,
		    (IMP)hook_fpd_init_with_statfs, (IMP *)&orig_fpd_init_with_statfs) ? 1 : 0;
		cnt += rw_hook_method("FPDVolume", "volumeRoleForStatFS:", true,
		    (IMP)hook_fpd_vol_role, (IMP *)&orig_fpd_vol_role) ? 1 : 0;
		if (cnt > 0) {
			done_fpd = true;
			rw_log("redwood_store[%s]: FPDVolume hooks armed (%d)\n", g_proc, cnt);
		}
	}
	if (!done_fpd_ext && objc_getClass("FPDExtensionManager") != Nil) {
		int cnt = 0;
		char enc[32] = "?";
		Method pm = class_getInstanceMethod(objc_getClass("FPDExtensionManager"),
		    sel_registerName("providerWithIdentifier:reason:"));
		if (pm != NULL && method_getNumberOfArguments(pm) >= 4u) {
			char *at = method_copyArgumentType(pm, 3u);
			if (at != NULL) {
				strlcpy(enc, at, sizeof(enc));
				free(at);
			}
		}
		cnt += rw_hook_method("FPDExtensionManager", "providerWithIdentifier:reason:", false,
		    (IMP)hook_fpd_ext_prov_with_id, (IMP *)&orig_fpd_ext_prov_with_id) ? 1 : 0;
		cnt += rw_hook_method("FPDExtensionManager", "domainForIdentifier:reason:", false,
		    (IMP)hook_fpd_ext_dom_with_id, (IMP *)&orig_fpd_ext_dom_with_id) ? 1 : 0;
		if (cnt > 0) {
			done_fpd_ext = true;
			rw_log("redwood_store[%s]: FPDExtensionManager hooks armed (%d arg3=%s)\n", g_proc, cnt, enc);
		}
	}
	if (!done_fp_json && objc_getClass("NSJSONSerialization") != Nil) {
		if (rw_hook_method("NSJSONSerialization", "JSONObjectWithData:options:error:", true,
		        (IMP)hook_fp_json_obj, (IMP *)&orig_fp_json_obj)) {
			done_fp_json = true;
		}
	}
	if (!done_fp_reader && objc_getClass("_NSJSONReader") != Nil) {
		if (rw_hook_method("_NSJSONReader", "parseData:options:error:", false,
		        (IMP)hook_fp_json_reader, (IMP *)&orig_fp_json_reader)) {
			done_fp_reader = true;
		}
	}
	if (g_is_fileproviderd) {
		rw_fp_install_c_rebinds();
		static bool done_fp_nsdata = false;
		if (!done_fp_nsdata && objc_getClass("NSData") != Nil) {
			static id (*orig_fp_nsdata_url)(id, SEL, id, NSUInteger, NSError *__autoreleasing *);
			static _Thread_local int t_in_fp_nsdata = 0;
			id (^blk)(id, id, NSUInteger, NSError *__autoreleasing *) = ^id(
			    id self, id url, NSUInteger opts, NSError *__autoreleasing *err) {
				if (orig_fp_nsdata_url == NULL) {
					return nil;
				}
				void *retaddr = __builtin_return_address(0);
				id res = orig_fp_nsdata_url(self, sel_registerName("dataWithContentsOfURL:options:error:"),
				    url, opts, err);
				if (t_in_fp_nsdata == 0 && [res isKindOfClass:[NSData class]]) {
					NSData *d = (NSData *)res;
					if (rw_fp_is_bplist_magic((const uint8_t *)d.bytes, (size_t)d.length)) {
						NSString *p = [url isKindOfClass:[NSURL class]] ? [(NSURL *)url path] : nil;
						const char *ps = (p.UTF8String != NULL) ? p.UTF8String : "nil";
						uint32_t tag = 0x40000000u ^ rw_diag_fnv24(ps, strlen(ps));
						if (rw_fp_xattr_should_log(tag, (uintptr_t)retaddr)) {
							t_in_fp_nsdata++;
							char tail[96] = "nil";
							rw_fp_sanitize_path_tail(ps, tail, sizeof(tail));
							char cloc[160] = "";
							rw_format_caller_frame(retaddr, cloc, sizeof(cloc));
							rw_log("redwood_store[fileproviderd]: FP bplist read tail=%.96s len=%lu%s\n",
							    tail, (unsigned long)d.length, cloc);
							t_in_fp_nsdata--;
						}
					}
				}
				return res;
			};
			if (rw_hook_method("NSData", "dataWithContentsOfURL:options:error:", true,
			        imp_implementationWithBlock(blk), (IMP *)&orig_fp_nsdata_url)) {
				done_fp_nsdata = true;
			}
		}
	}
	if (!done_fpm && objc_getClass("NSFileProviderManager") != Nil) {
		int cnt = 0;
		cnt += rw_hook_method("NSFileProviderManager", "getDomainsWithCompletionHandler:", true,
		    (IMP)hook_fp_get_domains, (IMP *)&orig_fp_get_domains) ? 1 : 0;
		cnt += rw_hook_method("NSFileProviderManager", "addDomain:completionHandler:", true,
		    (IMP)hook_fp_add_domain, (IMP *)&orig_fp_add_domain) ? 1 : 0;
		if (cnt > 0) {
			done_fpm = true;
			rw_log("redwood_store[%s]: NSFileProviderManager diag armed (%d)\n", g_proc, cnt);
		}
	}
	if (!done_fp_pd && objc_getClass("FPProviderDomain") != Nil) {
		int cnt = 0;
		cnt += rw_hook_method("FPProviderDomain", "beginMonitoringProviderDomainChangesWithHandler:", true,
		    (IMP)hook_fp_pd_begin_mon, (IMP *)&orig_fp_pd_begin_mon) ? 1 : 0;
		cnt += rw_hook_method("FPProviderDomain", "domainWithID:completionHandler:", true,
		    (IMP)hook_fp_pd_domain_with_id, (IMP *)&orig_fp_pd_domain_with_id) ? 1 : 0;
		cnt += rw_hook_method("FPProviderDomain", "fetchDomainForURL:completionHandler:", true,
		    (IMP)hook_fp_pd_fetch_url, (IMP *)&orig_fp_pd_fetch_url) ? 1 : 0;
		if (cnt > 0) {
			done_fp_pd = true;
			rw_log("redwood_store[%s]: FPProviderDomain diag armed (%d)\n", g_proc, cnt);
		}
	}
	if (!done_ls_ext && objc_getClass("LSApplicationExtensionRecord") != Nil) {
		if (rw_hook_method("LSApplicationExtensionRecord", "initWithBundleIdentifier:error:", false,
		        (IMP)hook_ls_ext_init_bid, (IMP *)&orig_ls_ext_init_bid)) {
			done_ls_ext = true;
			rw_log("redwood_store[%s]: LSApplicationExtensionRecord diag armed\n", g_proc);
		}
	}
	bool need_fpd = (strcmp(g_proc, "fileproviderd") == 0 ||
	    strcmp(g_proc, "LocalStorageFileProvider") == 0);
	if (done_fpm && done_fp_pd && done_ls_ext && (!need_fpd || (done_fpd && done_fpd_ext))) {
		__atomic_store_n(&g_fpd_all_done, 1, __ATOMIC_RELEASE);
	}
}

/* ============================================================================
 * PART 1: Local loopback sapd signing client + PAT fast-error
 * ============================================================================ */

static pthread_mutex_t g_sync_http_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_sapd_cb_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_backoff_state_t g_sapd_cb = { 0u, 0LL };
static pthread_mutex_t g_ani_cb_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_backoff_state_t g_ani_cb = { 0u, 0LL };
static pthread_mutex_t g_fp_cb_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_backoff_state_t g_fp_native_cb = { 0u, 0LL };
static _Thread_local int t_in_sapd_sign = 0;

static bool
rw_cb_is_open(pthread_mutex_t *mu, const rw_backoff_state_t *cb)
{
	int64_t now_ms = rw_monotonic_ms();
	pthread_mutex_lock(mu);
	bool open = rw_backoff_is_open(cb, now_ms);
	pthread_mutex_unlock(mu);
	return open;
}

static void
rw_cb_fail(pthread_mutex_t *mu, rw_backoff_state_t *cb, int64_t base_ms, int64_t max_ms)
{
	int64_t now_ms = rw_monotonic_ms();
	pthread_mutex_lock(mu);
	(void)rw_backoff_record_failure(cb, now_ms, base_ms, max_ms);
	pthread_mutex_unlock(mu);
}

static void
rw_cb_ok(pthread_mutex_t *mu, rw_backoff_state_t *cb)
{
	pthread_mutex_lock(mu);
	rw_backoff_record_success(cb);
	pthread_mutex_unlock(mu);
}

static uint32_t g_fp_backoff_log_cnt = 0u;
static volatile int g_fp_disk_cache = 0; /* 0=unprobed, 1=present, -1=absent */

static bool
rw_fp_daemon_files_present(void)
{
	/*
	 * iDroid disables com.apple.fairplayd.H2 in /System/Library/xpc/launchd.plist
	 * and /private/var/db/com.apple.xpc.launchd/disabled.plist while leaving
	 * /System/Library/LaunchDaemons/ untouched on disk. Report absent unless
	 * RW_FAIRPLAYD_FORCE_PROBE=1 overrides via g_fp_force_probe.
	 */
	(void)g_fp_disk_cache;
	return false;
}

static bool
rw_fp_can_probe_native(void)
{
	bool disk_present = rw_fp_daemon_files_present();
	if (!disk_present && !g_fp_force_probe) {
		return false;
	}
	return rw_fp_should_probe_native(disk_present, g_fp_force_probe,
	    rw_cb_is_open(&g_fp_cb_mu, &g_fp_native_cb));
}

static void
rw_fp_cb_record_fail(void)
{
	int64_t now_ms = rw_monotonic_ms();
	bool log_now = false;
	pthread_mutex_lock(&g_fp_cb_mu);
	if (!rw_backoff_is_open(&g_fp_native_cb, now_ms)) {
		(void)rw_backoff_record_failure(&g_fp_native_cb, now_ms, 15000LL, 120000LL);
		if (__atomic_fetch_add(&g_fp_backoff_log_cnt, 1u, __ATOMIC_RELAXED) == 0u) {
			log_now = true;
		}
	}
	pthread_mutex_unlock(&g_fp_cb_mu);
	if (log_now && rw_store_should_log_fp_backoff(g_is_appstored, g_store_verbose)) {
		rw_log("redwood_store[%s]: fairplayd unavailable -> negative backoff armed (15s..120s)\n", g_proc);
	}
}

static NSURLSession *
rw_sapd_session(void)
{
	static NSURLSession *session = nil;
	static dispatch_once_t onceToken;

	dispatch_once(&onceToken, ^{
		NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
		cfg.timeoutIntervalForRequest = 35.0;
		cfg.timeoutIntervalForResource = 45.0;
		cfg.connectionProxyDictionary = @{};
		cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
		cfg.HTTPShouldUsePipelining = NO;
		cfg.HTTPShouldSetCookies = NO;
		cfg.HTTPCookieStorage = nil;
		cfg.URLCache = nil;
		cfg.HTTPMaximumConnectionsPerHost = 8;
		session = [NSURLSession sessionWithConfiguration:cfg];
	});
	return session;
}

static NSData *
rw_sync_http_request(NSURLSession *sess, NSURLRequest *req, int64_t timeout_sec,
    size_t max_body, long *status_out, NSString *__autoreleasing *redir_out)
{
	if (status_out != NULL) {
		*status_out = 0;
	}
	if (redir_out != NULL) {
		*redir_out = nil;
	}
	if (sess == nil || req == nil || timeout_sec <= 0 || max_body == 0u) {
		return nil;
	}
	int64_t eff_timeout = rw_sync_effective_timeout_sec(timeout_sec, pthread_main_np() != 0);
	if (eff_timeout <= 0) {
		return nil;
	}
	bool wantRedir = (redir_out != NULL);
	__block NSData *respData = nil;
	__block long respStatus = 0;
	__block NSString *respRedir = nil;
	__block bool timedOut = false;
	dispatch_semaphore_t sem = dispatch_semaphore_create(0);
	NSURLSessionDataTask *task = [sess dataTaskWithRequest:req
	    completionHandler:^(NSData *body, NSURLResponse *resp, NSError *err) {
		(void)err;
		long st = 0;
		NSString *loc = nil;
		if ([resp isKindOfClass:[NSHTTPURLResponse class]]) {
			NSHTTPURLResponse *hr = (NSHTTPURLResponse *)resp;
			st = hr.statusCode;
			if (wantRedir &&
			    (st == 301 || st == 302 || st == 303 || st == 307 || st == 308)) {
				NSDictionary *hf = hr.allHeaderFields;
				for (id hk in hf) {
					if ([hk isKindOfClass:[NSString class]] &&
					    [(NSString *)hk caseInsensitiveCompare:@"Location"] == NSOrderedSame &&
					    [hf[hk] isKindOfClass:[NSString class]]) {
						loc = [(NSString *)hf[hk] copy];
						break;
					}
				}
			}
		}
		NSData *kept = (body.length > 0 && body.length <= max_body) ? [body copy] : nil;
		pthread_mutex_lock(&g_sync_http_mu);
		if (!timedOut) {
			respStatus = st;
			respData = kept;
			respRedir = loc;
		}
		pthread_mutex_unlock(&g_sync_http_mu);
		dispatch_semaphore_signal(sem);
	}];
	if (task == nil) {
		return nil;
	}
	[task resume];
	long waited = dispatch_semaphore_wait(sem,
	    dispatch_time(DISPATCH_TIME_NOW, eff_timeout * NSEC_PER_SEC));
	NSData *outData = nil;
	long outStatus = 0;
	NSString *outRedir = nil;
	pthread_mutex_lock(&g_sync_http_mu);
	if (waited != 0) {
		timedOut = true;
		respData = nil;
		respRedir = nil;
	} else {
		outData = respData;
		outStatus = respStatus;
		outRedir = respRedir;
	}
	pthread_mutex_unlock(&g_sync_http_mu);
	if (waited != 0) {
		[task cancel];
		return nil;
	}
	if (status_out != NULL) {
		*status_out = outStatus;
	}
	if (redir_out != NULL) {
		*redir_out = outRedir;
	}
	return outData;
}

static NSData *
rw_sapd_sign_once(NSData *data, long *status_out)
{
	if (status_out != NULL) {
		*status_out = 0;
	}
	if (t_in_sapd_sign > 0 || data == nil || ![data isKindOfClass:[NSData class]] ||
	    data.length == 0 || data.length > 4 * 1024 * 1024) {
		return nil;
	}
	if (rw_cb_is_open(&g_sapd_cb_mu, &g_sapd_cb)) {
		return nil;
	}
	NSURL *url = [NSURL URLWithString:@SAPD_SIGN_URL];
	if (url == nil) {
		return nil;
	}
	NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
	req.HTTPMethod = @"POST";
	req.HTTPBody = data;
	[req setValue:@"application/octet-stream" forHTTPHeaderField:@"Content-Type"];

	t_in_sapd_sign++;
	long status = 0;
	NSData *body = rw_sync_http_request(rw_sapd_session(), req, 25, 65536u, &status, NULL);
	t_in_sapd_sign--;
	if (status_out != NULL) {
		*status_out = status;
	}
	if (status > 0) {
		rw_cb_ok(&g_sapd_cb_mu, &g_sapd_cb);
	} else {
		rw_cb_fail(&g_sapd_cb_mu, &g_sapd_cb, 2000LL, 16000LL);
	}
	return (status == 200 && body.length > 0) ? body : nil;
}

static NSData *
rw_sapd_sign(NSData *data)
{
	long status = 0;
	NSData *body = rw_sapd_sign_once(data, &status);
	if (body.length > 0) {
		return body;
	}
	/* If sapd is still warming up (503) or binding during early boot, retry briefly off main thread. */
	if (pthread_main_np() == 0 && (status == 503 || status <= 0)) {
		int max_tries = (status == 503) ? 8 : 2;
		for (int i = 0; i < max_tries; i++) {
			usleep((status == 503) ? 750000u : 300000u);
			status = 0;
			body = rw_sapd_sign_once(data, &status);
			if (body.length > 0) {
				return body;
			}
			if (status > 0 && status != 503) {
				break;
			}
		}
	}
	if ((status != 200 || body.length == 0) &&
	    (g_is_appstored || rw_store_should_tee_appstore_diag())) {
		static uint32_t g_sapd_fail_log_cnt = 0u;
		if (__atomic_fetch_add(&g_sapd_fail_log_cnt, 1u, __ATOMIC_RELAXED) < 4u) {
			rw_log("redwood_store[%s]: sapd /sign unavailable (http=%ld len=%lu)\n",
			    g_proc, status, (unsigned long)body.length);
		}
	}
	return nil;
}

static void
rw_sapd_sign_async_step(NSMutableURLRequest *req, int attempt, void (^done)(NSData *sig, long status))
{
	if (attempt == 0 && rw_cb_is_open(&g_sapd_cb_mu, &g_sapd_cb)) {
		done(nil, 0);
		return;
	}
	NSURLSessionDataTask *task = [rw_sapd_session() dataTaskWithRequest:req
	    completionHandler:^(NSData *data, NSURLResponse *resp, NSError *error) {
		(void)error;
		long status = 0;
		if ([resp isKindOfClass:[NSHTTPURLResponse class]]) {
			status = (long)[(NSHTTPURLResponse *)resp statusCode];
		}
		if (status == 200 && data.length > 0) {
			rw_cb_ok(&g_sapd_cb_mu, &g_sapd_cb);
			done(data, status);
			return;
		}
		if (status <= 0) {
			rw_cb_fail(&g_sapd_cb_mu, &g_sapd_cb, 2000LL, 16000LL);
		} else {
			rw_cb_ok(&g_sapd_cb_mu, &g_sapd_cb);
		}
		if ((status == 503 && attempt < 25) || (status <= 0 && attempt < 3)) {
			int64_t delay_ms = (status == 503) ? 1000LL : 400LL;
			dispatch_after(dispatch_time(DISPATCH_TIME_NOW, delay_ms * NSEC_PER_MSEC),
			    dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
				rw_sapd_sign_async_step(req, attempt + 1, done);
			});
			return;
		}
		done(nil, status);
	}];
	[task resume];
}

static id
rw_sapd_make_async_promise(id data, id (^fallbackBlock)(void), const char *label)
{
	if (data == nil || ![data isKindOfClass:[NSData class]]) {
		return fallbackBlock != nil ? fallbackBlock() : nil;
	}
	NSData *payload = (NSData *)data;
	if (payload.length == 0 || payload.length > 4 * 1024 * 1024) {
		return fallbackBlock != nil ? fallbackBlock() : nil;
	}
	Class mutCls = objc_getClass("AMSMutablePromise");
	NSURL *url = [NSURL URLWithString:@SAPD_SIGN_URL];
	if (mutCls == Nil || url == nil) {
		return fallbackBlock != nil ? fallbackBlock() : nil;
	}
	id mp = ((id (*)(id, SEL))objc_msgSend)((id)mutCls, sel_registerName("alloc"));
	mp = ((id (*)(id, SEL))objc_msgSend)(mp, sel_registerName("init"));
	if (mp == nil) {
		return fallbackBlock != nil ? fallbackBlock() : nil;
	}
	NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
	req.HTTPMethod = @"POST";
	req.HTTPBody = payload;
	[req setValue:@"application/octet-stream" forHTTPHeaderField:@"Content-Type"];

	NSUInteger inLen = payload.length;
	id (^fb)(void) = [fallbackBlock copy];
	rw_sapd_sign_async_step(req, 0, ^(NSData *sig, long status) {
		if (sig.length > 0) {
			rw_log("redwood_store[%s]: %s %lu -> %lu B\n",
			    g_proc, label, (unsigned long)inLen, (unsigned long)sig.length);
			((void (*)(id, SEL, id))objc_msgSend)(mp, sel_registerName("finishWithResult:"), sig);
			return;
		}
		if (g_is_appstored || rw_store_should_tee_appstore_diag()) {
			static uint32_t g_sapd_async_fail_cnt = 0u;
			if (__atomic_fetch_add(&g_sapd_async_fail_cnt, 1u, __ATOMIC_RELAXED) < 4u) {
				rw_log("redwood_store[%s]: sapd /sign async unavailable (http=%ld)\n",
				    g_proc, status);
			}
		}
		id origP = fb != nil ? fb() : nil;
		if (origP != nil && [origP respondsToSelector:sel_registerName("addFinishBlock:")]) {
			((void (*)(id, SEL, void (^)(id, NSError *)))objc_msgSend)(
			    origP, sel_registerName("addFinishBlock:"), ^(id res, NSError *err) {
				if (res != nil) {
					((void (*)(id, SEL, id))objc_msgSend)(
					    mp, sel_registerName("finishWithResult:"), res);
				} else {
					NSError *outErr = err ?: [NSError errorWithDomain:@"AMSErrorDomain"
					                                             code:204
					                                         userInfo:@{ NSLocalizedDescriptionKey: @"sapd loopback unavailable" }];
					((void (*)(id, SEL, id))objc_msgSend)(
					    mp, sel_registerName("finishWithError:"), outErr);
				}
			});
			return;
		}
		NSError *outErr = [NSError errorWithDomain:@"AMSErrorDomain"
		                                      code:204
		                                  userInfo:@{ NSLocalizedDescriptionKey: @"sapd loopback unavailable" }];
		((void (*)(id, SEL, id))objc_msgSend)(mp, sel_registerName("finishWithError:"), outErr);
	});
	return mp;
}

static id (*orig_mescal_session_signErr)(id, SEL, id, id, NSError *__autoreleasing *);
static id
hook_mescal_session_signErr(id self, SEL _cmd, id data, id bag, NSError *__autoreleasing *error)
{
	NSData *sig = rw_sapd_sign(data);
	if (sig.length > 0) {
		rw_log("redwood_store[%s]: mescal signData:bag:error: %lu -> %lu B\n",
		    g_proc, (unsigned long)[(NSData *)data length], (unsigned long)sig.length);
		if (error != NULL) {
			*error = nil;
		}
		return sig;
	}
	return orig_mescal_session_signErr != NULL ? orig_mescal_session_signErr(self, _cmd, data, bag, error) : nil;
}

static id (*orig_mescal_session_signBag)(id, SEL, id, id);
static id
hook_mescal_session_signBag(id self, SEL _cmd, id data, id bag)
{
	return rw_sapd_make_async_promise(data, ^id {
		return orig_mescal_session_signBag != NULL ? orig_mescal_session_signBag(self, _cmd, data, bag) : nil;
	}, "mescal session signData:bag:");
}

static id (*orig_mescal_sigPromise)(id, SEL, id, NSInteger, id);
static id
hook_mescal_sigPromise(id self, SEL _cmd, id data, NSInteger type, id bag)
{
	return rw_sapd_make_async_promise(data, ^id {
		return orig_mescal_sigPromise != NULL ? orig_mescal_sigPromise(self, _cmd, data, type, bag) : nil;
	}, "mescal signaturePromiseFromData");
}

static id (*orig_fp_signData)(id, SEL, id, NSError *__autoreleasing *);
static id
hook_fp_signData(id self, SEL _cmd, id data, NSError *__autoreleasing *error)
{
	NSData *sig = rw_sapd_sign(data);
	if (sig.length > 0) {
		rw_log("redwood_store[%s]: mescal fp signData %lu -> %lu B\n",
		    g_proc, (unsigned long)[(NSData *)data length], (unsigned long)sig.length);
		if (error != NULL) {
			*error = nil;
		}
		return sig;
	}
	return orig_fp_signData != NULL ? orig_fp_signData(self, _cmd, data, error) : nil;
}

/* ARC-safe init ABI: self is ns_consumed (+1), return value is ns_returns_retained (+1). */
typedef id (*rw_fp_init_fn_t)(__attribute__((ns_consumed)) id, SEL, NSInteger, id,
    NSError *__autoreleasing *) __attribute__((ns_returns_retained));
typedef id (*rw_objc_alloc_fn_t)(id, SEL) __attribute__((ns_returns_retained));
typedef id (*rw_objc_init_fn_t)(__attribute__((ns_consumed)) id, SEL) __attribute__((ns_returns_retained));
typedef id (*rw_objc_init1_fn_t)(__attribute__((ns_consumed)) id, SEL, id) __attribute__((ns_returns_retained));
static rw_fp_init_fn_t orig_fp_initType = NULL;
static const void *kRwFpStubKey = &kRwFpStubKey;

__attribute__((ns_returns_retained))
static id
hook_fp_initType(__attribute__((ns_consumed)) id self, SEL _cmd, NSInteger type, id logKey,
    NSError *__autoreleasing *error)
{
	if (rw_fp_can_probe_native() && orig_fp_initType != NULL) {
		NSError *e = nil;
		id res = orig_fp_initType(self, _cmd, type, logKey, &e);
		if (res != nil) {
			rw_cb_ok(&g_fp_cb_mu, &g_fp_native_cb);
			if (error != NULL) {
				*error = e;
			}
			return res;
		}
		rw_fp_cb_record_fail();
	}
	if (error != NULL) {
		*error = nil;
	}
	Class cls = objc_getClass("AMSMescalFairPlay");
	if (cls == Nil) {
		return nil;
	}
	id stub = ((rw_objc_alloc_fn_t)objc_msgSend)((id)cls, sel_registerName("alloc"));
	if (stub != nil) {
		objc_setAssociatedObject(stub, kRwFpStubKey, @YES, OBJC_ASSOCIATION_RETAIN);
	}
	return stub;
}

static id (*orig_fp_exchangeData)(id, SEL, id, NSError *__autoreleasing *);
static id
hook_fp_exchangeData(id self, SEL _cmd, id data, NSError *__autoreleasing *error)
{
	if (objc_getAssociatedObject(self, kRwFpStubKey) != nil) {
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"AMSErrorDomain"
			                             code:204
			                         userInfo:@{ NSLocalizedDescriptionKey: @"sapd loopback unavailable" }];
		}
		return nil;
	}
	return orig_fp_exchangeData != NULL ? orig_fp_exchangeData(self, _cmd, data, error) : nil;
}

static BOOL (*orig_fp_isComplete)(id, SEL);
static BOOL
hook_fp_isComplete(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return YES;
}

static BOOL (*orig_fp_verifySig)(id, SEL, id, id, NSError *__autoreleasing *);
static BOOL
hook_fp_verifySig(id self, SEL _cmd, id sig, id data, NSError *__autoreleasing *error)
{
	bool is_stub = (objc_getAssociatedObject(self, kRwFpStubKey) != nil);
	if (rw_fp_should_accept_verify(is_stub)) {
		if (error != NULL) {
			*error = nil;
		}
		return YES;
	}
	return orig_fp_verifySig != NULL ? orig_fp_verifySig(self, _cmd, sig, data, error) : NO;
}

static BOOL (*orig_fp_verifyPrime)(id, SEL, id, NSError *__autoreleasing *);
static BOOL
hook_fp_verifyPrime(id self, SEL _cmd, id sig, NSError *__autoreleasing *error)
{
	bool is_stub = (objc_getAssociatedObject(self, kRwFpStubKey) != nil);
	if (rw_fp_should_accept_verify(is_stub)) {
		if (error != NULL) {
			*error = nil;
		}
		return YES;
	}
	return orig_fp_verifyPrime != NULL ? orig_fp_verifyPrime(self, _cmd, sig, error) : NO;
}

/* Legacy StoreServices SSVFairPlaySAPSession bridge -> local loopback sapd */
static _Thread_local int t_in_ssv_sap = 0;

static id (*orig_ssv_sig_err)(id, SEL, id, NSError *__autoreleasing *);
static id
hook_ssv_sig_err(id self, SEL _cmd, id data, NSError *__autoreleasing *error)
{
	if (t_in_ssv_sap == 0 && data != nil) {
		t_in_ssv_sap++;
		NSData *sig = rw_sapd_sign(data);
		t_in_ssv_sap--;
		if (sig.length > 0) {
			rw_log("redwood_store[%s]: SSVFairPlaySAPSession signatureWithData %lu -> %lu B\n",
			    g_proc, (unsigned long)[(NSData *)data length], (unsigned long)sig.length);
			if (error != NULL) {
				*error = nil;
			}
			return sig;
		}
	}
	return orig_ssv_sig_err != NULL ? orig_ssv_sig_err(self, _cmd, data, error) : nil;
}

static id (*orig_ssv_isign_err)(id, SEL, id, NSError *__autoreleasing *);
static id
hook_ssv_isign_err(id self, SEL _cmd, id data, NSError *__autoreleasing *error)
{
	if (t_in_ssv_sap == 0 && data != nil) {
		t_in_ssv_sap++;
		NSData *sig = rw_sapd_sign(data);
		t_in_ssv_sap--;
		if (sig.length > 0) {
			if (error != NULL) {
				*error = nil;
			}
			return sig;
		}
	}
	return orig_ssv_isign_err != NULL ? orig_ssv_isign_err(self, _cmd, data, error) : nil;
}

static void (*orig_ssv_sign_comp)(id, SEL, id, void (^)(NSData *, NSError *));
static void
hook_ssv_sign_comp(id self, SEL _cmd, id data, void (^completion)(NSData *, NSError *))
{
	if (completion != nil && data != nil) {
		void (^cb)(NSData *, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			NSData *sig = rw_sapd_sign(data);
			if (sig.length > 0) {
				cb(sig, nil);
				return;
			}
			if (orig_ssv_sign_comp != NULL) {
				orig_ssv_sign_comp(self, _cmd, data, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_ssv_sign_comp != NULL) {
		orig_ssv_sign_comp(self, _cmd, data, completion);
	}
}

static BOOL (*orig_ssv_primed)(id, SEL);
static BOOL
hook_ssv_primed(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return YES;
}

/*
 * v58-wave16: Self-healing native fairplayd lookup-storm suppression.
 * 23G90 disassembly verified:
 *   - -[AMSFairPlayContext fairplayContextIDWithError:] (0x19396633c) returns 0u + AMSErrorDomain/505
 *     when _XtCqEf5X fails (com.apple.fairplayd.versioned + com.apple.fairplayd lookup ESRCH).
 *   - -[SSDevice _fairPlayDeviceTypeString] (0x1d7b57e2c) returns nil when _CjHbHx fails.
 *   - -[SSVFairPlaySubscriptionController _enumerateSubscriptionInfoUsingBlock:] (0x1d7d5f86c)
 *     returns void without invoking block when FairPlay reports 0 subscriptions.
 * First call always probes orig (zero regression if fairplayd ever starts); failures arm exponential
 * cooldown (15s -> 120s) eliminating 30+ launchd failed-lookup storms during boot.
 */
static unsigned int (*orig_ams_fp_ctx_id)(id, SEL, NSError *__autoreleasing *);
static unsigned int
hook_ams_fp_ctx_id(id self, SEL _cmd, NSError *__autoreleasing *error)
{
	if (!rw_fp_can_probe_native()) {
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"AMSErrorDomain"
			                             code:505
			                         userInfo:@{ NSLocalizedDescriptionKey: @"FairPlay context unavailable" }];
		}
		return 0u;
	}
	if (orig_ams_fp_ctx_id == NULL) {
		return 0u;
	}
	unsigned int ctx = orig_ams_fp_ctx_id(self, _cmd, error);
	if (ctx != 0u) {
		rw_cb_ok(&g_fp_cb_mu, &g_fp_native_cb);
	} else {
		rw_fp_cb_record_fail();
	}
	return ctx;
}

static unsigned int (*orig_kb_fp_ctx)(id, SEL, NSError *__autoreleasing *);
static unsigned int
hook_kb_fp_ctx(id self, SEL _cmd, NSError *__autoreleasing *error)
{
	if (!rw_fp_can_probe_native()) {
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"AMSErrorDomain"
			                             code:505
			                         userInfo:@{ NSLocalizedDescriptionKey: @"FairPlay context unavailable" }];
		}
		return 0u;
	}
	if (orig_kb_fp_ctx == NULL) {
		return 0u;
	}
	unsigned int ctx = orig_kb_fp_ctx(self, _cmd, error);
	if (ctx != 0u) {
		rw_cb_ok(&g_fp_cb_mu, &g_fp_native_cb);
	} else {
		rw_fp_cb_record_fail();
	}
	return ctx;
}

static unsigned int (*orig_kb_fp_ctx_swift)(id, SEL, NSError *__autoreleasing *);
static unsigned int
hook_kb_fp_ctx_swift(id self, SEL _cmd, NSError *__autoreleasing *error)
{
	if (!rw_fp_can_probe_native()) {
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"AMSErrorDomain"
			                             code:505
			                         userInfo:@{ NSLocalizedDescriptionKey: @"FairPlay context unavailable" }];
		}
		return 0u;
	}
	if (orig_kb_fp_ctx_swift == NULL) {
		return 0u;
	}
	unsigned int ctx = orig_kb_fp_ctx_swift(self, _cmd, error);
	if (ctx != 0u) {
		rw_cb_ok(&g_fp_cb_mu, &g_fp_native_cb);
	} else {
		rw_fp_cb_record_fail();
	}
	return ctx;
}

static BOOL (*orig_kb_import_div)(id, SEL, id, NSError *__autoreleasing *);
static BOOL
hook_kb_import_div(id self, SEL _cmd, id data, NSError *__autoreleasing *error)
{
	if (!rw_fp_can_probe_native()) {
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"AMSErrorDomain"
			                             code:505
			                         userInfo:@{ NSLocalizedDescriptionKey: @"FairPlay diversity bag unavailable" }];
		}
		return NO;
	}
	if (orig_kb_import_div == NULL) {
		return NO;
	}
	BOOL ok = orig_kb_import_div(self, _cmd, data, error);
	if (ok) {
		rw_cb_ok(&g_fp_cb_mu, &g_fp_native_cb);
	} else {
		rw_fp_cb_record_fail();
	}
	return ok;
}

static id (*orig_ss_fp_devtype)(id, SEL);
static id
hook_ss_fp_devtype(id self, SEL _cmd)
{
	if (!rw_fp_can_probe_native()) {
		return nil;
	}
	if (orig_ss_fp_devtype == NULL) {
		return nil;
	}
	id res = orig_ss_fp_devtype(self, _cmd);
	if (res != nil) {
		rw_cb_ok(&g_fp_cb_mu, &g_fp_native_cb);
	} else {
		rw_fp_cb_record_fail();
	}
	return res;
}

static void (*orig_ssv_sub_enum)(id, SEL, id);
static void
hook_ssv_sub_enum(id self, SEL _cmd, id block)
{
	if (!rw_fp_can_probe_native()) {
		return;
	}
	if (orig_ssv_sub_enum != NULL) {
		orig_ssv_sub_enum(self, _cmd, block);
	}
}

static id (*orig_ssv_sub_status)(id, SEL, unsigned long long);
static id
hook_ssv_sub_status(id self, SEL _cmd, unsigned long long accountUID)
{
	if (!rw_fp_can_probe_native()) {
		return nil;
	}
	if (orig_ssv_sub_status == NULL) {
		return nil;
	}
	id res = orig_ssv_sub_status(self, _cmd, accountUID);
	if (res == nil) {
		rw_fp_cb_record_fail();
	}
	return res;
}

static BOOL (*orig_ssv_sub_stop)(id, SEL, NSError *__autoreleasing *);
static BOOL
hook_ssv_sub_stop(id self, SEL _cmd, NSError *__autoreleasing *error)
{
	if (!rw_fp_can_probe_native()) {
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"SSVFairPlayErrorDomain"
			                             code:-1
			                         userInfo:@{ NSLocalizedDescriptionKey: @"FairPlay unavailable" }];
		}
		return NO;
	}
	if (orig_ssv_sub_stop == NULL) {
		return NO;
	}
	BOOL ok = orig_ssv_sub_stop(self, _cmd, error);
	if (!ok) {
		rw_fp_cb_record_fail();
	}
	return ok;
}

static BOOL (*orig_ssv_sub_import1)(id, SEL, id, NSError *__autoreleasing *);
static BOOL
hook_ssv_sub_import1(id self, SEL _cmd, id data, NSError *__autoreleasing *error)
{
	if (!rw_fp_can_probe_native()) {
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"SSVFairPlayErrorDomain"
			                             code:-1
			                         userInfo:@{ NSLocalizedDescriptionKey: @"FairPlay unavailable" }];
		}
		return NO;
	}
	if (orig_ssv_sub_import1 == NULL) {
		return NO;
	}
	BOOL ok = orig_ssv_sub_import1(self, _cmd, data, error);
	if (!ok) {
		rw_fp_cb_record_fail();
	}
	return ok;
}

static BOOL (*orig_ssv_sub_import2)(id, SEL, id, id, NSError *__autoreleasing *);
static BOOL
hook_ssv_sub_import2(id self, SEL _cmd, id data, id leaseInfo, NSError *__autoreleasing *error)
{
	if (!rw_fp_can_probe_native()) {
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"SSVFairPlayErrorDomain"
			                             code:-1
			                         userInfo:@{ NSLocalizedDescriptionKey: @"FairPlay unavailable" }];
		}
		return NO;
	}
	if (orig_ssv_sub_import2 == NULL) {
		return NO;
	}
	BOOL ok = orig_ssv_sub_import2(self, _cmd, data, leaseInfo, error);
	if (!ok) {
		rw_fp_cb_record_fail();
	}
	return ok;
}

static BOOL (*orig_ssv_sub_genbag)(id, SEL, unsigned long long, unsigned int, id,
    NSData *__autoreleasing *, NSError *__autoreleasing *);
static BOOL
hook_ssv_sub_genbag(id self, SEL _cmd, unsigned long long accountUID, unsigned int txType,
    id machineIDData, NSData *__autoreleasing *outBagData, NSError *__autoreleasing *error)
{
	if (!rw_fp_can_probe_native()) {
		if (outBagData != NULL) {
			*outBagData = nil;
		}
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"SSVFairPlayErrorDomain"
			                             code:-1
			                         userInfo:@{ NSLocalizedDescriptionKey: @"FairPlay unavailable" }];
		}
		return NO;
	}
	if (orig_ssv_sub_genbag == NULL) {
		return NO;
	}
	BOOL ok = orig_ssv_sub_genbag(self, _cmd, accountUID, txType, machineIDData, outBagData, error);
	if (!ok) {
		rw_fp_cb_record_fail();
	}
	return ok;
}

typedef id (*rw_ssv_sap_init_fn_t)(__attribute__((ns_consumed)) id, SEL, NSInteger)
    __attribute__((ns_returns_retained));
static rw_ssv_sap_init_fn_t orig_ssv_sap_ctx_init = NULL;

__attribute__((ns_returns_retained))
static id
hook_ssv_sap_ctx_init(__attribute__((ns_consumed)) id self, SEL _cmd, NSInteger version)
{
	if (!rw_fp_can_probe_native()) {
		return nil;
	}
	if (orig_ssv_sap_ctx_init == NULL) {
		return nil;
	}
	id res = orig_ssv_sap_ctx_init(self, _cmd, version);
	if (res == nil) {
		rw_fp_cb_record_fail();
	}
	return res;
}

typedef id (*rw_xpc_init_mach_fn_t)(__attribute__((ns_consumed)) id, SEL, id, NSUInteger)
    __attribute__((ns_returns_retained));
typedef id (*rw_xpc_init_ep_fn_t)(__attribute__((ns_consumed)) id, SEL, id)
    __attribute__((ns_returns_retained));
static rw_xpc_init_mach_fn_t orig_fp_xpc_init_mach = NULL;
static volatile uint32_t g_fp_xpc_blocked = 0u;

__attribute__((ns_returns_retained))
static id
hook_fp_xpc_init_mach(__attribute__((ns_consumed)) id self, SEL _cmd, id serviceName, NSUInteger options)
{
	rw_xpc_init_mach_fn_t orig_fn = __atomic_load_n(&orig_fp_xpc_init_mach, __ATOMIC_ACQUIRE);
	const char *svc_c = [serviceName isKindOfClass:[NSString class]]
	    ? [(NSString *)serviceName UTF8String]
	    : NULL;
	if (rw_store_is_blocked_fairplay_xpc(!rw_fp_can_probe_native(), svc_c)) {
		Class listenerCls = objc_getClass("NSXPCListener");
		SEL s_anon = sel_registerName("anonymousListener");
		SEL s_ep = sel_registerName("endpoint");
		SEL s_init_ep = sel_registerName("initWithListenerEndpoint:");
		SEL s_inv = sel_registerName("invalidate");
		if (listenerCls != Nil &&
		    [(id)listenerCls respondsToSelector:s_anon] &&
		    [self respondsToSelector:s_init_ep]) {
			id listener = ((id (*)(id, SEL))objc_msgSend)((id)listenerCls, s_anon);
			id ep = (listener != nil && [listener respondsToSelector:s_ep])
			    ? ((id (*)(id, SEL))objc_msgSend)(listener, s_ep)
			    : nil;
			if (ep != nil) {
				id conn = ((rw_xpc_init_ep_fn_t)objc_msgSend)(self, s_init_ep, ep);
				if ([listener respondsToSelector:s_inv]) {
					((void (*)(id, SEL))objc_msgSend)(listener, s_inv);
				}
				if (conn != nil && [conn respondsToSelector:s_inv]) {
					((void (*)(id, SEL))objc_msgSend)(conn, s_inv);
				}
				uint32_t prior = __atomic_fetch_add(&g_fp_xpc_blocked, 1u, __ATOMIC_RELAXED);
				if (prior == 0u && g_store_verbose) {
					rw_log("redwood_store[%s]: short-circuited %s XPC lookup (fairplayd absent)\n",
					    g_proc, svc_c);
				}
				return conn;
			}
			if (listener != nil && [listener respondsToSelector:s_inv]) {
				((void (*)(id, SEL))objc_msgSend)(listener, s_inv);
			}
		}
	}
	return orig_fn != NULL ? orig_fn(self, _cmd, serviceName, options) : nil;
}

static id
hook_fp_devtype_nil_only(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return nil;
}

/*
 * v58-wave22: C-level libxpc FairPlay IPC short-circuit.
 * Obfuscated CoreADI/FairPlay C helpers (_XtCqEf5X, _CjHbHx, MusicLibrary/HomeSharing)
 * call bootstrap_look_up / bootstrap_look_up2 / xpc_connection_create_mach_service
 * directly in libxpc.dylib, bypassing ObjC hooks. All 3 23G90 prologues are verified
 * PAC-clean (pacibsp + sub/stp/add, 0 PC-relative instructions in first 4 insns).
 * For xpc_connection_create_mach_service, we synthesize a genuine cancelled client
 * connection via anonymous listener -> xpc_endpoint_create ->
 * xpc_connection_create_from_endpoint (never returning a raw listener, which would
 * SIGABRT on send) with +1 raw ownership matching C/ARC callers and zero launchd IPC.
 */
typedef int (*rw_bs_lookup_fn_t)(uint32_t bp, const char *service_name, uint32_t *sp);
typedef int (*rw_bs_lookup2_fn_t)(uint32_t bp, const char *service_name, uint32_t *sp,
    pid_t target_pid, uint64_t flags);
typedef void *(*rw_xpc_create_mach_fn_t)(const char *name, void *targetq, uint64_t flags);
typedef void *(*rw_xpc_create_anon_fn_t)(const char *name, void *targetq);
typedef void *(*rw_xpc_ep_create_fn_t)(void *listener);
typedef void *(*rw_xpc_create_from_ep_fn_t)(void *endpoint);
typedef void (*rw_xpc_set_tq_fn_t)(void *conn, void *targetq);
typedef void (*rw_xpc_set_ev_fn_t)(void *conn, void *handler_block);
typedef void (*rw_xpc_void_fn_t)(void *obj);

extern int rw_orig_bootstrap_look_up(uint32_t bp, const char *service_name, uint32_t *sp)
    __asm__("_bootstrap_look_up");
extern void *rw_orig_xpc_create_mach(const char *name, void *targetq, uint64_t flags)
    __asm__("_xpc_connection_create_mach_service");

static rw_bs_lookup2_fn_t orig_fp_bootstrap_look_up2 = NULL;
static rw_xpc_create_anon_fn_t g_fn_xpc_create = NULL;
static rw_xpc_ep_create_fn_t g_fn_xpc_ep_create = NULL;
static rw_xpc_create_from_ep_fn_t g_fn_xpc_create_from_ep = NULL;
static rw_xpc_set_tq_fn_t g_fn_xpc_set_tq = NULL;
static rw_xpc_set_ev_fn_t g_fn_xpc_set_ev = NULL;
static rw_xpc_void_fn_t g_fn_xpc_cancel = NULL;
static rw_xpc_void_fn_t g_fn_xpc_resume = NULL;
static rw_xpc_void_fn_t g_fn_xpc_release = NULL;
static pthread_mutex_t g_fp_ipc_mu = PTHREAD_MUTEX_INITIALIZER;
static volatile int g_fp_ipc_active = 0;
static volatile uint32_t g_fp_c_ipc_blocked = 0u;
static _Thread_local int t_in_fp_xpc_hook = 0;

static int
hook_fp_bootstrap_look_up(uint32_t bp, const char *service_name, uint32_t *sp)
{
	if (__atomic_load_n(&g_fp_ipc_active, __ATOMIC_ACQUIRE) != 0 &&
	    rw_store_should_short_circuit_bootstrap(!rw_fp_can_probe_native(), service_name)) {
		if (sp != NULL) {
			*sp = 0u;
		}
		uint32_t prior = __atomic_fetch_add(&g_fp_c_ipc_blocked, 1u, __ATOMIC_RELAXED);
		if (prior == 0u && g_store_verbose) {
			rw_log("redwood_store[%s]: short-circuited bootstrap_look_up(%s)\n",
			    g_proc, service_name);
		}
		return RW_FP_BOOTSTRAP_UNKNOWN_SERVICE;
	}
	return rw_orig_bootstrap_look_up(bp, service_name, sp);
}

static int
hook_fp_bootstrap_look_up2(uint32_t bp, const char *service_name, uint32_t *sp,
    pid_t target_pid, uint64_t flags)
{
	if (__atomic_load_n(&g_fp_ipc_active, __ATOMIC_ACQUIRE) != 0 &&
	    rw_store_should_short_circuit_bootstrap(!rw_fp_can_probe_native(), service_name)) {
		if (sp != NULL) {
			*sp = 0u;
		}
		uint32_t prior = __atomic_fetch_add(&g_fp_c_ipc_blocked, 1u, __ATOMIC_RELAXED);
		if (prior == 0u && g_store_verbose) {
			rw_log("redwood_store[%s]: short-circuited bootstrap_look_up2(%s)\n",
			    g_proc, service_name);
		}
		return RW_FP_BOOTSTRAP_UNKNOWN_SERVICE;
	}
	rw_bs_lookup2_fn_t orig_fn = __atomic_load_n(&orig_fp_bootstrap_look_up2, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		return orig_fn(bp, service_name, sp, target_pid, flags);
	}
	return rw_orig_bootstrap_look_up(bp, service_name, sp);
}

static void *
hook_fp_xpc_create_mach(const char *name, void *targetq, uint64_t flags)
{
	if (__atomic_load_n(&g_fp_ipc_active, __ATOMIC_ACQUIRE) != 0 &&
	    t_in_fp_xpc_hook == 0 &&
	    rw_store_should_short_circuit_bootstrap(!rw_fp_can_probe_native(), name)) {
		rw_xpc_create_anon_fn_t fn_create = __atomic_load_n(&g_fn_xpc_create, __ATOMIC_ACQUIRE);
		rw_xpc_ep_create_fn_t fn_ep = __atomic_load_n(&g_fn_xpc_ep_create, __ATOMIC_ACQUIRE);
		rw_xpc_create_from_ep_fn_t fn_from_ep = __atomic_load_n(&g_fn_xpc_create_from_ep, __ATOMIC_ACQUIRE);
		rw_xpc_set_tq_fn_t fn_set_tq = __atomic_load_n(&g_fn_xpc_set_tq, __ATOMIC_ACQUIRE);
		rw_xpc_set_ev_fn_t fn_set_ev = __atomic_load_n(&g_fn_xpc_set_ev, __ATOMIC_ACQUIRE);
		rw_xpc_void_fn_t fn_cancel = __atomic_load_n(&g_fn_xpc_cancel, __ATOMIC_ACQUIRE);
		rw_xpc_void_fn_t fn_resume = __atomic_load_n(&g_fn_xpc_resume, __ATOMIC_ACQUIRE);
		rw_xpc_void_fn_t fn_release = __atomic_load_n(&g_fn_xpc_release, __ATOMIC_ACQUIRE);
		if (fn_create != NULL && fn_ep != NULL && fn_from_ep != NULL &&
		    fn_set_ev != NULL && fn_cancel != NULL && fn_resume != NULL && fn_release != NULL) {
			static void (^const k_noop_ev)(void *) = ^(void *ev) {
				(void)ev;
			};
			t_in_fp_xpc_hook++;
			void *client = NULL;
			void *listener = fn_create(NULL, NULL);
			if (listener != NULL) {
				void *ep = fn_ep(listener);
				if (ep != NULL) {
					client = fn_from_ep(ep);
					if (client != NULL && targetq != NULL && fn_set_tq != NULL) {
						fn_set_tq(client, targetq);
					}
					fn_release(ep);
				}
				fn_set_ev(listener, (__bridge void *)k_noop_ev);
				fn_cancel(listener);
				fn_resume(listener);
				fn_release(listener);
			}
			t_in_fp_xpc_hook--;
			if (client != NULL) {
				uint32_t prior = __atomic_fetch_add(&g_fp_c_ipc_blocked, 1u, __ATOMIC_RELAXED);
				if (prior == 0u && g_store_verbose) {
					rw_log("redwood_store[%s]: short-circuited xpc_connection_create_mach_service(%s)\n",
					    g_proc, name);
				}
				return client;
			}
		}
	}
	return rw_orig_xpc_create_mach(name, targetq, flags);
}

typedef struct {
	uint32_t tag;
	uintptr_t caller;
} rw_fp_xattr_dedup_t;

static pthread_mutex_t g_fp_xattr_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_fp_xattr_dedup_t g_fp_xattr_seen[48];
static size_t g_fp_xattr_seen_cnt = 0u;
static _Thread_local int t_in_fp_xattr_diag = 0;

static bool
rw_fp_xattr_should_log(uint32_t tag, uintptr_t caller)
{
	bool emit = false;
	pthread_mutex_lock(&g_fp_xattr_mu);
	bool found = false;
	for (size_t i = 0u; i < g_fp_xattr_seen_cnt; i++) {
		if (g_fp_xattr_seen[i].tag == tag && g_fp_xattr_seen[i].caller == caller) {
			found = true;
			break;
		}
	}
	if (!found) {
		if (g_fp_xattr_seen_cnt < 48u) {
			g_fp_xattr_seen[g_fp_xattr_seen_cnt].tag = tag;
			g_fp_xattr_seen[g_fp_xattr_seen_cnt].caller = caller;
			g_fp_xattr_seen_cnt++;
			emit = true;
		}
	}
	pthread_mutex_unlock(&g_fp_xattr_mu);
	return emit;
}

static void __attribute__((noreturn))
rw_fp_interpose_exit(int status)
{
	if (g_is_fileproviderd && t_in_fp_xattr_diag == 0) {
		t_in_fp_xattr_diag++;
		void *bt[16];
		int n = backtrace(bt, 16);
		char frames[768] = "";
		size_t pos = 0u;
		for (int i = 1; i < n && pos + 16u < sizeof(frames); i++) {
			char one[128] = "";
			rw_format_caller_frame(bt[i], one, sizeof(one));
			const char *s = one;
			if (strncmp(s, " call=", 6u) == 0) {
				s += 6u;
			} else if (s[0] == ' ') {
				s++;
			}
			if (s[0] == '\0') {
				continue;
			}
			int w = snprintf(frames + pos, sizeof(frames) - pos, "%s%s",
			    pos > 0u ? " <- " : "", s);
			if (w <= 0 || pos + (size_t)w >= sizeof(frames)) {
				break;
			}
			pos += (size_t)w;
		}
		rw_log("redwood_store[fileproviderd]: FP exit(%d) bt=[%s]\n",
		    status, frames[0] != '\0' ? frames : "none");
		t_in_fp_xattr_diag--;
	}
	exit(status);
}

static ssize_t
rw_fp_interpose_getxattr(const char *path, const char *name, void *value,
    size_t size, u_int32_t position, int options)
{
	ssize_t r = getxattr(path, name, value, size, position, options);
	if (!g_is_fileproviderd || r >= 0 || t_in_fp_xattr_diag > 0) {
		return r;
	}
	int se = errno;
	if (rw_fp_is_interesting_xattr_err(se)) {
		void *retaddr = __builtin_return_address(0);
		const char *nm = (name != NULL) ? name : "nil";
		uint32_t tag = rw_diag_fnv24(nm, strlen(nm)) ^ ((uint32_t)se << 24);
		if (rw_fp_xattr_should_log(tag, (uintptr_t)retaddr)) {
			t_in_fp_xattr_diag++;
			char tail[96] = "nil";
			rw_fp_sanitize_path_tail(path, tail, sizeof(tail));
			char cloc[160] = "";
			rw_format_caller_frame(retaddr, cloc, sizeof(cloc));
			rw_log("redwood_store[fileproviderd]: FP xattr fail fn=getxattr name=%.96s path=%.96s errno=%d%s\n",
			    nm, tail, se, cloc);
			t_in_fp_xattr_diag--;
		}
	}
	errno = se;
	return r;
}

static ssize_t
rw_fp_interpose_fgetxattr(int fd, const char *name, void *value,
    size_t size, u_int32_t position, int options)
{
	ssize_t r = fgetxattr(fd, name, value, size, position, options);
	if (!g_is_fileproviderd || r >= 0 || t_in_fp_xattr_diag > 0) {
		return r;
	}
	int se = errno;
	if (rw_fp_is_interesting_xattr_err(se)) {
		void *retaddr = __builtin_return_address(0);
		const char *nm = (name != NULL) ? name : "nil";
		uint32_t tag = rw_diag_fnv24(nm, strlen(nm)) ^ ((uint32_t)se << 24) ^ 0x10000000u;
		if (rw_fp_xattr_should_log(tag, (uintptr_t)retaddr)) {
			t_in_fp_xattr_diag++;
			char cloc[160] = "";
			rw_format_caller_frame(retaddr, cloc, sizeof(cloc));
			rw_log("redwood_store[fileproviderd]: FP xattr fail fn=fgetxattr name=%.96s fd=%d errno=%d%s\n",
			    nm, fd, se, cloc);
			t_in_fp_xattr_diag--;
		}
	}
	errno = se;
	return r;
}

static ssize_t
rw_fp_interpose_listxattr(const char *path, char *namebuf, size_t size, int options)
{
	ssize_t r = listxattr(path, namebuf, size, options);
	if (!g_is_fileproviderd || r > 0 || t_in_fp_xattr_diag > 0) {
		return r;
	}
	int se = errno;
	void *retaddr = __builtin_return_address(0);
	uint32_t tag = 0x20000000u | (r < 0 ? (uint32_t)(se & 0xff) : 0u);
	if (rw_fp_xattr_should_log(tag, (uintptr_t)retaddr)) {
		t_in_fp_xattr_diag++;
		char tail[96] = "nil";
		rw_fp_sanitize_path_tail(path, tail, sizeof(tail));
		char cloc[160] = "";
		rw_format_caller_frame(retaddr, cloc, sizeof(cloc));
		rw_log("redwood_store[fileproviderd]: FP xattr listxattr r=%zd errno=%d path=%.96s%s\n",
		    r, r < 0 ? se : 0, tail, cloc);
		t_in_fp_xattr_diag--;
	}
	errno = se;
	return r;
}

static ssize_t
rw_fp_interpose_flistxattr(int fd, char *namebuf, size_t size, int options)
{
	ssize_t r = flistxattr(fd, namebuf, size, options);
	if (!g_is_fileproviderd || r > 0 || t_in_fp_xattr_diag > 0) {
		return r;
	}
	int se = errno;
	void *retaddr = __builtin_return_address(0);
	uint32_t tag = 0x30000000u | (r < 0 ? (uint32_t)(se & 0xff) : 0u);
	if (rw_fp_xattr_should_log(tag, (uintptr_t)retaddr)) {
		t_in_fp_xattr_diag++;
		char cloc[160] = "";
		rw_format_caller_frame(retaddr, cloc, sizeof(cloc));
		rw_log("redwood_store[fileproviderd]: FP xattr flistxattr r=%zd errno=%d fd=%d%s\n",
		    r, r < 0 ? se : 0, fd, cloc);
		t_in_fp_xattr_diag--;
	}
	errno = se;
	return r;
}

static void __attribute__((noreturn))
rw_fp_interpose__exit(int status)
{
	if (g_is_fileproviderd && t_in_fp_xattr_diag == 0) {
		t_in_fp_xattr_diag++;
		void *bt[16];
		int n = backtrace(bt, 16);
		char frames[768] = "";
		size_t pos = 0u;
		for (int i = 1; i < n && pos + 16u < sizeof(frames); i++) {
			char one[128] = "";
			rw_format_caller_frame(bt[i], one, sizeof(one));
			const char *s = one;
			if (strncmp(s, " call=", 6u) == 0) {
				s += 6u;
			} else if (s[0] == ' ') {
				s++;
			}
			if (s[0] == '\0') {
				continue;
			}
			int w = snprintf(frames + pos, sizeof(frames) - pos, "%s%s",
			    pos > 0u ? " <- " : "", s);
			if (w <= 0 || pos + (size_t)w >= sizeof(frames)) {
				break;
			}
			pos += (size_t)w;
		}
		rw_log("redwood_store[fileproviderd]: FP _exit(%d) bt=[%s]\n",
		    status, frames[0] != '\0' ? frames : "none");
		t_in_fp_xattr_diag--;
	}
	_exit(status);
}

static void
rw_fp_log_bplist_fd_read(const char *fn, int fd, ssize_t nr, const void *buf, void *retaddr)
{
	if (!g_is_fileproviderd || nr < 8 || buf == NULL || t_in_fp_xattr_diag > 0) {
		return;
	}
	if (!rw_fp_is_bplist_magic((const uint8_t *)buf, (size_t)nr)) {
		return;
	}
	char fpath[1024] = "";
#ifdef F_GETPATH
	if (fd >= 0 && fcntl(fd, F_GETPATH, fpath) != 0) {
		fpath[0] = '\0';
	}
#endif
	char tail[96] = "fd";
	if (fpath[0] != '\0') {
		rw_fp_sanitize_path_tail(fpath, tail, sizeof(tail));
	} else {
		snprintf(tail, sizeof(tail), "fd=%d", fd);
	}
	uint32_t tag = 0x50000000u ^ rw_diag_fnv24(tail, strlen(tail));
	if (!rw_fp_xattr_should_log(tag, (uintptr_t)retaddr)) {
		return;
	}
	t_in_fp_xattr_diag++;
	char cloc[160] = "";
	rw_format_caller_frame(retaddr, cloc, sizeof(cloc));
	rw_log("redwood_store[fileproviderd]: FP bplist %s tail=%.96s len=%zd%s\n",
	    fn, tail, nr, cloc);
	t_in_fp_xattr_diag--;
}

static ssize_t
rw_fp_interpose_read(int fd, void *buf, size_t nbyte)
{
	ssize_t r = read(fd, buf, nbyte);
	if (g_is_fileproviderd && r >= 8 && t_in_fp_xattr_diag == 0) {
		int se = errno;
		rw_fp_log_bplist_fd_read("read", fd, r, buf, __builtin_return_address(0));
		errno = se;
	}
	return r;
}

static ssize_t
rw_fp_interpose_pread(int fd, void *buf, size_t nbyte, off_t offset)
{
	ssize_t r = pread(fd, buf, nbyte, offset);
	if (g_is_fileproviderd && r >= 8 && t_in_fp_xattr_diag == 0 && offset == 0) {
		int se = errno;
		rw_fp_log_bplist_fd_read("pread", fd, r, buf, __builtin_return_address(0));
		errno = se;
	}
	return r;
}

RW_DYLD_INTERPOSE(rw_fp_interpose_exit, exit);
RW_DYLD_INTERPOSE(rw_fp_interpose__exit, _exit);
RW_DYLD_INTERPOSE(rw_fp_interpose_getxattr, getxattr);
RW_DYLD_INTERPOSE(rw_fp_interpose_fgetxattr, fgetxattr);
RW_DYLD_INTERPOSE(rw_fp_interpose_listxattr, listxattr);
RW_DYLD_INTERPOSE(rw_fp_interpose_flistxattr, flistxattr);
RW_DYLD_INTERPOSE(rw_fp_interpose_read, read);
RW_DYLD_INTERPOSE(rw_fp_interpose_pread, pread);

static void
rw_fp_install_c_rebinds(void)
{
	static bool done = false;
	if (!g_is_fileproviderd || done) {
		return;
	}
	done = true;
	struct rebinding rebs[] = {
		{ "exit", (void *)rw_fp_interpose_exit, NULL },
		{ "_exit", (void *)rw_fp_interpose__exit, NULL },
	};
	(void)rebind_symbols(rebs, sizeof(rebs) / sizeof(rebs[0]));
}

RW_DYLD_INTERPOSE(hook_fp_bootstrap_look_up, rw_orig_bootstrap_look_up);
RW_DYLD_INTERPOSE(hook_fp_xpc_create_mach, rw_orig_xpc_create_mach);

static void
install_fp_ipc_hooks(void)
{
	static bool fp_ipc_done = false;
	if (!rw_store_should_install_fp_ipc_hooks(g_is_store_proc, g_is_passd, g_is_fp_guard_only,
	        rw_fp_daemon_files_present(), g_fp_force_probe)) {
		return;
	}
	pthread_mutex_lock(&g_fp_ipc_mu);
	if (fp_ipc_done) {
		pthread_mutex_unlock(&g_fp_ipc_mu);
		return;
	}
	fp_ipc_done = true;

	rw_xpc_create_anon_fn_t fn_create =
	    (rw_xpc_create_anon_fn_t)dlsym(RTLD_DEFAULT, "xpc_connection_create");
	rw_xpc_ep_create_fn_t fn_ep =
	    (rw_xpc_ep_create_fn_t)dlsym(RTLD_DEFAULT, "xpc_endpoint_create");
	rw_xpc_create_from_ep_fn_t fn_from_ep =
	    (rw_xpc_create_from_ep_fn_t)dlsym(RTLD_DEFAULT, "xpc_connection_create_from_endpoint");
	rw_xpc_set_tq_fn_t fn_set_tq =
	    (rw_xpc_set_tq_fn_t)dlsym(RTLD_DEFAULT, "xpc_connection_set_target_queue");
	rw_xpc_set_ev_fn_t fn_set_ev =
	    (rw_xpc_set_ev_fn_t)dlsym(RTLD_DEFAULT, "xpc_connection_set_event_handler");
	rw_xpc_void_fn_t fn_cancel =
	    (rw_xpc_void_fn_t)dlsym(RTLD_DEFAULT, "xpc_connection_cancel");
	rw_xpc_void_fn_t fn_resume =
	    (rw_xpc_void_fn_t)dlsym(RTLD_DEFAULT, "xpc_connection_resume");
	rw_xpc_void_fn_t fn_release =
	    (rw_xpc_void_fn_t)dlsym(RTLD_DEFAULT, "xpc_release");
	if (fn_create != NULL && fn_ep != NULL && fn_from_ep != NULL &&
	    fn_set_ev != NULL && fn_cancel != NULL && fn_resume != NULL && fn_release != NULL) {
		__atomic_store_n(&g_fn_xpc_create, fn_create, __ATOMIC_RELEASE);
		__atomic_store_n(&g_fn_xpc_ep_create, fn_ep, __ATOMIC_RELEASE);
		__atomic_store_n(&g_fn_xpc_create_from_ep, fn_from_ep, __ATOMIC_RELEASE);
		__atomic_store_n(&g_fn_xpc_set_tq, fn_set_tq, __ATOMIC_RELEASE);
		__atomic_store_n(&g_fn_xpc_set_ev, fn_set_ev, __ATOMIC_RELEASE);
		__atomic_store_n(&g_fn_xpc_cancel, fn_cancel, __ATOMIC_RELEASE);
		__atomic_store_n(&g_fn_xpc_resume, fn_resume, __ATOMIC_RELEASE);
		__atomic_store_n(&g_fn_xpc_release, fn_release, __ATOMIC_RELEASE);
	}
	orig_fp_bootstrap_look_up2 =
	    (rw_bs_lookup2_fn_t)dlsym(RTLD_DEFAULT, "bootstrap_look_up2");
	struct rebinding rebs[3] = {
		{ "bootstrap_look_up", (void *)hook_fp_bootstrap_look_up, NULL },
		{ "bootstrap_look_up2", (void *)hook_fp_bootstrap_look_up2, (void **)&orig_fp_bootstrap_look_up2 },
		{ "xpc_connection_create_mach_service", (void *)hook_fp_xpc_create_mach, NULL },
	};
	int cnt = (rebind_symbols(rebs, 3) == 0) ? 3 : 2;
	__atomic_store_n(&g_fp_ipc_active, 1, __ATOMIC_RELEASE);
	pthread_mutex_unlock(&g_fp_ipc_mu);
	if (cnt > 0) {
		rw_record_boot_hooks(RW_GRP_FP, cnt);
		if (g_store_verbose) {
			rw_log("redwood_store[%s]: installed FairPlay C-IPC short-circuit hooks (%d)\n",
			    g_proc, cnt);
		}
	}
}

static void
install_fp_guard_hooks(void)
{
	static int done_fp_ctx = 0;
	static int done_kb_fp = 0;
	static int done_ss_fp = 0;
	static int done_sap_ctx = 0;
	static int done_fp_xpc = 0;
	static int done_ua_nil = 0;

	if (!rw_store_proc_wants_fp_guard_w22(g_is_store_proc, g_is_passd, g_is_fp_guard_only)) {
		return;
	}
	if (!done_fp_ctx && objc_getClass("AMSFairPlayContext") != Nil) {
		if (rw_hook_method("AMSFairPlayContext", "fairplayContextIDWithError:", false,
		        (IMP)hook_ams_fp_ctx_id, (IMP *)&orig_ams_fp_ctx_id)) {
			done_fp_ctx = 1;
			rw_record_boot_hooks(RW_GRP_FP, 1);
		}
	}
	if (!done_kb_fp && objc_getClass("AMSKeybag") != Nil) {
		int cnt = 0;
		cnt += rw_hook_method("AMSKeybag", "fairplayContextWithError:", false,
		    (IMP)hook_kb_fp_ctx, (IMP *)&orig_kb_fp_ctx) ? 1 : 0;
		cnt += rw_hook_method("AMSKeybag", "fairplayContextWithErrorForSwift:", false,
		    (IMP)hook_kb_fp_ctx_swift, (IMP *)&orig_kb_fp_ctx_swift) ? 1 : 0;
		cnt += rw_hook_method("AMSKeybag", "importDiversityBagWithData:error:", false,
		    (IMP)hook_kb_import_div, (IMP *)&orig_kb_import_div) ? 1 : 0;
		if (cnt > 0) {
			done_kb_fp = 1;
			rw_record_boot_hooks(RW_GRP_FP, cnt);
		}
	}
	if (!done_ss_fp &&
	    (objc_getClass("SSDevice") != Nil || objc_getClass("SSVFairPlaySubscriptionController") != Nil)) {
		int cnt = 0;
		cnt += rw_hook_method("SSDevice", "_fairPlayDeviceTypeString", false,
		    (IMP)hook_ss_fp_devtype, (IMP *)&orig_ss_fp_devtype) ? 1 : 0;
		cnt += rw_hook_method("SSVFairPlaySubscriptionController", "_enumerateSubscriptionInfoUsingBlock:", false,
		    (IMP)hook_ssv_sub_enum, (IMP *)&orig_ssv_sub_enum) ? 1 : 0;
		cnt += rw_hook_method("SSVFairPlaySubscriptionController", "subscriptionStatusForAccountUniqueIdentifier:", false,
		    (IMP)hook_ssv_sub_status, (IMP *)&orig_ssv_sub_status) ? 1 : 0;
		cnt += rw_hook_method("SSVFairPlaySubscriptionController", "stopSubscriptionLease:", false,
		    (IMP)hook_ssv_sub_stop, (IMP *)&orig_ssv_sub_stop) ? 1 : 0;
		cnt += rw_hook_method("SSVFairPlaySubscriptionController", "importSubscriptionKeyBagData:returningError:", false,
		    (IMP)hook_ssv_sub_import1, (IMP *)&orig_ssv_sub_import1) ? 1 : 0;
		cnt += rw_hook_method("SSVFairPlaySubscriptionController", "importSubscriptionKeyBagData:leaseInfoData:returningError:", false,
		    (IMP)hook_ssv_sub_import2, (IMP *)&orig_ssv_sub_import2) ? 1 : 0;
		cnt += rw_hook_method("SSVFairPlaySubscriptionController",
		    "generateSubscriptionBagRequestWithAccountUniqueIdentifier:transactionType:machineIDData:returningSubscriptionBagData:error:",
		    false, (IMP)hook_ssv_sub_genbag, (IMP *)&orig_ssv_sub_genbag) ? 1 : 0;
		if (cnt > 0) {
			done_ss_fp = 1;
			rw_record_boot_hooks(RW_GRP_FP, cnt);
		}
	}
	if (!done_sap_ctx && objc_getClass("SSVFairPlaySAPContext") != Nil) {
		if (rw_hook_method("SSVFairPlaySAPContext", "initWithSAPVersion:", false,
		        (IMP)hook_ssv_sap_ctx_init, (IMP *)&orig_ssv_sap_ctx_init)) {
			done_sap_ctx = 1;
			rw_record_boot_hooks(RW_GRP_FP, 1);
		}
	}
	if (!done_fp_xpc && objc_getClass("NSXPCConnection") != Nil) {
		if (rw_hook_method("NSXPCConnection", "initWithMachServiceName:options:", false,
		        (IMP)hook_fp_xpc_init_mach, (IMP *)&orig_fp_xpc_init_mach)) {
			done_fp_xpc = 1;
			rw_record_boot_hooks(RW_GRP_FP, 1);
		}
	}
	if (!done_ua_nil && (g_is_passd || g_is_fp_guard_only) && objc_getClass("AMSUserAgent") != Nil) {
		if (rw_hook_method("AMSUserAgent", "_sharedComponentFairPlayDeviceType", false,
		        (IMP)hook_fp_devtype_nil_only, NULL)) {
			done_ua_nil = 1;
			rw_record_boot_hooks(RW_GRP_FP, 1);
		}
	}
	if (g_is_fp_guard_only && done_fp_ctx && done_kb_fp && done_ss_fp && done_sap_ctx && done_fp_xpc && done_ua_nil) {
		__atomic_store_n(&g_fp_guard_only_all_done, 1, __ATOMIC_RELEASE);
		if (g_is_itunescloudd) {
			__atomic_store_n(&g_itunescloudd_all_done, 1, __ATOMIC_RELEASE);
		}
	}
}

/* ============================================================================
 * PART 1B: RedwoodMetal NBFunction.functionConstantsDictionary -> MTLFunctionConstant
 * Fixes Swift VFX.framework Dictionary._unconditionallyBridgeFromObjectiveC
 * (swift_dynamicCastFailure because NBFunctionConstant inherits from NSObject).
 * ============================================================================ */
static id (*orig_nb_func_consts)(id, SEL);
static volatile int g_metal_vfx_hooked = 0;
static pthread_mutex_t g_metal_vfx_mu = PTHREAD_MUTEX_INITIALIZER;

static id
hook_nb_func_consts(id self, SEL _cmd)
{
	if (orig_nb_func_consts == NULL) {
		return nil;
	}
	static char kRwNbFuncConstsKey;
	id cached = objc_getAssociatedObject(self, &kRwNbFuncConstsKey);
	if (cached != nil) {
		if (cached == (id)kCFBooleanFalse) {
			return orig_nb_func_consts(self, _cmd);
		}
		return cached;
	}
	id raw = orig_nb_func_consts(self, _cmd);
	if (raw == nil || ![raw isKindOfClass:[NSDictionary class]]) {
		return raw;
	}
	NSDictionary *dict = (NSDictionary *)raw;
	if (dict.count == 0) {
		objc_setAssociatedObject(self, &kRwNbFuncConstsKey, (id)kCFBooleanFalse, OBJC_ASSOCIATION_RETAIN);
		return dict;
	}
	static Class s_mtlBaseCls = Nil;
	static Class s_mtlIntCls = Nil;
	static SEL s_initSel = NULL;
	static SEL s_nameSel = NULL;
	static SEL s_typeSel = NULL;
	static SEL s_indexSel = NULL;
	static SEL s_isReqSel = NULL;
	static SEL s_reqSel = NULL;
	static BOOL s_canInit = NO;
	static dispatch_once_t s_mtlOnce;
	dispatch_once(&s_mtlOnce, ^{
		s_mtlBaseCls = objc_getClass("MTLFunctionConstant");
		s_mtlIntCls = objc_getClass("MTLFunctionConstantInternal");
		s_initSel = sel_registerName("initWithName:type:index:required:");
		s_nameSel = sel_registerName("name");
		s_typeSel = sel_registerName("type");
		s_indexSel = sel_registerName("index");
		s_isReqSel = sel_registerName("isRequired");
		s_reqSel = sel_registerName("required");
		s_canInit = (s_mtlBaseCls != Nil && s_mtlIntCls != Nil &&
		    [s_mtlIntCls instancesRespondToSelector:s_initSel]);
	});
	if (!s_canInit) {
		return dict;
	}
	typedef id (*mtl_fc_init_fn_t)(__attribute__((ns_consumed)) id, SEL, NSString *, NSUInteger,
	    NSUInteger, BOOL) __attribute__((ns_returns_retained));
	BOOL needsWrap = NO;
	for (id k in dict) {
		id v = dict[k];
		if (![v isKindOfClass:s_mtlBaseCls]) {
			needsWrap = YES;
			break;
		}
	}
	if (!needsWrap) {
		objc_setAssociatedObject(self, &kRwNbFuncConstsKey, (id)kCFBooleanFalse, OBJC_ASSOCIATION_RETAIN);
		return dict;
	}
	NSMutableDictionary *out = [NSMutableDictionary dictionaryWithCapacity:dict.count];
	for (id k in dict) {
		id v = dict[k];
		if ([v isKindOfClass:s_mtlBaseCls]) {
			out[k] = v;
			continue;
		}
		NSString *cname = nil;
		if ([v respondsToSelector:s_nameSel]) {
			cname = ((NSString *(*)(id, SEL))objc_msgSend)(v, s_nameSel);
		}
		if (cname == nil && [k isKindOfClass:[NSString class]]) {
			cname = (NSString *)k;
		}
		if (cname == nil) {
			continue;
		}
		NSUInteger ctype = 0;
		if ([v respondsToSelector:s_typeSel]) {
			ctype = ((NSUInteger (*)(id, SEL))objc_msgSend)(v, s_typeSel);
		}
		NSUInteger cindex = 0;
		if ([v respondsToSelector:s_indexSel]) {
			cindex = ((NSUInteger (*)(id, SEL))objc_msgSend)(v, s_indexSel);
		}
		BOOL creq = NO;
		if ([v respondsToSelector:s_isReqSel]) {
			creq = ((BOOL (*)(id, SEL))objc_msgSend)(v, s_isReqSel);
		} else if ([v respondsToSelector:s_reqSel]) {
			creq = ((BOOL (*)(id, SEL))objc_msgSend)(v, s_reqSel);
		}
		id allocObj = ((rw_objc_alloc_fn_t)objc_msgSend)((id)s_mtlIntCls, sel_registerName("alloc"));
		id realFc = allocObj != nil
		    ? ((mtl_fc_init_fn_t)objc_msgSend)(allocObj, s_initSel, cname, ctype, cindex, creq)
		    : nil;
		if (realFc != nil) {
			out[k] = realFc;
		}
	}
	NSDictionary *immutable = [out copy];
	if (immutable != nil) {
		objc_setAssociatedObject(self, &kRwNbFuncConstsKey, immutable, OBJC_ASSOCIATION_RETAIN);
		return immutable;
	}
	return out;
}

static void
try_hook_metal_vfx(void)
{
	if (__atomic_load_n(&g_metal_vfx_hooked, __ATOMIC_ACQUIRE)) {
		return;
	}
	pthread_mutex_lock(&g_metal_vfx_mu);
	if (!__atomic_load_n(&g_metal_vfx_hooked, __ATOMIC_RELAXED) &&
	    objc_getClass("NBFunction") != Nil &&
	    rw_hook_method("NBFunction", "functionConstantsDictionary", false,
	        (IMP)hook_nb_func_consts, (IMP *)&orig_nb_func_consts)) {
		__atomic_store_n(&g_metal_vfx_hooked, 1, __ATOMIC_RELEASE);
		pthread_mutex_unlock(&g_metal_vfx_mu);
		rw_record_boot_hooks(RW_GRP_VFX, 1);
		if (g_store_verbose) {
			rw_log("redwood_store[%s]: hooked NBFunction.functionConstantsDictionary -> MTLFunctionConstantInternal\n",
			    g_proc);
		}
		return;
	}
	pthread_mutex_unlock(&g_metal_vfx_mu);
}

/* NSPPrivateAccessTokenFetcher fast error (eliminates 30s timeout stall) */
static void (*orig_pat_fetch)(id, SEL, dispatch_queue_t, id);
static volatile int g_pat_hooked = 0;

static void
hook_pat_fetch(id self, SEL _cmd, dispatch_queue_t queue, id handler)
{
	(void)self;
	(void)_cmd;
	if (handler == nil) {
		return;
	}
	static int logged = 0;
	if (__atomic_fetch_add(&logged, 1, __ATOMIC_RELAXED) < 2) {
		rw_log("redwood_store[%s]: PAT unavailable -> immediate fallback\n", g_proc);
	}
	void (^done)(NSData *, NSError *) = [(void (^)(NSData *, NSError *))handler copy];
	NSError *err = [NSError errorWithDomain:@"NSPErrorDomain"
	                                   code:1
	                               userInfo:@{ NSLocalizedDescriptionKey: @"PAT unavailable on device" }];
	dispatch_queue_t q = queue != nil ? queue : dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0);
	dispatch_async(q, ^{
		done(nil, err);
	});
}

static void
try_hook_pat(void)
{
	if (g_pat_hooked) {
		return;
	}
	if (rw_hook_method("NSPPrivateAccessTokenFetcher", "fetchTokenWithQueue:completionHandler:",
	        false, (IMP)hook_pat_fetch, (IMP *)&orig_pat_fetch)) {
		g_pat_hooked = 1;
		rw_record_boot_hooks(RW_GRP_PAT, 1);
		if (g_store_verbose) {
			rw_log("redwood_store[%s]: hooked NSPPrivateAccessTokenFetcher\n", g_proc);
		}
	}
}

static void
install_mescal_hooks(void)
{
	static int done_ams = 0;
	static int done_ssv = 0;
	if (!done_ams &&
	    (objc_getClass("AMSMescalSession") != Nil ||
	     objc_getClass("AMSMescal") != Nil ||
	     objc_getClass("AMSMescalFairPlay") != Nil)) {
		int cnt = 0;
		cnt += rw_hook_method("AMSMescalSession", "signData:bag:error:", false,
		    (IMP)hook_mescal_session_signErr, (IMP *)&orig_mescal_session_signErr) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalSession", "signData:bag:", false,
		    (IMP)hook_mescal_session_signBag, (IMP *)&orig_mescal_session_signBag) ? 1 : 0;
		cnt += rw_hook_method("AMSMescal", "signaturePromiseFromData:type:bag:", true,
		    (IMP)hook_mescal_sigPromise, (IMP *)&orig_mescal_sigPromise) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalFairPlay", "signData:error:", false,
		    (IMP)hook_fp_signData, (IMP *)&orig_fp_signData) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalFairPlay", "initWithMescalType:logKey:error:", false,
		    (IMP)hook_fp_initType, (IMP *)&orig_fp_initType) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalFairPlay", "exchangeData:error:", false,
		    (IMP)hook_fp_exchangeData, (IMP *)&orig_fp_exchangeData) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalFairPlay", "isComplete", false,
		    (IMP)hook_fp_isComplete, (IMP *)&orig_fp_isComplete) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalFairPlay", "verifySignature:forData:error:", false,
		    (IMP)hook_fp_verifySig, (IMP *)&orig_fp_verifySig) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalFairPlay", "verifyPrimeSignature:error:", false,
		    (IMP)hook_fp_verifyPrime, (IMP *)&orig_fp_verifyPrime) ? 1 : 0;
		if (cnt > 0) {
			done_ams = 1;
			rw_record_boot_hooks(RW_GRP_MESCAL, cnt);
			if (g_store_verbose) {
				rw_log("redwood_store[%s]: mescal hooks installed (%d)\n", g_proc, cnt);
			}
		}
	}
	if (!done_ssv && g_is_store_proc && objc_getClass("SSVFairPlaySAPSession") != Nil) {
		int cnt = 0;
		cnt += rw_hook_method("SSVFairPlaySAPSession", "signatureWithData:error:", false,
		    (IMP)hook_ssv_sig_err, (IMP *)&orig_ssv_sig_err) ? 1 : 0;
		cnt += rw_hook_method("SSVFairPlaySAPSession", "_signData:error:", false,
		    (IMP)hook_ssv_isign_err, (IMP *)&orig_ssv_isign_err) ? 1 : 0;
		cnt += rw_hook_method("SSVFairPlaySAPSession", "signData:completionBlock:", false,
		    (IMP)hook_ssv_sign_comp, (IMP *)&orig_ssv_sign_comp) ? 1 : 0;
		cnt += rw_hook_method("SSVFairPlaySAPSession", "primed", false,
		    (IMP)hook_ssv_primed, (IMP *)&orig_ssv_primed) ? 1 : 0;
		if (cnt > 0) {
			done_ssv = 1;
			rw_record_boot_hooks(RW_GRP_SSV, cnt);
			if (g_store_verbose) {
				rw_log("redwood_store[%s]: SSVFairPlaySAPSession hooks installed (%d)\n", g_proc, cnt);
			}
		}
	}
	install_fp_guard_hooks();
}

/* ============================================================================
 * PART 2: App Store catalog / accountsd / icon / network compatibility
 * ============================================================================ */

static pthread_mutex_t g_token_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_token_cv = PTHREAD_COND_INITIALIZER;
static char g_api_token[1536] = "";

static void
rw_capture_api_token(NSData *data)
{
	if (data == nil || data.length < 40 || data.length > 65536) {
		return;
	}
	NSString *str = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
	if (str == nil) {
		return;
	}
	const char *body = str.UTF8String;
	if (body == NULL) {
		return;
	}
	char best[1536] = "";
	size_t best_len = 0;
	for (const char *p = body; *p != '\0'; p++) {
		if (*p == '"') {
			const char *end = strchr(p + 1, '"');
			if (end == NULL) {
				break;
			}
			size_t len = (size_t)(end - p - 1);
			if (len > best_len && len < sizeof(best)) {
				best_len = len;
				memcpy(best, p + 1, len);
				best[len] = '\0';
			}
			p = end;
		}
	}
	if (best_len > 40) {
		pthread_mutex_lock(&g_token_mu);
		bool changed = (strcmp(g_api_token, best) != 0);
		if (changed) {
			strlcpy(g_api_token, best, sizeof(g_api_token));
			pthread_cond_broadcast(&g_token_cv);
		}
		pthread_mutex_unlock(&g_token_mu);
		if (changed) {
			rw_log("redwood_store[%s]: captured storefront apiToken (%zu chars)\n", g_proc, best_len);
		}
	}
}

static id
rw_make_media_token(void)
{
	Class tokCls = objc_getClass("AMSMediaToken");
	if (tokCls == Nil) {
		return nil;
	}
	char buf[1536] = "";
	pthread_mutex_lock(&g_token_mu);
	strlcpy(buf, g_api_token, sizeof(buf));
	pthread_mutex_unlock(&g_token_mu);

	if (buf[0] == '\0') {
		return nil;
	}

	NSString *tokStr = [NSString stringWithUTF8String:buf];
	if (tokStr == nil || tokStr.length == 0) {
		return nil;
	}
	NSDate *exp = [NSDate dateWithTimeIntervalSinceNow:36000.0];
	typedef id (*rw_media_tok_init_fn_t)(__attribute__((ns_consumed)) id, SEL, id, id, double, BOOL)
	    __attribute__((ns_returns_retained));
	id alloc = ((rw_objc_alloc_fn_t)objc_msgSend)((id)tokCls, sel_registerName("alloc"));
	if (alloc == nil) {
		return nil;
	}
	return ((rw_media_tok_init_fn_t)objc_msgSend)(
	    alloc, sel_registerName("initWithString:expirationDate:lifetime:valid:"),
	    tokStr, exp, 36000.0, YES);
}

/* accountsd: initialize iTunes Store account type once on daemon queue */
static id (*orig_acd_moc)(id, SEL);
static id
hook_acd_moc(id self, SEL _cmd)
{
	static int ran = 0;
	id ctx = orig_acd_moc != NULL ? orig_acd_moc(self, _cmd) : nil;
	if (__atomic_exchange_n(&ran, 1, __ATOMIC_ACQ_REL) == 0) {
		Class initCls = objc_getClass("ACDDatabaseInitializer");
		if (initCls != Nil) {
			id alloc = ((rw_objc_alloc_fn_t)objc_msgSend)((id)initCls, sel_registerName("alloc"));
			id initr = alloc != nil ? ((rw_objc_init1_fn_t)objc_msgSend)(
			    alloc, sel_registerName("initWithDatabaseConnection:"), self) : nil;
			if (initr != nil) {
				((void (*)(id, SEL))objc_msgSend)(initr, sel_registerName("_addiTunesStoreAccountType"));
				NSError *err = nil;
				BOOL ok = ((BOOL (*)(id, SEL, NSError *__autoreleasing *))objc_msgSend)(
				    self, sel_registerName("saveWithError:"), &err);
				if (rw_store_should_tee_appstore_diag() ||
				    rw_store_should_emit_routine_console(g_store_verbose, !ok || err != nil)) {
					rw_log("redwood_store[accountsd]: _addiTunesStoreAccountType saved=%d err=%s\n",
					    ok ? 1 : 0, err ? err.localizedDescription.UTF8String : "none");
				}
			}
		}
	}
	return ctx;
}

/* Storefront synchronization & getters */
static void (*orig_ams_set_storefront)(id, SEL, id);
static void (*orig_ams_set_storefront_media)(id, SEL, id, id);
static _Thread_local int t_in_sf_hook = 0;

static NSString *
rw_get_storefront(void)
{
	pthread_mutex_lock(&g_storefront_mu);
	NSString *sf = g_storefront != nil ? [g_storefront copy] : @DEFAULT_STOREFRONT;
	pthread_mutex_unlock(&g_storefront_mu);
	return sf;
}

static bool
rw_storefront_snapshot(char *out, size_t cap)
{
	if (out == NULL || cap == 0u) {
		return false;
	}
	pthread_mutex_lock(&g_storefront_mu);
	bool synced = g_storefront_synced;
	const char *s = (g_storefront != nil && g_storefront.UTF8String != NULL)
	    ? g_storefront.UTF8String : DEFAULT_STOREFRONT;
	rw_store_copy_cstr(out, cap, s);
	pthread_mutex_unlock(&g_storefront_mu);
	return synced;
}

static void
rw_persist_runtime_storefront(const char *sf)
{
	if (!rw_storefront_is_valid(sf)) {
		return;
	}
	char tmp[128];
	int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.%d", RW_RUNTIME_STOREFRONT_PATH, (int)getpid());
	if (tn <= 0 || (size_t)tn >= sizeof(tmp)) {
		return;
	}
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd < 0) {
		return;
	}
	size_t slen = strlen(sf);
	char line[80];
	int ln = snprintf(line, sizeof(line), "%.*s\n", (int)(slen < 64u ? slen : 64u), sf);
	bool ok = false;
	if (ln > 0 && (size_t)ln < sizeof(line)) {
		ssize_t nw;
		do {
			nw = write(fd, line, (size_t)ln);
		} while (nw < 0 && errno == EINTR);
		ok = (nw == (ssize_t)ln);
	}
	(void)fchmod(fd, 0644);
	if (close(fd) != 0) {
		ok = false;
	}
	if (!ok || rename(tmp, RW_RUNTIME_STOREFRONT_PATH) != 0) {
		(void)unlink(tmp);
	}
}

static void
rw_sync_storefront(id sfObj, const char *src)
{
	if (![sfObj isKindOfClass:[NSString class]]) {
		return;
	}
	NSString *sf = [(NSString *)sfObj stringByTrimmingCharactersInSet:
	    [NSCharacterSet whitespaceAndNewlineCharacterSet]];
	const char *sfs = sf.UTF8String;
	if (!rw_storefront_is_valid(sfs)) {
		return;
	}
	bool changed = false;
	bool country_changed = false;
	char prev_buf[64] = "";
	pthread_mutex_lock(&g_storefront_mu);
	const char *cur = (g_storefront != nil && g_storefront.UTF8String != NULL)
	    ? g_storefront.UTF8String : DEFAULT_STOREFRONT;
	rw_store_copy_cstr(prev_buf, sizeof(prev_buf), cur);
	if (rw_storefront_should_sync(prev_buf, sfs, g_storefront_synced)) {
		country_changed = rw_storefront_country_differs(prev_buf, sfs);
		g_storefront = [sf copy];
		g_storefront_synced = true;
		changed = true;
	}
	pthread_mutex_unlock(&g_storefront_mu);
	if (country_changed) {
		pthread_mutex_lock(&g_token_mu);
		g_api_token[0] = '\0';
		pthread_mutex_unlock(&g_token_mu);
	}
	if (changed) {
		rw_persist_runtime_storefront(sfs);
		rw_log("redwood_store[%s]: storefront sync %s -> %s (src=%s country_chg=%d)\n",
		    g_proc, prev_buf, sfs, src != NULL ? src : "?", country_changed ? 1 : 0);
	}
}

static bool
rw_account_is_local(id acct)
{
	if (acct == nil) {
		return true;
	}
	SEL localSel = sel_registerName("ams_isLocalAccount");
	if ([acct respondsToSelector:localSel]) {
		return ((BOOL (*)(id, SEL))objc_msgSend)(acct, localSel) != NO;
	}
	return false;
}

static id
rw_resolve_storefront_value(id was, bool allow_sync_authoritative, const char *src)
{
	const char *ws = [was isKindOfClass:[NSString class]] ? [(NSString *)was UTF8String] : NULL;
	if (allow_sync_authoritative && rw_storefront_is_valid(ws)) {
		rw_sync_storefront(was, src);
		return was;
	}
	char cur_buf[64] = "";
	bool synced = rw_storefront_snapshot(cur_buf, sizeof(cur_buf));
	if (rw_storefront_should_override(ws, cur_buf, synced)) {
		return rw_get_storefront();
	}
	return was != nil ? was : rw_get_storefront();
}

static id (*orig_ams_storefront)(id, SEL);
static id
hook_ams_storefront(id self, SEL _cmd)
{
	id was = orig_ams_storefront != NULL ? orig_ams_storefront(self, _cmd) : nil;
	if (t_in_sf_hook > 0) {
		return was != nil ? was : rw_get_storefront();
	}
	t_in_sf_hook++;
	bool is_local = rw_account_is_local(self);
	id ret = rw_resolve_storefront_value(was, !is_local, "ACAccount.ams_storefront");
	t_in_sf_hook--;
	return ret;
}

static id (*orig_ams_storefront_media)(id, SEL, id);
static id
hook_ams_storefront_media(id self, SEL _cmd, id mediaType)
{
	id was = orig_ams_storefront_media != NULL ? orig_ams_storefront_media(self, _cmd, mediaType) : nil;
	if (t_in_sf_hook > 0) {
		return was != nil ? was : rw_get_storefront();
	}
	t_in_sf_hook++;
	bool is_local = rw_account_is_local(self);
	id ret = rw_resolve_storefront_value(was, !is_local, "ACAccount.ams_storefrontForMedia");
	t_in_sf_hook--;
	return ret;
}

static void
hook_ams_set_storefront(id self, SEL _cmd, id sf)
{
	if (orig_ams_set_storefront != NULL) {
		orig_ams_set_storefront(self, _cmd, sf);
	}
	if (t_in_sf_hook == 0) {
		t_in_sf_hook++;
		if (!rw_account_is_local(self)) {
			rw_sync_storefront(sf, "ACAccount.ams_setStorefront");
		}
		t_in_sf_hook--;
	}
}

static void
hook_ams_set_storefront_media(id self, SEL _cmd, id sf, id mediaType)
{
	if (orig_ams_set_storefront_media != NULL) {
		orig_ams_set_storefront_media(self, _cmd, sf, mediaType);
	}
	if (t_in_sf_hook == 0) {
		t_in_sf_hook++;
		if (!rw_account_is_local(self)) {
			rw_sync_storefront(sf, "ACAccount.ams_setStorefrontMedia");
		}
		t_in_sf_hook--;
	}
}

static id (*orig_cached_storefront)(id, SEL);
static id
hook_cached_storefront(id self, SEL _cmd)
{
	id was = orig_cached_storefront != NULL ? orig_cached_storefront(self, _cmd) : nil;
	return rw_resolve_storefront_value(was, false, "AMSBag.cachedStorefront");
}

static id (*orig_bag_storefront_fixed)(id, SEL, id);
static id
hook_bag_storefront_fixed(id self, SEL _cmd, id mediaType)
{
	id was = orig_bag_storefront_fixed != NULL ? orig_bag_storefront_fixed(self, _cmd, mediaType) : nil;
	return rw_resolve_storefront_value(was, false, "AMSBagFixed");
}

static id (*orig_bag_storefront_active)(id, SEL, id);
static id
hook_bag_storefront_active(id self, SEL _cmd, id mediaType)
{
	id was = orig_bag_storefront_active != NULL ? orig_bag_storefront_active(self, _cmd, mediaType) : nil;
	char cur_buf[64] = "";
	bool synced = rw_storefront_snapshot(cur_buf, sizeof(cur_buf));
	const char *ws = [was isKindOfClass:[NSString class]] ? [(NSString *)was UTF8String] : NULL;
	if (!synced && rw_storefront_is_valid(ws) && rw_storefront_country_differs(ws, cur_buf)) {
		rw_sync_storefront(was, "AMSBagActiveProvider");
		return was;
	}
	return rw_resolve_storefront_value(was, false, "AMSBagActive");
}

/* Deadlock & compatibility guards */
static id (*orig_fp_devtype)(id, SEL);
static id
hook_fp_devtype(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return @"REDWOOD-STORE-CLIENT";
}

/*
 * accountsd-specific -[AMSUserAgent _sharedComponentFairPlayDeviceType]:
 * 23G90 AppleMediaServices (0x1932ea7a0) formats "dt:%lu" or returns nil when
 * AMSFairPlayGetDeviceType fails (-42184). Returning nil directly suppresses the
 * -42184 FairPlay error while keeping the authentic Accounts/113 iOS/26.6.2 UA intact.
 */
static id (*orig_fp_devtype_acd)(id, SEL);
static id
hook_fp_devtype_accountsd(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return nil;
}

static id
rw_account_continue_block(id self, SEL _cmd, id block)
{
	(void)_cmd;
	if (block != nil) {
		void (^cb)(id, id) = (void (^)(id, id))block;
		cb(self, nil);
	}
	Class promiseCls = objc_getClass("AMSPromise");
	return promiseCls != Nil ? ((id (*)(id, SEL, id))objc_msgSend)(
	    (id)promiseCls, sel_registerName("promiseWithResult:"), nil) : nil;
}

static void
rw_teach_account_promise(void)
{
	static int done = 0;
	if (__atomic_load_n(&done, __ATOMIC_ACQUIRE)) {
		return;
	}
	Class acctCls = objc_getClass("ACAccount");
	if (acctCls == Nil) {
		return;
	}
	if (__atomic_exchange_n(&done, 1, __ATOMIC_ACQ_REL) != 0) {
		return;
	}
	if (class_getInstanceMethod(acctCls, sel_registerName("continueWithBlock:")) == NULL) {
		class_addMethod(acctCls, sel_registerName("continueWithBlock:"), (IMP)rw_account_continue_block, "@@:@?");
	}
	if (class_getInstanceMethod(acctCls, sel_registerName("thenWithBlock:")) == NULL) {
		class_addMethod(acctCls, sel_registerName("thenWithBlock:"), (IMP)rw_account_continue_block, "@@:@?");
	}
}

static _Thread_local int t_in_hook_acct_for_media = 0;
static id (*orig_acct_for_media)(id, SEL, id, BOOL);
static id
hook_acct_for_media(id self, SEL _cmd, id mediaType, BOOL updateSf)
{
	if (t_in_hook_acct_for_media > 0) {
		if (orig_acct_for_media != NULL) {
			return orig_acct_for_media(self, _cmd, mediaType, updateSf);
		}
		return nil;
	}
	rw_teach_account_promise();
	t_in_hook_acct_for_media++;
	if (updateSf && [self respondsToSelector:sel_registerName("ams_activeiTunesAccount")]) {
		id active = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("ams_activeiTunesAccount"));
		if (active != nil && !rw_account_is_local(active) &&
		    [active respondsToSelector:sel_registerName("ams_storefront")]) {
			id asf = ((id (*)(id, SEL))objc_msgSend)(active, sel_registerName("ams_storefront"));
			rw_sync_storefront(asf, "acctForMedia");
		}
	}
	id local = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("ams_localiTunesAccount"));
	t_in_hook_acct_for_media--;
	Class promiseCls = objc_getClass("AMSPromise");
	if (local != nil && promiseCls != Nil && [local isKindOfClass:promiseCls]) {
		return local;
	}
	if (rw_store_acct_for_media_decide(local != nil, promiseCls != Nil) == RW_LOCAL_ACCT_PROMISE_LOCAL) {
		return ((id (*)(id, SEL, id))objc_msgSend)((id)promiseCls, sel_registerName("promiseWithResult:"), local);
	}
	if (orig_acct_for_media != NULL) {
		return orig_acct_for_media(self, _cmd, mediaType, updateSf);
	}
	return nil;
}

static id (*orig_update_sf)(id, SEL, id);
static id
hook_update_sf(id self, SEL _cmd, id account)
{
	if (account != nil && [account respondsToSelector:sel_registerName("ams_storefront")]) {
		id sf = ((id (*)(id, SEL))objc_msgSend)(account, sel_registerName("ams_storefront"));
		if ([sf isKindOfClass:[NSString class]] && rw_storefront_is_valid([(NSString *)sf UTF8String])) {
			rw_sync_storefront(sf, "updateLocalSf");
			if ([self respondsToSelector:sel_registerName("ams_localiTunesAccount")] &&
			    orig_ams_set_storefront != NULL) {
				id local = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("ams_localiTunesAccount"));
				if (local != nil && local != account) {
					orig_ams_set_storefront(local, sel_registerName("ams_setStorefront:"), sf);
				}
			}
		}
	}
	Class bpCls = objc_getClass("AMSBinaryPromise");
	if (bpCls != Nil) {
		return ((id (*)(id, SEL))objc_msgSend)((id)bpCls, sel_registerName("promiseWithSuccess"));
	}
	if (orig_update_sf != NULL) {
		return orig_update_sf(self, _cmd, account);
	}
	return nil;
}

static void rw_format_error_detail(NSError *errObj, char *buf, size_t cap);

static void (*orig_asd_start_purchase)(id, SEL, id, id);
static void
hook_asd_start_purchase(id self, SEL _cmd, id purchase, id handler)
{
	long long item_id = 0;
	NSString *bidStr = nil;
	if (purchase != nil) {
		SEL itemSel = sel_registerName("itemID");
		if ([purchase respondsToSelector:itemSel]) {
			id num = ((id (*)(id, SEL))objc_msgSend)(purchase, itemSel);
			if ([num isKindOfClass:[NSNumber class]]) {
				item_id = [(NSNumber *)num longLongValue];
			}
		}
		SEL bidSel = sel_registerName("bundleID");
		if ([purchase respondsToSelector:bidSel]) {
			id bid = ((id (*)(id, SEL))objc_msgSend)(purchase, bidSel);
			if ([bid isKindOfClass:[NSString class]]) {
				bidStr = (NSString *)bid;
			}
		}
	}
	const char *bundle = (bidStr != nil && bidStr.UTF8String != NULL && bidStr.UTF8String[0] != '\0')
	    ? bidStr.UTF8String : "nil";
	rw_log("redwood_store[%s]: ASDPurchaseManager startPurchase item=%lld bundle=%s\n",
	    g_proc, item_id, bundle);
	id effHandler = handler;
	if (handler != nil) {
		void (^origCb)(id, id) = [(void (^)(id, id))handler copy];
		void (^wrapped)(id, id) = ^(id res, id err) {
			NSError *errObj = [err isKindOfClass:[NSError class]] ? (NSError *)err : nil;
			char detail[256] = "";
			if (errObj != nil) {
				rw_format_error_detail(errObj, detail, sizeof(detail));
			}
			rw_log("redwood_store[%s]: ASDPurchaseManager startPurchase done item=%lld bundle=%s res=%d err=%s:%ld %.140s %s\n",
			    g_proc, item_id, bundle, res != nil ? 1 : 0,
			    (errObj != nil && errObj.domain.UTF8String != NULL) ? errObj.domain.UTF8String : "none",
			    errObj != nil ? (long)errObj.code : 0L,
			    (errObj != nil && errObj.localizedDescription.UTF8String != NULL) ? errObj.localizedDescription.UTF8String : "",
			    detail);
			origCb(res, err);
		};
		effHandler = wrapped;
	}
	if (orig_asd_start_purchase != NULL) {
		orig_asd_start_purchase(self, _cmd, purchase, effHandler);
	}
}

static uint32_t g_ams_purch_diag_cnt = 0u;
static id (*orig_ams_perform_purchase)(id, SEL);
static id
hook_ams_perform_purchase(id self, SEL _cmd)
{
	int has_acct = 0;
	int is_free = -1;
	int has_bp = 0;
	unsigned long long dsid_v = 0ULL;
	const char *delCls = "nil";
	int del_dlg = 0, del_auth = 0, del_eng = 0;
	int ui_flag = -1, req_acct = -1;
	SEL infoSel = sel_registerName("purchaseInfo");
	id info = (self != nil && [self respondsToSelector:infoSel])
	    ? ((id (*)(id, SEL))objc_msgSend)(self, infoSel) : nil;
	if (info != nil) {
		SEL acctSel = sel_registerName("account");
		if ([info respondsToSelector:acctSel]) {
			id acct = ((id (*)(id, SEL))objc_msgSend)(info, acctSel);
			has_acct = (acct != nil) ? 1 : 0;
			SEL dsidSel = sel_registerName("ams_DSID");
			if (acct != nil && [acct respondsToSelector:dsidSel]) {
				id dv = ((id (*)(id, SEL))objc_msgSend)(acct, dsidSel);
				if ([dv respondsToSelector:@selector(unsignedLongLongValue)]) {
					dsid_v = [dv unsignedLongLongValue];
				}
			}
		}
		SEL freeSel = sel_registerName("isFree");
		if ([info respondsToSelector:freeSel]) {
			is_free = ((BOOL (*)(id, SEL))objc_msgSend)(info, freeSel) ? 1 : 0;
		}
		SEL bpSel = sel_registerName("buyParams");
		if ([info respondsToSelector:bpSel]) {
			has_bp = (((id (*)(id, SEL))objc_msgSend)(info, bpSel) != nil) ? 1 : 0;
		}
		if ([info respondsToSelector:sel_registerName("delegate")]) {
			id del = ((id (*)(id, SEL))objc_msgSend)(info, sel_registerName("delegate"));
			if (del != nil) {
				delCls = object_getClassName(del);
				del_dlg = [del respondsToSelector:sel_registerName("purchase:handleDialogRequest:completion:")] ? 1 : 0;
				del_auth = [del respondsToSelector:sel_registerName("purchase:handleAuthenticateRequest:completion:")] ? 1 : 0;
				del_eng = [del respondsToSelector:sel_registerName("purchase:handleEngagementRequest:completion:")] ? 1 : 0;
			}
		}
		if ([info respondsToSelector:sel_registerName("purchase")]) {
			id p = ((id (*)(id, SEL))objc_msgSend)(info, sel_registerName("purchase"));
			if (p != nil) {
				if ([p respondsToSelector:sel_registerName("isUserInitiated")]) {
					ui_flag = ((BOOL (*)(id, SEL))objc_msgSend)(p, sel_registerName("isUserInitiated")) ? 1 : 0;
				}
				if ([p respondsToSelector:sel_registerName("requiresAccount")]) {
					req_acct = ((BOOL (*)(id, SEL))objc_msgSend)(p, sel_registerName("requiresAccount")) ? 1 : 0;
				}
			}
		}
	}
	uint32_t seq = __atomic_fetch_add(&g_ams_purch_diag_cnt, 1u, __ATOMIC_RELAXED);
	if (seq == 0u && self != nil) {
		unsigned int mc = 0u;
		Method *ml = class_copyMethodList([self class], &mc);
		NSMutableString *ms = [NSMutableString string];
		for (unsigned int i = 0u; i < mc; i++) {
			const char *sn = sel_getName(method_getName(ml[i]));
			if (sn != NULL && (strstr(sn, "Payment") != NULL || strstr(sn, "Sheet") != NULL ||
			    strstr(sn, "Dialog") != NULL || strstr(sn, "Auth") != NULL || strstr(sn, "Prompt") != NULL)) {
				if (ms.length > 0u) [ms appendString:@","];
				[ms appendFormat:@"%s", sn];
			}
		}
		if (ml != NULL) free(ml);
		rw_log("redwood_store[%s]: %s methods=[%.240s]\n",
		    g_proc, object_getClassName(self), ms.UTF8String != NULL ? ms.UTF8String : "");
	}
	rw_log("redwood_store[%s]: AMSPurchaseTask performPurchase acct=%d dsid=%llu free=%d bp=%d del=%.48s(%d,%d,%d) ui=%d ra=%d\n",
	    g_proc, has_acct, dsid_v, is_free, has_bp, delCls, del_dlg, del_auth, del_eng, ui_flag, req_acct);
	id prom = orig_ams_perform_purchase != NULL ? orig_ams_perform_purchase(self, _cmd) : nil;
	if (prom != nil && [prom respondsToSelector:sel_registerName("addFinishBlock:")]) {
		void (^finishCb)(id, id) = ^(id res, id err) {
			NSError *errObj = [err isKindOfClass:[NSError class]] ? (NSError *)err : nil;
			char detail[256] = "";
			if (errObj != nil) {
				rw_format_error_detail(errObj, detail, sizeof(detail));
			}
			rw_log("redwood_store[%s]: AMSPurchaseTask done res=%d err=%s:%ld %.140s %s\n",
			    g_proc, res != nil ? 1 : 0,
			    (errObj != nil && errObj.domain.UTF8String != NULL) ? errObj.domain.UTF8String : "none",
			    errObj != nil ? (long)errObj.code : 0L,
			    (errObj != nil && errObj.localizedDescription.UTF8String != NULL) ? errObj.localizedDescription.UTF8String : "",
			    detail);
		};
		((void (*)(id, SEL, id))objc_msgSend)(prom, sel_registerName("addFinishBlock:"), finishCb);
	}
	return prom;
}

static NSString *rw_anisette_configured_url(void);
static void rw_dd_capture_purchase_bag(id bag);

static id (*orig_ams_encode_purchase)(id, SEL);
static id
hook_ams_encode_purchase(id self, SEL _cmd)
{
	int has_acct = 0;
	int is_free = -1;
	int has_bp = 0;
	int stripped_thin = 0;
	SEL bagSel = sel_registerName("bag");
	if (g_is_appstored && self != nil && [self respondsToSelector:bagSel]) {
		id bag = ((id (*)(id, SEL))objc_msgSend)(self, bagSel);
		if (bag != nil) {
			rw_dd_capture_purchase_bag(bag);
		}
	}
	SEL infoSel = sel_registerName("purchaseInfo");
	id info = (self != nil && [self respondsToSelector:infoSel])
	    ? ((id (*)(id, SEL))objc_msgSend)(self, infoSel) : nil;
	if (info != nil) {
		SEL acctSel = sel_registerName("account");
		if ([info respondsToSelector:acctSel]) {
			has_acct = (((id (*)(id, SEL))objc_msgSend)(info, acctSel) != nil) ? 1 : 0;
		}
		SEL freeSel = sel_registerName("isFree");
		if ([info respondsToSelector:freeSel]) {
			is_free = ((BOOL (*)(id, SEL))objc_msgSend)(info, freeSel) ? 1 : 0;
		}
		SEL bpSel = sel_registerName("buyParams");
		if ([info respondsToSelector:bpSel]) {
			has_bp = (((id (*)(id, SEL))objc_msgSend)(info, bpSel) != nil) ? 1 : 0;
		}
		/* v58-wave12: Mirror 23G90 appstored universal-variant path ("Requesting universal variant,
		 * not adding thinning headers") BEFORE AMSMescal signs the native buyProduct request. */
		NSString *baseStr = g_is_appstored ? rw_anisette_configured_url() : nil;
		bool loopback = (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String));
		SEL ahSel = sel_registerName("additionalHeaders");
		SEL setAhSel = sel_registerName("setAdditionalHeaders:");
		if (loopback && [info respondsToSelector:ahSel] && [info respondsToSelector:setAhSel]) {
			id ahObj = ((id (*)(id, SEL))objc_msgSend)(info, ahSel);
			if ([ahObj isKindOfClass:[NSDictionary class]] && [(NSDictionary *)ahObj count] > 0) {
				NSDictionary *ah = (NSDictionary *)ahObj;
				NSMutableDictionary *cleanAh = [NSMutableDictionary dictionaryWithCapacity:ah.count];
				char strippedNames[128] = "";
				size_t spos = 0u;
				for (id k in ah) {
					if ([k isKindOfClass:[NSString class]] &&
					    rw_dd_is_thinning_header([(NSString *)k UTF8String])) {
						char kn[64];
						if (rw_dd_sanitize_key_name([(NSString *)k UTF8String], kn, sizeof(kn))) {
							size_t kl = strlen(kn);
							if (spos + kl + 2u < sizeof(strippedNames)) {
								if (spos > 0u) strippedNames[spos++] = ',';
								memcpy(strippedNames + spos, kn, kl);
								spos += kl;
								strippedNames[spos] = '\0';
							}
						}
						stripped_thin++;
						continue;
					}
					cleanAh[k] = ah[k];
				}
				if (stripped_thin > 0) {
					((void (*)(id, SEL, id))objc_msgSend)(info, setAhSel, cleanAh);
					rw_log("redwood_store[%s]: AMSPurchaseRequestEncoder stripped thinning headers (%d: %s)\n",
					    g_proc, stripped_thin, strippedNames[0] ? strippedNames : "unknown");
				}
			}
		}
	}
	rw_log("redwood_store[%s]: AMSPurchaseRequestEncoder encodeRequest acct=%d free=%d bp=%d thin_strip=%d\n",
	    g_proc, has_acct, is_free, has_bp, stripped_thin);
	return orig_ams_encode_purchase != NULL ? orig_ams_encode_purchase(self, _cmd) : nil;
}

static void (*orig_add_cookies4)(id, SEL, id, id, id, BOOL);
static void
hook_add_cookies4(id self, SEL _cmd, id account, id client, id bag, BOOL cleanup)
{
	/* Only skip anonymous/local catalog account to avoid accountsd deadlock; pass real signed-in Apple IDs through! */
	if (account == nil) {
		return;
	}
	SEL localSel = sel_registerName("ams_isLocalAccount");
	if ([account respondsToSelector:localSel] &&
	    ((BOOL (*)(id, SEL))objc_msgSend)(account, localSel)) {
		return;
	}
	if (orig_add_cookies4 != NULL) {
		orig_add_cookies4(self, _cmd, account, client, bag, cleanup);
	}
}

static BOOL
hook_no_remote_signing(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return NO;
}

/* Network request hooks: disable AppSSO & HTTP/3 + QUIC across Store/Auth/iCloud */
static void
rw_apply_request_flags(id req, NSURL *url)
{
	(void)url;
	if (req == nil) {
		return;
	}
	SEL ssoSel = sel_registerName("set_preventsAppSSO:");
	if ([req respondsToSelector:ssoSel]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(req, ssoSel, YES);
	}
	SEL h3Sel = sel_registerName("setAssumesHTTP3Capable:");
	if ([req respondsToSelector:h3Sel]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(req, h3Sel, NO);
	}
	SEL h3PrivSel = sel_registerName("set_assumesHTTP3Capable:");
	if ([req respondsToSelector:h3PrivSel]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(req, h3PrivSel, NO);
	}
	SEL quicSel = sel_registerName("set_allowsQUIC:");
	if ([req respondsToSelector:quicSel]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(req, quicSel, NO);
	}
	if (g_is_akd) {
		SEL pipeSel = sel_registerName("setHTTPShouldUsePipelining:");
		if ([req respondsToSelector:pipeSel]) {
			((void (*)(id, SEL, BOOL))objc_msgSend)(req, pipeSel, NO);
		}
	}
}

static void
rw_apply_session_cfg_http3_optout(id cfg)
{
	if (cfg == nil) {
		return;
	}
	SEL setAllowsH3 = sel_registerName("set_allowsHTTP3:");
	if ([cfg respondsToSelector:setAllowsH3]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(cfg, setAllowsH3, NO);
	}
	SEL setAllowsQUIC = sel_registerName("set_allowsQUIC:");
	if ([cfg respondsToSelector:setAllowsQUIC]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(cfg, setAllowsQUIC, NO);
	}
	if (g_is_akd) {
		SEL setPipe = sel_registerName("setHTTPShouldUsePipelining:");
		if ([cfg respondsToSelector:setPipe]) {
			((void (*)(id, SEL, BOOL))objc_msgSend)(cfg, setPipe, NO);
		}
		SEL setCache = sel_registerName("setRequestCachePolicy:");
		if ([cfg respondsToSelector:setCache]) {
			((void (*)(id, SEL, NSUInteger))objc_msgSend)(cfg, setCache, (NSUInteger)NSURLRequestReloadIgnoringLocalCacheData);
		}
	}
}

static id (*orig_urlcfg_default)(id, SEL);
static id
hook_urlcfg_default(id self, SEL _cmd)
{
	id cfg = orig_urlcfg_default != NULL ? orig_urlcfg_default(self, _cmd) : nil;
	rw_apply_session_cfg_http3_optout(cfg);
	return cfg;
}

static id (*orig_urlcfg_ephemeral)(id, SEL);
static id
hook_urlcfg_ephemeral(id self, SEL _cmd)
{
	id cfg = orig_urlcfg_ephemeral != NULL ? orig_urlcfg_ephemeral(self, _cmd) : nil;
	rw_apply_session_cfg_http3_optout(cfg);
	return cfg;
}

static id (*orig_urlcfg_background)(id, SEL, id);
static id
hook_urlcfg_background(id self, SEL _cmd, id identifier)
{
	id cfg = orig_urlcfg_background != NULL ? orig_urlcfg_background(self, _cmd, identifier) : nil;
	rw_apply_session_cfg_http3_optout(cfg);
	return cfg;
}

/* ARC-safe init ABI: consumes +1 self and returns +1 retained without autorelease churn */
typedef id (*rw_mreq_init_fn_t)(__attribute__((ns_consumed)) id, SEL, NSURL *,
    NSURLRequestCachePolicy, NSTimeInterval) __attribute__((ns_returns_retained));
static rw_mreq_init_fn_t orig_mreq_initURL;
__attribute__((ns_returns_retained))
static id
hook_mreq_initURL(__attribute__((ns_consumed)) id self, SEL _cmd, NSURL *url,
    NSURLRequestCachePolicy policy, NSTimeInterval timeout)
{
	id r = orig_mreq_initURL != NULL ? orig_mreq_initURL(self, _cmd, url, policy, timeout) : nil;
	rw_apply_request_flags(r, url);
	return r;
}

static void (*orig_mreq_setURL)(id, SEL, NSURL *);
static void
hook_mreq_setURL(id self, SEL _cmd, NSURL *url)
{
	if (orig_mreq_setURL != NULL) {
		orig_mreq_setURL(self, _cmd, url);
	}
	rw_apply_request_flags(self, url);
}

static NSString *rw_anisette_configured_url(void);
static NSDictionary *rw_fetch_anisette_headers(void);
static NSDictionary *rw_fetch_store_amd_ex(NSString *__autoreleasing *storeGuidOut);
static NSData *rw_sapd_sign(NSData *data);
static void rw_dd_capture_buy_resp_diag(NSData *data, long httpStatus);

static char kRwTaskRecvBufKey;
static char kRwTaskReqDsidKey;
static pthread_mutex_t g_task_recv_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_auth_native_dsid_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_last_auth_native_x_dsid = 0ULL;

#define RW_TASK_RECV_BUF_MAX 16384u

static uint64_t
rw_obj_to_dsid_u64(id obj)
{
	if ([obj isKindOfClass:[NSNumber class]]) {
		long long sv = [(NSNumber *)obj longLongValue];
		if (sv <= 0LL) {
			return 0ULL;
		}
		uint64_t uv = [(NSNumber *)obj unsignedLongLongValue];
		return rw_dsid_is_valid(uv) ? uv : 0ULL;
	}
	if ([obj isKindOfClass:[NSString class]]) {
		const char *s = [(NSString *)obj UTF8String];
		uint64_t uv = 0ULL;
		if (rw_dsid_parse_strict(s, &uv)) {
			return uv;
		}
	}
	return 0ULL;
}

static bool
rw_is_acd_auth_url(NSURL *u)
{
	if (!g_is_accountsd || u == nil || u.host == nil) {
		return false;
	}
	const char *hs = u.host.UTF8String;
	if (hs == NULL) {
		return false;
	}
	if (rw_store_str_eq_ci(hs, "auth.itunes.apple.com")) {
		return true;
	}
	const char *ps = u.path.UTF8String;
	return rw_auth_is_buy_host_ci(hs) && ps != NULL &&
	    rw_auth_is_configurator_auth_path(ps);
}

/*
 * accountsd MZAuth /auth/v1/native compatibility rewrite:
 * Strictly scoped to g_is_accountsd + active anisette_url + POST https://auth.itunes.apple.com/auth/v1/native.
 * Supports mac-pet (default on ENOENT), configurator (credentialSource=0 password logins only),
 * itunes-ua, and fast.
 */
static volatile int g_auth_native_log_cnt = 0;
static uint32_t g_auth_cfg_skip_log_cnt = 0u;
static uint32_t g_auth_cfg_promo_log_cnt = 0u;
static void rw_auth_cfg_enforce_allowlist(NSMutableURLRequest *mreq, NSURLRequest *cookieSourceReq, NSString *fallbackSig);

static NSData *rw_anisette_loopback_req(NSString *method, NSString *pathSuffix, NSString *contentType,
    NSData *reqBody, long *statusOut);
static id rw_dd_find_itunes_account(uint64_t dsid);
static uint64_t rw_account_extract_dsid(id account);

static void
rw_mem_zeroize(void *ptr, size_t len)
{
	if (ptr == NULL || len == 0u) {
		return;
	}
	volatile uint8_t *p = (volatile uint8_t *)ptr;
	while (len-- > 0u) {
		*p++ = 0u;
	}
}

static uint64_t
rw_cfg_fnv64_pair(const char *a, const char *b)
{
	uint64_t h = 14695981039346656037ULL;
	if (a != NULL) {
		for (size_t i = 0u; a[i] != '\0'; i++) {
			h ^= (uint8_t)a[i];
			h *= 1099511628211ULL;
		}
	}
	h ^= 0xffu;
	h *= 1099511628211ULL;
	if (b != NULL) {
		for (size_t i = 0u; b[i] != '\0'; i++) {
			h ^= (uint8_t)b[i];
			h *= 1099511628211ULL;
		}
	}
	return h;
}

static pthread_mutex_t g_cfg_sub_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_cfg_sub_last_fp = 0ULL;
static int64_t g_cfg_sub_last_ms = 0LL;

static NSString *
rw_cfg_resolve_apple_id(id objOrNil, uint64_t *dsidInOut)
{
	uint64_t dsid = (dsidInOut != NULL) ? *dsidInOut : 0ULL;
	NSString *aid = nil;
	if (objOrNil != nil) {
		SEL userSels[3] = {
			sel_registerName("username"),
			sel_registerName("appleId"),
			sel_registerName("appleID"),
		};
		for (size_t i = 0u; i < 3u && aid.length == 0u; i++) {
			if ([objOrNil respondsToSelector:userSels[i]]) {
				id v = ((id (*)(id, SEL))objc_msgSend)(objOrNil, userSels[i]);
				if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0u) {
					aid = (NSString *)v;
				}
			}
		}
		if (dsid == 0ULL) {
			SEL dsidSels[2] = { sel_registerName("DSID"), sel_registerName("ams_DSID") };
			for (size_t i = 0u; i < 2u && dsid == 0ULL; i++) {
				if ([objOrNil respondsToSelector:dsidSels[i]]) {
					id dv = ((id (*)(id, SEL))objc_msgSend)(objOrNil, dsidSels[i]);
					dsid = rw_obj_to_dsid_u64(dv);
				}
			}
		}
		if (aid.length == 0u && [objOrNil respondsToSelector:sel_registerName("account")]) {
			id acct = ((id (*)(id, SEL))objc_msgSend)(objOrNil, sel_registerName("account"));
			if (acct != nil) {
				if (dsid == 0ULL) {
					dsid = rw_account_extract_dsid(acct);
				}
				if ([acct respondsToSelector:sel_registerName("username")]) {
					id u = ((id (*)(id, SEL))objc_msgSend)(acct, sel_registerName("username"));
					if ([u isKindOfClass:[NSString class]] && [(NSString *)u length] > 0u) {
						aid = (NSString *)u;
					}
				}
			}
		}
	}
	if (aid.length == 0u) {
		id itunesAcct = rw_dd_find_itunes_account(dsid);
		if (itunesAcct != nil) {
			if (dsid == 0ULL) {
				dsid = rw_account_extract_dsid(itunesAcct);
			}
			if ([itunesAcct respondsToSelector:sel_registerName("username")]) {
				id u = ((id (*)(id, SEL))objc_msgSend)(itunesAcct, sel_registerName("username"));
				if ([u isKindOfClass:[NSString class]] && [(NSString *)u length] > 0u) {
					aid = (NSString *)u;
				}
			}
		}
	}
	if (aid.length == 0u) {
		Class storeCls = objc_getClass("ACAccountStore");
		SEL defSel = sel_registerName("defaultStore");
		SEL aaSel = sel_registerName("aa_primaryAppleAccount");
		if (storeCls != Nil && [(id)storeCls respondsToSelector:defSel]) {
			id st = ((id (*)(id, SEL))objc_msgSend)((id)storeCls, defSel);
			if (st != nil && [st respondsToSelector:aaSel]) {
				id aa = ((id (*)(id, SEL))objc_msgSend)(st, aaSel);
				if (aa != nil && [aa respondsToSelector:sel_registerName("username")]) {
					id u = ((id (*)(id, SEL))objc_msgSend)(aa, sel_registerName("username"));
					if ([u isKindOfClass:[NSString class]] && [(NSString *)u length] > 0u) {
						aid = (NSString *)u;
					}
				}
			}
		}
	}
	if (dsidInOut != NULL) {
		*dsidInOut = dsid;
	}
	return aid;
}

static void rw_load_storefront(void);

static void
rw_cfg_auth_submit_ram_cred(
    NSString *appleId,
    NSString *password,
    uint64_t dsidHint,
    NSString *storefrontHint,
    long credSource,
    bool isSilent,
    const char *srcTag)
{
	NSString *baseStr = rw_anisette_configured_url();
	if (baseStr == nil || !rw_anisette_is_loopback_url(baseStr.UTF8String)) {
		return;
	}
	const char *aidC = (appleId != nil) ? appleId.UTF8String : NULL;
	const char *pwC = (password != nil) ? password.UTF8String : NULL;
	if (!rw_cfg_auth_should_submit_cred(aidC, pwC, credSource, isSilent)) {
		return;
	}

	uint64_t fp = rw_cfg_fnv64_pair(aidC, pwC);
	int64_t nowMs = rw_monotonic_ms();
	pthread_mutex_lock(&g_cfg_sub_mu);
	if (g_cfg_sub_last_fp == fp && (nowMs - g_cfg_sub_last_ms) < 3000LL) {
		pthread_mutex_unlock(&g_cfg_sub_mu);
		return;
	}
	g_cfg_sub_last_fp = fp;
	g_cfg_sub_last_ms = nowMs;
	pthread_mutex_unlock(&g_cfg_sub_mu);

	bool hasValidHint = (storefrontHint.length > 0u &&
	    rw_storefront_is_valid(storefrontHint.UTF8String));
	if (!hasValidHint) {
		rw_load_storefront();
	}
	NSString *effSf = hasValidHint ? storefrontHint : rw_get_storefront();
	NSMutableData *jsonMut = nil;
	@autoreleasepool {
		NSMutableDictionary *payload = [NSMutableDictionary dictionaryWithDictionary:@{
			@"apple_id": appleId,
			@"password": password,
		}];
		if (dsidHint > 0ULL) {
			payload[@"dsid"] = @(dsidHint);
		}
		if (effSf.length > 0u) {
			payload[@"storefront"] = effSf;
		}
		NSData *jd = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
		if (jd.length > 0u) {
			jsonMut = [jd mutableCopy];
		}
	}
	if (jsonMut == nil || jsonMut.length == 0u) {
		return;
	}
	const char *tagCopy = (srcTag != NULL) ? srcTag : "unknown";
	dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
		long st = 0L;
		(void)rw_anisette_loopback_req(@"POST", @"/store/cfg_auth", @"application/json", jsonMut, &st);
		rw_mem_zeroize(jsonMut.mutableBytes, (size_t)jsonMut.length);
		rw_log("redwood_store[%s]: cfg_auth submit src=%s dsid=%llu http=%ld\n",
		    g_proc, tagCopy, (unsigned long long)dsidHint, st);
	});
}

#define RW_AK_RAM_PW_SLOTS 4u
typedef struct {
	uintptr_t ctx_ptr;
	uint64_t dsid;
	int64_t ts_ms;
	char apple_id[260];
	char password[516];
	bool used;
} rw_ak_ram_pw_slot_t;

static pthread_mutex_t g_ak_ram_pw_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_ak_ram_pw_slot_t g_ak_ram_pw_slots[RW_AK_RAM_PW_SLOTS];

static void
rw_ak_ram_pw_store(id ctx, NSString *appleId, NSString *password, uint64_t dsid)
{
	if (password == nil || password.UTF8String == NULL || password.UTF8String[0] == '\0') {
		return;
	}
	const char *pwC = password.UTF8String;
	size_t pwLen = strlen(pwC);
	if (pwLen == 0u || pwLen >= sizeof(g_ak_ram_pw_slots[0].password)) {
		return;
	}
	const char *aidC = (appleId != nil && appleId.UTF8String != NULL) ? appleId.UTF8String : "";
	size_t aidLen = strlen(aidC);
	if (aidLen >= sizeof(g_ak_ram_pw_slots[0].apple_id)) {
		aidLen = 0u;
		aidC = "";
	}

	uintptr_t ptr = (ctx != nil) ? (uintptr_t)(__bridge void *)ctx : 0u;
	int64_t nowMs = rw_monotonic_ms();
	pthread_mutex_lock(&g_ak_ram_pw_mu);
	size_t dstIdx = 0u;
	int64_t oldestTs = INT64_MAX;
	for (size_t i = 0u; i < RW_AK_RAM_PW_SLOTS; i++) {
		rw_ak_ram_pw_slot_t *s = &g_ak_ram_pw_slots[i];
		if (s->used && ptr != 0u && s->ctx_ptr == ptr) {
			dstIdx = i;
			break;
		}
		if (!s->used) {
			dstIdx = i;
			break;
		}
		if (s->ts_ms < oldestTs) {
			oldestTs = s->ts_ms;
			dstIdx = i;
		}
	}
	rw_ak_ram_pw_slot_t *dst = &g_ak_ram_pw_slots[dstIdx];
	rw_mem_zeroize(dst, sizeof(*dst));
	dst->ctx_ptr = ptr;
	dst->dsid = dsid;
	dst->ts_ms = nowMs;
	if (aidLen > 0u) {
		memcpy(dst->apple_id, aidC, aidLen + 1u);
	}
	memcpy(dst->password, pwC, pwLen + 1u);
	dst->used = true;
	pthread_mutex_unlock(&g_ak_ram_pw_mu);
}

static bool
rw_ak_ram_pw_consume(id ctx, NSString *__autoreleasing *appleIdOut,
    NSString *__autoreleasing *pwOut, uint64_t *dsidOut)
{
	if (appleIdOut != NULL) *appleIdOut = nil;
	if (pwOut != NULL) *pwOut = nil;
	uintptr_t ptr = (ctx != nil) ? (uintptr_t)(__bridge void *)ctx : 0u;
	int64_t nowMs = rw_monotonic_ms();
	bool found = false;

	pthread_mutex_lock(&g_ak_ram_pw_mu);
	size_t bestIdx = RW_AK_RAM_PW_SLOTS;
	int64_t bestTs = -1LL;
	for (size_t i = 0u; i < RW_AK_RAM_PW_SLOTS; i++) {
		rw_ak_ram_pw_slot_t *s = &g_ak_ram_pw_slots[i];
		if (!s->used) {
			continue;
		}
		if ((nowMs - s->ts_ms) > 120000LL) {
			rw_mem_zeroize(s, sizeof(*s));
			continue;
		}
		if (ptr != 0u && s->ctx_ptr == ptr) {
			bestIdx = i;
			break;
		}
		if (ptr == 0u && s->ts_ms > bestTs) {
			bestTs = s->ts_ms;
			bestIdx = i;
		}
	}
	if (bestIdx < RW_AK_RAM_PW_SLOTS) {
		rw_ak_ram_pw_slot_t *s = &g_ak_ram_pw_slots[bestIdx];
		if (pwOut != NULL && s->password[0] != '\0') {
			*pwOut = [NSString stringWithUTF8String:s->password];
		}
		if (appleIdOut != NULL && s->apple_id[0] != '\0') {
			*appleIdOut = [NSString stringWithUTF8String:s->apple_id];
		}
		if (dsidOut != NULL && *dsidOut == 0ULL && s->dsid > 0ULL) {
			*dsidOut = s->dsid;
		}
		rw_mem_zeroize(s, sizeof(*s));
		found = (pwOut == NULL || *pwOut != nil);
	}
	pthread_mutex_unlock(&g_ak_ram_pw_mu);
	return found;
}

static NSString *
rw_ak_ctx_copy_password(id ctx)
{
	if (ctx == nil) {
		return nil;
	}
	SEL sels[2] = { sel_registerName("password"), sel_registerName("_password") };
	for (size_t i = 0u; i < 2u; i++) {
		if ([ctx respondsToSelector:sels[i]]) {
			id pw = ((id (*)(id, SEL))objc_msgSend)(ctx, sels[i]);
			if ([pw isKindOfClass:[NSString class]] && [(NSString *)pw length] > 0u) {
				return (NSString *)pw;
			}
		}
	}
	return nil;
}

static void
rw_ak_ctx_try_submit(id ctx, NSError *errIfDone, const char *srcTag)
{
	if (errIfDone != nil) {
		return;
	}
	uint64_t dsid = 0ULL;
	NSString *pw = rw_ak_ctx_copy_password(ctx);
	NSString *aid = rw_cfg_resolve_apple_id(ctx, &dsid);
	if (pw.length == 0u) {
		NSString *cachedAid = nil;
		if (rw_ak_ram_pw_consume(ctx, &cachedAid, &pw, &dsid) && aid.length == 0u) {
			aid = cachedAid;
		}
	} else {
		/* Consume any matching slot so plaintext does not linger in g_ak_ram_pw_slots */
		(void)rw_ak_ram_pw_consume(ctx, NULL, NULL, NULL);
	}
	if (aid.length == 0u) {
		aid = rw_cfg_resolve_apple_id(nil, &dsid);
	}
	if (aid.length > 0u && pw.length > 0u) {
		rw_cfg_auth_submit_ram_cred(aid, pw, dsid, nil, 0L, false, srcTag);
	}
}

static bool
rw_rewrite_auth_body_plist(
    NSMutableURLRequest *mreq,
    NSString *storeGuid,
    rw_auth_native_mode_t bodyMode,
    int *guidLenOut,
    int *serialStrippedOut,
    int *sigResignedOut,
    NSString *__autoreleasing *dsidOut)
{
	if (guidLenOut != NULL) *guidLenOut = 0;
	if (serialStrippedOut != NULL) *serialStrippedOut = 0;
	if (sigResignedOut != NULL) *sigResignedOut = 0;
	if (dsidOut != NULL) *dsidOut = nil;
	if (mreq == nil) {
		return false;
	}
	NSData *origBody = mreq.HTTPBody;
	if (origBody == nil || origBody.length == 0u) {
		return false;
	}
	id parsed = [NSPropertyListSerialization propertyListWithData:origBody
	                                                      options:NSPropertyListMutableContainersAndLeaves
	                                                       format:NULL
	                                                        error:nil];
	if (![parsed isKindOfClass:[NSMutableDictionary class]]) {
		return false;
	}
	NSMutableDictionary *bd = (NSMutableDictionary *)parsed;
	if (dsidOut != NULL) {
		uint64_t dv = rw_obj_to_dsid_u64(bd[@"dsid"] ?: bd[@"dsPersonId"]);
		if (dv > 0ULL) {
			*dsidOut = [NSString stringWithFormat:@"%llu", (unsigned long long)dv];
		}
	}
	int stripped = 0;
	if (bd[@"serialNumber"] != nil) {
		[bd removeObjectForKey:@"serialNumber"];
		stripped = 1;
	}
	if (storeGuid != nil && storeGuid.length > 0u) {
		bd[@"guid"] = storeGuid;
	}
	if (bodyMode == RW_AUTH_NATIVE_MAC_PET) {
		bd[@"createSession"] = @YES;
		bd[@"rmp"] = @"0";
		bd[@"deviceOffersCheck"] = @"true";
	} else if (bodyMode == RW_AUTH_NATIVE_CONFIGURATOR) {
		bd[@"credentialSource"] = @0;
		bd[@"attempt"] = @"1";
		bd[@"why"] = @"signIn";
		bd[@"createSession"] = @YES;
		bd[@"rmp"] = @"0";
		bd[@"deviceOffersCheck"] = @"true";
		bd[@"isSilentAuthentication"] = @NO;
		bd[@"passwordSettings"] = @{ @"free": @"always", @"paid": @"always" };
	}
	id gv = bd[@"guid"];
	int glen = [gv isKindOfClass:[NSString class]] ? (int)[(NSString *)gv length] : 0;
	NSData *newBody = [NSPropertyListSerialization dataWithPropertyList:bd
	                                                           format:NSPropertyListXMLFormat_v1_0
	                                                          options:0
	                                                            error:nil];
	if (newBody == nil || newBody.length == 0u) {
		return false;
	}
	/* Sign newBody BEFORE committing HTTPBody so sapd failure never leaves a stale signature. */
	NSData *sig = rw_sapd_sign(newBody);
	if (sig == nil || sig.length == 0u) {
		return false;
	}
	NSString *sigB64 = [sig base64EncodedStringWithOptions:0];
	if (sigB64 == nil || sigB64.length == 0u) {
		return false;
	}
	mreq.HTTPBody = newBody;
	[mreq setValue:nil forHTTPHeaderField:@"Content-Length"];
	NSString *ct = [mreq valueForHTTPHeaderField:@"Content-Type"];
	if (ct == nil || ct.length == 0u) {
		[mreq setValue:@"application/x-apple-plist" forHTTPHeaderField:@"Content-Type"];
	}
	[mreq setValue:sigB64 forHTTPHeaderField:@"X-Apple-ActionSignature"];
	if (guidLenOut != NULL) *guidLenOut = glen;
	if (serialStrippedOut != NULL) *serialStrippedOut = stripped;
	if (sigResignedOut != NULL) *sigResignedOut = 1;
	return true;
}

static void
rw_auth_native_strip_adi_headers(NSMutableURLRequest *mreq)
{
	if (mreq == nil) {
		return;
	}
	NSDictionary<NSString *, NSString *> *hdrs = mreq.allHTTPHeaderFields;
	if (hdrs == nil || hdrs.count == 0u) {
		return;
	}
	NSArray<NSString *> *keys = [hdrs allKeys];
	for (NSString *k in keys) {
		if ([k isKindOfClass:[NSString class]] && k.UTF8String != NULL &&
		    rw_auth_native_is_adi_header(k.UTF8String)) {
			[mreq setValue:nil forHTTPHeaderField:k];
		}
	}
}

static void
rw_auth_native_hdr_presence(NSMutableURLRequest *mreq, int *amdOut, int *imdOut)
{
	int hasAmd = 0;
	int hasImd = 0;
	if (mreq != nil) {
		NSString *amd = [mreq valueForHTTPHeaderField:@"X-Apple-AMD"];
		NSString *amdm = [mreq valueForHTTPHeaderField:@"X-Apple-AMD-M"];
		NSString *imd = [mreq valueForHTTPHeaderField:@"X-Apple-I-MD"];
		NSString *imdm = [mreq valueForHTTPHeaderField:@"X-Apple-I-MD-M"];
		hasAmd = (amd.length > 0u && amdm.length > 0u) ? 1 : 0;
		hasImd = (imd.length > 0u && imdm.length > 0u) ? 1 : 0;
	}
	if (amdOut != NULL) *amdOut = hasAmd;
	if (imdOut != NULL) *imdOut = hasImd;
}

static id
rw_rewrite_accountsd_auth_request(id req)
{
	if (!g_is_accountsd || req == nil || ![req isKindOfClass:[NSURLRequest class]]) {
		return req;
	}
	NSURLRequest *urlReq = (NSURLRequest *)req;
	NSURL *url = urlReq.URL;
	NSString *method = urlReq.HTTPMethod;
	NSString *host = url.host;
	NSString *path = url.path;
	if (url == nil || method == nil || host == nil || path == nil) {
		return req;
	}
	/* Fast-path non-target requests without touching filesystem */
	if (rw_auth_native_should_rewrite(true, true, RW_AUTH_NATIVE_FAST,
	        method.UTF8String, host.UTF8String, path.UTF8String) == RW_AUTH_NATIVE_OFF) {
		return req;
	}
	if (rw_anisette_configured_url() == nil) {
		return req;
	}
	int modeErr = 0;
	uid_t modeUid = (uid_t)0;
	mode_t modePerm = (mode_t)0;
	rw_auth_native_mode_t rawMode = rw_auth_native_read_mode_ex(
	    RW_AUTH_NATIVE_MODE_PATH, (uid_t)0, &modeErr, &modeUid, &modePerm);
	rw_auth_native_mode_t effMode = rw_auth_native_should_rewrite(
	    g_is_accountsd, true, rawMode, method.UTF8String, host.UTF8String, path.UTF8String);
	if (effMode == RW_AUTH_NATIVE_CONFIGURATOR || effMode == RW_AUTH_NATIVE_MAC_PET) {
		bool hasPassword = false;
		bool isSilent = false;
		long credSource = -1L;
		NSData *origBody = urlReq.HTTPBody;
		if (origBody != nil && origBody.length > 0u) {
			id parsed = [NSPropertyListSerialization propertyListWithData:origBody
			                                                      options:NSPropertyListImmutable
			                                                       format:NULL
			                                                        error:nil];
			if ([parsed isKindOfClass:[NSDictionary class]]) {
				NSDictionary *bd = (NSDictionary *)parsed;
				id pw = bd[@"password"];
				hasPassword = ([pw isKindOfClass:[NSString class]] && [(NSString *)pw length] > 0u);
				id sil = bd[@"isSilentAuthentication"];
				if ([sil respondsToSelector:@selector(boolValue)]) {
					isSilent = [sil boolValue] != NO;
				}
				id cs = bd[@"credentialSource"];
				if ([cs respondsToSelector:@selector(longValue)]) {
					credSource = [cs longValue];
				}
				if (hasPassword && !isSilent && credSource == 0L) {
					id aidObj = bd[@"appleId"];
					NSString *aidStr = [aidObj isKindOfClass:[NSString class]] ? (NSString *)aidObj : nil;
					uint64_t bDsid = rw_obj_to_dsid_u64(bd[@"dsid"] ?: bd[@"dsPersonId"]);
					if (bDsid == 0ULL) {
						bDsid = rw_obj_to_dsid_u64(
						    [urlReq valueForHTTPHeaderField:@"X-DSID"]
						    ?: [urlReq valueForHTTPHeaderField:@"X-Dsid"]);
					}
					NSString *sfHdr = [urlReq valueForHTTPHeaderField:@"X-Apple-Store-Front"];
					rw_cfg_auth_submit_ram_cred(aidStr, (NSString *)pw, bDsid, sfHdr,
					    credSource, isSilent, "acd_native");
				}
			}
		}
		bool promoted = false;
		bool downgraded = false;
		effMode = (rw_auth_native_mode_t)rw_auth_native_select_mode(
		    (int)effMode, hasPassword, isSilent, credSource, &promoted, &downgraded);
		if (promoted && __atomic_fetch_add(&g_auth_cfg_promo_log_cnt, 1u, __ATOMIC_RELAXED) < 16u) {
			rw_log("redwood_store[accountsd]: auth_native mac-pet auto-promoted -> configurator (has_pw=%d silent=%d cs=%ld)\n",
			    hasPassword ? 1 : 0, isSilent ? 1 : 0, credSource);
		}
		if (downgraded && __atomic_fetch_add(&g_auth_cfg_skip_log_cnt, 1u, __ATOMIC_RELAXED) < 16u) {
			rw_log("redwood_store[accountsd]: auth_native configurator skipped for PET/silent (has_pw=%d silent=%d cs=%ld) -> mac-pet\n",
			    hasPassword ? 1 : 0, isSilent ? 1 : 0, credSource);
		}
	}
	bool doLog = (__atomic_load_n(&g_auth_native_log_cnt, __ATOMIC_RELAXED) < 4 &&
	    __atomic_fetch_add(&g_auth_native_log_cnt, 1, __ATOMIC_RELAXED) < 4);
	if (doLog) {
		rw_log("redwood_store[accountsd]: auth_native select mode=%s raw=%s errno=%d uid=%u perm=%04o\n",
		    rw_auth_native_mode_label((int)effMode),
		    rw_auth_native_mode_label((int)rawMode),
		    modeErr, (unsigned)modeUid, (unsigned)(modePerm & 07777));
	}
	if (effMode == RW_AUTH_NATIVE_FAST) {
		NSURLComponents *comps = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
		if (comps == nil) {
			return req;
		}
		comps.path = @"/auth/v1/native/fast";
		NSURL *newURL = comps.URL;
		if (newURL == nil) {
			return req;
		}
		NSMutableURLRequest *mreq = [urlReq mutableCopy];
		if (mreq == nil) {
			return req;
		}
		mreq.URL = newURL;
		if (doLog) {
			rw_log("redwood_store[accountsd]: auth_native mode=fast path=/auth/v1/native -> /auth/v1/native/fast\n");
		}
		return mreq;
	}
	if (effMode == RW_AUTH_NATIVE_MAC_PET) {
		NSMutableURLRequest *mreq = [urlReq mutableCopy];
		if (mreq == nil) {
			return req;
		}
		[mreq setValue:@RW_AUTH_NATIVE_MAC_PET_UA_STR forHTTPHeaderField:@"User-Agent"];
		[mreq setValue:@RW_AUTH_NATIVE_MAC_PET_APP_STR forHTTPHeaderField:@"X-Apple-Client-Application"];
		[mreq setValue:@"0" forHTTPHeaderField:@"X-Apple-Tz"];
		[mreq setValue:@"*/*" forHTTPHeaderField:@"Accept"];

		NSDictionary *imdHdrs = rw_fetch_anisette_headers();
		if (imdHdrs != nil) {
			for (id k in imdHdrs) {
				if (![k isKindOfClass:[NSString class]] || ((NSString *)k).UTF8String == NULL) {
					continue;
				}
				if (!rw_auth_native_is_imd_header(((NSString *)k).UTF8String)) {
					continue;
				}
				id v = imdHdrs[k];
				if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0u) {
					[mreq setValue:(NSString *)v forHTTPHeaderField:(NSString *)k];
				}
			}
		}
		NSString *storeGuid = nil;
		NSDictionary *amdHdrs = rw_fetch_store_amd_ex(&storeGuid);
		if (amdHdrs != nil) {
			id amd = amdHdrs[@"X-Apple-AMD"];
			id amdm = amdHdrs[@"X-Apple-AMD-M"];
			if ([amd isKindOfClass:[NSString class]] && [(NSString *)amd length] > 0u) {
				[mreq setValue:(NSString *)amd forHTTPHeaderField:@"X-Apple-AMD"];
			}
			if ([amdm isKindOfClass:[NSString class]] && [(NSString *)amdm length] > 0u) {
				[mreq setValue:(NSString *)amdm forHTTPHeaderField:@"X-Apple-AMD-M"];
			}
		}
		int guidLen = 0, serialStripped = 0, sigResigned = 0;
		NSString *bodyDsid = nil;
		if (!rw_rewrite_auth_body_plist(mreq, storeGuid, RW_AUTH_NATIVE_MAC_PET,
		        &guidLen, &serialStripped, &sigResigned, &bodyDsid)) {
			if (doLog) {
				rw_log("redwood_store[accountsd]: auth_native mode=mac-pet abort (sapd sign/plist failed, passthrough)\n");
			}
			return req;
		}
		NSString *dsidVal = [mreq valueForHTTPHeaderField:@"X-DSID"] ?: bodyDsid;
		if (dsidVal != nil && dsidVal.length > 0u) {
			[mreq setValue:nil forHTTPHeaderField:@"X-Dsid"];
			[mreq setValue:dsidVal forHTTPHeaderField:@"X-DSID"];
		}
		int hasAmd = 0, hasImd = 0;
		rw_auth_native_hdr_presence(mreq, &hasAmd, &hasImd);
		if (doLog) {
			rw_log("redwood_store[accountsd]: auth_native mode=mac-pet ua=MacAppStore/3.0 guid_len=%d serial_stripped=%d sig_resigned=%d amd=%d imd=%d\n",
			    guidLen, serialStripped, sigResigned, hasAmd, hasImd);
		}
		return mreq;
	}
	if (effMode == RW_AUTH_NATIVE_CONFIGURATOR) {
		NSURL *cfgURL = [NSURL URLWithString:@"https://buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate/"];
		NSMutableURLRequest *mreq = [urlReq mutableCopy];
		if (mreq == nil || cfgURL == nil) {
			return req;
		}
		mreq.URL = cfgURL;
		rw_auth_cfg_enforce_allowlist(mreq, nil, nil);

		NSString *storeGuid = nil;
		(void)rw_fetch_store_amd_ex(&storeGuid);
		int guidLen = 0, serialStripped = 0, sigResigned = 0;
		if (!rw_rewrite_auth_body_plist(mreq, storeGuid, RW_AUTH_NATIVE_CONFIGURATOR,
		        &guidLen, &serialStripped, &sigResigned, NULL)) {
			if (doLog) {
				rw_log("redwood_store[accountsd]: auth_native mode=configurator abort (sapd sign/plist failed, passthrough)\n");
			}
			return req;
		}
		int hasAmd = 0, hasImd = 0;
		rw_auth_native_hdr_presence(mreq, &hasAmd, &hasImd);
		if (doLog) {
			rw_log("redwood_store[accountsd]: auth_native mode=configurator url=MZFinance/authenticate/ ua=Configurator/2.18 guid_len=%d serial_stripped=%d sig_resigned=%d amd=%d imd=%d hdrs=%lu\n",
			    guidLen, serialStripped, sigResigned, hasAmd, hasImd,
			    (unsigned long)mreq.allHTTPHeaderFields.count);
		}
		return mreq;
	}
	if (effMode == RW_AUTH_NATIVE_ITUNES_UA) {
		NSMutableURLRequest *mreq = [urlReq mutableCopy];
		if (mreq == nil) {
			return req;
		}
		[mreq setValue:@RW_AUTH_NATIVE_ITUNES_UA_STR forHTTPHeaderField:@"User-Agent"];
		NSString *storeGuid = nil;
		(void)rw_fetch_store_amd_ex(&storeGuid);
		int guidLen = 0, serialStripped = 0, sigResigned = 0;
		if (!rw_rewrite_auth_body_plist(mreq, storeGuid, RW_AUTH_NATIVE_ITUNES_UA,
		        &guidLen, &serialStripped, &sigResigned, NULL)) {
			if (doLog) {
				rw_log("redwood_store[accountsd]: auth_native mode=itunes-ua abort (sapd sign/plist failed, passthrough)\n");
			}
			return req;
		}
		int hasAmd = 0, hasImd = 0;
		rw_auth_native_hdr_presence(mreq, &hasAmd, &hasImd);
		if (doLog) {
			rw_log("redwood_store[accountsd]: auth_native mode=itunes-ua ua=iTunes/12.13 guid_len=%d serial_stripped=%d sig_resigned=%d amd=%d imd=%d\n",
			    guidLen, serialStripped, sigResigned, hasAmd, hasImd);
		}
		return mreq;
	}
	return req;
}

static void rw_dd_capture_request_headers(id req);
static void rw_dd_capture_response_cookies(id result);

typedef struct {
	long ams_http;
	char reason[128];
	char dbg[128];
	char ams_reason[128];
	char u1_desc[128];
	char under1_dom[48];
	long under1_code;
	char under2_dom[48];
	long under2_code;
	char under_chain[220];
	size_t chain_pos;
	int under_count;
	int visited;
	__unsafe_unretained NSDictionary *server_payload_dict;
	__unsafe_unretained NSData *server_payload_data;
} rw_err_walk_ctx_t;

static void
rw_walk_error_node(NSError *err, int depth, rw_err_walk_ctx_t *ctx)
{
	if (err == nil || ctx == NULL || !rw_err_walk_depth_allowed(depth) || ctx->visited >= 32) {
		return;
	}
	ctx->visited++;
	const char *dom = (err.domain != nil && err.domain.UTF8String != NULL) ? err.domain.UTF8String : "none";
	long code = (long)err.code;
	if (depth >= 1) {
		if (ctx->under_count == 0) {
			strlcpy(ctx->under1_dom, dom, sizeof(ctx->under1_dom));
			ctx->under1_code = code;
			NSString *ld = err.localizedDescription;
			if ([ld isKindOfClass:[NSString class]] && ld.UTF8String != NULL && ld.UTF8String[0] != '\0') {
				strlcpy(ctx->u1_desc, ld.UTF8String, sizeof(ctx->u1_desc));
			}
		} else if (ctx->under_count == 1) {
			strlcpy(ctx->under2_dom, dom, sizeof(ctx->under2_dom));
			ctx->under2_code = code;
		}
		if (ctx->chain_pos + 1u < sizeof(ctx->under_chain)) {
			int n = snprintf(ctx->under_chain + ctx->chain_pos,
			    sizeof(ctx->under_chain) - ctx->chain_pos,
			    "%sd%d:%.28s:%ld", ctx->chain_pos > 0u ? "," : "", depth, dom, code);
			if (n > 0) {
				size_t adv = (size_t)n;
				if (ctx->chain_pos + adv >= sizeof(ctx->under_chain)) {
					ctx->chain_pos = sizeof(ctx->under_chain) - 1u;
				} else {
					ctx->chain_pos += adv;
				}
			}
		}
		ctx->under_count++;
	}
	NSDictionary *ui = [err.userInfo isKindOfClass:[NSDictionary class]] ? err.userInfo : nil;
	if (ui != nil) {
		if (ctx->ams_http == 0L) {
			id amsCode = ui[@"AMSStatusCode"];
			if ([amsCode respondsToSelector:@selector(longValue)]) {
				long st = [amsCode longValue];
				if (st > 0L) {
					ctx->ams_http = st;
				}
			}
		}
		if (ctx->reason[0] == '\0') {
			id fr = ui[NSLocalizedFailureReasonErrorKey] ?: ui[@"AMSFailureReason"];
			if ([fr isKindOfClass:[NSString class]] && ((NSString *)fr).UTF8String != NULL &&
			    ((NSString *)fr).UTF8String[0] != '\0') {
				strlcpy(ctx->reason, ((NSString *)fr).UTF8String, sizeof(ctx->reason));
			}
		}
		if (ctx->ams_reason[0] == '\0') {
			id ar = ui[@"AMSFailureReason"];
			if ([ar isKindOfClass:[NSString class]] && ((NSString *)ar).UTF8String != NULL &&
			    ((NSString *)ar).UTF8String[0] != '\0') {
				strlcpy(ctx->ams_reason, ((NSString *)ar).UTF8String, sizeof(ctx->ams_reason));
			}
		}
		if (ctx->dbg[0] == '\0') {
			id dv = ui[@"NSDebugDescription"];
			if ([dv isKindOfClass:[NSString class]] && ((NSString *)dv).UTF8String != NULL &&
			    ((NSString *)dv).UTF8String[0] != '\0') {
				strlcpy(ctx->dbg, ((NSString *)dv).UTF8String, sizeof(ctx->dbg));
			}
		}
		if (depth >= 1 && ctx->u1_desc[0] == '\0') {
			const char *fb = (ctx->ams_reason[0] != '\0') ? ctx->ams_reason
			    : (ctx->reason[0] != '\0' ? ctx->reason : ctx->dbg);
			if (fb[0] != '\0') {
				strlcpy(ctx->u1_desc, fb, sizeof(ctx->u1_desc));
			}
		}
		if (ctx->server_payload_dict == nil && ctx->server_payload_data == nil) {
			id sp = ui[@"AMSServerPayload"] ?: ui[@"AMSJSONData"] ?: ui[@"AMSURLResponseData"];
			if ([sp isKindOfClass:[NSDictionary class]]) {
				ctx->server_payload_dict = (NSDictionary *)sp;
			} else if ([sp isKindOfClass:[NSData class]]) {
				ctx->server_payload_data = (NSData *)sp;
			}
		}
		if (depth < RW_ERR_WALK_MAX_DEPTH) {
			id under = ui[NSUnderlyingErrorKey];
			if ([under isKindOfClass:[NSError class]]) {
				rw_walk_error_node((NSError *)under, depth + 1, ctx);
			}
			id multi = ui[@"NSMultipleUnderlyingErrorsKey"];
			if ([multi isKindOfClass:[NSArray class]]) {
				for (id item in (NSArray *)multi) {
					if (ctx->visited >= 32) {
						break;
					}
					if ([item isKindOfClass:[NSError class]]) {
						rw_walk_error_node((NSError *)item, depth + 1, ctx);
					}
				}
			}
		}
	}
}

static void
rw_walk_error_init(NSError *errObj, rw_err_walk_ctx_t *ctx)
{
	memset(ctx, 0, sizeof(*ctx));
	strlcpy(ctx->under1_dom, "none", sizeof(ctx->under1_dom));
	strlcpy(ctx->under2_dom, "none", sizeof(ctx->under2_dom));
	if (errObj != nil) {
		rw_walk_error_node(errObj, 0, ctx);
	}
}

static void
rw_format_error_detail(NSError *errObj, char *buf, size_t cap)
{
	if (buf == NULL || cap == 0u) {
		return;
	}
	buf[0] = '\0';
	if (errObj == nil) {
		return;
	}
	rw_err_walk_ctx_t ctx;
	rw_walk_error_init(errObj, &ctx);
	if (ctx.under_count > 2 || strstr(ctx.under_chain, "d2:") != NULL ||
	    strstr(ctx.under_chain, "d3:") != NULL || strstr(ctx.under_chain, "d4:") != NULL) {
		snprintf(buf, cap, "ams_http=%ld reason=%.80s under1=%s:%ld under2=%s:%ld chain=[%s]",
		    ctx.ams_http, ctx.reason, ctx.under1_dom, ctx.under1_code,
		    ctx.under2_dom, ctx.under2_code, ctx.under_chain);
	} else {
		snprintf(buf, cap, "ams_http=%ld reason=%.80s under1=%s:%ld under2=%s:%ld",
		    ctx.ams_http, ctx.reason, ctx.under1_dom, ctx.under1_code,
		    ctx.under2_dom, ctx.under2_code);
	}
}

/* Capture storefront apiToken (non-accountsd) or rewrite accountsd /auth/v1/native on AMSURLSession */
static uint32_t g_store_ams_url_log_cnt = 0u;
static uint32_t g_store_ams_ok_log_cnt = 0u;
static uint32_t g_store_xp_err_log_cnt = 0u;
static uint32_t g_store_auth_req_log_cnt = 0u;

static void
rw_diag_collect_dict_keys(NSDictionary *dict, char *out, size_t cap)
{
	if (out == NULL || cap == 0u) {
		return;
	}
	out[0] = '\0';
	if (![dict isKindOfClass:[NSDictionary class]] || dict.count == 0u) {
		strlcpy(out, "none", cap);
		return;
	}
	size_t pos = 0u;
	for (id k in dict) {
		if (![k isKindOfClass:[NSString class]]) {
			continue;
		}
		const char *ks = [(NSString *)k UTF8String];
		if (ks == NULL || ks[0] == '\0') {
			continue;
		}
		int n = snprintf(out + pos, cap - pos, "%s%s", pos > 0u ? "," : "", ks);
		if (n <= 0 || pos + (size_t)n >= cap - 1u) {
			break;
		}
		pos += (size_t)n;
	}
	if (out[0] == '\0') {
		strlcpy(out, "none", cap);
	}
}

static bool
rw_auth_req_is_silent(id req)
{
	if (![req isKindOfClass:[NSURLRequest class]]) {
		return false;
	}
	NSData *body = ((NSURLRequest *)req).HTTPBody;
	if (body == nil || body.length == 0u) {
		return false;
	}
	id obj = [NSPropertyListSerialization propertyListWithData:body
	                                                   options:NSPropertyListImmutable
	                                                    format:NULL
	                                                     error:nil];
	if (obj == nil) {
		obj = [NSJSONSerialization JSONObjectWithData:body options:0 error:nil];
	}
	if ([obj isKindOfClass:[NSDictionary class]]) {
		id sv = ((NSDictionary *)obj)[@"isSilentAuthentication"];
		if ([sv respondsToSelector:@selector(boolValue)]) {
			return [sv boolValue] != NO;
		}
	}
	return false;
}

static NSString *
rw_auth_req_header_ci(NSDictionary *hdrs, NSString *target)
{
	if (![hdrs isKindOfClass:[NSDictionary class]] || target == nil) {
		return nil;
	}
	for (id hk in hdrs) {
		if ([hk isKindOfClass:[NSString class]] &&
		    [(NSString *)hk caseInsensitiveCompare:target] == NSOrderedSame &&
		    [hdrs[hk] isKindOfClass:[NSString class]]) {
			return (NSString *)hdrs[hk];
		}
	}
	return nil;
}

static uint64_t
rw_auth_req_extract_dsid_u64(id req, bool include_body)
{
	if (![req isKindOfClass:[NSURLRequest class]]) {
		return 0ULL;
	}
	NSURLRequest *ur = (NSURLRequest *)req;
	NSString *xDsidStr = rw_auth_req_header_ci(ur.allHTTPHeaderFields, @"X-DSID");
	if (xDsidStr != nil && xDsidStr.UTF8String != NULL) {
		uint64_t xv = 0ULL;
		if (rw_dsid_parse_strict(xDsidStr.UTF8String, &xv)) {
			return xv;
		}
	}
	if (include_body && ur.HTTPBody != nil && ur.HTTPBody.length > 0u) {
		id obj = [NSPropertyListSerialization propertyListWithData:ur.HTTPBody
		                                                   options:NSPropertyListImmutable
		                                                    format:NULL
		                                                     error:nil];
		if (obj == nil) {
			obj = [NSJSONSerialization JSONObjectWithData:ur.HTTPBody options:0 error:nil];
		}
		if ([obj isKindOfClass:[NSDictionary class]]) {
			NSDictionary *bd = (NSDictionary *)obj;
			uint64_t bv = rw_obj_to_dsid_u64(bd[@"dsid"] ?: bd[@"dsPersonId"]);
			if (bv > 0ULL) {
				return bv;
			}
		}
	}
	return 0ULL;
}

static void
rw_diag_log_auth_req(id req)
{
	if (![req isKindOfClass:[NSURLRequest class]] ||
	    __atomic_fetch_add(&g_store_auth_req_log_cnt, 1u, __ATOMIC_RELAXED) >= 48u) {
		return;
	}
	NSURLRequest *ur = (NSURLRequest *)req;
	NSDictionary *hdrs = ur.allHTTPHeaderFields;
	NSString *ua = rw_auth_req_header_ci(hdrs, @"User-Agent");
	NSString *ct = rw_auth_req_header_ci(hdrs, @"Content-Type");
	NSString *xDsidStr = rw_auth_req_header_ci(hdrs, @"X-DSID");
	NSData *body = ur.HTTPBody;
	char hkeys[320];
	rw_diag_collect_dict_keys(hdrs, hkeys, sizeof(hkeys));
	char bkeys[256] = "none";
	unsigned long guid_len = 0UL, serial_len = 0UL;
	uint32_t guid_h = 0u;
	int is_silent = -1;
	long cred_source = -1L;
	char attempt_buf[24] = "none";
	char why_buf[32] = "none";
	int has_dsid = 0;
	uint64_t x_dsid_val = 0ULL;
	int x_dsid = (xDsidStr != nil && xDsidStr.UTF8String != NULL &&
	    rw_dsid_parse_strict(xDsidStr.UTF8String, &x_dsid_val)) ? 1 : 0;
	uint32_t x_dsid_fp = x_dsid ? rw_diag_fnv24(xDsidStr.UTF8String, strlen(xDsidStr.UTF8String)) : 0u;
	if (body != nil && body.length > 0u) {
		id obj = [NSJSONSerialization JSONObjectWithData:body options:0 error:nil];
		if (obj == nil) {
			obj = [NSPropertyListSerialization propertyListWithData:body
			                                                options:NSPropertyListImmutable
			                                                 format:NULL
			                                                  error:nil];
		}
		if ([obj isKindOfClass:[NSDictionary class]]) {
			NSDictionary *bd = (NSDictionary *)obj;
			rw_diag_collect_dict_keys(bd, bkeys, sizeof(bkeys));
			id gv = bd[@"guid"];
			id sv = bd[@"serialNumber"];
			id sil = bd[@"isSilentAuthentication"];
			id cs = bd[@"credentialSource"];
			id att = bd[@"attempt"];
			id why = bd[@"why"];
			if ([gv isKindOfClass:[NSString class]]) {
				guid_len = (unsigned long)[(NSString *)gv length];
				if (((NSString *)gv).UTF8String != NULL && guid_len > 0u) {
					guid_h = rw_diag_fnv24(((NSString *)gv).UTF8String, strlen(((NSString *)gv).UTF8String));
				}
			}
			if ([sv isKindOfClass:[NSString class]]) serial_len = (unsigned long)[(NSString *)sv length];
			if ([sil respondsToSelector:@selector(boolValue)]) is_silent = [sil boolValue] ? 1 : 0;
			if ([cs respondsToSelector:@selector(longValue)]) cred_source = [cs longValue];
			if ([att isKindOfClass:[NSString class]] && ((NSString *)att).UTF8String != NULL) {
				rw_aa_sanitize_diag_text(((NSString *)att).UTF8String,
				    strlen(((NSString *)att).UTF8String), attempt_buf, sizeof(attempt_buf));
			} else if ([att respondsToSelector:@selector(longValue)]) {
				snprintf(attempt_buf, sizeof(attempt_buf), "%ld", [att longValue]);
			}
			if ([why isKindOfClass:[NSString class]] && ((NSString *)why).UTF8String != NULL) {
				rw_aa_sanitize_diag_text(((NSString *)why).UTF8String,
				    strlen(((NSString *)why).UTF8String), why_buf, sizeof(why_buf));
			}
			if (rw_obj_to_dsid_u64(bd[@"dsid"] ?: bd[@"dsPersonId"]) > 0ULL) {
				has_dsid = 1;
			}
			if (attempt_buf[0] == '\0') strlcpy(attempt_buf, "none", sizeof(attempt_buf));
			if (why_buf[0] == '\0') strlcpy(why_buf, "none", sizeof(why_buf));
		} else if (body.bytes != NULL) {
			const uint8_t *bp = (const uint8_t *)body.bytes;
			if (bp[0] != '<' && bp[0] != '{' && bp[0] != 'b') {
				NSString *s = [[NSString alloc] initWithData:body encoding:NSUTF8StringEncoding];
				if (s != nil) {
					NSArray<NSString *> *parts = [s componentsSeparatedByString:@"&"];
					size_t pos = 0u;
					bkeys[0] = '\0';
					for (NSString *kv in parts) {
						NSRange eq = [kv rangeOfString:@"="];
						NSString *k = eq.location == NSNotFound ? kv : [kv substringToIndex:eq.location];
						const char *ks = k.UTF8String;
						if (ks != NULL && ks[0] != '\0') {
							int n = snprintf(bkeys + pos, sizeof(bkeys) - pos, "%s%s",
							    pos > 0u ? "," : "", ks);
							if (n <= 0 || pos + (size_t)n >= sizeof(bkeys) - 1u) {
								break;
							}
							pos += (size_t)n;
						}
					}
					if (bkeys[0] == '\0') {
						strlcpy(bkeys, "raw", sizeof(bkeys));
					}
				}
			} else {
				strlcpy(bkeys, "non-dict", sizeof(bkeys));
			}
		}
	}
	rw_log("redwood_store[%s]: AuthReq %s %s silent=%d cs=%ld attempt=%.16s why=%.24s has_dsid=%d x_dsid=%d x_dsid_fp=%06x ua=%.96s ct=%.32s glen=%lu(%06x) slen=%lu hdrs=[%s] body=%lu[%s]\n",
	    g_proc,
	    ur.HTTPMethod.UTF8String != NULL ? ur.HTTPMethod.UTF8String : "?",
	    ur.URL.path.UTF8String != NULL ? ur.URL.path.UTF8String : "",
	    is_silent, cred_source, attempt_buf, why_buf, has_dsid, x_dsid, x_dsid_fp,
	    ua.UTF8String != NULL ? ua.UTF8String : "none",
	    ct.UTF8String != NULL ? ct.UTF8String : "none",
	    guid_len, guid_h, serial_len, hkeys,
	    (unsigned long)(body != nil ? body.length : 0u),
	    bkeys);
}

static void
rw_diag_format_resp_error_ex(id result, NSError *errObj, NSData *rxBuf, char *buf, size_t cap)
{
	if (buf == NULL || cap == 0u) {
		return;
	}
	buf[0] = '\0';
	char ukeys[128] = "none";
	rw_err_walk_ctx_t ctx;
	rw_walk_error_init(errObj, &ctx);
	if (errObj != nil && errObj.userInfo != nil) {
		rw_diag_collect_dict_keys(errObj.userInfo, ukeys, sizeof(ukeys));
	}
	const char *dbg_s = ctx.dbg;
	const char *ams_r = ctx.ams_reason;

	NSData *pdata = nil;
	NSDictionary *pdict = nil;
	if (result != nil) {
		if ([result respondsToSelector:sel_registerName("object")]) {
			id obj = ((id (*)(id, SEL))objc_msgSend)(result, sel_registerName("object"));
			if ([obj isKindOfClass:[NSDictionary class]]) {
				pdict = (NSDictionary *)obj;
			}
		}
		if ([result respondsToSelector:sel_registerName("data")]) {
			id d = ((id (*)(id, SEL))objc_msgSend)(result, sel_registerName("data"));
			if ([d isKindOfClass:[NSData class]]) {
				pdata = (NSData *)d;
			}
		}
	}
	if (pdict == nil && pdata == nil) {
		if (ctx.server_payload_dict != nil) {
			pdict = ctx.server_payload_dict;
		} else if (ctx.server_payload_data != nil) {
			pdata = ctx.server_payload_data;
		}
	}
	if (pdict == nil && (pdata == nil || pdata.length == 0u) && rxBuf != nil && rxBuf.length > 0u) {
		pdata = rxBuf;
	}
	if (pdict == nil && pdata != nil && pdata.length > 0u) {
		id parsed = [NSJSONSerialization JSONObjectWithData:pdata options:0 error:nil];
		if (parsed == nil) {
			parsed = [NSPropertyListSerialization propertyListWithData:pdata
			                                                   options:NSPropertyListImmutable
			                                                    format:NULL
			                                                     error:nil];
		}
		if ([parsed isKindOfClass:[NSDictionary class]]) {
			pdict = (NSDictionary *)parsed;
		}
	}
	if (pdict != nil) {
		char pkeys[128];
		rw_diag_collect_dict_keys(pdict, pkeys, sizeof(pkeys));
		id ft = pdict[@"failureType"] ?: pdict[@"status"] ?: pdict[@"error"] ?: pdict[@"jingleDocType"];
		id ec = pdict[@"errorCode"];
		id msg = pdict[@"customerMessage"] ?: pdict[@"errorMessage"] ?: pdict[@"message"];
		id dlgObj = pdict[@"dialog"];
		NSString *dlgs = @"";
		if ([dlgObj isKindOfClass:[NSDictionary class]]) {
			NSDictionary *dd = (NSDictionary *)dlgObj;
			id dmsg = dd[@"explanation"] ?: dd[@"message"] ?: dd[@"title"];
			if ([dmsg isKindOfClass:[NSString class]]) {
				dlgs = (NSString *)dmsg;
			}
		}
		NSString *fts = [ft respondsToSelector:@selector(description)] ? [ft description] : @"";
		NSString *ecs = [ec respondsToSelector:@selector(description)] ? [ec description] : @"";
		NSString *msgs = [msg isKindOfClass:[NSString class]] ? (NSString *)msg : @"";
		char safeMsg[72] = "none";
		char safeDlg[72] = "none";
		if (msgs.UTF8String != NULL && msgs.UTF8String[0] != '\0') {
			rw_dd_sanitize_customer_msg(msgs.UTF8String, safeMsg, sizeof(safeMsg));
		}
		if (dlgs.UTF8String != NULL && dlgs.UTF8String[0] != '\0') {
			rw_dd_sanitize_customer_msg(dlgs.UTF8String, safeDlg, sizeof(safeDlg));
		}
		char headRaw[104] = "";
		if (pdata != nil && pdata.length > 0u && pdata.bytes != NULL) {
			rw_diag_sanitize_ascii_head((const uint8_t *)pdata.bytes, (size_t)pdata.length,
			    headRaw, sizeof(headRaw), 96u);
		}
		snprintf(buf, cap,
		    "ui=[%s] ar=%.48s dbg=%.64s pkeys=[%s] ft=%.24s ec=%.24s msg=%s dlg=%s%s%s",
		    ukeys, ams_r, dbg_s, pkeys,
		    fts.UTF8String != NULL ? fts.UTF8String : "",
		    ecs.UTF8String != NULL ? ecs.UTF8String : "",
		    safeMsg, safeDlg,
		    headRaw[0] != '\0' ? " head=" : "",
		    headRaw);
		return;
	}
	if (pdata != nil && pdata.length > 0u && pdata.bytes != NULL) {
		char raw[168];
		rw_diag_sanitize_ascii_head((const uint8_t *)pdata.bytes, (size_t)pdata.length,
		    raw, sizeof(raw), 160u);
		snprintf(buf, cap, "ui=[%s] ar=%.64s dbg=%.96s raw(%lu)=%s",
		    ukeys, ams_r, dbg_s, (unsigned long)pdata.length, raw);
		return;
	}
	snprintf(buf, cap, "ui=[%s] ar=%.64s dbg=%.96s", ukeys, ams_r, dbg_s);
}

static void
rw_diag_format_resp_error(id result, NSError *errObj, char *buf, size_t cap)
{
	rw_diag_format_resp_error_ex(result, errObj, nil, buf, cap);
}

static long
rw_extract_ams_http_status(NSError *errObj)
{
	if (errObj == nil) {
		return 0L;
	}
	rw_err_walk_ctx_t ctx;
	rw_walk_error_init(errObj, &ctx);
	return ctx.ams_http;
}

static bool
rw_path_is_purchase_or_history(const char *path)
{
	return rw_path_is_purchase_or_history_c(path);
}

static int64_t g_ams_reg_cooldown_until_ms = 0;
static uint32_t g_ams_reg_arm_log_cnt = 0u;
static uint32_t g_ams_reg_skip_log_cnt = 0u;
static int64_t g_auth_native_429_until_ms = 0;
static uint32_t g_auth_native_429_arm_cnt = 0u;
static uint32_t g_auth_native_429_skip_cnt = 0u;
static uint32_t g_store_purchase_err_log_cnt = 0u;
static uint32_t g_store_diag_target_log_cnt = 0u;
static uint32_t g_appstored_ph_req_log_cnt = 0u;
static uint32_t g_appstored_ph_resp_log_cnt = 0u;
static uint32_t g_auth_err_diag_cnt = 0u;
static pthread_mutex_t g_ps_pet_mu = PTHREAD_MUTEX_INITIALIZER;
static NSString *g_last_ps_pet_tok = nil;
static int64_t g_last_ps_pet_ms = 0;
static NSString *g_last_authed_orig_xtok = nil;
static int64_t g_last_authed_orig_xtok_ms = 0;

static NSData *rw_fetch_local_kbsync_for_hw(uint64_t dsid, NSString *explicitHw,
    bool force_store_guid, char *guid_out, size_t guid_cap);

static NSString *
rw_ps_copy_recent_pet(int64_t max_age_ms)
{
	int64_t now_ms = rw_monotonic_ms();
	pthread_mutex_lock(&g_ps_pet_mu);
	NSString *tok = (g_last_ps_pet_tok != nil && g_last_ps_pet_tok.length > 0u &&
	    (max_age_ms <= 0 || (now_ms - g_last_ps_pet_ms) <= max_age_ms))
	    ? [g_last_ps_pet_tok copy] : nil;
	pthread_mutex_unlock(&g_ps_pet_mu);
	return tok;
}

static NSString *
rw_ps_copy_recent_authed_orig_xtok(int64_t max_age_ms)
{
	int64_t now_ms = rw_monotonic_ms();
	pthread_mutex_lock(&g_ps_pet_mu);
	NSString *tok = (g_last_authed_orig_xtok != nil && g_last_authed_orig_xtok.length > 0u &&
	    (max_age_ms <= 0 || (now_ms - g_last_authed_orig_xtok_ms) <= max_age_ms))
	    ? [g_last_authed_orig_xtok copy] : nil;
	pthread_mutex_unlock(&g_ps_pet_mu);
	return tok;
}

static char kRwTaskNativeBuyFallbackKey;
static id rw_dd_maybe_rewrite_native_buy_dialog(id data, id task, NSURL *fallbackURL, bool want_mutable);
static void rw_ams_result_apply_patch(id resObj, NSData *patchedData, id parsedObj);

static void
rw_dd_set_id_ivar_if_needed(id obj, SEL getter, SEL setter, const char *ivarName, id val)
{
	if (obj == nil || val == nil) {
		return;
	}
	if (setter != NULL && [obj respondsToSelector:setter]) {
		((void (*)(id, SEL, id))objc_msgSend)(obj, setter, val);
	}
	if (getter != NULL && [obj respondsToSelector:getter]) {
		id cur = ((id (*)(id, SEL))objc_msgSend)(obj, getter);
		if (cur != nil) {
			return;
		}
	}
	if (ivarName == NULL || ivarName[0] == '\0') {
		return;
	}
	Ivar iv = class_getInstanceVariable(object_getClass(obj), ivarName);
	if (iv == NULL) {
		return;
	}
	const char *enc = ivar_getTypeEncoding(iv);
	ptrdiff_t off = ivar_getOffset(iv);
	if (enc != NULL && enc[0] == '@' && off >= (ptrdiff_t)sizeof(Class)) {
		__strong id *slot = (__strong id *)(void *)((uint8_t *)(__bridge void *)obj + off);
		*slot = val;
	}
}

static id
rw_dd_build_ams_url_result(id taskObj, id resp, NSURL *reqURL, NSData *winData, NSDictionary *winDict, NSError *phErr)
{
	Class resCls = objc_getClass("AMSURLResult");
	if (resCls == Nil || winData == nil || winData.length == 0u || ![winDict isKindOfClass:[NSDictionary class]]) {
		return nil;
	}
	id effResp = resp;
	if (effResp == nil && reqURL != nil) {
		effResp = [[NSHTTPURLResponse alloc] initWithURL:reqURL
		                                      statusCode:200
		                                     HTTPVersion:@"HTTP/1.1"
		                                    headerFields:@{@"Content-Type": @"application/x-apple-plist"}];
	}
	id res = nil;
	SEL initTaskSel = sel_registerName("initWithTask:object:");
	SEL initTaskInfoSel = sel_registerName("initWithTaskInfo:object:");
	if (taskObj != nil && [resCls instancesRespondToSelector:initTaskSel]) {
		id allocObj = ((id (*)(id, SEL))objc_msgSend)((id)resCls, sel_registerName("alloc"));
		if (allocObj != nil) {
			res = ((id (*)(id, SEL, id, id))objc_msgSend)(allocObj, initTaskSel, taskObj, winDict);
		}
	} else if (taskObj != nil && [resCls instancesRespondToSelector:initTaskInfoSel]) {
		Class tiCls = objc_getClass("AMSURLTaskInfo");
		SEL forTaskSel = sel_registerName("taskInfoForTask:");
		id ti = (tiCls != Nil && [tiCls respondsToSelector:forTaskSel])
		    ? ((id (*)(id, SEL, id))objc_msgSend)((id)tiCls, forTaskSel, taskObj) : nil;
		if (ti != nil) {
			id allocObj = ((id (*)(id, SEL))objc_msgSend)((id)resCls, sel_registerName("alloc"));
			if (allocObj != nil) {
				res = ((id (*)(id, SEL, id, id))objc_msgSend)(allocObj, initTaskInfoSel, ti, winDict);
			}
		}
	}
	if (res == nil) {
		res = [[resCls alloc] init];
	}
	if (res == nil) {
		return nil;
	}

	NSString *logKey = nil;
	if (taskObj != nil && [taskObj respondsToSelector:sel_registerName("properties")]) {
		id props = ((id (*)(id, SEL))objc_msgSend)(taskObj, sel_registerName("properties"));
		if (props != nil && [props respondsToSelector:sel_registerName("logKey")]) {
			id lk = ((id (*)(id, SEL))objc_msgSend)(props, sel_registerName("logKey"));
			if ([lk isKindOfClass:[NSString class]] && [(NSString *)lk length] > 0u) {
				logKey = (NSString *)lk;
			}
		}
	}
	if (logKey == nil && phErr != nil) {
		id lk = phErr.userInfo[@"AMSServerCorrelationKey"];
		if ([lk isKindOfClass:[NSString class]] && [(NSString *)lk length] > 0u) {
			logKey = (NSString *)lk;
		}
	}

	rw_dd_set_id_ivar_if_needed(res, sel_registerName("task"), sel_registerName("setTask:"), "_task", taskObj);
	rw_dd_set_id_ivar_if_needed(res, sel_registerName("response"), sel_registerName("setResponse:"), "_response", effResp);
	rw_dd_set_id_ivar_if_needed(res, sel_registerName("data"), sel_registerName("setData:"), "_data", winData);
	rw_dd_set_id_ivar_if_needed(res, sel_registerName("object"), sel_registerName("setObject:"), "_object", winDict);
	rw_dd_set_id_ivar_if_needed(res, sel_registerName("logKey"), sel_registerName("setLogKey:"), "_logKey", logKey);
	rw_ams_result_apply_patch(res, winData, winDict);
	return res;
}

static void (*orig_sess_create)(id, SEL, id, unsigned long long, id, id, id);

static void
rw_sess_create_exec_with_retry(
    id sessSelf,
    SEL cmd,
    id req,
    unsigned long long sp,
    id activity,
    id origH1Obj,
    void (^origDone)(id, id),
    NSURLRequest *cfgCleanReq,
    bool is_diag_target,
    bool is_acd_auth,
    bool is_auth_native,
    bool is_appstored_buy,
    bool is_amsacct_reg,
    bool want_api_tok,
    bool want_dd_cap,
    bool want_diag,
    bool is_cfg_post,
    uint64_t acd_req_dsid,
    NSURL *reqURLCopy,
    NSString *hostCopy,
    NSString *pathCopy,
    uint32_t attempt)
{
	__block id capturedTask = nil;
	id effH1 = origH1Obj;
	if (is_diag_target) {
		if (origH1Obj != nil) {
			void (^origH1)(__unsafe_unretained id, __unsafe_unretained id) =
			    (void (^)(__unsafe_unretained id, __unsafe_unretained id))origH1Obj;
			effH1 = [^( __unsafe_unretained id task, __unsafe_unretained id taskErr) {
				if (task != nil) {
					pthread_mutex_lock(&g_task_recv_mu);
					capturedTask = task;
					if (acd_req_dsid > 0ULL) {
						objc_setAssociatedObject(task, &kRwTaskReqDsidKey,
						    @(acd_req_dsid), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
					}
					pthread_mutex_unlock(&g_task_recv_mu);
				}
				origH1(task, taskErr);
			} copy];
		} else {
			effH1 = [^( __unsafe_unretained id task, __unsafe_unretained id taskErr) {
				(void)taskErr;
				if (task != nil) {
					pthread_mutex_lock(&g_task_recv_mu);
					capturedTask = task;
					if (acd_req_dsid > 0ULL) {
						objc_setAssociatedObject(task, &kRwTaskReqDsidKey,
						    @(acd_req_dsid), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
					}
					pthread_mutex_unlock(&g_task_recv_mu);
				}
			} copy];
		}
	}
	void (^wrapped)(id, id) = ^(id result, id error) {
		id taskObj = nil;
		NSData *rxData = nil;
		if (is_diag_target) {
			pthread_mutex_lock(&g_task_recv_mu);
			taskObj = capturedTask;
			capturedTask = nil;
			if (taskObj == nil && result != nil && [result respondsToSelector:sel_registerName("task")]) {
				taskObj = ((id (*)(id, SEL))objc_msgSend)(result, sel_registerName("task"));
			}
			if (taskObj != nil) {
				id bufObj = objc_getAssociatedObject(taskObj, &kRwTaskRecvBufKey);
				if ([bufObj isKindOfClass:[NSData class]] && [(NSData *)bufObj length] > 0u) {
					rxData = [(NSData *)bufObj copy];
				}
				objc_setAssociatedObject(taskObj, &kRwTaskRecvBufKey, nil, OBJC_ASSOCIATION_ASSIGN);
			}
			pthread_mutex_unlock(&g_task_recv_mu);
		}
		id resp = (result != nil && [result respondsToSelector:sel_registerName("response")])
		    ? ((id (*)(id, SEL))objc_msgSend)(result, sel_registerName("response")) : nil;
		if (resp == nil && taskObj != nil && [taskObj respondsToSelector:sel_registerName("response")]) {
			resp = ((id (*)(id, SEL))objc_msgSend)(taskObj, sel_registerName("response"));
		}
		long http_st = 0L;
		NSDictionary *rh = nil;
		if ([resp isKindOfClass:[NSHTTPURLResponse class]]) {
			NSHTTPURLResponse *hr = (NSHTTPURLResponse *)resp;
			http_st = (long)hr.statusCode;
			rh = hr.allHeaderFields;
		}
		if (is_cfg_post && cfgCleanReq != nil && attempt < 6u && orig_sess_create != NULL) {
			NSString *respInst = rw_auth_req_header_ci(rh, @"x-responding-instance");
			NSString *locHdr = rw_auth_req_header_ci(rh, @"Location");
			bool hasRespInst = (respInst != nil && respInst.length > 0u);
			bool hasValidLoc = (locHdr != nil && locHdr.length > 0u &&
			    locHdr.UTF8String != NULL && rw_auth_configurator_redirect_allowed(locHdr.UTF8String));
			if (rw_auth_configurator_is_shield_decoy(http_st, hasRespInst, hasValidLoc)) {
				rw_log("redwood_store[accountsd]: auth_native configurator shield retry attempt=%u/6 http=%ld resp_inst=%d loc=%d\n",
				    attempt + 1u, http_st, hasRespInst ? 1 : 0, hasValidLoc ? 1 : 0);
				NSMutableURLRequest *retryReq = [cfgCleanReq mutableCopy];
				rw_sess_create_exec_with_retry(
				    sessSelf, cmd, retryReq != nil ? (id)retryReq : (id)cfgCleanReq,
				    sp, activity, origH1Obj, origDone, cfgCleanReq,
				    is_diag_target, is_acd_auth, is_auth_native, is_appstored_buy, is_amsacct_reg,
				    want_api_tok, want_dd_cap, want_diag, is_cfg_post, acd_req_dsid,
				    reqURLCopy, hostCopy, pathCopy, attempt + 1u);
				return;
			}
		}
		if (want_api_tok && result != nil && [result respondsToSelector:sel_registerName("data")]) {
			NSData *d = ((NSData *(*)(id, SEL))objc_msgSend)(result, sel_registerName("data"));
			rw_capture_api_token(d);
		}
		if (want_dd_cap && result != nil) {
			rw_dd_capture_response_cookies(result);
		}
		if (g_is_store_proc && rh != nil) {
			for (id rk in rh) {
				if ([rk isKindOfClass:[NSString class]] &&
				    [(NSString *)rk caseInsensitiveCompare:@"X-Set-Apple-Store-Front"] == NSOrderedSame) {
					rw_sync_storefront(rh[rk], "X-Set-Apple-Store-Front");
					break;
				}
			}
		}
		if (want_diag) {
			if (is_appstored_buy && result == nil &&
			    rxData != nil && rxData.length > 0u && rxData.length <= 2u * 1024u * 1024u) {
				rw_dd_capture_buy_resp_diag(rxData, http_st);
			}
			NSError *errObj = [error isKindOfClass:[NSError class]] ? (NSError *)error : nil;
			long ams_http_st = rw_extract_ams_http_status(errObj);
			if (rw_ams_reg_should_arm_cooldown(is_amsacct_reg, http_st, ams_http_st)) {
				int64_t until_ms = rw_monotonic_ms() + 300000LL;
				__atomic_store_n(&g_ams_reg_cooldown_until_ms, until_ms, __ATOMIC_RELAXED);
				if (__atomic_fetch_add(&g_ams_reg_arm_log_cnt, 1u, __ATOMIC_RELAXED) < 8u) {
					rw_log("redwood_store[amsaccountsd]: registerSuccess backoff armed (http=%ld ams_http=%ld, 300s)\n",
					    http_st, ams_http_st);
				}
			}
			if (rw_auth_native_should_arm_429_cooldown(g_is_accountsd, is_auth_native, http_st, ams_http_st)) {
				int64_t until_ms = rw_monotonic_ms() + 60000LL;
				__atomic_store_n(&g_auth_native_429_until_ms, until_ms, __ATOMIC_RELAXED);
				if (__atomic_fetch_add(&g_auth_native_429_arm_cnt, 1u, __ATOMIC_RELAXED) < 8u) {
					rw_log("redwood_store[accountsd]: silent auth/v1/native 429 backoff armed (http=%ld ams_http=%ld, 60s)\n",
					    http_st, ams_http_st);
				}
			}
			bool is_xp = (hostCopy != nil && [hostCopy isEqualToString:@"xp.apple.com"]);
			if (is_diag_target) {
				id obj = (result != nil && [result respondsToSelector:sel_registerName("object")])
				    ? ((id (*)(id, SEL))objc_msgSend)(result, sel_registerName("object")) : nil;
				id dat = (result != nil && [result respondsToSelector:sel_registerName("data")])
				    ? ((id (*)(id, SEL))objc_msgSend)(result, sel_registerName("data")) : nil;
				NSDictionary *authDict = nil;
				NSData *authSrcD = nil;
				if (is_acd_auth) {
					authDict = [obj isKindOfClass:[NSDictionary class]] ? (NSDictionary *)obj : nil;
					authSrcD = ([dat isKindOfClass:[NSData class]] && [(NSData *)dat length] > 0u)
					    ? (NSData *)dat : rxData;
					if (authDict == nil && errObj != nil) {
						rw_err_walk_ctx_t ewCtx;
						rw_walk_error_init(errObj, &ewCtx);
						if (ewCtx.server_payload_dict != nil) {
							authDict = ewCtx.server_payload_dict;
						} else if (authSrcD == nil && ewCtx.server_payload_data != nil) {
							authSrcD = ewCtx.server_payload_data;
						}
					}
					if (authDict == nil && authSrcD != nil && authSrcD.length > 0u) {
						id parsed = [NSJSONSerialization JSONObjectWithData:authSrcD options:0 error:nil];
						if (parsed == nil) {
							parsed = [NSPropertyListSerialization propertyListWithData:authSrcD
							                                                   options:NSPropertyListImmutable
							                                                    format:NULL
							                                                     error:nil];
						}
						if ([parsed isKindOfClass:[NSDictionary class]]) {
							authDict = (NSDictionary *)parsed;
						}
					}
				}
				bool is_auth_err_plist = (is_acd_auth && (http_st != 200L ||
				    (authDict != nil && (authDict[@"failureType"] != nil || authDict[@"errorCode"] != nil))));
				bool allow_diag = (__atomic_fetch_add(&g_store_diag_target_log_cnt, 1u, __ATOMIC_RELAXED) < 256u) ||
				    (is_auth_err_plist && __atomic_fetch_add(&g_auth_err_diag_cnt, 1u, __ATOMIC_RELAXED) < 64u);
				if (allow_diag) {
					const char *edom = errObj != nil && errObj.domain.UTF8String != NULL
					    ? errObj.domain.UTF8String : "none";
					long ecode = errObj != nil ? (long)errObj.code : 0L;
					const char *edesc = errObj != nil && errObj.localizedDescription.UTF8String != NULL
					    ? errObj.localizedDescription.UTF8String : "";
					char detail[384];
					rw_format_error_detail(errObj, detail, sizeof(detail));
					char extra[512] = "";
					rw_diag_format_resp_error_ex(result, errObj, rxData, extra, sizeof(extra));
					char rkeys[160] = "none";
					if (rh != nil) rw_diag_collect_dict_keys(rh, rkeys, sizeof(rkeys));
					id clen = rh[@"Content-Length"] ?: rh[@"content-length"];
					id ctype = rh[@"Content-Type"] ?: rh[@"content-type"];
					unsigned long dlen = [dat isKindOfClass:[NSData class]]
					    ? (unsigned long)[(NSData *)dat length] : 0UL;
					unsigned long rxlen = rxData != nil ? (unsigned long)rxData.length : 0UL;
					const char *loc_s = "";
					id lv = rh[@"Location"] ?: rh[@"location"];
					if ([lv isKindOfClass:[NSString class]] && ((NSString *)lv).UTF8String != NULL) {
						loc_s = ((NSString *)lv).UTF8String;
					}
					if (is_acd_auth) {
						char cbuf[320] = "none";
						NSURL *cookieURL = [resp isKindOfClass:[NSHTTPURLResponse class]]
						    ? ([(NSHTTPURLResponse *)resp URL] ?: reqURLCopy) : reqURLCopy;
						if (rh != nil && cookieURL != nil) {
							NSArray<NSHTTPCookie *> *cookies =
							    [NSHTTPCookie cookiesWithResponseHeaderFields:rh forURL:cookieURL];
							if (cookies.count > 0u) {
								size_t cpos = 0u;
								cbuf[0] = '\0';
								for (NSHTTPCookie *ck in cookies) {
									const char *cn = ck.name.UTF8String != NULL ? ck.name.UTF8String : "?";
									const char *cd = ck.domain.UTF8String != NULL ? ck.domain.UTF8String : "?";
									const char *cp = ck.path.UTF8String != NULL ? ck.path.UTF8String : "/";
									int wn = snprintf(cbuf + cpos, sizeof(cbuf) - cpos,
									    "%s%.32s@%.48s:%.32s",
									    cpos > 0u ? "," : "", cn, cd, cp);
									if (wn <= 0 || cpos + (size_t)wn >= sizeof(cbuf) - 1u) {
										break;
									}
									cpos += (size_t)wn;
								}
								if (cbuf[0] == '\0') {
									strlcpy(cbuf, "none", sizeof(cbuf));
								}
							}
						}
						int hasTopDsPersonId = 0;
						int hasAiDsid = 0;
						char aikeys[192] = "none";
						char pkeys[160] = "none";
						char ft_buf[32] = "";
						char ec_buf[32] = "";
						char safeMsg[72] = "none";
						char headRaw[128] = "";
						if (authDict != nil) {
							rw_diag_collect_dict_keys(authDict, pkeys, sizeof(pkeys));
							id ft = authDict[@"failureType"] ?: authDict[@"status"] ?: authDict[@"error"] ?: authDict[@"jingleDocType"];
							id ec = authDict[@"errorCode"];
							id msg = authDict[@"customerMessage"] ?: authDict[@"errorMessage"] ?: authDict[@"message"];
							if ([ft respondsToSelector:@selector(description)]) {
								NSString *fts = [ft description];
								if (fts.UTF8String != NULL) {
									strlcpy(ft_buf, fts.UTF8String, sizeof(ft_buf));
								}
							}
							if ([ec respondsToSelector:@selector(description)]) {
								NSString *ecs = [ec description];
								if (ecs.UTF8String != NULL) {
									strlcpy(ec_buf, ecs.UTF8String, sizeof(ec_buf));
								}
							}
							if ([msg isKindOfClass:[NSString class]] &&
							    ((NSString *)msg).UTF8String != NULL &&
							    ((NSString *)msg).UTF8String[0] != '\0') {
								rw_dd_sanitize_customer_msg(((NSString *)msg).UTF8String,
								    safeMsg, sizeof(safeMsg));
							}
							if (authDict[@"dsPersonId"] != nil &&
							    rw_obj_to_dsid_u64(authDict[@"dsPersonId"]) > 0ULL) {
								hasTopDsPersonId = 1;
							}
							id ai = authDict[@"accountInfo"];
							if ([ai isKindOfClass:[NSDictionary class]]) {
								NSDictionary *aid = (NSDictionary *)ai;
								rw_diag_collect_dict_keys(aid, aikeys, sizeof(aikeys));
								if (rw_obj_to_dsid_u64(aid[@"dsPersonId"] ?: aid[@"personId"]) > 0ULL) {
									hasAiDsid = 1;
								}
							}
						} else if (http_st != 200L && authSrcD != nil && authSrcD.length > 0u && authSrcD.bytes != NULL) {
							rw_diag_sanitize_ascii_head((const uint8_t *)authSrcD.bytes,
							    (size_t)authSrcD.length, headRaw, sizeof(headRaw), 120u);
						}
						rw_log("redwood_store[%s]: AuthRespDiag %s%s http=%ld dsPersonId=%d ai_dsid=%d pkeys=[%s] ft=%.31s errorCode=%.31s customerMessage=%s aikeys=[%s] cookies=[%s]%s%s\n",
						    g_proc,
						    hostCopy.UTF8String != NULL ? hostCopy.UTF8String : "(nil)",
						    pathCopy.UTF8String != NULL ? pathCopy.UTF8String : "",
						    http_st, hasTopDsPersonId, hasAiDsid, pkeys,
						    ft_buf[0] != '\0' ? ft_buf : "none",
						    ec_buf[0] != '\0' ? ec_buf : "none",
						    safeMsg, aikeys, cbuf,
						    headRaw[0] != '\0' ? " head=" : "", headRaw);
					}
					rw_log("redwood_store[%s]: AMSURL %s%s -> http=%ld err=%s:%ld %.120s %s loc=%.96s %s rcls=%.32s ocls=%.32s dlen=%lu rxlen=%lu cl=%.16s ct=%.40s rh=[%s]\n",
					    g_proc,
					    hostCopy.UTF8String != NULL ? hostCopy.UTF8String : "(nil)",
					    pathCopy.UTF8String != NULL ? pathCopy.UTF8String : "",
					    http_st, edom, ecode, edesc, detail, loc_s, extra,
					    result != nil ? class_getName([result class]) : "nil",
					    obj != nil ? class_getName([obj class]) : "nil",
					    dlen, rxlen,
					    [clen respondsToSelector:@selector(description)] &&
					        [clen description].UTF8String ? [clen description].UTF8String : "?",
					    [ctype isKindOfClass:[NSString class]] &&
					        ((NSString *)ctype).UTF8String ? ((NSString *)ctype).UTF8String : "?",
					    rkeys);
				}
			} else if (errObj != nil || http_st != 200L) {
				bool is_ph = (pathCopy != nil && pathCopy.UTF8String != NULL &&
				    rw_path_is_purchase_or_history(pathCopy.UTF8String));
				uint32_t max_n = is_xp ? 2u : (is_ph ? 32u : 200u);
				uint32_t *cnt_p = is_xp ? &g_store_xp_err_log_cnt
				    : (is_ph ? &g_store_purchase_err_log_cnt : &g_store_ams_url_log_cnt);
				if (__atomic_fetch_add(cnt_p, 1u, __ATOMIC_RELAXED) < max_n) {
					const char *edom = errObj != nil && errObj.domain.UTF8String != NULL
					    ? errObj.domain.UTF8String : "none";
					long ecode = errObj != nil ? (long)errObj.code : 0L;
					const char *edesc = errObj != nil && errObj.localizedDescription.UTF8String != NULL
					    ? errObj.localizedDescription.UTF8String : "";
					char detail[384];
					rw_format_error_detail(errObj, detail, sizeof(detail));
					char extra[384] = "";
					if (!is_xp && (g_is_accountsd || http_st >= 400L || ams_http_st >= 400L)) {
						rw_diag_format_resp_error(result, errObj, extra, sizeof(extra));
					}
					const char *loc_s = "";
					if (rh != nil) {
						id lv = rh[@"Location"] ?: rh[@"location"];
						if ([lv isKindOfClass:[NSString class]] && ((NSString *)lv).UTF8String != NULL) {
							loc_s = ((NSString *)lv).UTF8String;
						}
					}
					rw_log("redwood_store[%s]: AMSURL %s%s -> http=%ld err=%s:%ld %.120s %s loc=%.96s %s\n",
					    g_proc,
					    hostCopy.UTF8String != NULL ? hostCopy.UTF8String : "(nil)",
					    pathCopy.UTF8String != NULL ? pathCopy.UTF8String : "",
					    http_st, edom, ecode, edesc, detail, loc_s, extra);
				}
			} else if (__atomic_fetch_add(&g_store_ams_ok_log_cnt, 1u, __ATOMIC_RELAXED) < 256u) {
				rw_log("redwood_store[%s]: AMSURL %s%s -> http=200 \n",
				    g_proc,
				    hostCopy.UTF8String != NULL ? hostCopy.UTF8String : "(nil)",
				    pathCopy.UTF8String != NULL ? pathCopy.UTF8String : "");
			}
		}
		if (g_is_appstored && pathCopy != nil && pathCopy.UTF8String != NULL &&
		    rw_path_is_purchase_or_history_c(pathCopy.UTF8String) &&
		    __atomic_fetch_add(&g_appstored_ph_resp_log_cnt, 1u, __ATOMIC_RELAXED) < 128u) {
			if (is_appstored_buy && taskObj != nil &&
			    [taskObj respondsToSelector:sel_registerName("currentRequest")]) {
				id curReq = ((id (*)(id, SEL))objc_msgSend)(taskObj, sel_registerName("currentRequest"));
				if ([curReq isKindOfClass:[NSURLRequest class]]) {
					NSDictionary *fh = [(NSURLRequest *)curReq allHTTPHeaderFields];
					NSString *fx = rw_auth_req_header_ci(fh, @"X-Token");
					NSString *fc = rw_auth_req_header_ci(fh, @"Cookie");
					uint32_t fx_h = (fx.length > 0u && fx.UTF8String != NULL)
					    ? rw_diag_fnv24(fx.UTF8String, strlen(fx.UTF8String)) : 0u;
					uint32_t fc_h = (fc.length > 0u && fc.UTF8String != NULL)
					    ? rw_diag_fnv24(fc.UTF8String, strlen(fc.UTF8String)) : 0u;
					int f_amd = (rw_auth_req_header_ci(fh, @"X-Apple-AMD").length > 0u ||
					    rw_auth_req_header_ci(fh, @"X-Apple-AMD-M").length > 0u) ? 1 : 0;
					int f_md = (rw_auth_req_header_ci(fh, @"X-Apple-I-MD").length > 0u ||
					    rw_auth_req_header_ci(fh, @"X-Apple-MD").length > 0u) ? 1 : 0;
					int f_sig = rw_auth_req_header_ci(fh, @"X-Apple-ActionSignature").length > 0u ? 1 : 0;
					rw_log("redwood_store[appstored]: BuyFinal xtok=%d(%06x) ck=%d(%06x) amd=%d md=%d sig=%d\n",
					    fx.length > 0u ? 1 : 0, fx_h, fc.length > 0u ? 1 : 0, fc_h,
					    f_amd, f_md, f_sig);
				}
			}
			NSData *resD = (result != nil && [result respondsToSelector:sel_registerName("data")])
			    ? ((NSData *(*)(id, SEL))objc_msgSend)(result, sel_registerName("data")) : nil;
			size_t dlen = [resD isKindOfClass:[NSData class]] ? (size_t)resD.length : 0u;
			size_t rxlen = rxData != nil ? (size_t)rxData.length : 0u;
			NSError *phErr = [error isKindOfClass:[NSError class]] ? (NSError *)error : nil;
			char phExtra[256] = "";
			if (!is_appstored_buy && (http_st != 200L || phErr != nil)) {
				rw_diag_format_resp_error_ex(result, phErr, rxData, phExtra, sizeof(phExtra));
			}
			rw_log("redwood_store[appstored]: PurchaseResp %s%s http=%ld dlen=%zu rxlen=%zu err=%s:%ld %s\n",
			    hostCopy.UTF8String != NULL ? hostCopy.UTF8String : "(nil)",
			    pathCopy.UTF8String,
			    http_st, dlen, rxlen,
			    (phErr != nil && phErr.domain.UTF8String != NULL) ? phErr.domain.UTF8String : "none",
			    phErr != nil ? (long)phErr.code : 0L,
			    phExtra);
		}
		if (is_appstored_buy && (result == nil || error != nil)) {
			id winObj = (taskObj != nil)
			    ? objc_getAssociatedObject(taskObj, &kRwTaskNativeBuyFallbackKey) : nil;
			if (winObj == nil && rxData != nil && rxData.length > 0u) {
				winObj = rw_dd_maybe_rewrite_native_buy_dialog(rxData, taskObj, reqURLCopy, false);
			}
			if ([winObj isKindOfClass:[NSData class]] && [(NSData *)winObj length] > 0u) {
				NSData *winData = (NSData *)winObj;
				id parsed = [NSPropertyListSerialization propertyListWithData:winData
				                                                    options:0
				                                                     format:NULL
				                                                      error:nil];
				if ([parsed isKindOfClass:[NSDictionary class]]) {
					id winRes = rw_dd_build_ams_url_result(
					    taskObj, resp, reqURLCopy, winData, (NSDictionary *)parsed,
					    [error isKindOfClass:[NSError class]] ? (NSError *)error : nil);
					if (winRes != nil) {
						result = winRes;
						error = nil;
						rw_log("redwood_store[appstored]: BuyFinal fallback HIT -> synthesized AMSURLResult (len=%lu) cleared err\n",
						    (unsigned long)winData.length);
					}
				}
			}
		}
		origDone(result, error);
	};
	if (orig_sess_create != NULL) {
		orig_sess_create(sessSelf, cmd, req, sp, activity, effH1, [wrapped copy]);
	}
}

static id rw_enrich_mzpurchase_daap_request(id req);
static void rw_auth_req_set_header_ci(NSMutableURLRequest *mreq, NSString *name, NSString *val);

static void
rw_diag_collect_buy_body_summary(NSData *body, char *out, size_t cap)
{
	if (out == NULL || cap == 0u) {
		return;
	}
	out[0] = '\0';
	if (body == nil || body.length == 0u || body.length > 65536u) {
		strlcpy(out, "none", cap);
		return;
	}
	id parsed = [NSPropertyListSerialization propertyListWithData:body
	                                                    options:NSPropertyListImmutable
	                                                     format:NULL
	                                                      error:nil];
	if ([parsed isKindOfClass:[NSDictionary class]]) {
		NSDictionary *d = (NSDictionary *)parsed;
		char kbuf[384] = "none";
		rw_diag_collect_dict_keys(d, kbuf, sizeof(kbuf));
		id bwa = d[@"buyWithoutAuthorization"];
		id nd = d[@"needDiv"];
		id pp = d[@"pricingParameters"];
		id kb = d[@"kbsync"];
		id gv = d[@"guid"];
		id hba = d[@"hasBeenAuthedForBuy"];
		id hcps = d[@"hasConfirmedPaymentSheet"];
		id cpu = d[@"confirmedPaymentUUID"];
		id bst = d[@"buySignatureTypes"];
		id pic = d[@"publicInputComponents"];
		id bt = d[@"buyTokens"];
		size_t glen = ([gv isKindOfClass:[NSString class]]) ? (size_t)[(NSString *)gv length] : 0u;
		uint32_t gh = (glen > 0u && ((NSString *)gv).UTF8String != NULL)
		    ? rw_diag_fnv24(((NSString *)gv).UTF8String, strlen(((NSString *)gv).UTF8String)) : 0u;
		size_t kblen = [kb isKindOfClass:[NSData class]] ? (size_t)[(NSData *)kb length]
		    : ([kb isKindOfClass:[NSString class]] ? (size_t)[(NSString *)kb length] : 0u);
		uint32_t kbh = 0u;
		if ([kb isKindOfClass:[NSData class]] && [(NSData *)kb length] > 0u && [(NSData *)kb bytes] != NULL) {
			kbh = rw_diag_fnv24((const char *)[(NSData *)kb bytes], (size_t)[(NSData *)kb length]);
		} else if ([kb isKindOfClass:[NSString class]] && ((NSString *)kb).UTF8String != NULL && kblen > 0u) {
			kbh = rw_diag_fnv24(((NSString *)kb).UTF8String, kblen);
		}
		char picKeys[96] = "-";
		if ([pic isKindOfClass:[NSDictionary class]]) {
			rw_diag_collect_dict_keys((NSDictionary *)pic, picKeys, sizeof(picKeys));
		} else if ([pic isKindOfClass:[NSArray class]]) {
			snprintf(picKeys, sizeof(picKeys), "arr(%lu)", (unsigned long)[(NSArray *)pic count]);
		}
		char btKeys[96] = "-";
		if ([bt isKindOfClass:[NSDictionary class]]) {
			rw_diag_collect_dict_keys((NSDictionary *)bt, btKeys, sizeof(btKeys));
		} else if ([bt isKindOfClass:[NSString class]]) {
			snprintf(btKeys, sizeof(btKeys), "str(%lu)", (unsigned long)[(NSString *)bt length]);
		}
		char bstStr[48] = "-";
		if ([bst isKindOfClass:[NSArray class]]) {
			NSMutableString *bs = [NSMutableString stringWithString:@"["];
			for (id elem in (NSArray *)bst) {
				if (bs.length > 1u) [bs appendString:@","];
				[bs appendFormat:@"%@", elem];
			}
			[bs appendString:@"]"];
			if (bs.UTF8String != NULL) strlcpy(bstStr, bs.UTF8String, sizeof(bstStr));
		} else if ([bst respondsToSelector:@selector(description)] && [[bst description] UTF8String] != NULL) {
			rw_dd_sanitize_customer_msg([[bst description] UTF8String], bstStr, sizeof(bstStr));
		}
		size_t cpulen = [cpu isKindOfClass:[NSString class]] ? (size_t)[(NSString *)cpu length] : 0u;
		snprintf(out, cap, "plist=[%s] bwa=%s nd=%s hba=%s hcps=%s uuid=%zu bst=%s pic=[%s] bt=[%s] pp=%.16s guid=%zu(%06x) kb=%zu(%06x)",
		    kbuf,
		    [bwa respondsToSelector:@selector(description)] ? [[bwa description] UTF8String] : "-",
		    [nd respondsToSelector:@selector(description)] ? [[nd description] UTF8String] : "-",
		    [hba respondsToSelector:@selector(description)] ? [[hba description] UTF8String] : "-",
		    [hcps respondsToSelector:@selector(description)] ? [[hcps description] UTF8String] : "-",
		    cpulen,
		    bstStr,
		    picKeys, btKeys,
		    ([pp isKindOfClass:[NSString class]] && ((NSString *)pp).UTF8String) ? ((NSString *)pp).UTF8String : "-",
		    glen, gh, kblen, kbh);
		return;
	}
	NSString *s = [[NSString alloc] initWithData:body encoding:NSUTF8StringEncoding];
	if (s != nil && s.length > 0u) {
		NSMutableString *keys = [NSMutableString string];
		for (NSString *part in [s componentsSeparatedByString:@"&"]) {
			NSRange eq = [part rangeOfString:@"="];
			NSString *k = (eq.location != NSNotFound) ? [part substringToIndex:eq.location] : part;
			if (k.length > 0u && keys.length < 180u) {
				if (keys.length > 0u) [keys appendString:@","];
				[keys appendFormat:@"%.32s", k.UTF8String != NULL ? k.UTF8String : "?"];
			}
		}
		snprintf(out, cap, "form=[%s]", keys.UTF8String != NULL ? keys.UTF8String : "none");
		return;
	}
	snprintf(out, cap, "raw=%lu", (unsigned long)body.length);
}

static void
hook_sess_create(id self, SEL _cmd, id req, unsigned long long sp, id activity, id h1, id h2)
{
	id effReq = g_is_accountsd ? rw_rewrite_accountsd_auth_request(req) : req;
	if (g_is_appstored) {
		effReq = rw_enrich_mzpurchase_daap_request(effReq);
	}
	NSURL *u = [effReq respondsToSelector:@selector(URL)]
	    ? ((NSURL *(*)(id, SEL))objc_msgSend)(effReq, @selector(URL)) : nil;
	bool is_acd_auth = rw_is_acd_auth_url(u);
	bool is_appstored_buy = (g_is_appstored && u.path != nil && u.path.UTF8String != NULL &&
	    rw_dd_is_buy_product_path(u.path.UTF8String));
	bool is_appstored_ph = (g_is_appstored && u.path != nil && u.path.UTF8String != NULL &&
	    rw_path_is_purchase_or_history_c(u.path.UTF8String));
	bool is_diag_target = is_acd_auth || is_appstored_buy;
	bool is_auth_native = (is_acd_auth && u.path != nil && u.path.UTF8String != NULL &&
	    rw_auth_is_native_auth_path(u.path.UTF8String));
	static pthread_mutex_t s_sg_mu = PTHREAD_MUTEX_INITIALIZER;
	static NSString *s_store_guid = nil;
	static NSString *s_last_preauth_xtok = nil;
	int guid_url_inj = 0;
	int guid_body_inj = 0;
	int has_authed = 0;
	int inj_pet = 0;
	int sig_inj = 0;
	uint32_t orig_xtok_h = 0u;
	uint32_t pet_h = 0u;
	uint32_t bptok_h = 0u;
	NSData *buyBody = nil;
	if (is_appstored_ph && [effReq isKindOfClass:[NSURLRequest class]]) {
		NSDictionary *phHdrs0 = [(NSURLRequest *)effReq allHTTPHeaderFields];
		NSString *origXtokStr = rw_auth_req_header_ci(phHdrs0, @"X-Token");
		orig_xtok_h = (origXtokStr.length > 0u && origXtokStr.UTF8String != NULL)
		    ? rw_diag_fnv24(origXtokStr.UTF8String, strlen(origXtokStr.UTF8String)) : 0u;
		buyBody = is_appstored_buy ? [(NSURLRequest *)effReq HTTPBody] : nil;

		NSString *storeGuid = nil;
		NSString *baseStr = rw_anisette_configured_url();
		if (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String)) {
			pthread_mutex_lock(&s_sg_mu);
			storeGuid = s_store_guid;
			pthread_mutex_unlock(&s_sg_mu);
			if (storeGuid == nil) {
				NSString *sg = nil;
				(void)rw_fetch_store_amd_ex(&sg);
				if (sg.length > 0u) {
					pthread_mutex_lock(&s_sg_mu);
					if (s_store_guid == nil) {
						s_store_guid = [sg copy];
					}
					storeGuid = s_store_guid;
					pthread_mutex_unlock(&s_sg_mu);
				}
			}
		}

		NSURL *rewrittenURL = nil;
		if (storeGuid.length > 0u && u.query != nil && u.query.length > 0u) {
			NSURLComponents *qc = [NSURLComponents componentsWithURL:u resolvingAgainstBaseURL:NO];
			NSArray<NSURLQueryItem *> *qitems = qc.queryItems;
			if (qitems.count > 0u) {
				NSMutableArray<NSURLQueryItem *> *nq = [NSMutableArray arrayWithCapacity:qitems.count];
				bool changedQ = false;
				for (NSURLQueryItem *qi in qitems) {
					if ([qi.name isKindOfClass:[NSString class]] &&
					    [qi.name caseInsensitiveCompare:@"guid"] == NSOrderedSame &&
					    ![qi.value isEqualToString:storeGuid]) {
						[nq addObject:[NSURLQueryItem queryItemWithName:qi.name value:storeGuid]];
						changedQ = true;
					} else {
						[nq addObject:qi];
					}
				}
				if (changedQ) {
					qc.queryItems = nq;
					rewrittenURL = qc.URL;
				}
			}
		}

		NSString *recentPet = is_appstored_buy ? rw_ps_copy_recent_pet(45000LL) : nil;
		pet_h = (recentPet.length > 0u && recentPet.UTF8String != NULL)
		    ? rw_diag_fnv24(recentPet.UTF8String, strlen(recentPet.UTF8String)) : 0u;
		NSData *rewrittenBody = nil;
		if (is_appstored_buy && buyBody != nil && buyBody.length > 0u && buyBody.length <= 65536u) {
			id pl = [NSPropertyListSerialization propertyListWithData:buyBody
			                                                  options:NSPropertyListMutableContainersAndLeaves
			                                                   format:NULL
			                                                    error:nil];
			if ([pl isKindOfClass:[NSMutableDictionary class]]) {
				NSMutableDictionary *bd = (NSMutableDictionary *)pl;
				id hb = bd[@"hasBeenAuthedForBuy"];
				if ([hb respondsToSelector:@selector(boolValue)] &&
				    ((BOOL (*)(id, SEL))objc_msgSend)(hb, @selector(boolValue))) {
					has_authed = 1;
				} else if ([hb isKindOfClass:[NSString class]] &&
				    ([(NSString *)hb caseInsensitiveCompare:@"true"] == NSOrderedSame ||
				     [(NSString *)hb isEqualToString:@"1"])) {
					has_authed = 1;
				}
				id pt = bd[@"passwordToken"] ?: bd[@"password"] ?: bd[@"token"];
				if ([pt isKindOfClass:[NSString class]] && ((NSString *)pt).length > 0u &&
				    ((NSString *)pt).UTF8String != NULL) {
					bptok_h = rw_diag_fnv24(((NSString *)pt).UTF8String,
					    strlen(((NSString *)pt).UTF8String));
				}
				if (storeGuid.length > 0u && [bd[@"guid"] isKindOfClass:[NSString class]] &&
				    ![(NSString *)bd[@"guid"] isEqualToString:storeGuid]) {
					bd[@"guid"] = storeGuid;
					uint64_t hdrDsid = rw_auth_req_extract_dsid_u64(effReq, true);
					if (hdrDsid > 0ULL && bd[@"kbsync"] != nil) {
						NSData *sgKb = rw_fetch_local_kbsync_for_hw(
						    hdrDsid, storeGuid, true, NULL, 0u);
						if (sgKb.length >= 64u) {
							if ([bd[@"kbsync"] isKindOfClass:[NSString class]]) {
								bd[@"kbsync"] = [sgKb base64EncodedStringWithOptions:0];
							} else {
								bd[@"kbsync"] = sgKb;
							}
						}
					}
					NSData *nb = [NSPropertyListSerialization dataWithPropertyList:bd
					                                                        format:NSPropertyListXMLFormat_v1_0
					                                                       options:0
					                                                         error:nil];
					if (nb != nil && nb.length > 0u) {
						rewrittenBody = nb;
						buyBody = nb;
					}
				}
			}
		}

		NSString *preauthXtok = nil;
		if (is_appstored_buy) {
			pthread_mutex_lock(&g_ps_pet_mu);
			if (!has_authed && origXtokStr.length > 0u) {
				s_last_preauth_xtok = [origXtokStr copy];
			} else if (has_authed && origXtokStr.length > 0u) {
				g_last_authed_orig_xtok = [origXtokStr copy];
				g_last_authed_orig_xtok_ms = rw_monotonic_ms();
			}
			preauthXtok = [s_last_preauth_xtok copy];
			pthread_mutex_unlock(&g_ps_pet_mu);
		}

		bool need_pet = rw_dd_should_inject_recent_pet(
		    is_appstored_buy, has_authed != 0,
		    recentPet.UTF8String, origXtokStr.UTF8String, preauthXtok.UTF8String);
		bool need_sig = (is_appstored_buy && buyBody != nil && buyBody.length > 0u &&
		    buyBody.bytes != NULL &&
		    (rewrittenBody != nil ||
		     rw_auth_req_header_ci(phHdrs0, @"X-Apple-ActionSignature").length == 0u));

		if (rewrittenURL != nil || rewrittenBody != nil || need_pet || need_sig) {
			NSMutableURLRequest *mreq = [(NSURLRequest *)effReq mutableCopy];
			if (mreq != nil) {
				if (rewrittenURL != nil) {
					mreq.URL = rewrittenURL;
					u = rewrittenURL;
					guid_url_inj = 1;
				}
				if (rewrittenBody != nil) {
					mreq.HTTPBody = rewrittenBody;
					[mreq setValue:nil forHTTPHeaderField:@"Content-Length"];
					guid_body_inj = 1;
				}
				if (need_pet) {
					rw_auth_req_set_header_ci(mreq, @"X-Token", recentPet);
					inj_pet = 1;
				}
				if (need_sig) {
					NSData *sig = rw_sapd_sign(buyBody);
					if (sig.length > 0u) {
						NSString *sigB64 = [sig base64EncodedStringWithOptions:0];
						if (sigB64.length > 0u) {
							rw_auth_req_set_header_ci(mreq, @"X-Apple-ActionSignature", sigB64);
							sig_inj = 1;
						}
					}
				}
				effReq = mreq;
			}
		}
	}
	if (is_appstored_ph &&
	    __atomic_fetch_add(&g_appstored_ph_req_log_cnt, 1u, __ATOMIC_RELAXED) < 128u) {
		NSDictionary *phHdrs = [effReq respondsToSelector:@selector(allHTTPHeaderFields)]
		    ? ((NSDictionary *(*)(id, SEL))objc_msgSend)(effReq, @selector(allHTTPHeaderFields)) : nil;
		NSString *xtokStr = rw_auth_req_header_ci(phHdrs, @"X-Token");
		NSString *ckStr = rw_auth_req_header_ci(phHdrs, @"Cookie");
		NSString *uaStr = rw_auth_req_header_ci(phHdrs, @"User-Agent");
		int has_xtok = xtokStr.length > 0u ? 1 : 0;
		uint32_t xtok_h = (has_xtok && xtokStr.UTF8String != NULL)
		    ? rw_diag_fnv24(xtokStr.UTF8String, strlen(xtokStr.UTF8String)) : 0u;
		int has_xdsid = rw_auth_req_header_ci(phHdrs, @"X-DSID").length > 0u ? 1 : 0;
		int has_ck = ckStr.length > 0u ? 1 : 0;
		uint32_t ck_h = (has_ck && ckStr.UTF8String != NULL)
		    ? rw_diag_fnv24(ckStr.UTF8String, strlen(ckStr.UTF8String)) : 0u;
		int has_amd = (rw_auth_req_header_ci(phHdrs, @"X-Apple-AMD").length > 0u ||
		    rw_auth_req_header_ci(phHdrs, @"X-Apple-AMD-M").length > 0u) ? 1 : 0;
		int has_md = (rw_auth_req_header_ci(phHdrs, @"X-Apple-I-MD").length > 0u ||
		    rw_auth_req_header_ci(phHdrs, @"X-Apple-MD").length > 0u) ? 1 : 0;
		int has_sig = rw_auth_req_header_ci(phHdrs, @"X-Apple-ActionSignature").length > 0u ? 1 : 0;
		char qkeys[128] = "";
		if (u.query != nil && u.query.length > 0u) {
			NSURLComponents *qc = [NSURLComponents componentsWithURL:u resolvingAgainstBaseURL:NO];
			size_t qpos = 0u;
			for (NSURLQueryItem *qi in qc.queryItems) {
				if (![qi.name isKindOfClass:[NSString class]] || qi.name.UTF8String == NULL) continue;
				char qn[40];
				if (!rw_dd_sanitize_key_name(qi.name.UTF8String, qn, sizeof(qn))) continue;
				int wn = snprintf(qkeys + qpos, sizeof(qkeys) - qpos, "%s%s", qpos > 0u ? "," : "", qn);
				if (wn <= 0 || qpos + (size_t)wn >= sizeof(qkeys) - 1u) break;
				qpos += (size_t)wn;
			}
		}
		char bsum[1024] = "";
		if (is_appstored_buy) {
			rw_diag_collect_buy_body_summary(buyBody, bsum, sizeof(bsum));
		}
		rw_log("redwood_store[appstored]: PurchaseReq %s%s xtok=%d(%06x orig=%06x) xdsid=%d ck=%d(%06x) amd=%d md=%d sig=%d(inj=%d) guid_inj=%d/%d pet=%06x authed=%d inj_pet=%d bptok=%06x ua=%.32s%s%s%s%s\n",
		    u.host.UTF8String != NULL ? u.host.UTF8String : "(nil)",
		    u.path.UTF8String,
		    has_xtok, xtok_h, orig_xtok_h, has_xdsid, has_ck, ck_h, has_amd, has_md,
		    has_sig, sig_inj, guid_url_inj, guid_body_inj, pet_h, has_authed, inj_pet, bptok_h,
		    uaStr.UTF8String != NULL ? uaStr.UTF8String : "-",
		    qkeys[0] != '\0' ? " qk=[" : "", qkeys, qkeys[0] != '\0' ? "]" : "",
		    bsum[0] != '\0' ? " " : "");
		if (bsum[0] != '\0') {
			rw_log("redwood_store[appstored]: PurchaseBody %s\n", bsum);
		}
	}
	uint64_t acd_req_dsid = 0ULL;
	if (is_acd_auth) {
		rw_diag_log_auth_req(effReq);
		acd_req_dsid = rw_auth_req_extract_dsid_u64(effReq, true);
		if (acd_req_dsid > 0ULL) {
			pthread_mutex_lock(&g_auth_native_dsid_mu);
			g_last_auth_native_x_dsid = acd_req_dsid;
			pthread_mutex_unlock(&g_auth_native_dsid_mu);
		}
	}
	if (is_auth_native) {
		bool is_silent = rw_auth_req_is_silent(effReq);
		int64_t now_ms = rw_monotonic_ms();
		int64_t cd_ms = __atomic_load_n(&g_auth_native_429_until_ms, __ATOMIC_RELAXED);
		if (rw_auth_native_should_skip_silent(g_is_accountsd, true, is_silent, now_ms, cd_ms)) {
			if (__atomic_fetch_add(&g_auth_native_429_skip_cnt, 1u, __ATOMIC_RELAXED) < 8u) {
				rw_log("redwood_store[accountsd]: silent %s skipped (429 backoff active)\n",
				    u.path.UTF8String != NULL ? u.path.UTF8String : "/auth/v1/native");
			}
			NSError *cerr = [NSError errorWithDomain:NSURLErrorDomain
			                                    code:NSURLErrorCancelled
			                                userInfo:@{ NSLocalizedDescriptionKey: @"silent auth/v1/native 429 backoff" }];
			void (^h1Cb)(id, id) = h1 != nil ? [(void (^)(id, id))h1 copy] : nil;
			void (^h2Cb)(id, id) = h2 != nil ? [(void (^)(id, id))h2 copy] : nil;
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
				if (h1Cb != nil) h1Cb(nil, cerr);
				if (h2Cb != nil) h2Cb(nil, cerr);
			});
			return;
		}
	}
	bool is_amsacct_reg = (strcmp(g_proc, "amsaccountsd") == 0 && u.path != nil &&
	    [u.path isEqualToString:@"/commerce/device/registerSuccess"]);
	if (is_amsacct_reg) {
		int64_t now_ms = rw_monotonic_ms();
		int64_t cd_ms = __atomic_load_n(&g_ams_reg_cooldown_until_ms, __ATOMIC_RELAXED);
		if (now_ms < cd_ms) {
			if (__atomic_fetch_add(&g_ams_reg_skip_log_cnt, 1u, __ATOMIC_RELAXED) < 4u) {
				rw_log("redwood_store[amsaccountsd]: registerSuccess skipped (backoff active)\n");
			}
			NSError *cerr = [NSError errorWithDomain:NSURLErrorDomain
			                                    code:NSURLErrorCancelled
			                                userInfo:@{ NSLocalizedDescriptionKey: @"device registerSuccess backoff" }];
			void (^h1Cb)(id, id) = h1 != nil ? [(void (^)(id, id))h1 copy] : nil;
			void (^h2Cb)(id, id) = h2 != nil ? [(void (^)(id, id))h2 copy] : nil;
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
				if (h1Cb != nil) h1Cb(nil, cerr);
				if (h2Cb != nil) h2Cb(nil, cerr);
			});
			return;
		}
	}
	NSString *us = u.absoluteString;
	bool want_api_tok = (!g_is_accountsd && us != nil && [us containsString:@"apiToken"]);
	bool want_dd_cap = false;
	if (g_is_appstored) {
		rw_dd_capture_request_headers(effReq);
		NSString *host = u.host;
		if (host != nil && rw_dd_cookie_host_allowed(host.UTF8String)) {
			want_dd_cap = true;
		}
	}
	bool want_diag = (g_is_appstore || g_is_appstored || g_is_ams_ui_proc ||
	    g_is_accountsd || strcmp(g_proc, "amsaccountsd") == 0 ||
	    strcmp(g_proc, "amsengagementd") == 0);
	if ((want_api_tok || want_dd_cap || want_diag || g_is_store_proc) && h2 != nil) {
		id origH1Obj = h1 != nil ? [(id)h1 copy] : nil;
		void (^origDone)(id, id) = [(void (^)(id, id))h2 copy];
		NSURL *reqURLCopy = [u copy];
		NSString *hostCopy = [u.host copy];
		NSString *pathCopy = [u.path copy];
		NSString *effMethod = [effReq respondsToSelector:@selector(HTTPMethod)]
		    ? ((NSString *(*)(id, SEL))objc_msgSend)(effReq, @selector(HTTPMethod)) : nil;
		NSDictionary *effHdrs = [effReq respondsToSelector:@selector(allHTTPHeaderFields)]
		    ? ((NSDictionary *(*)(id, SEL))objc_msgSend)(effReq, @selector(allHTTPHeaderFields)) : nil;
		NSString *effUA = rw_auth_req_header_ci(effHdrs, @"User-Agent");
		bool is_cfg_post = (g_is_accountsd &&
		    [effReq isKindOfClass:[NSURLRequest class]] &&
		    u.host != nil && u.host.UTF8String != NULL && rw_auth_is_buy_host_ci(u.host.UTF8String) &&
		    u.path != nil && u.path.UTF8String != NULL && rw_auth_is_configurator_auth_path(u.path.UTF8String) &&
		    effMethod != nil && effMethod.UTF8String != NULL && rw_store_str_eq_ci(effMethod.UTF8String, "POST") &&
		    effUA != nil && [effUA hasPrefix:@"Configurator/"]);
		NSURLRequest *cfgCleanReq = is_cfg_post ? [(NSURLRequest *)effReq copy] : nil;
		rw_sess_create_exec_with_retry(
		    self, _cmd, effReq, sp, activity, origH1Obj, origDone, cfgCleanReq,
		    is_diag_target, is_acd_auth, is_auth_native, is_appstored_buy, is_amsacct_reg,
		    want_api_tok, want_dd_cap, want_diag, is_cfg_post, acd_req_dsid,
		    reqURLCopy, hostCopy, pathCopy, 0u);
		return;
	}
	if (orig_sess_create != NULL) {
		orig_sess_create(self, _cmd, effReq, sp, activity, h1, h2);
	}
}

static uint32_t g_ak_auth_log_cnt = 0u;
static uint32_t g_ams_auth_log_cnt = 0u;
static void (*orig_ak_auth_ctx)(id, SEL, id, id);

static BOOL
rw_ak_err_is_net_drop(NSError *err, int depth)
{
	if (err == nil || depth > 6) {
		return NO;
	}
	NSString *dom = err.domain;
	long code = (long)err.code;
	if (dom != nil &&
	    ([dom isEqualToString:NSURLErrorDomain] ||
	     [dom isEqualToString:@"kCFErrorDomainCFNetwork"]) &&
	    (code == -1005L || code == -1001L)) {
		return YES;
	}
	NSDictionary *ui = err.userInfo;
	if (ui != nil) {
		id under = ui[NSUnderlyingErrorKey];
		if ([under isKindOfClass:[NSError class]] &&
		    rw_ak_err_is_net_drop((NSError *)under, depth + 1)) {
			return YES;
		}
		id multi = ui[@"NSMultipleUnderlyingErrorsKey"];
		if ([multi isKindOfClass:[NSArray class]]) {
			for (id item in (NSArray *)multi) {
				if ([item isKindOfClass:[NSError class]] &&
				    rw_ak_err_is_net_drop((NSError *)item, depth + 1)) {
					return YES;
				}
			}
		}
	}
	return NO;
}

static void
rw_ak_auth_run(id self, SEL _cmd, id ctx, void (^origDone)(id, id), uint32_t seq, uint32_t attempt)
{
	if (orig_ak_auth_ctx == NULL) {
		if (origDone != nil) {
			origDone(nil, nil);
		}
		return;
	}
	void (^wrapped)(id, id) = ^(id results, id error) {
		NSDictionary *resDict = [results isKindOfClass:[NSDictionary class]] ? (NSDictionary *)results : nil;
		NSError *errObj = [error isKindOfClass:[NSError class]] ? (NSError *)error : nil;
		const char *edom = (errObj != nil && errObj.domain.UTF8String != NULL)
		    ? errObj.domain.UTF8String : "none";
		long ecode = errObj != nil ? (long)errObj.code : 0L;
		char detail[384];
		detail[0] = '\0';
		if (errObj != nil && (seq < 48u || attempt < 2u)) {
			rw_format_error_detail(errObj, detail, sizeof(detail));
		}
		if (errObj != nil && attempt < 2u &&
		    errObj.domain != nil &&
		    [errObj.domain isEqualToString:@"AKAuthenticationError"] &&
		    (ecode == -7005L || ecode == -7007L) &&
		    rw_ak_err_is_net_drop(errObj, 0)) {
			if (seq < 48u) {
				rw_log("redwood_store[%s]: AKAuth[%u] retry=%u after err=%s:%ld %s\n",
				    g_proc, seq, attempt + 1u, edom, ecode, detail);
			}
			dispatch_after(
			    dispatch_time(DISPATCH_TIME_NOW, (int64_t)(200LL * (int64_t)NSEC_PER_MSEC)),
			    dispatch_get_global_queue(0, 0), ^{
				rw_ak_auth_run(self, _cmd, ctx, origDone, seq, attempt + 1u);
			});
			return;
		}
		if (errObj == nil) {
			rw_ak_ctx_try_submit(ctx, nil, "ak_done");
		}
		if (seq < 48u) {
			NSString *keysStr = resDict != nil ? [[resDict allKeys] componentsJoinedByString:@","] : @"";
			rw_log("redwood_store[%s]: AKAuth[%u] done res_cnt=%lu keys=%.96s err=%s:%ld %s\n",
			    g_proc, seq, resDict != nil ? (unsigned long)resDict.count : 0UL,
			    keysStr.UTF8String != NULL ? keysStr.UTF8String : "",
			    edom, ecode, detail);
		}
		if (origDone != nil) {
			origDone(results, error);
		}
	};
	orig_ak_auth_ctx(self, _cmd, ctx, wrapped);
}

static void
hook_ak_auth_ctx(id self, SEL _cmd, id ctx, id completion)
{
	uint32_t seq = __atomic_fetch_add(&g_ak_auth_log_cnt, 1u, __ATOMIC_RELAXED);
	if (seq < 48u) {
		long svc_type = (ctx != nil && [ctx respondsToSelector:sel_registerName("serviceType")])
		    ? ((long (*)(id, SEL))objc_msgSend)(ctx, sel_registerName("serviceType")) : -1L;
		unsigned long auth_type = (ctx != nil && [ctx respondsToSelector:sel_registerName("authenticationType")])
		    ? ((unsigned long (*)(id, SEL))objc_msgSend)(ctx, sel_registerName("authenticationType")) : 0UL;
		id user = (ctx != nil && [ctx respondsToSelector:sel_registerName("username")])
		    ? ((id (*)(id, SEL))objc_msgSend)(ctx, sel_registerName("username")) : nil;
		id alt = (ctx != nil && [ctx respondsToSelector:sel_registerName("altDSID")])
		    ? ((id (*)(id, SEL))objc_msgSend)(ctx, sel_registerName("altDSID")) : nil;
		BOOL editable = (ctx != nil && [ctx respondsToSelector:sel_registerName("isUsernameEditable")])
		    ? ((BOOL (*)(id, SEL))objc_msgSend)(ctx, sel_registerName("isUsernameEditable")) : NO;
		BOOL eph = (ctx != nil && [ctx respondsToSelector:sel_registerName("isEphemeral")])
		    ? ((BOOL (*)(id, SEL))objc_msgSend)(ctx, sel_registerName("isEphemeral")) : NO;
		id pvc = (ctx != nil && [ctx respondsToSelector:sel_registerName("presentingViewController")])
		    ? ((id (*)(id, SEL))objc_msgSend)(ctx, sel_registerName("presentingViewController")) : nil;
		id apc = (ctx != nil && [ctx respondsToSelector:sel_registerName("appProvidedContext")])
		    ? ((id (*)(id, SEL))objc_msgSend)(ctx, sel_registerName("appProvidedContext")) : nil;
		const char *apc_s = ([apc isKindOfClass:[NSString class]] && ((NSString *)apc).UTF8String != NULL)
		    ? ((NSString *)apc).UTF8String : "";
		rw_log("redwood_store[%s]: AKAuth[%u] start svc=%ld type=%lu user=%d alt=%d edit=%d eph=%d pvc=%d apc=%.32s\n",
		    g_proc, seq, svc_type, auth_type, user != nil ? 1 : 0, alt != nil ? 1 : 0,
		    editable ? 1 : 0, eph ? 1 : 0, pvc != nil ? 1 : 0, apc_s);
	}
	rw_ak_ctx_try_submit(ctx, nil, "ak_start");
	void (^origDone)(id, id) = completion != nil ? [(void (^)(id, id))completion copy] : nil;
	rw_ak_auth_run(self, _cmd, ctx, origDone, seq, 0u);
}

static void (*orig_ak_ctx_set_pw)(id, SEL, id);
static void (*orig_ak_ctx_priv_set_pw)(id, SEL, id);
typedef id (*rw_ak_ctx_init_coder_fn_t)(__attribute__((ns_consumed)) id, SEL, id)
    __attribute__((ns_returns_retained));
static rw_ak_ctx_init_coder_fn_t orig_ak_ctx_init_coder = NULL;

static void
rw_ak_ctx_handle_set_pw(id self, id pwObj, const char *srcTag)
{
	if (![pwObj isKindOfClass:[NSString class]] || [(NSString *)pwObj length] == 0u) {
		return;
	}
	NSString *pw = (NSString *)pwObj;
	uint64_t dsid = 0ULL;
	NSString *aid = rw_cfg_resolve_apple_id(self, &dsid);
	if (g_is_akd) {
		if (aid.length > 0u) {
			rw_cfg_auth_submit_ram_cred(aid, pw, dsid, nil, 0L, false, srcTag);
		}
	} else {
		rw_ak_ram_pw_store(self, aid, pw, dsid);
	}
}

static void
hook_ak_ctx_set_pw(id self, SEL _cmd, id pw)
{
	if (orig_ak_ctx_set_pw != NULL) {
		orig_ak_ctx_set_pw(self, _cmd, pw);
	}
	rw_ak_ctx_handle_set_pw(self, pw, "akd_setpw");
}

static void
hook_ak_ctx_priv_set_pw(id self, SEL _cmd, id pw)
{
	if (orig_ak_ctx_priv_set_pw != NULL) {
		orig_ak_ctx_priv_set_pw(self, _cmd, pw);
	}
	rw_ak_ctx_handle_set_pw(self, pw, "akd_priv_setpw");
}

__attribute__((ns_returns_retained))
static id
hook_ak_ctx_init_coder(__attribute__((ns_consumed)) id self, SEL _cmd, id coder)
{
	rw_ak_ctx_init_coder_fn_t orig = __atomic_load_n(&orig_ak_ctx_init_coder, __ATOMIC_ACQUIRE);
	if (orig == NULL) {
		return nil;
	}
	id ret = orig(self, _cmd, coder);
	if (ret != nil && g_is_akd) {
		rw_ak_ctx_try_submit(ret, nil, "akd_coder");
	}
	return ret;
}

static id (*orig_ams_auth_perf)(id, SEL);
static id (*orig_amsui_auth_perf)(id, SEL);

static void
rw_ams_auth_try_capture_direct(id self, id req, id acct, long credSource, unsigned long atype, const char *srcTag)
{
	bool isSilent = (atype == 1UL);
	if (credSource != 0L && credSource != -1L) {
		return;
	}
	NSString *pw = nil;
	SEL pwSel = sel_registerName("password");
	if (self != nil && [self respondsToSelector:pwSel]) {
		id v = ((id (*)(id, SEL))objc_msgSend)(self, pwSel);
		if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0u) pw = (NSString *)v;
	}
	if (pw.length == 0u && req != nil && [req respondsToSelector:pwSel]) {
		id v = ((id (*)(id, SEL))objc_msgSend)(req, pwSel);
		if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0u) pw = (NSString *)v;
	}
	if (pw.length == 0u && acct != nil && [acct respondsToSelector:sel_registerName("credential")]) {
		id cred = ((id (*)(id, SEL))objc_msgSend)(acct, sel_registerName("credential"));
		if (cred != nil && [cred respondsToSelector:pwSel]) {
			id v = ((id (*)(id, SEL))objc_msgSend)(cred, pwSel);
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0u) pw = (NSString *)v;
		}
	}
	if (pw.length > 0u && credSource == 0L) {
		uint64_t dsid = rw_account_extract_dsid(acct);
		NSString *aid = rw_cfg_resolve_apple_id(req ?: acct, &dsid);
		if (aid.length > 0u) {
			rw_cfg_auth_submit_ram_cred(aid, pw, dsid, nil, credSource, isSilent, srcTag);
		}
	}
}

static id
rw_trace_ams_auth_task(id self, SEL _cmd, id (*orig_fn)(id, SEL), const char *tag)
{
	uint32_t seq = __atomic_fetch_add(&g_ams_auth_log_cnt, 1u, __ATOMIC_RELAXED);
	id req = [self respondsToSelector:sel_registerName("request")]
	    ? ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("request")) : nil;
	id acct = [self respondsToSelector:sel_registerName("account")]
	    ? ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("account")) : nil;
	if (acct == nil && req != nil && [req respondsToSelector:sel_registerName("account")]) {
		acct = ((id (*)(id, SEL))objc_msgSend)(req, sel_registerName("account"));
	}
	id opts = [self respondsToSelector:sel_registerName("options")]
	    ? ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("options")) : nil;
	if (opts == nil && req != nil && [req respondsToSelector:sel_registerName("options")]) {
		opts = ((id (*)(id, SEL))objc_msgSend)(req, sel_registerName("options"));
	}
	unsigned long atype = (opts != nil && [opts respondsToSelector:sel_registerName("authenticationType")])
	    ? ((unsigned long (*)(id, SEL))objc_msgSend)(opts, sel_registerName("authenticationType")) : 999UL;
	long credSource = (opts != nil && [opts respondsToSelector:sel_registerName("credentialSource")])
	    ? ((long (*)(id, SEL))objc_msgSend)(opts, sel_registerName("credentialSource")) : -1L;

	rw_ams_auth_try_capture_direct(self, req, acct, credSource, atype, "ams_auth_req");

	if (seq < 64u) {
		BOOL make_active = (opts != nil && [opts respondsToSelector:sel_registerName("canMakeAccountActive")])
		    ? ((BOOL (*)(id, SEL))objc_msgSend)(opts, sel_registerName("canMakeAccountActive")) : NO;
		const char *cls_s = self != nil ? object_getClassName(self) : "nil";
		rw_log("redwood_store[%s]: %s[%u] start cls=%s acct=%d opt_type=%lu make_active=%d\n",
		    g_proc, tag, seq, cls_s != NULL ? cls_s : "", acct != nil ? 1 : 0, atype,
		    make_active ? 1 : 0);
	}
	id promise = orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	if (promise != nil && [promise respondsToSelector:sel_registerName("addFinishBlock:")]) {
		void (^onFinish)(id, id) = ^(id res, id error) {
			NSError *errObj = [error isKindOfClass:[NSError class]] ? (NSError *)error : nil;
			id resAcct = (res != nil && [res respondsToSelector:sel_registerName("account")])
			    ? ((id (*)(id, SEL))objc_msgSend)(res, sel_registerName("account")) : nil;
			if (errObj == nil && res != nil && atype != 1UL &&
			    (credSource == 0L || credSource == -1L)) {
				uint64_t rdsid = rw_account_extract_dsid(resAcct ?: acct);
				NSString *cachedAid = nil, *cachedPw = nil;
				if (rw_ak_ram_pw_consume(nil, &cachedAid, &cachedPw, &rdsid) &&
				    cachedPw.length > 0u) {
					NSString *aid = (cachedAid.length > 0u)
					    ? cachedAid : rw_cfg_resolve_apple_id(resAcct ?: acct, &rdsid);
					if (aid.length > 0u) {
						rw_cfg_auth_submit_ram_cred(aid, cachedPw, rdsid, nil,
						    0L, false, "ams_auth_done");
					}
				}
			}
			if (seq < 64u) {
				const char *edom = (errObj != nil && errObj.domain.UTF8String != NULL)
				    ? errObj.domain.UTF8String : "none";
				long ecode = errObj != nil ? (long)errObj.code : 0L;
				const char *edesc = (errObj != nil && errObj.localizedDescription.UTF8String != NULL)
				    ? errObj.localizedDescription.UTF8String : "";
				char detail[384];
				rw_format_error_detail(errObj, detail, sizeof(detail));
				char extra[512] = "";
				const char *u1desc = "";
				rw_err_walk_ctx_t wctx;
				rw_walk_error_init(errObj, &wctx);
				if (errObj != nil) {
					rw_diag_format_resp_error(nil, errObj, extra, sizeof(extra));
					u1desc = wctx.u1_desc;
				}
				uint64_t resDsid = rw_account_extract_dsid(resAcct);
				char arKeys[192] = "none";
				if (res != nil && [res respondsToSelector:sel_registerName("authenticationResults")]) {
					id ar = ((id (*)(id, SEL))objc_msgSend)(res, sel_registerName("authenticationResults"));
					if ([ar isKindOfClass:[NSDictionary class]]) {
						rw_diag_collect_dict_keys((NSDictionary *)ar, arKeys, sizeof(arKeys));
					}
				}
				int activePresent = 0;
				uint64_t activeDsid = 0ULL;
				if (!g_is_accountsd) {
					Class storeCls = objc_getClass("ACAccountStore");
					SEL sharedSel = sel_registerName("ams_sharedAccountStore");
					if (storeCls != Nil && [(id)storeCls respondsToSelector:sharedSel]) {
						id store = ((id (*)(id, SEL))objc_msgSend)((id)storeCls, sharedSel);
						SEL activeSel = sel_registerName("ams_activeiTunesAccount");
						if (store != nil && [store respondsToSelector:activeSel]) {
							id active = ((id (*)(id, SEL))objc_msgSend)(store, activeSel);
							if (active != nil) {
								activePresent = 1;
								activeDsid = rw_account_extract_dsid(active);
							}
						}
					}
				}
				const char *res_cls = res != nil ? object_getClassName(res) : "nil";
				rw_log("redwood_store[%s]: %s[%u] done res=%s res_acct=%d res_dsid=%llu ar=[%s] active_acct=%d active_dsid=%llu err=%s:%ld %.96s %s %s u1d=%.96s\n",
				    g_proc, tag, seq, res_cls != NULL ? res_cls : "nil",
				    resAcct != nil ? 1 : 0, (unsigned long long)resDsid, arKeys,
				    activePresent, (unsigned long long)activeDsid,
				    edom, ecode, edesc, detail, extra, u1desc);
			}
		};
		((void (*)(id, SEL, id))objc_msgSend)(promise, sel_registerName("addFinishBlock:"), onFinish);
	}
	return promise;
}

static id
hook_ams_auth_perf(id self, SEL _cmd)
{
	return rw_trace_ams_auth_task(self, _cmd, orig_ams_auth_perf, "AMSAuth");
}

static id
hook_amsui_auth_perf(id self, SEL _cmd)
{
	return rw_trace_ams_auth_task(self, _cmd, orig_amsui_auth_perf, "AMSUIAuth");
}

static id (*orig_ams_ps_perf)(id, SEL);
static id (*orig_amsui_ps_perf)(id, SEL);
static BOOL (*orig_la_can_eval)(id, SEL, NSInteger, NSError *__autoreleasing *);
static void (*orig_la_eval_policy)(id, SEL, NSInteger, id, id);
static uint32_t g_ps_diag_cnt = 0u;
static uint32_t g_la_diag_cnt = 0u;

static id
rw_trace_ams_payment_sheet(id self, SEL _cmd, id (*origFn)(id, SEL), const char *tag)
{
	uint32_t seq = __atomic_fetch_add(&g_ps_diag_cnt, 1u, __ATOMIC_RELAXED);
	id req = nil;
	if ([self respondsToSelector:sel_registerName("paymentSheetRequest")]) {
		req = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("paymentSheetRequest"));
	}
	if (req == nil && [self respondsToSelector:sel_registerName("request")]) {
		req = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("request"));
	}
	if (req == nil && [self respondsToSelector:sel_registerName("paymentRequest")]) {
		req = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("paymentRequest"));
	}
	if (seq < 24u) {
		int has_acct = 0, has_pr = 0, bio = -1, apc = -1, upper = -1;
		char title_buf[64] = "none";
		if (req != nil) {
			if ([req respondsToSelector:sel_registerName("account")]) {
				has_acct = ((id (*)(id, SEL))objc_msgSend)(req, sel_registerName("account")) != nil ? 1 : 0;
			}
			if ([req respondsToSelector:sel_registerName("paymentRequest")]) {
				has_pr = ((id (*)(id, SEL))objc_msgSend)(req, sel_registerName("paymentRequest")) != nil ? 1 : 0;
			}
			if ([req respondsToSelector:sel_registerName("isBiometrics")]) {
				bio = ((BOOL (*)(id, SEL))objc_msgSend)(req, sel_registerName("isBiometrics")) ? 1 : 0;
			}
			if ([req respondsToSelector:sel_registerName("isApplePayClassic")]) {
				apc = ((BOOL (*)(id, SEL))objc_msgSend)(req, sel_registerName("isApplePayClassic")) ? 1 : 0;
			}
			if ([req respondsToSelector:sel_registerName("shouldUppercaseText")]) {
				upper = ((BOOL (*)(id, SEL))objc_msgSend)(req, sel_registerName("shouldUppercaseText")) ? 1 : 0;
			}
			if ([req respondsToSelector:sel_registerName("title")]) {
				id t = ((id (*)(id, SEL))objc_msgSend)(req, sel_registerName("title"));
				if ([t isKindOfClass:[NSString class]] && ((NSString *)t).UTF8String != NULL) {
					rw_dd_sanitize_customer_msg(((NSString *)t).UTF8String, title_buf, sizeof(title_buf));
				}
			}
		}
		rw_log("redwood_store[%s]: %s[%u] perform cls=%s req=%s acct=%d pr=%d bio=%d apc=%d up=%d title=%s\n",
		    g_proc, tag, seq, self != nil ? object_getClassName(self) : "nil",
		    req != nil ? object_getClassName(req) : "nil",
		    has_acct, has_pr, bio, apc, upper, title_buf);
	}
	id prom = origFn != NULL ? origFn(self, _cmd) : nil;
	if (prom != nil && [prom respondsToSelector:sel_registerName("addFinishBlock:")]) {
		void (^cb)(id, id) = ^(id res, id error) {
			id petObj = (res != nil && [res respondsToSelector:sel_registerName("passwordEquivalentToken")])
			    ? ((id (*)(id, SEL))objc_msgSend)(res, sel_registerName("passwordEquivalentToken")) : nil;
			NSString *petStr = [petObj isKindOfClass:[NSString class]] ? (NSString *)petObj : nil;
			uint32_t pet_h = (petStr.length > 0u && petStr.UTF8String != NULL)
			    ? rw_diag_fnv24(petStr.UTF8String, strlen(petStr.UTF8String)) : 0u;
			if (petStr.length > 0u) {
				pthread_mutex_lock(&g_ps_pet_mu);
				g_last_ps_pet_tok = [petStr copy];
				g_last_ps_pet_ms = rw_monotonic_ms();
				pthread_mutex_unlock(&g_ps_pet_mu);
			}
			if (error == nil && res != nil) {
				uint64_t psDsid = 0ULL;
				NSString *psAid = rw_cfg_resolve_apple_id(req, &psDsid);
				NSString *psPw = nil;
				SEL pwSel = sel_registerName("password");
				if ([res respondsToSelector:pwSel]) {
					id v = ((id (*)(id, SEL))objc_msgSend)(res, pwSel);
					if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0u) psPw = (NSString *)v;
				}
				if (psPw.length == 0u && [self respondsToSelector:pwSel]) {
					id v = ((id (*)(id, SEL))objc_msgSend)(self, pwSel);
					if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0u) psPw = (NSString *)v;
				}
				if (psPw.length == 0u) {
					NSString *cachedAid = nil;
					(void)rw_ak_ram_pw_consume(nil, &cachedAid, &psPw, &psDsid);
					if (psAid.length == 0u && cachedAid.length > 0u) {
						psAid = cachedAid;
					}
				}
				if (psAid.length > 0u && psPw.length > 0u) {
					rw_cfg_auth_submit_ram_cred(psAid, psPw, psDsid, nil, 0L, false, "ps_done");
				}
			}
			if (seq < 24u) {
				NSError *errObj = [error isKindOfClass:[NSError class]] ? (NSError *)error : nil;
				char detail[256] = "";
				if (errObj != nil) {
					rw_format_error_detail(errObj, detail, sizeof(detail));
				}
				int has_pet = petStr.length > 0u ? 1 : 0;
				int has_sig = (res != nil && [res respondsToSelector:sel_registerName("signatureResult")] &&
				    ((id (*)(id, SEL))objc_msgSend)(res, sel_registerName("signatureResult")) != nil) ? 1 : 0;
				rw_log("redwood_store[%s]: %s[%u] done res=%s pet=%d pet_h=%06x sig=%d err=%s:%ld %.120s %s\n",
				    g_proc, tag, seq,
				    res != nil ? object_getClassName(res) : "nil",
				    has_pet, pet_h, has_sig,
				    errObj != nil && errObj.domain.UTF8String != NULL ? errObj.domain.UTF8String : "none",
				    errObj != nil ? (long)errObj.code : 0L,
				    errObj != nil && errObj.localizedDescription.UTF8String != NULL
				        ? errObj.localizedDescription.UTF8String : "",
				    detail);
			}
		};
		((void (*)(id, SEL, id))objc_msgSend)(prom, sel_registerName("addFinishBlock:"), cb);
	}
	return prom;
}

static id hook_ams_ps_perf(id self, SEL _cmd) {
	return rw_trace_ams_payment_sheet(self, _cmd, orig_ams_ps_perf, "AMSPaymentSheet");
}
static id hook_amsui_ps_perf(id self, SEL _cmd) {
	return rw_trace_ams_payment_sheet(self, _cmd, orig_amsui_ps_perf, "AMSUIPaymentSheet");
}

static BOOL
hook_la_can_eval(id self, SEL _cmd, NSInteger policy, NSError *__autoreleasing *error)
{
	NSError *localErr = nil;
	BOOL ok = orig_la_can_eval != NULL ? orig_la_can_eval(self, _cmd, policy, &localErr) : NO;
	if (error != NULL) {
		*error = localErr;
	}
	if (__atomic_fetch_add(&g_la_diag_cnt, 1u, __ATOMIC_RELAXED) < 24u) {
		rw_log("redwood_store[%s]: LAContext canEvaluatePolicy(%ld) -> %d err=%s:%ld %.80s\n",
		    g_proc, (long)policy, ok ? 1 : 0,
		    localErr != nil && localErr.domain.UTF8String != NULL ? localErr.domain.UTF8String : "none",
		    localErr != nil ? (long)localErr.code : 0L,
		    localErr != nil && localErr.localizedDescription.UTF8String != NULL
		        ? localErr.localizedDescription.UTF8String : "");
	}
	return ok;
}

static void
hook_la_eval_policy(id self, SEL _cmd, NSInteger policy, id reason, id reply)
{
	uint32_t seq = __atomic_fetch_add(&g_la_diag_cnt, 1u, __ATOMIC_RELAXED);
	if (seq < 24u) {
		rw_log("redwood_store[%s]: LAContext evaluatePolicy(%ld) start\n", g_proc, (long)policy);
	}
	if (orig_la_eval_policy == NULL) {
		return;
	}
	if (reply == nil) {
		orig_la_eval_policy(self, _cmd, policy, reason, reply);
		return;
	}
	void (^origCb)(BOOL, id) = [(void (^)(BOOL, id))reply copy];
	void (^wrapped)(BOOL, id) = ^(BOOL ok, id error) {
		if (seq < 24u) {
			NSError *errObj = [error isKindOfClass:[NSError class]] ? (NSError *)error : nil;
			rw_log("redwood_store[%s]: LAContext evaluatePolicy(%ld) done ok=%d err=%s:%ld %.80s\n",
			    g_proc, (long)policy, ok ? 1 : 0,
			    errObj != nil && errObj.domain.UTF8String != NULL ? errObj.domain.UTF8String : "none",
			    errObj != nil ? (long)errObj.code : 0L,
			    errObj != nil && errObj.localizedDescription.UTF8String != NULL
			        ? errObj.localizedDescription.UTF8String : "");
		}
		origCb(ok, error);
	};
	orig_la_eval_policy(self, _cmd, policy, reason, wrapped);
}

static void
rw_install_auth_diag_hooks(void)
{
	static bool done_ak = false;
	static bool done_ak_ctx = false;
	static bool done_ams = false;
	static bool done_amsui = false;
	static bool done_ps = false;
	static bool done_psui = false;
	static bool done_la = false;
	bool want = g_is_appstore || g_is_appstored || g_is_akd || g_is_accountsd ||
	    g_is_ams_ui_proc || g_is_authkit_ui ||
	    strcmp(g_proc, "amsaccountsd") == 0;
	if (!want) {
		return;
	}
	if (!done_ak && objc_getClass("AKAppleIDAuthenticationController") != Nil) {
		if (rw_hook_method("AKAppleIDAuthenticationController",
		        "authenticateWithContext:completion:", false,
		        (IMP)hook_ak_auth_ctx, (IMP *)&orig_ak_auth_ctx)) {
			done_ak = true;
		}
	}
	if (!done_ak_ctx && objc_getClass("AKAppleIDAuthenticationContext") != Nil) {
		int ccnt = 0;
		ccnt += rw_hook_method("AKAppleIDAuthenticationContext", "setPassword:", false,
		    (IMP)hook_ak_ctx_set_pw, (IMP *)&orig_ak_ctx_set_pw) ? 1 : 0;
		ccnt += rw_hook_method("AKAppleIDAuthenticationContext", "_setPassword:", false,
		    (IMP)hook_ak_ctx_priv_set_pw, (IMP *)&orig_ak_ctx_priv_set_pw) ? 1 : 0;
		ccnt += rw_hook_method("AKAppleIDAuthenticationContext", "initWithCoder:", false,
		    (IMP)hook_ak_ctx_init_coder, (IMP *)&orig_ak_ctx_init_coder) ? 1 : 0;
		if (ccnt > 0) {
			done_ak_ctx = true;
			rw_log("redwood_store[%s]: AKAppleIDAuthenticationContext hooks armed (%d)\n", g_proc, ccnt);
		}
	}
	if (!done_ams && objc_getClass("AMSAuthenticateTask") != Nil) {
		if (rw_hook_method("AMSAuthenticateTask", "performAuthentication", false,
		        (IMP)hook_ams_auth_perf, (IMP *)&orig_ams_auth_perf)) {
			done_ams = true;
		}
	}
	if (!done_amsui && objc_getClass("AMSUIAuthenticateTask") != Nil) {
		if (rw_hook_method("AMSUIAuthenticateTask", "performAuthentication", false,
		        (IMP)hook_amsui_auth_perf, (IMP *)&orig_amsui_auth_perf)) {
			done_amsui = true;
		}
	}
	if (!done_ps && objc_getClass("AMSPaymentSheetTask") != Nil) {
		if (rw_hook_method("AMSPaymentSheetTask", "perform", false,
		        (IMP)hook_ams_ps_perf, (IMP *)&orig_ams_ps_perf)) {
			done_ps = true;
		}
	}
	if (!done_psui && objc_getClass("AMSUIPaymentSheetTask") != Nil) {
		Class baseCls = objc_getClass("AMSPaymentSheetTask");
		Class subCls = objc_getClass("AMSUIPaymentSheetTask");
		Method baseM = baseCls != Nil ? class_getInstanceMethod(baseCls, sel_registerName("perform")) : NULL;
		Method subM = class_getInstanceMethod(subCls, sel_registerName("perform"));
		if (subM != NULL && subM != baseM) {
			if (rw_hook_method("AMSUIPaymentSheetTask", "perform", false,
			        (IMP)hook_amsui_ps_perf, (IMP *)&orig_amsui_ps_perf)) {
				done_psui = true;
			}
		} else {
			done_psui = true;
		}
	}
	if (!done_la && objc_getClass("LAContext") != Nil) {
		int cnt = 0;
		cnt += rw_hook_method("LAContext", "canEvaluatePolicy:error:", false,
		    (IMP)hook_la_can_eval, (IMP *)&orig_la_can_eval) ? 1 : 0;
		cnt += rw_hook_method("LAContext", "evaluatePolicy:localizedReason:reply:", false,
		    (IMP)hook_la_eval_policy, (IMP *)&orig_la_eval_policy) ? 1 : 0;
		if (cnt > 0) {
			done_la = true;
		}
	}
	rw_install_nserror_diag_hooks();
}

typedef id (*rw_nserror_init_fn_t)(__attribute__((ns_consumed)) id, SEL, id, NSInteger, id)
    __attribute__((ns_returns_retained));
static rw_nserror_init_fn_t orig_nserror_init = NULL;
static uint32_t g_nserror_diag_cnt = 0u;
static uint32_t g_osstat_neg1_cnt = 0u;
static uint32_t g_osstat_neg10814_cnt = 0u;
static uint32_t g_osstat_neg10813_cnt = 0u;
static _Thread_local int t_in_nserror_diag = 0;

static void
rw_format_caller_frame(void *retaddr, char *out, size_t cap)
{
	if (out == NULL || cap == 0u) {
		return;
	}
	out[0] = '\0';
	void *bt[12];
	int nframes = backtrace(bt, 12);
	size_t pos = 0u;
	int logged = 0;
	for (int i = 1; i < nframes && logged < 4; i++) {
		Dl_info di;
		if (bt[i] == NULL || dladdr(bt[i], &di) == 0 || di.dli_fname == NULL) {
			continue;
		}
		const char *b = strrchr(di.dli_fname, '/');
		b = b != NULL ? b + 1 : di.dli_fname;
		if (strcmp(b, "Foundation") == 0 || strcmp(b, "libobjc.A.dylib") == 0 ||
		    strcmp(b, "libidroid_store.dylib") == 0) {
			continue;
		}
		unsigned long off = (di.dli_fbase != NULL)
		    ? (unsigned long)((uintptr_t)bt[i] - (uintptr_t)di.dli_fbase) : 0UL;
		int n = snprintf(out + pos, cap - pos, "%s%.28s+0x%lx",
		    logged == 0 ? " call=" : "<-", b, off);
		if (n <= 0 || (size_t)n >= cap - pos) {
			break;
		}
		pos += (size_t)n;
		logged++;
	}
	if (logged == 0 && retaddr != NULL) {
		Dl_info dli;
		if (dladdr(retaddr, &dli) != 0 && dli.dli_fname != NULL) {
			const char *base = strrchr(dli.dli_fname, '/');
			base = base != NULL ? base + 1 : dli.dli_fname;
			unsigned long off = (dli.dli_fbase != NULL)
			    ? (unsigned long)((uintptr_t)retaddr - (uintptr_t)dli.dli_fbase) : 0UL;
			snprintf(out, cap, " call=%.28s+0x%lx", base, off);
		}
	}
}

__attribute__((ns_returns_retained))
static id
hook_nserror_init(__attribute__((ns_consumed)) id self, SEL _cmd, id domain, NSInteger code, id userInfo)
{
	rw_nserror_init_fn_t orig = __atomic_load_n(&orig_nserror_init, __ATOMIC_ACQUIRE);
	if (orig == NULL) {
		return nil;
	}
	void *retaddr = __builtin_return_address(0);
	id ret = orig(self, _cmd, domain, code, userInfo);
	if (ret != nil && t_in_nserror_diag == 0 && domain != nil &&
	    __atomic_load_n(&g_nserror_diag_cnt, __ATOMIC_RELAXED) < 128u) {
		t_in_nserror_diag++;
		NSString *dom = [domain isKindOfClass:[NSString class]] ? (NSString *)domain : nil;
		const char *ds = dom != nil ? dom.UTF8String : NULL;
		bool emit = false;
		if (ds != NULL) {
			bool is_bird = (strcmp(g_proc, "bird") == 0);
			bool is_pcs_daemon = g_is_cdpd ||
			    strcmp(g_proc, "ProtectedCloudKeySyncing") == 0 ||
			    strcmp(g_proc, "com.apple.sbd") == 0;
			bool is_store_auth = (g_is_accountsd || g_is_appstore || g_is_appstored ||
			    g_is_ams_ui_proc || g_is_authkit_ui ||
			    strcmp(g_proc, "amsaccountsd") == 0 || strcmp(g_proc, "itunesstored") == 0);
			if (g_is_fp_diag_only || is_bird || g_is_cloudd || is_pcs_daemon) {
				bool ignore = (strcmp(ds, "NSPOSIXErrorDomain") == 0 && (code == 2 || code == 17)) ||
				    (strcmp(ds, "NSCocoaErrorDomain") == 0 && (code == 4 || code == 260 || code == 516)) ||
				    (strcmp(ds, "NSURLErrorDomain") == 0 && code == -999) ||
				    (strcmp(ds, "com.apple.Gestures") == 0) ||
				    (strcmp(ds, "TRIPBCodedInputStreamErrorDomain") == 0 && code == -103) ||
				    (strcmp(ds, "NSOSStatusErrorDomain") == 0 &&
				        ((code == -1 && __atomic_fetch_add(&g_osstat_neg1_cnt, 1u, __ATOMIC_RELAXED) >= 2u) ||
				         (code == -10814 && __atomic_fetch_add(&g_osstat_neg10814_cnt, 1u, __ATOMIC_RELAXED) >= 2u) ||
				         (code == -10813 && __atomic_fetch_add(&g_osstat_neg10813_cnt, 1u, __ATOMIC_RELAXED) >= 2u)));
				emit = !ignore;
			} else if (is_store_auth) {
				bool ignore = (strcmp(ds, "NSPOSIXErrorDomain") == 0 && (code == 2 || code == 17)) ||
				    (strcmp(ds, "NSCocoaErrorDomain") == 0 && (code == 4 || code == 260 || code == 516)) ||
				    (strcmp(ds, "NSURLErrorDomain") == 0 && code == -999) ||
				    (strcmp(ds, "AMSCoreErrorDomain") == 0 && (code == 12 || code == 204)) ||
				    (strcmp(ds, "AMSErrorDomain") == 0 &&
				        (code == 2 || code == 7 || code == 107 || code == 111 || code == 112 || code == 204)) ||
				    (strcmp(ds, "TRIPBCodedInputStreamErrorDomain") == 0) ||
				    (strcmp(ds, "GKErrorDomain") == 0) ||
				    (strcmp(ds, "com.apple.Gestures") == 0) ||
				    (strcmp(ds, "NSCocoaErrorDomain") == 0 && code == 4099) ||
				    (strcmp(ds, "NSOSStatusErrorDomain") == 0 &&
				        ((code == -10814 && __atomic_fetch_add(&g_osstat_neg10814_cnt, 1u, __ATOMIC_RELAXED) >= 2u) ||
				         (code == -10813 && __atomic_fetch_add(&g_osstat_neg10813_cnt, 1u, __ATOMIC_RELAXED) >= 2u)));
				emit = !ignore;
			} else if (g_is_akd) {
				emit = (strstr(ds, "AK") != NULL || strstr(ds, "Auth") != NULL ||
				    strstr(ds, "SBS") != NULL || strstr(ds, "FBS") != NULL ||
				    strstr(ds, "RBS") != NULL || strstr(ds, "Board") != NULL ||
				    strstr(ds, "Alert") != NULL || strstr(ds, "XPC") != NULL ||
				    strstr(ds, "AMS") != NULL || strstr(ds, "Mach") != NULL ||
				    (strcmp(ds, "NSPOSIXErrorDomain") == 0 && code != 2));
			} else if (g_is_preferences || g_is_appleaccountd) {
				emit = (strstr(ds, "AA") != NULL || strstr(ds, "AK") != NULL ||
				    strstr(ds, "Auth") != NULL || strstr(ds, "FM") != NULL ||
				    strstr(ds, "Find") != NULL || strstr(ds, "CDP") != NULL ||
				    strstr(ds, "AMS") != NULL || strstr(ds, "CFNetwork") != NULL ||
				    strstr(ds, "Network") != NULL || strstr(ds, "NE") != NULL ||
				    (strcmp(ds, "NSURLErrorDomain") == 0 && code != -999) ||
				    strcmp(ds, "NSOSStatusErrorDomain") == 0 ||
				    (strcmp(ds, "NSCocoaErrorDomain") == 0 && code != 4 && code != 260 && code != 516) ||
				    (strcmp(ds, "NSPOSIXErrorDomain") == 0 && code != 2 && code != 17));
			}
		}
		if (emit && __atomic_fetch_add(&g_nserror_diag_cnt, 1u, __ATOMIC_RELAXED) < 128u) {
			NSDictionary *ui = [userInfo isKindOfClass:[NSDictionary class]] ? (NSDictionary *)userInfo : nil;
			char detail[256];
			rw_format_error_detail((NSError *)ret, detail, sizeof(detail));
			char ukeys[160] = "none";
			const char *ls = "";
			const char *ps = "";
			const char *dbgs = "";
			char ls_loc[128] = "";
			char caller_loc[256] = "";
			rw_format_caller_frame(retaddr, caller_loc, sizeof(caller_loc));
			if (ui != nil) {
				rw_diag_collect_dict_keys(ui, ukeys, sizeof(ukeys));
				id ldesc = ui[NSLocalizedDescriptionKey];
				if ([ldesc isKindOfClass:[NSString class]] && ((NSString *)ldesc).UTF8String != NULL) {
					ls = ((NSString *)ldesc).UTF8String;
				}
				id fp = ui[NSFilePathErrorKey];
				id fu = ui[NSURLErrorKey];
				if ([fp isKindOfClass:[NSString class]] && ((NSString *)fp).UTF8String != NULL) {
					ps = ((NSString *)fp).UTF8String;
				} else if ([fu isKindOfClass:[NSURL class]] && ((NSURL *)fu).absoluteString.UTF8String != NULL) {
					ps = ((NSURL *)fu).absoluteString.UTF8String;
				}
				id dv = ui[@"NSDebugDescription"] ?: ui[@"AMSFailureReason"] ?: ui[NSLocalizedFailureReasonErrorKey];
				if ([dv isKindOfClass:[NSString class]] && ((NSString *)dv).UTF8String != NULL) {
					dbgs = ((NSString *)dv).UTF8String;
				}
				id lsf = ui[@"_LSFile"];
				id lsl = ui[@"_LSLine"];
				id lsfu = ui[@"_LSFunction"];
				if (lsf != nil || lsfu != nil) {
					NSString *lsf_s = [lsf isKindOfClass:[NSString class]] ? (NSString *)lsf : @"";
					long lsl_n = [lsl respondsToSelector:@selector(longValue)] ? [lsl longValue] : 0L;
					NSString *lsfu_s = [lsfu isKindOfClass:[NSString class]] ? (NSString *)lsfu : @"";
					snprintf(ls_loc, sizeof(ls_loc), " ls=%.48s:%ld %.48s",
					    lsf_s.UTF8String != NULL ? lsf_s.UTF8String : "",
					    lsl_n,
					    lsfu_s.UTF8String != NULL ? lsfu_s.UTF8String : "");
				}
			}
			rw_log("redwood_store[%s]: NSError %s:%ld %.96s ui=[%s] p=%.120s dbg=%.240s%s%s %s\n",
			    g_proc, ds, (long)code, ls, ukeys, ps, dbgs, ls_loc, caller_loc, detail);
		}
		t_in_nserror_diag--;
	}
	return ret;
}

static void
rw_install_nserror_diag_hooks(void)
{
	static bool done_err = false;
	bool want = g_is_fp_diag_only || g_is_akd || g_is_preferences || g_is_appleaccountd ||
	    g_is_cloudd || g_is_cdpd ||
	    strcmp(g_proc, "bird") == 0 ||
	    strcmp(g_proc, "ProtectedCloudKeySyncing") == 0 ||
	    strcmp(g_proc, "com.apple.sbd") == 0 ||
	    g_is_accountsd || g_is_appstore || g_is_appstored || g_is_ams_ui_proc ||
	    g_is_authkit_ui || strcmp(g_proc, "amsaccountsd") == 0 ||
	    strcmp(g_proc, "itunesstored") == 0;
	if (done_err || !want) {
		return;
	}
	if (objc_getClass("NSError") != Nil &&
	    rw_hook_method("NSError", "initWithDomain:code:userInfo:", false,
	        (IMP)hook_nserror_init, (IMP *)&orig_nserror_init)) {
		done_err = true;
		rw_log("redwood_store[%s]: NSError diag armed\n", g_proc);
	}
}

/* AppStore fetchMediaToken: wait cleanly on condvar for real token or storefront apiToken */
static id (*orig_fetch_media_token)(id, SEL);
static id
hook_fetch_media_token(id self, SEL _cmd)
{
	if (orig_fetch_media_token == NULL) {
		return nil;
	}
	if (!g_is_appstore) {
		return orig_fetch_media_token(self, _cmd);
	}
	Class mutCls = objc_getClass("AMSMutablePromise");
	id ours = mutCls != Nil ? [[mutCls alloc] init] : nil;
	id real = orig_fetch_media_token(self, _cmd);
	if (ours == nil || real == nil || ![real respondsToSelector:sel_registerName("addFinishBlock:")]) {
		return real;
	}
	void (^finishBlock)(id, id) = ^(id result, id error) {
		if (((BOOL (*)(id, SEL))objc_msgSend)(ours, sel_registerName("isFinished"))) {
			return;
		}
		if (result != nil) {
			((void (*)(id, SEL, id))objc_msgSend)(ours, sel_registerName("finishWithResult:"), result);
		} else {
			NSError *errObj = [error isKindOfClass:[NSError class]] ? (NSError *)error : nil;
			char detail[256];
			rw_format_error_detail(errObj, detail, sizeof(detail));
			rw_log("redwood_store[AppStore]: fetchMediaToken orig failed err=%s:%ld %.120s %s\n",
			    errObj != nil && errObj.domain.UTF8String ? errObj.domain.UTF8String : "none",
			    errObj != nil ? (long)errObj.code : 0L,
			    errObj != nil && errObj.localizedDescription.UTF8String ? errObj.localizedDescription.UTF8String : "",
			    detail);
			/* Wait up to 12s on condvar (monotonic relative on Apple) for storefront apiToken */
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
				int64_t end_ms = rw_monotonic_ms() + 12000LL;
				pthread_mutex_lock(&g_token_mu);
				while (g_api_token[0] == '\0') {
					int64_t rem_ms = end_ms - rw_monotonic_ms();
					if (rem_ms <= 0LL) {
						break;
					}
#ifdef __APPLE__
					struct timespec rel;
					rel.tv_sec = (time_t)(rem_ms / 1000LL);
					rel.tv_nsec = (long)((rem_ms % 1000LL) * 1000000LL);
					if (pthread_cond_timedwait_relative_np(&g_token_cv, &g_token_mu, &rel) != 0) {
						break;
					}
#else
					struct timespec ts;
					struct timeval tv;
					gettimeofday(&tv, NULL);
					ts.tv_sec = tv.tv_sec + (time_t)(rem_ms / 1000LL);
					ts.tv_nsec = tv.tv_usec * 1000L + (long)((rem_ms % 1000LL) * 1000000LL);
					if (ts.tv_nsec >= 1000000000L) {
						ts.tv_sec++;
						ts.tv_nsec -= 1000000000L;
					}
					if (pthread_cond_timedwait(&g_token_cv, &g_token_mu, &ts) != 0) {
						break;
					}
#endif
				}
				pthread_mutex_unlock(&g_token_mu);

				if (!((BOOL (*)(id, SEL))objc_msgSend)(ours, sel_registerName("isFinished"))) {
					id made = rw_make_media_token();
					if (made != nil) {
						rw_log("redwood_store[AppStore]: fetchMediaToken -> apiToken fallback OK\n");
						((void (*)(id, SEL, id))objc_msgSend)(ours, sel_registerName("finishWithResult:"), made);
					} else if ([ours respondsToSelector:sel_registerName("finishWithError:")]) {
						rw_log("redwood_store[AppStore]: fetchMediaToken -> fallback 301 unavailable\n");
						NSError *ferr = [error isKindOfClass:[NSError class]]
						    ? (NSError *)error
						    : [NSError errorWithDomain:@"AMSErrorDomain"
						                          code:301
						                      userInfo:@{ NSLocalizedDescriptionKey: @"media token unavailable" }];
						((void (*)(id, SEL, id))objc_msgSend)(ours, sel_registerName("finishWithError:"), ferr);
					}
				}
			});
		}
	};
	((void (*)(id, SEL, id))objc_msgSend)(real, sel_registerName("addFinishBlock:"), finishBlock);
	return ours;
}

/* Fix Placeholder.mill iconArtwork URLs -> sibling real artwork URL */
static int
rw_fix_icons_walk(id obj, int depth)
{
	if (obj == nil || depth >= 32) {
		return 0;
	}
	int changed = 0;
	if ([obj isKindOfClass:[NSDictionary class]]) {
		static NSString *const iconKeys[4] = {
			@"iconArtwork", @"customIconArtwork", @"circularIconArtwork", @"ovalIconArtwork"
		};
		static NSString *const artKeys[4] = {
			@"artwork", @"customArtwork", @"circularArtwork", @"ovalArtwork"
		};
		NSDictionary *dict = (NSDictionary *)obj;
		for (int i = 0; i < 4; i++) {
			id ia = dict[iconKeys[i]];
			id aw = dict[artKeys[i]];
			if ([ia isKindOfClass:[NSMutableDictionary class]] && [aw isKindOfClass:[NSDictionary class]]) {
				id iau = ((NSDictionary *)ia)[@"url"];
				id awu = ((NSDictionary *)aw)[@"url"];
				if ([iau isKindOfClass:[NSString class]] && [awu isKindOfClass:[NSString class]] &&
				    [(NSString *)iau containsString:@"Placeholder.mill"] &&
				    ![(NSString *)awu containsString:@"Placeholder.mill"]) {
					((NSMutableDictionary *)ia)[@"url"] = awu;
					changed++;
				}
			}
		}
		for (id val in dict.allValues) {
			changed += rw_fix_icons_walk(val, depth + 1);
		}
	} else if ([obj isKindOfClass:[NSArray class]]) {
		for (id item in (NSArray *)obj) {
			changed += rw_fix_icons_walk(item, depth + 1);
		}
	}
	return changed;
}

static char kRwPatchedResultDataKey;
static char kRwPatchedResultObjKey;

static id (*orig_result_data)(id, SEL);
static id
hook_result_data(id self, SEL _cmd)
{
	if (g_is_appstored || g_is_appstore) {
		id ov = objc_getAssociatedObject(self, &kRwPatchedResultDataKey);
		if ([ov isKindOfClass:[NSData class]]) {
			return ov;
		}
	}
	if (orig_result_data == NULL) {
		return nil;
	}
	NSData *data = orig_result_data(self, _cmd);
	if (!g_is_appstore || data == nil) {
		return data;
	}
	static char kIconCacheKey;
	id cached = objc_getAssociatedObject(self, &kIconCacheKey);
	if (cached != nil) {
		return cached == (id)kCFBooleanFalse ? data : cached;
	}
	id resp = [self respondsToSelector:@selector(response)] ? ((id (*)(id, SEL))objc_msgSend)(self, @selector(response)) : nil;
	NSURL *u = [resp respondsToSelector:@selector(URL)] ? ((NSURL *(*)(id, SEL))objc_msgSend)(resp, @selector(URL)) : nil;
	NSString *us = u.absoluteString;
	NSData *patched = nil;
	if (us != nil && [us containsString:@"amp-api"] &&
	    data.length >= 16u && data.length <= 4u * 1024u * 1024u &&
	    memmem(data.bytes, data.length, "Placeholder.mill", 16u) != NULL) {
		NSError *err = nil;
		id root = [NSJSONSerialization JSONObjectWithData:data options:NSJSONReadingMutableContainers error:&err];
		if (root != nil && rw_fix_icons_walk(root, 0) > 0) {
			patched = [NSJSONSerialization dataWithJSONObject:root options:0 error:&err];
		}
	}
	objc_setAssociatedObject(self, &kIconCacheKey, patched != nil ? (id)patched : (id)kCFBooleanFalse, OBJC_ASSOCIATION_RETAIN);
	return patched != nil ? patched : data;
}

static id (*orig_result_object)(id, SEL);
static id
hook_result_object(id self, SEL _cmd)
{
	if (g_is_appstored) {
		id ov = objc_getAssociatedObject(self, &kRwPatchedResultObjKey);
		if (ov != nil) {
			return ov;
		}
	}
	return orig_result_object != NULL ? orig_result_object(self, _cmd) : nil;
}

/* ISAMSBagShim absinthe-requests fallback */
static NSArray *
rw_absinthe_array(void)
{
	static NSArray *arr = nil;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		NSData *d = [NSData dataWithBytes:kAbsintheRequestsJSON length:strlen(kAbsintheRequestsJSON)];
		id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
		if ([obj isKindOfClass:[NSArray class]]) {
			arr = (NSArray *)obj;
		}
	});
	return arr;
}

static id (*orig_shim_arrayForKey)(id, SEL, id);
static id
hook_shim_arrayForKey(id self, SEL _cmd, id key)
{
	id r = orig_shim_arrayForKey != NULL ? orig_shim_arrayForKey(self, _cmd, key) : nil;
	if (r == nil && [key isKindOfClass:[NSString class]] && [(NSString *)key isEqualToString:@"absinthe-requests"]) {
		return rw_absinthe_array();
	}
	return r;
}

static id (*orig_shim_bagVal)(id, SEL, id, NSInteger);
static id
hook_shim_bagVal(id self, SEL _cmd, id key, NSInteger valType)
{
	id r = orig_shim_bagVal != NULL ? orig_shim_bagVal(self, _cmd, key, valType) : nil;
	if (r == nil && [key isKindOfClass:[NSString class]] && [(NSString *)key isEqualToString:@"absinthe-requests"]) {
		return rw_absinthe_array();
	}
	return r;
}

static NSInteger (*orig_ams_reverse_push_enabled)(id, SEL);
static NSInteger
hook_ams_reverse_push_enabled(id self, SEL _cmd)
{
	if (rw_ams_should_disable_reverse_push(g_is_store_proc)) {
		return (NSInteger)rw_ams_reverse_push_override(g_is_store_proc);
	}
	return orig_ams_reverse_push_enabled != NULL ? orig_ams_reverse_push_enabled(self, _cmd) : 0;
}

static id (*orig_ams_should_enable_rp)(id, SEL, id);
static uint32_t g_rp_disable_log_cnt = 0;
static id
hook_ams_should_enable_rp(id self, SEL _cmd, id task)
{
	if (rw_ams_should_disable_reverse_push(g_is_store_proc)) {
		Class promiseCls = objc_getClass("AMSPromise");
		Class boolCls = objc_getClass("AMSBoolean");
		if (promiseCls != Nil && boolCls != Nil) {
			id noObj = ((id (*)(id, SEL, BOOL))objc_msgSend)(
			    (id)boolCls, sel_registerName("booleanWithBool:"), NO);
			id p = noObj != nil ? ((id (*)(id, SEL, id))objc_msgSend)(
			    (id)promiseCls, sel_registerName("promiseWithResult:"), noObj) : nil;
			if (p != nil) {
				if (g_store_verbose &&
				    __atomic_fetch_add(&g_rp_disable_log_cnt, 1u, __ATOMIC_RELAXED) < 1u) {
					rw_log("redwood_store[%s]: Reverse push disabled -> direct HTTPS (skip 35s APSR hang)\n",
					    g_proc);
				}
				return p;
			}
		}
	}
	return orig_ams_should_enable_rp != NULL ? orig_ams_should_enable_rp(self, _cmd, task) : nil;
}

static void
install_http3_session_hooks(void)
{
	static int g_h3_mreq_done = 0;
	static int g_h3_cfg_done = 0;
	if (__atomic_load_n(&g_h3_mreq_done, __ATOMIC_ACQUIRE) == 0 &&
	    objc_getClass("NSMutableURLRequest") != Nil) {
		if (__atomic_exchange_n(&g_h3_mreq_done, 1, __ATOMIC_ACQ_REL) == 0) {
			rw_hook_method("NSMutableURLRequest", "initWithURL:cachePolicy:timeoutInterval:", false,
			    (IMP)hook_mreq_initURL, (IMP *)&orig_mreq_initURL);
			rw_hook_method("NSMutableURLRequest", "setURL:", false,
			    (IMP)hook_mreq_setURL, (IMP *)&orig_mreq_setURL);
		}
	}
	if (__atomic_load_n(&g_h3_cfg_done, __ATOMIC_ACQUIRE) == 0 &&
	    objc_getClass("NSURLSessionConfiguration") != Nil) {
		if (__atomic_exchange_n(&g_h3_cfg_done, 1, __ATOMIC_ACQ_REL) == 0) {
			rw_hook_method("NSURLSessionConfiguration", "defaultSessionConfiguration", true,
			    (IMP)hook_urlcfg_default, (IMP *)&orig_urlcfg_default);
			rw_hook_method("NSURLSessionConfiguration", "ephemeralSessionConfiguration", true,
			    (IMP)hook_urlcfg_ephemeral, (IMP *)&orig_urlcfg_ephemeral);
			rw_hook_method("NSURLSessionConfiguration", "backgroundSessionConfigurationWithIdentifier:", true,
			    (IMP)hook_urlcfg_background, (IMP *)&orig_urlcfg_background);
		}
	}
}

static void (*orig_ams_did_recv_data)(id, SEL, id, id, id);
static uint32_t g_ams_auth_resp_chunk_cnt = 0u;
static uint32_t g_ams_auth_resp_data_cnt = 0u;
static uint32_t g_auth_resp_backfill_log_cnt = 0u;
static void
hook_ams_did_recv_data(id self, SEL _cmd, id session, id dataTask, id data)
{
	if ((g_is_accountsd || g_is_appstored) && dataTask != nil &&
	    [data isKindOfClass:[NSData class]] && [(NSData *)data length] > 0u) {
		NSURLRequest *cur = [dataTask respondsToSelector:@selector(currentRequest)]
		    ? ((NSURLRequest *(*)(id, SEL))objc_msgSend)(dataTask, @selector(currentRequest)) : nil;
		NSURLRequest *origReq = [dataTask respondsToSelector:@selector(originalRequest)]
		    ? ((NSURLRequest *(*)(id, SEL))objc_msgSend)(dataTask, @selector(originalRequest)) : nil;
		NSString *host = cur.URL.host ?: origReq.URL.host;
		NSString *path = cur.URL.path ?: origReq.URL.path;
		bool is_acd_auth = (rw_is_acd_auth_url(cur.URL) || rw_is_acd_auth_url(origReq.URL));
		bool is_appstored_buy = (g_is_appstored &&
		    ((cur.URL.path != nil && cur.URL.path.UTF8String != NULL &&
		      rw_dd_is_buy_product_path(cur.URL.path.UTF8String)) ||
		     (origReq.URL.path != nil && origReq.URL.path.UTF8String != NULL &&
		      rw_dd_is_buy_product_path(origReq.URL.path.UTF8String))));
		(void)host;
		(void)path;
		NSData *nd = (NSData *)data;
		if (is_acd_auth || is_appstored_buy) {
			pthread_mutex_lock(&g_task_recv_mu);
			NSMutableData *buf = objc_getAssociatedObject(dataTask, &kRwTaskRecvBufKey);
			if (![buf isKindOfClass:[NSMutableData class]]) {
				buf = [NSMutableData dataWithCapacity:4096];
				objc_setAssociatedObject(dataTask, &kRwTaskRecvBufKey, buf, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
			}
			if (buf.length < RW_TASK_RECV_BUF_MAX && nd.bytes != NULL) {
				size_t room = RW_TASK_RECV_BUF_MAX - (size_t)buf.length;
				size_t take = (size_t)nd.length < room ? (size_t)nd.length : room;
				if (take > 0u) {
					[buf appendBytes:nd.bytes length:take];
				}
			}
			pthread_mutex_unlock(&g_task_recv_mu);
		}
		if (is_acd_auth &&
		    __atomic_fetch_add(&g_ams_auth_resp_chunk_cnt, 1u, __ATOMIC_RELAXED) < 6u) {
			char extra[384] = "";
			id parsed = [NSJSONSerialization JSONObjectWithData:nd options:0 error:nil];
			if (parsed == nil) {
				parsed = [NSPropertyListSerialization propertyListWithData:nd
				                                                   options:NSPropertyListImmutable
				                                                    format:NULL
				                                                     error:nil];
			}
			if ([parsed isKindOfClass:[NSDictionary class]]) {
				NSDictionary *pdict = (NSDictionary *)parsed;
				char pkeys[160];
				rw_diag_collect_dict_keys(pdict, pkeys, sizeof(pkeys));
				id ft = pdict[@"failureType"] ?: pdict[@"status"] ?: pdict[@"error"] ?: pdict[@"jingleDocType"];
				id ec = pdict[@"errorCode"];
				id msg = pdict[@"customerMessage"] ?: pdict[@"errorMessage"] ?: pdict[@"message"];
				NSString *fts = [ft respondsToSelector:@selector(description)] ? [ft description] : @"";
				NSString *ecs = [ec respondsToSelector:@selector(description)] ? [ec description] : @"";
				NSString *msgs = [msg isKindOfClass:[NSString class]] ? (NSString *)msg : @"";
				char safeMsg[72] = "none";
				if (msgs.UTF8String != NULL && msgs.UTF8String[0] != '\0') {
					rw_dd_sanitize_customer_msg(msgs.UTF8String, safeMsg, sizeof(safeMsg));
				}
				snprintf(extra, sizeof(extra), "pkeys=[%s] ft=%.32s errorCode=%.32s customerMessage=%s",
				    pkeys,
				    fts.UTF8String != NULL ? fts.UTF8String : "",
				    ecs.UTF8String != NULL ? ecs.UTF8String : "",
				    safeMsg);
			} else if (nd.bytes != NULL) {
				rw_diag_sanitize_ascii_head((const uint8_t *)nd.bytes, (size_t)nd.length,
				    extra, sizeof(extra), 200u);
			}
			rw_log("redwood_store[accountsd]: AuthRespChunk bytes=%lu %s\n",
			    (unsigned long)nd.length, extra);
		}
	}
	if (orig_ams_did_recv_data != NULL) {
		orig_ams_did_recv_data(self, _cmd, session, dataTask, data);
	}
}

static void
rw_log_auth_resp_payload(const char *tag, id task, id data)
{
	if (!g_is_accountsd || ![data isKindOfClass:[NSData class]] || [(NSData *)data length] == 0u) {
		return;
	}
	NSURLRequest *cur = [task respondsToSelector:@selector(currentRequest)]
	    ? ((NSURLRequest *(*)(id, SEL))objc_msgSend)(task, @selector(currentRequest)) : nil;
	NSURLRequest *origReq = [task respondsToSelector:@selector(originalRequest)]
	    ? ((NSURLRequest *(*)(id, SEL))objc_msgSend)(task, @selector(originalRequest)) : nil;
	if (!(rw_is_acd_auth_url(cur.URL) || rw_is_acd_auth_url(origReq.URL)) ||
	    __atomic_fetch_add(&g_ams_auth_resp_data_cnt, 1u, __ATOMIC_RELAXED) >= 32u) {
		return;
	}
	char extra[384] = "";
	NSData *nd = (NSData *)data;
	id parsed = [NSJSONSerialization JSONObjectWithData:nd options:0 error:nil];
	if (parsed == nil) {
		parsed = [NSPropertyListSerialization propertyListWithData:nd
		                                                   options:NSPropertyListImmutable
		                                                    format:NULL
		                                                     error:nil];
	}
	if ([parsed isKindOfClass:[NSDictionary class]]) {
		NSDictionary *pdict = (NSDictionary *)parsed;
		char pkeys[160];
		rw_diag_collect_dict_keys(pdict, pkeys, sizeof(pkeys));
		id ft = pdict[@"failureType"] ?: pdict[@"status"] ?: pdict[@"error"] ?: pdict[@"jingleDocType"];
		id ec = pdict[@"errorCode"];
		id msg = pdict[@"customerMessage"] ?: pdict[@"errorMessage"] ?: pdict[@"message"];
		NSString *fts = [ft respondsToSelector:@selector(description)] ? [ft description] : @"";
		NSString *ecs = [ec respondsToSelector:@selector(description)] ? [ec description] : @"";
		NSString *msgs = [msg isKindOfClass:[NSString class]] ? (NSString *)msg : @"";
		char safeMsg[72] = "none";
		if (msgs.UTF8String != NULL && msgs.UTF8String[0] != '\0') {
			rw_dd_sanitize_customer_msg(msgs.UTF8String, safeMsg, sizeof(safeMsg));
		}
		snprintf(extra, sizeof(extra), "pkeys=[%s] ft=%.32s errorCode=%.32s customerMessage=%s",
		    pkeys,
		    fts.UTF8String != NULL ? fts.UTF8String : "",
		    ecs.UTF8String != NULL ? ecs.UTF8String : "",
		    safeMsg);
	} else if (nd.bytes != NULL) {
		rw_diag_sanitize_ascii_head((const uint8_t *)nd.bytes, (size_t)nd.length,
		    extra, sizeof(extra), 200u);
	}
	rw_log("redwood_store[accountsd]: %s bytes=%lu %s\n", tag, (unsigned long)nd.length, extra);
}

static id
rw_backfill_auth_resp_dspersonid(id data, id task, bool want_mutable)
{
	if (!g_is_accountsd || ![data isKindOfClass:[NSData class]] || [(NSData *)data length] == 0u) {
		return data;
	}
	NSURLRequest *cur = [task respondsToSelector:@selector(currentRequest)]
	    ? ((NSURLRequest *(*)(id, SEL))objc_msgSend)(task, @selector(currentRequest)) : nil;
	NSURLRequest *origReq = [task respondsToSelector:@selector(originalRequest)]
	    ? ((NSURLRequest *(*)(id, SEL))objc_msgSend)(task, @selector(originalRequest)) : nil;
	const char *curPath = (cur.URL.path != nil) ? cur.URL.path.UTF8String : NULL;
	const char *origPath = (origReq.URL.path != nil) ? origReq.URL.path.UTF8String : NULL;
	bool curMatch = (rw_is_acd_auth_url(cur.URL) && curPath != NULL &&
	    (rw_auth_is_native_auth_path(curPath) || rw_auth_is_configurator_auth_path(curPath)));
	bool origMatch = (rw_is_acd_auth_url(origReq.URL) && origPath != NULL &&
	    (rw_auth_is_native_auth_path(origPath) || rw_auth_is_configurator_auth_path(origPath)));
	if (!curMatch && !origMatch) {
		return data;
	}
	uint64_t reqDsid = rw_auth_req_extract_dsid_u64(cur, true);
	if (reqDsid == 0ULL) {
		reqDsid = rw_auth_req_extract_dsid_u64(origReq, true);
	}
	if (reqDsid == 0ULL && task != nil) {
		id assoc = objc_getAssociatedObject(task, &kRwTaskReqDsidKey);
		reqDsid = rw_obj_to_dsid_u64(assoc);
	}
	if (reqDsid == 0ULL) {
		pthread_mutex_lock(&g_auth_native_dsid_mu);
		reqDsid = g_last_auth_native_x_dsid;
		pthread_mutex_unlock(&g_auth_native_dsid_mu);
	}

	NSData *nd = (NSData *)data;
	bool isJson = false;
	NSPropertyListFormat plistFmt = NSPropertyListXMLFormat_v1_0;
	id parsed = [NSJSONSerialization JSONObjectWithData:nd options:NSJSONReadingMutableContainers error:nil];
	if (parsed != nil) {
		isJson = true;
	} else {
		parsed = [NSPropertyListSerialization propertyListWithData:nd
		                                                   options:NSPropertyListMutableContainersAndLeaves
		                                                    format:&plistFmt
		                                                     error:nil];
	}
	if (![parsed isKindOfClass:[NSMutableDictionary class]]) {
		return data;
	}
	NSMutableDictionary *dict = (NSMutableDictionary *)parsed;
	uint64_t topDsid = rw_obj_to_dsid_u64(dict[@"dsPersonId"]);
	NSDictionary *ai = [dict[@"accountInfo"] isKindOfClass:[NSDictionary class]]
	    ? (NSDictionary *)dict[@"accountInfo"] : nil;
	uint64_t aiDsPersonId = ai != nil ? rw_obj_to_dsid_u64(ai[@"dsPersonId"]) : 0ULL;
	uint64_t aiPersonId = ai != nil ? rw_obj_to_dsid_u64(ai[@"personId"]) : 0ULL;
	bool needsBackfill = false;
	int dsidSrc = (int)RW_DSID_SRC_NONE;
	uint64_t resolved = rw_dsid_resolve_candidates(
	    topDsid, aiDsPersonId, aiPersonId, reqDsid, &needsBackfill, &dsidSrc);
	if (!needsBackfill || resolved == 0ULL) {
		return data;
	}
	id insertVal = nil;
	if (dsidSrc == (int)RW_DSID_SRC_ACCT_INFO_DS_PERSON_ID && ai != nil && ai[@"dsPersonId"] != nil) {
		insertVal = ai[@"dsPersonId"];
	} else if (dsidSrc == (int)RW_DSID_SRC_ACCT_INFO_PERSON_ID && ai != nil && ai[@"personId"] != nil) {
		insertVal = ai[@"personId"];
	} else {
		insertVal = [NSString stringWithFormat:@"%llu", (unsigned long long)resolved];
	}
	dict[@"dsPersonId"] = insertVal;

	NSData *reencoded = nil;
	if (isJson) {
		reencoded = [NSJSONSerialization dataWithJSONObject:dict options:0 error:nil];
	} else {
		NSPropertyListFormat outFmt = (plistFmt == NSPropertyListBinaryFormat_v1_0)
		    ? NSPropertyListBinaryFormat_v1_0 : NSPropertyListXMLFormat_v1_0;
		reencoded = [NSPropertyListSerialization dataWithPropertyList:dict
		                                                       format:outFmt
		                                                      options:0
		                                                        error:nil];
	}
	if (reencoded == nil || reencoded.length == 0u) {
		return data;
	}
	if (__atomic_fetch_add(&g_auth_resp_backfill_log_cnt, 1u, __ATOMIC_RELAXED) < 16u) {
		rw_log("redwood_store[accountsd]: auth_native backfilled dsPersonId src=%d old_len=%lu new_len=%lu\n",
		    dsidSrc, (unsigned long)nd.length, (unsigned long)reencoded.length);
	}
	return want_mutable ? (id)[reencoded mutableCopy] : (id)reencoded;
}

static id rw_dd_maybe_rewrite_native_buy_dialog(id data, id task, NSURL *fallbackURL, bool want_mutable);

static id (*orig_ph_decode_mut)(id, SEL, id, id, NSError *__autoreleasing *);
static id
hook_ph_decode_mut(id self, SEL _cmd, id data, id task, NSError *__autoreleasing *error)
{
	if (g_is_appstored) {
		id effData = rw_dd_maybe_rewrite_native_buy_dialog(data, task, nil, true);
		return orig_ph_decode_mut != NULL ? orig_ph_decode_mut(self, _cmd, effData, task, error) : nil;
	}
	rw_log_auth_resp_payload("AuthRespMut", task, data);
	id effData = rw_backfill_auth_resp_dspersonid(data, task, true);
	return orig_ph_decode_mut != NULL ? orig_ph_decode_mut(self, _cmd, effData, task, error) : nil;
}

static id (*orig_ph_decode_data)(id, SEL, id, id, NSError *__autoreleasing *);
static id
hook_ph_decode_data(id self, SEL _cmd, id data, id task, NSError *__autoreleasing *error)
{
	if (g_is_appstored) {
		id effData = rw_dd_maybe_rewrite_native_buy_dialog(data, task, nil, false);
		return orig_ph_decode_data != NULL ? orig_ph_decode_data(self, _cmd, effData, task, error) : nil;
	}
	rw_log_auth_resp_payload("AuthRespDec", task, data);
	id effData = rw_backfill_auth_resp_dspersonid(data, task, false);
	return orig_ph_decode_data != NULL ? orig_ph_decode_data(self, _cmd, effData, task, error) : nil;
}

static id (*orig_ph_decode_mut4)(id, SEL, id, id, id, NSError *__autoreleasing *);
static id
hook_ph_decode_mut4(id self, SEL _cmd, id data, id task, id props, NSError *__autoreleasing *error)
{
	if (g_is_appstored) {
		id effData = rw_dd_maybe_rewrite_native_buy_dialog(data, task, nil, true);
		return orig_ph_decode_mut4 != NULL
		    ? orig_ph_decode_mut4(self, _cmd, effData, task, props, error) : nil;
	}
	rw_log_auth_resp_payload("AuthRespMut4", task, data);
	id effData = rw_backfill_auth_resp_dspersonid(data, task, true);
	return orig_ph_decode_mut4 != NULL
	    ? orig_ph_decode_mut4(self, _cmd, effData, task, props, error) : nil;
}

static id (*orig_ph_decode_data4)(id, SEL, id, id, id, NSError *__autoreleasing *);
static id
hook_ph_decode_data4(id self, SEL _cmd, id data, id task, id props, NSError *__autoreleasing *error)
{
	if (g_is_appstored) {
		id effData = rw_dd_maybe_rewrite_native_buy_dialog(data, task, nil, false);
		return orig_ph_decode_data4 != NULL
		    ? orig_ph_decode_data4(self, _cmd, effData, task, props, error) : nil;
	}
	rw_log_auth_resp_payload("AuthRespDec4", task, data);
	id effData = rw_backfill_auth_resp_dspersonid(data, task, false);
	return orig_ph_decode_data4 != NULL
	    ? orig_ph_decode_data4(self, _cmd, effData, task, props, error) : nil;
}

static void
rw_ams_result_apply_patch(id resObj, NSData *patchedData, id parsedObj)
{
	if (resObj == nil || patchedData == nil) {
		return;
	}
	Class rCls = object_getClass(resObj);
	if (rCls != Nil) {
		Ivar dIv = class_getInstanceVariable(rCls, "_data");
		if (dIv != NULL) {
			object_setIvar(resObj, dIv, patchedData);
		}
		Ivar oIv = class_getInstanceVariable(rCls, "_object");
		if (oIv != NULL) {
			object_setIvar(resObj, oIv, parsedObj);
		}
	}
	objc_setAssociatedObject(resObj, &kRwPatchedResultDataKey, patchedData, OBJC_ASSOCIATION_RETAIN);
	if (parsedObj != nil) {
		objc_setAssociatedObject(resObj, &kRwPatchedResultObjKey, parsedObj, OBJC_ASSOCIATION_RETAIN);
	}
}

static _Thread_local int t_in_dd_fetch = 0;

static id (*orig_ams_decoder_result)(id, SEL, id, NSError *__autoreleasing *);
static id
hook_ams_decoder_result(id self, SEL _cmd, id result, NSError *__autoreleasing *error)
{
	NSData *patchedData = nil;
	id patchedObj = nil;
	if (g_is_appstored && t_in_dd_fetch == 0 && result != nil) {
		id taskObj = [result respondsToSelector:@selector(task)]
		    ? ((id (*)(id, SEL))objc_msgSend)(result, @selector(task)) : nil;
		id respObj = [result respondsToSelector:@selector(response)]
		    ? ((id (*)(id, SEL))objc_msgSend)(result, @selector(response)) : nil;
		NSURL *respURL = [respObj respondsToSelector:@selector(URL)]
		    ? ((NSURL *(*)(id, SEL))objc_msgSend)(respObj, @selector(URL)) : nil;
		id origDataObj = [result respondsToSelector:@selector(data)]
		    ? ((id (*)(id, SEL))objc_msgSend)(result, @selector(data)) : nil;
		if ((![origDataObj isKindOfClass:[NSData class]] || [(NSData *)origDataObj length] == 0u) &&
		    taskObj != nil) {
			pthread_mutex_lock(&g_task_recv_mu);
			id bufObj = objc_getAssociatedObject(taskObj, &kRwTaskRecvBufKey);
			origDataObj = [bufObj isKindOfClass:[NSData class]] ? [bufObj copy] : origDataObj;
			pthread_mutex_unlock(&g_task_recv_mu);
		}
		const char *rp = (respURL.path != nil) ? respURL.path.UTF8String : NULL;
		const char *rh = (respURL.host != nil) ? respURL.host.UTF8String : NULL;
		if (rh != NULL && rp != NULL && rw_dd_is_buy_host(rh) && rw_dd_is_buy_product_path(rp)) {
			rw_log("redwood_store[appstored]: DecoderPre path=%.64s len=%lu task=%d\n",
			    rp, [origDataObj isKindOfClass:[NSData class]] ? (unsigned long)[(NSData *)origDataObj length] : 0UL,
			    taskObj != nil ? 1 : 0);
		}
		if ([origDataObj isKindOfClass:[NSData class]] && [(NSData *)origDataObj length] > 0u) {
			id rew = rw_dd_maybe_rewrite_native_buy_dialog(origDataObj, taskObj, respURL, false);
			if (rew != origDataObj && [rew isKindOfClass:[NSData class]]) {
				patchedData = (NSData *)rew;
				patchedObj = [NSPropertyListSerialization propertyListWithData:patchedData
				                                                       options:NSPropertyListImmutable
				                                                        format:NULL
				                                                         error:nil];
				rw_ams_result_apply_patch(result, patchedData, nil);
			}
		}
	}
	id outRes = orig_ams_decoder_result != NULL
	    ? orig_ams_decoder_result(self, _cmd, result, error) : result;
	if (patchedData != nil) {
		if (outRes == nil && [patchedObj isKindOfClass:[NSDictionary class]]) {
			outRes = result;
			if (error != NULL) {
				*error = nil;
			}
		}
		if (outRes != nil) {
			rw_ams_result_apply_patch(outRes, patchedData, patchedObj);
		}
	}
	return outRes;
}

static void (*orig_ph_handle_completion)(id, SEL, id, id, id, id);
static void
hook_ph_handle_completion(id self, SEL _cmd, id task, id metrics, id decodedObj, id completion)
{
	id effDecoded = decodedObj;
	if (g_is_appstored && t_in_dd_fetch == 0 && task != nil && [decodedObj isKindOfClass:[NSDictionary class]]) {
		NSDictionary *d = (NSDictionary *)decodedObj;
		id songsObj = d[@"songList"];
		bool hasSongs = ([songsObj isKindOfClass:[NSArray class]] && [(NSArray *)songsObj count] > 0u);
		id dlgObj = d[@"dialog"];
		bool hasAuthDlg = false;
		if ([dlgObj isKindOfClass:[NSDictionary class]]) {
			NSDictionary *dlg = (NSDictionary *)dlgObj;
			id kindObj = dlg[@"kind"];
			const char *kindC = ([kindObj isKindOfClass:[NSString class]]) ? [(NSString *)kindObj UTF8String] : NULL;
			id oba = dlg[@"okButtonAction"];
			bool hasOkBuy = false;
			if ([oba isKindOfClass:[NSDictionary class]]) {
				id ak = ((NSDictionary *)oba)[@"kind"];
				hasOkBuy = ([ak isKindOfClass:[NSString class]] &&
				    ([(NSString *)ak isEqualToString:@"Buy"] || [(NSString *)ak isEqualToString:@"Authenticate"]));
			}
			hasAuthDlg = rw_dd_dialog_kind_eligible(kindC, hasOkBuy);
		}
		if (!hasSongs && hasAuthDlg) {
			NSURLRequest *cur = [task respondsToSelector:@selector(currentRequest)]
			    ? ((NSURLRequest *(*)(id, SEL))objc_msgSend)(task, @selector(currentRequest)) : nil;
			NSURLRequest *origR = [task respondsToSelector:@selector(originalRequest)]
			    ? ((NSURLRequest *(*)(id, SEL))objc_msgSend)(task, @selector(originalRequest)) : nil;
			NSURL *u = cur.URL ?: origR.URL;
			const char *hc = (u.host != nil) ? u.host.UTF8String : NULL;
			const char *pc = (u.path != nil) ? u.path.UTF8String : NULL;
			if (hc != NULL && pc != NULL && rw_dd_is_buy_host(hc) && rw_dd_is_buy_product_path(pc)) {
				NSData *rawData = nil;
				pthread_mutex_lock(&g_task_recv_mu);
				id bufObj = objc_getAssociatedObject(task, &kRwTaskRecvBufKey);
				if ([bufObj isKindOfClass:[NSData class]] && [(NSData *)bufObj length] > 0u) {
					rawData = [bufObj copy];
				}
				pthread_mutex_unlock(&g_task_recv_mu);
				if (rawData == nil) {
					rawData = [NSPropertyListSerialization dataWithPropertyList:d
					                                                     format:NSPropertyListXMLFormat_v1_0
					                                                    options:0
					                                                      error:nil];
				}
				if (rawData.length > 0u) {
					id rew = rw_dd_maybe_rewrite_native_buy_dialog(rawData, task, u, false);
					if (rew != rawData && [rew isKindOfClass:[NSData class]]) {
						id winObj = [NSPropertyListSerialization propertyListWithData:(NSData *)rew
						                                                      options:NSPropertyListImmutable
						                                                       format:NULL
						                                                        error:nil];
						if ([winObj isKindOfClass:[NSDictionary class]]) {
							effDecoded = winObj;
							rw_log("redwood_store[appstored]: ProtocolHandler buy fallback HIT -> swapped decodedObject\n");
						}
					}
				}
			}
		}
	}
	if (orig_ph_handle_completion != NULL) {
		orig_ph_handle_completion(self, _cmd, task, metrics, effDecoded, completion);
	}
}

static void
rw_auth_req_set_header_ci(NSMutableURLRequest *mreq, NSString *name, NSString *val)
{
	if (mreq == nil || name == nil || val == nil || val.length == 0u) {
		return;
	}
	NSDictionary<NSString *, NSString *> *hdrs = mreq.allHTTPHeaderFields;
	if (hdrs != nil) {
		for (NSString *k in [hdrs allKeys]) {
			if ([k isKindOfClass:[NSString class]] &&
			    [k caseInsensitiveCompare:name] == NSOrderedSame) {
				[mreq setValue:nil forHTTPHeaderField:k];
			}
		}
	}
	[mreq setValue:val forHTTPHeaderField:name];
}

static void
rw_auth_cfg_enforce_allowlist(NSMutableURLRequest *mreq, NSURLRequest *cookieSourceReq, NSString *fallbackSig)
{
	if (mreq == nil) {
		return;
	}
	NSDictionary<NSString *, NSString *> *curHdrs = mreq.allHTTPHeaderFields;
	NSString *sf = rw_auth_req_header_ci(curHdrs, @"X-Apple-Store-Front");
	if (sf == nil || sf.length == 0u) {
		sf = rw_get_storefront();
	}
	if (sf == nil || sf.length == 0u) {
		sf = @"143478-2,13";
	}
	NSString *sig = rw_auth_req_header_ci(curHdrs, @"X-Apple-ActionSignature");
	if ((sig == nil || sig.length == 0u) && fallbackSig != nil && fallbackSig.length > 0u) {
		sig = fallbackSig;
	}
	NSString *cookieHdr = (cookieSourceReq != nil)
	    ? rw_auth_req_header_ci(cookieSourceReq.allHTTPHeaderFields, @"Cookie") : nil;

	NSDictionary<NSString *, NSString *> *existingHdrs = [curHdrs copy];
	if (existingHdrs != nil) {
		for (NSString *k in existingHdrs) {
			if ([k isKindOfClass:[NSString class]]) {
				[mreq setValue:nil forHTTPHeaderField:k];
			}
		}
	}
	mreq.allHTTPHeaderFields = @{};
	[mreq setValue:@RW_AUTH_NATIVE_CONFIGURATOR_UA_STR forHTTPHeaderField:@"User-Agent"];
	[mreq setValue:@RW_AUTH_NATIVE_CONFIGURATOR_APP_STR forHTTPHeaderField:@"X-Apple-Client-Application"];
	[mreq setValue:@"application/x-www-form-urlencoded; charset=utf-8" forHTTPHeaderField:@"Content-Type"];
	[mreq setValue:@"en" forHTTPHeaderField:@"Accept-Language"];
	[mreq setValue:sf forHTTPHeaderField:@"X-Apple-Store-Front"];
	[mreq setValue:@"0" forHTTPHeaderField:@"X-Apple-Tz"];
	[mreq setValue:@"*/*" forHTTPHeaderField:@"Accept"];
	[mreq setValue:@"gzip, deflate" forHTTPHeaderField:@"Accept-Encoding"];
	if (sig != nil && sig.length > 0u) {
		[mreq setValue:sig forHTTPHeaderField:@"X-Apple-ActionSignature"];
	}
	mreq.HTTPShouldHandleCookies = NO;
	if (cookieHdr != nil && cookieHdr.length > 0u) {
		rw_auth_req_set_header_ci(mreq, @"Cookie", cookieHdr);
	}
}

static NSURL *
rw_auth_configurator_fixed_url(NSURL *u)
{
	if (u == nil || u.absoluteString == nil || u.absoluteString.UTF8String == NULL) {
		return u;
	}
	char norm[1024];
	if (rw_auth_configurator_normalize_redirect_url(u.absoluteString.UTF8String, norm, sizeof(norm))) {
		NSURL *nu = [NSURL URLWithString:[NSString stringWithUTF8String:norm]];
		if (nu != nil) {
			return nu;
		}
	}
	return u;
}

static void (*orig_ams_sess_redirect)(id, SEL, id, id, id, id, id);
static uint32_t g_auth_cfg_redir_log_cnt = 0u;
static void
hook_ams_sess_redirect(id self, SEL _cmd, id session, id task, id response, id request, id completionHandler)
{
	void (^origCb)(id) = completionHandler != nil ? [(void (^)(id))completionHandler copy] : nil;
	id effReq = request;
	NSURLRequest *origReq = (g_is_accountsd && task != nil && [task respondsToSelector:@selector(originalRequest)])
	    ? ((NSURLRequest *(*)(id, SEL))objc_msgSend)(task, @selector(originalRequest)) : nil;
	NSURLRequest *newReq = [request isKindOfClass:[NSURLRequest class]] ? (NSURLRequest *)request : nil;
	long httpSt = [response isKindOfClass:[NSHTTPURLResponse class]]
	    ? (long)[(NSHTTPURLResponse *)response statusCode] : 0L;
	NSString *origMethod = origReq.HTTPMethod;
	NSString *origUA = rw_auth_req_header_ci(origReq.allHTTPHeaderFields, @"User-Agent");
	bool isCfgOrig = (g_is_accountsd && origReq != nil && origReq.URL != nil &&
	    origReq.URL.host.UTF8String != NULL && origReq.URL.path.UTF8String != NULL &&
	    rw_auth_is_buy_host_ci(origReq.URL.host.UTF8String) &&
	    rw_auth_is_configurator_auth_path(origReq.URL.path.UTF8String) &&
	    origUA != nil && [origUA hasPrefix:@"Configurator/"]);
	const char *nextUrlStr = (newReq != nil && newReq.URL != nil) ? newReq.URL.absoluteString.UTF8String : NULL;
	bool preservePost = (isCfgOrig &&
	    rw_auth_redirect_should_preserve_post(httpSt, origMethod != nil ? origMethod.UTF8String : NULL,
	        origReq.HTTPBody != nil && origReq.HTTPBody.length > 0u, nextUrlStr));
	if (preservePost) {
		NSMutableURLRequest *mreq = [origReq mutableCopy];
		if (mreq != nil) {
			NSURL *fixedURL = rw_auth_configurator_fixed_url(newReq.URL);
			mreq.URL = fixedURL;
			mreq.HTTPMethod = @"POST";
			mreq.HTTPBody = origReq.HTTPBody;
			rw_auth_cfg_enforce_allowlist(mreq, newReq, nil);
			effReq = mreq;
			if (__atomic_fetch_add(&g_auth_cfg_redir_log_cnt, 1u, __ATOMIC_RELAXED) < 16u) {
				rw_log("redwood_store[accountsd]: auth_native configurator redirect %ld->POST host=%.48s path=%.64s\n",
				    httpSt,
				    fixedURL.host.UTF8String != NULL ? fixedURL.host.UTF8String : "",
				    fixedURL.path.UTF8String != NULL ? fixedURL.path.UTF8String : "");
			}
		}
	}
	if (orig_ams_sess_redirect != NULL) {
		if (preservePost && origCb != nil) {
			NSURLRequest *preservedCopy = [effReq copy];
			NSString *origSig = rw_auth_req_header_ci(preservedCopy.allHTTPHeaderFields, @"X-Apple-ActionSignature");
			void (^wrappedCb)(id) = ^(id finalReq) {
				if (finalReq != nil && [finalReq isKindOfClass:[NSURLRequest class]]) {
					NSURLRequest *fr = (NSURLRequest *)finalReq;
					if (![fr.HTTPMethod isEqualToString:@"POST"] ||
					    fr.HTTPBody == nil || fr.HTTPBody.length == 0u) {
						NSMutableURLRequest *fixed = [preservedCopy mutableCopy];
						if (fixed != nil) {
							if (fr.URL != nil && fr.URL.absoluteString.UTF8String != NULL &&
							    rw_auth_configurator_redirect_allowed(fr.URL.absoluteString.UTF8String)) {
								fixed.URL = rw_auth_configurator_fixed_url(fr.URL);
							}
							rw_auth_cfg_enforce_allowlist(fixed, fr, origSig);
							origCb(fixed);
							return;
						}
					} else {
						NSMutableURLRequest *fixed = [fr mutableCopy];
						if (fixed != nil) {
							fixed.URL = rw_auth_configurator_fixed_url(fr.URL);
							rw_auth_cfg_enforce_allowlist(fixed, fr, origSig);
							origCb(fixed);
							return;
						}
					}
				}
				origCb(finalReq);
			};
			orig_ams_sess_redirect(self, _cmd, session, task, response, effReq, wrappedCb);
		} else {
			orig_ams_sess_redirect(self, _cmd, session, task, response, effReq, origCb);
		}
		return;
	}
	if (origCb != nil) {
		origCb(effReq);
	}
}

static id (*orig_ams_device_serial)(id, SEL);
static uint32_t g_serial_fallback_log_cnt = 0u;
static id
hook_ams_device_serial(id self, SEL _cmd)
{
	id r = orig_ams_device_serial != NULL ? orig_ams_device_serial(self, _cmd) : nil;
	if ([r isKindOfClass:[NSString class]] && [(NSString *)r length] > 0u) {
		return r;
	}
	if (__atomic_fetch_add(&g_serial_fallback_log_cnt, 1u, __ATOMIC_RELAXED) < 1u) {
		rw_log("redwood_store[%s]: AMSDevice.serialNumber nil/empty -> F2LXJ0NN0D27\n", g_proc);
	}
	return @"F2LXJ0NN0D27";
}

static uint64_t rw_extract_dsid(id accountID);
static volatile uint32_t g_late_image_epoch = 0;

static pthread_mutex_t g_acct_notif_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_acct_notif_dedup_state_t g_acct_notif_dedup;
static uint32_t g_acct_notif_dedup_log_cnt = 0u;
static uint32_t g_acct_notif_pass_log_cnt = 0u;
static _Thread_local int t_in_notif_dedup = 0;
static void (*orig_nc_post_name)(id, SEL, id, id, id);
static void (*orig_nc_post_notif)(id, SEL, id);

static bool
rw_should_drop_appstore_acct_notif(NSString *name, id userInfo)
{
	if (!g_is_appstore || t_in_notif_dedup > 0 || ![name isKindOfClass:[NSString class]]) {
		return false;
	}
	const char *name_c = name.UTF8String;
	if (!rw_is_account_change_notif_name(name_c)) {
		return false;
	}
	t_in_notif_dedup++;
	NSDictionary *ui = [userInfo isKindOfClass:[NSDictionary class]] ? (NSDictionary *)userInfo : nil;
	NSString *typeId = (ui != nil && [ui[@"ACAccountTypeIdentifierKey"] isKindOfClass:[NSString class]])
	    ? (NSString *)ui[@"ACAccountTypeIdentifierKey"] : nil;
	NSString *acctId = (ui != nil && [ui[@"ACAccountIdentifierKey"] isKindOfClass:[NSString class]])
	    ? (NSString *)ui[@"ACAccountIdentifierKey"] : nil;

	uint64_t dsid = 0ULL;
	NSString *activeSf = nil;
	Class storeCls = objc_getClass("ACAccountStore");
	SEL sharedSel = sel_registerName("ams_sharedAccountStore");
	if (storeCls != Nil && [(id)storeCls respondsToSelector:sharedSel]) {
		id store = ((id (*)(id, SEL))objc_msgSend)((id)storeCls, sharedSel);
		SEL activeSel = sel_registerName("ams_activeiTunesAccount");
		if (store != nil && [store respondsToSelector:activeSel]) {
			id acct = ((id (*)(id, SEL))objc_msgSend)(store, activeSel);
			if (acct != nil) {
				if (acctId == nil && [acct respondsToSelector:sel_registerName("identifier")]) {
					id aid = ((id (*)(id, SEL))objc_msgSend)(acct, sel_registerName("identifier"));
					if ([aid isKindOfClass:[NSString class]]) {
						acctId = (NSString *)aid;
					}
				}
				if ([acct respondsToSelector:sel_registerName("ams_DSID")]) {
					id dv = ((id (*)(id, SEL))objc_msgSend)(acct, sel_registerName("ams_DSID"));
					dsid = rw_extract_dsid(dv);
				}
				if ([acct respondsToSelector:sel_registerName("ams_storefront")]) {
					id sf = ((id (*)(id, SEL))objc_msgSend)(acct, sel_registerName("ams_storefront"));
					if ([sf isKindOfClass:[NSString class]]) {
						activeSf = (NSString *)sf;
					}
				}
			}
		}
	}
	if (activeSf == nil) {
		activeSf = rw_get_storefront();
	}
	const char *type_c = typeId != nil ? typeId.UTF8String : NULL;
	const char *acct_c = acctId != nil ? acctId.UTF8String : NULL;
	const char *sf_c = activeSf != nil ? activeSf.UTF8String : NULL;
	int64_t now_ms = rw_monotonic_ms();

	pthread_mutex_lock(&g_acct_notif_mu);
	bool drop = rw_acct_notif_should_drop(&g_acct_notif_dedup, g_is_appstore,
	    name_c, type_c, acct_c, dsid, sf_c, now_ms, 180000LL);
	pthread_mutex_unlock(&g_acct_notif_mu);
	t_in_notif_dedup--;

	if (drop && __atomic_fetch_add(&g_acct_notif_dedup_log_cnt, 1u, __ATOMIC_RELAXED) < 32u) {
		rw_log("redwood_store[AppStore]: dedup duplicate notif=%s type=%.48s dsid=%llu sf=%.32s\n",
		    name_c, type_c != NULL ? type_c : "*", (unsigned long long)dsid,
		    sf_c != NULL ? sf_c : "*");
	} else if (!drop && __atomic_fetch_add(&g_acct_notif_pass_log_cnt, 1u, __ATOMIC_RELAXED) < 32u) {
		rw_log("redwood_store[AppStore]: pass notif=%s type=%.48s dsid=%llu sf=%.32s\n",
		    name_c, type_c != NULL ? type_c : "*", (unsigned long long)dsid,
		    sf_c != NULL ? sf_c : "*");
	}
	return drop;
}

static void
hook_nc_post_name(id self, SEL _cmd, id name, id object, id userInfo)
{
	if (rw_should_drop_appstore_acct_notif(name, userInfo)) {
		return;
	}
	if (orig_nc_post_name != NULL) {
		t_in_notif_dedup++;
		orig_nc_post_name(self, _cmd, name, object, userInfo);
		t_in_notif_dedup--;
	}
}

static void
hook_nc_post_notif(id self, SEL _cmd, id notification)
{
	NSString *name = [notification respondsToSelector:@selector(name)]
	    ? ((NSString *(*)(id, SEL))objc_msgSend)(notification, @selector(name)) : nil;
	id ui = [notification respondsToSelector:@selector(userInfo)]
	    ? ((id (*)(id, SEL))objc_msgSend)(notification, @selector(userInfo)) : nil;
	if (rw_should_drop_appstore_acct_notif(name, ui)) {
		return;
	}
	if (orig_nc_post_notif != NULL) {
		t_in_notif_dedup++;
		orig_nc_post_notif(self, _cmd, notification);
		t_in_notif_dedup--;
	}
}

/* CommerceDialogHandler / AMSUI ViewControllerNotInWindowHierarchyError:1 live fix */
static bool
rw_vc_is_in_window_hierarchy(id vc)
{
	if (vc == nil) {
		return false;
	}
	if (![NSThread isMainThread]) {
		return true;
	}
	SEL disSel = sel_registerName("isBeingDismissed");
	if ([vc respondsToSelector:disSel] && ((BOOL (*)(id, SEL))objc_msgSend)(vc, disSel)) {
		return false;
	}
	SEL vilSel = sel_registerName("viewIfLoaded");
	if ([vc respondsToSelector:vilSel]) {
		id view = ((id (*)(id, SEL))objc_msgSend)(vc, vilSel);
		if (view == nil) {
			return false;
		}
		SEL winSel = sel_registerName("window");
		id win = [view respondsToSelector:winSel]
		    ? ((id (*)(id, SEL))objc_msgSend)(view, winSel) : nil;
		return win != nil;
	}
	return false;
}

static id
rw_pick_window_from_list(NSArray *wins)
{
	if (![wins isKindOfClass:[NSArray class]] || wins.count == 0u) {
		return nil;
	}
	id fallback = nil;
	for (id w in wins) {
		id rvc = [w respondsToSelector:sel_registerName("rootViewController")]
		    ? ((id (*)(id, SEL))objc_msgSend)(w, sel_registerName("rootViewController")) : nil;
		if (rvc == nil) {
			continue;
		}
		BOOL hidden = [w respondsToSelector:sel_registerName("isHidden")]
		    ? ((BOOL (*)(id, SEL))objc_msgSend)(w, sel_registerName("isHidden")) : NO;
		if (hidden) {
			continue;
		}
		BOOL isKey = [w respondsToSelector:sel_registerName("isKeyWindow")]
		    ? ((BOOL (*)(id, SEL))objc_msgSend)(w, sel_registerName("isKeyWindow")) : NO;
		if (isKey) {
			return w;
		}
		if (fallback == nil) {
			fallback = w;
		}
	}
	return fallback;
}

static id
rw_find_live_presenting_vc(void)
{
	if (![NSThread isMainThread]) {
		return nil;
	}
	Class appCls = objc_getClass("UIApplication");
	if (appCls == Nil || ![(id)appCls respondsToSelector:sel_registerName("sharedApplication")]) {
		return nil;
	}
	id app = ((id (*)(id, SEL))objc_msgSend)((id)appCls, sel_registerName("sharedApplication"));
	if (app == nil) {
		return nil;
	}
	id targetWin = nil;
	Class wsCls = objc_getClass("UIWindowScene");
	if (wsCls != Nil && [app respondsToSelector:sel_registerName("connectedScenes")]) {
		id scenes = ((id (*)(id, SEL))objc_msgSend)(app, sel_registerName("connectedScenes"));
		id fallbackWin = nil;
		for (id sc in scenes) {
			if (![sc isKindOfClass:wsCls] || ![sc respondsToSelector:sel_registerName("windows")]) {
				continue;
			}
			NSArray *wins = ((NSArray *(*)(id, SEL))objc_msgSend)(sc, sel_registerName("windows"));
			id w = rw_pick_window_from_list(wins);
			if (w == nil) {
				continue;
			}
			NSInteger st = [sc respondsToSelector:sel_registerName("activationState")]
			    ? ((NSInteger (*)(id, SEL))objc_msgSend)(sc, sel_registerName("activationState")) : -1;
			if (st == 0) {
				targetWin = w;
				break;
			}
			if (fallbackWin == nil) {
				fallbackWin = w;
			}
		}
		if (targetWin == nil) {
			targetWin = fallbackWin;
		}
	}
	if (targetWin == nil && [app respondsToSelector:sel_registerName("keyWindow")]) {
		targetWin = ((id (*)(id, SEL))objc_msgSend)(app, sel_registerName("keyWindow"));
	}
	if (targetWin == nil && [app respondsToSelector:sel_registerName("windows")]) {
		NSArray *wins = ((NSArray *(*)(id, SEL))objc_msgSend)(app, sel_registerName("windows"));
		targetWin = rw_pick_window_from_list(wins);
	}
	if (targetWin == nil || ![targetWin respondsToSelector:sel_registerName("rootViewController")]) {
		return nil;
	}
	id rootVC = ((id (*)(id, SEL))objc_msgSend)(targetWin, sel_registerName("rootViewController"));
	if (rootVC == nil) {
		return nil;
	}
	id cur = rootVC;
	SEL presSel = sel_registerName("presentedViewController");
	SEL disSel = sel_registerName("isBeingDismissed");
	for (int i = 0; i < 16; i++) {
		id next = [cur respondsToSelector:presSel]
		    ? ((id (*)(id, SEL))objc_msgSend)(cur, presSel) : nil;
		if (next == nil || next == cur) {
			break;
		}
		if ([next respondsToSelector:disSel] && ((BOOL (*)(id, SEL))objc_msgSend)(next, disSel)) {
			break;
		}
		if (!rw_vc_is_in_window_hierarchy(next)) {
			break;
		}
		cur = next;
	}
	return rw_vc_is_in_window_hierarchy(cur) ? cur : rootVC;
}

typedef struct {
	Class cls;
	SEL sel;
	IMP orig;
} rw_cdh_slot_t;

static rw_cdh_slot_t g_cdh_handle_slots[24];
static unsigned g_cdh_handle_count = 0u;
static Class g_cdh_pvc_classes[8];
static IMP g_cdh_pvc_origs[8];
static unsigned g_cdh_pvc_count = 0u;
static pthread_mutex_t g_cdh_mu = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_cdh_diag_log_cnt = 0u;

static IMP
rw_cdh_find_orig_pvc(Class cls)
{
	pthread_mutex_lock(&g_cdh_mu);
	for (unsigned i = 0u; i < g_cdh_pvc_count; i++) {
		if (g_cdh_pvc_classes[i] == cls) {
			IMP r = g_cdh_pvc_origs[i];
			pthread_mutex_unlock(&g_cdh_mu);
			return r;
		}
	}
	pthread_mutex_unlock(&g_cdh_mu);
	return NULL;
}

static IMP
rw_cdh_find_orig_handle(Class cls, SEL sel)
{
	pthread_mutex_lock(&g_cdh_mu);
	for (Class c = cls; c != Nil; c = class_getSuperclass(c)) {
		for (unsigned i = 0u; i < g_cdh_handle_count; i++) {
			if (g_cdh_handle_slots[i].cls == c && g_cdh_handle_slots[i].sel == sel) {
				IMP r = g_cdh_handle_slots[i].orig;
				pthread_mutex_unlock(&g_cdh_mu);
				return r;
			}
		}
	}
	pthread_mutex_unlock(&g_cdh_mu);
	return NULL;
}

static id
hook_cdh_presenting_vc(id self, SEL _cmd)
{
	typedef id (*pvc_fn_t)(id, SEL);
	pvc_fn_t orig_fn = (pvc_fn_t)rw_cdh_find_orig_pvc(object_getClass(self));
	if (orig_fn == NULL) {
		orig_fn = (pvc_fn_t)rw_cdh_find_orig_pvc([self class]);
	}
	id was = orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	if (![NSThread isMainThread]) {
		return was;
	}
	if (was == nil || !rw_vc_is_in_window_hierarchy(was)) {
		id live = rw_find_live_presenting_vc();
		if (live != nil) {
			if (__atomic_fetch_add(&g_cdh_diag_log_cnt, 1u, __ATOMIC_RELAXED) < 16u) {
				rw_log("redwood_store[AppStore]: CommerceDialogHandler presentingVC repaired (%s -> %s)\n",
				    was != nil ? object_getClassName(was) : "nil", object_getClassName(live));
			}
			return live;
		}
	}
	return was;
}

static void
rw_repair_dialog_handler_pvc(id handler, const char *ctx_tag)
{
	if (handler == nil || ![NSThread isMainThread]) {
		return;
	}
	SEL getSel = sel_registerName("presentingViewController");
	SEL setSel = sel_registerName("setPresentingViewController:");
	id cur = nil;
	if ([handler respondsToSelector:getSel]) {
		IMP orig_pvc = rw_cdh_find_orig_pvc(object_getClass(handler));
		if (orig_pvc != NULL) {
			cur = ((id (*)(id, SEL))orig_pvc)(handler, getSel);
		} else {
			cur = ((id (*)(id, SEL))objc_msgSend)(handler, getSel);
		}
	}
	if (cur == nil || !rw_vc_is_in_window_hierarchy(cur)) {
		id live = rw_find_live_presenting_vc();
		if (live != nil && live != cur && [handler respondsToSelector:setSel]) {
			((void (*)(id, SEL, id))objc_msgSend)(handler, setSel, live);
			if (__atomic_fetch_add(&g_cdh_diag_log_cnt, 1u, __ATOMIC_RELAXED) < 16u) {
				rw_log("redwood_store[AppStore]: %s setPresentingVC (%s -> %s)\n",
				    ctx_tag != NULL ? ctx_tag : "CDH",
				    cur != nil ? object_getClassName(cur) : "nil", object_getClassName(live));
			}
		}
	}
}

@interface NSObject (RWAMSUITaskCompat)
- (id)initWithRequest:(id)request presentingViewController:(id)viewController;
- (id)performAuthentication;
- (id)present;
@end

static bool
rw_cdh_amsui_fallback(id req, void (^origCb)(id, id))
{
	if (req == nil || origCb == nil || ![NSThread isMainThread]) {
		return false;
	}
	id liveVC = rw_find_live_presenting_vc();
	if (liveVC == nil) {
		return false;
	}
	Class authReqCls = objc_getClass("AMSAuthenticateRequest");
	Class dlgReqCls = objc_getClass("AMSDialogRequest");
	const char *taskClsName = NULL;
	SEL runSel = NULL;
	if (authReqCls != Nil && [req isKindOfClass:authReqCls]) {
		taskClsName = "AMSUIAuthenticateTask";
		runSel = sel_registerName("performAuthentication");
	} else if (dlgReqCls != Nil && [req isKindOfClass:dlgReqCls]) {
		taskClsName = "AMSUIAlertDialogTask";
		runSel = sel_registerName("present");
	} else {
		return false;
	}
	Class taskCls = objc_getClass(taskClsName);
	if (taskCls == Nil ||
	    ![taskCls instancesRespondToSelector:sel_registerName("initWithRequest:presentingViewController:")]) {
		return false;
	}
	id task = [[taskCls alloc] initWithRequest:req presentingViewController:liveVC];
	if (task == nil || ![task respondsToSelector:runSel]) {
		return false;
	}
	id promise = ((id (*)(id, SEL))objc_msgSend)(task, runSel);
	if (promise == nil || ![promise respondsToSelector:sel_registerName("addFinishBlock:")]) {
		return false;
	}
	rw_log("redwood_store[AppStore]: CommerceDialogHandler fallback via %s (pvc=%s)\n",
	    taskClsName, object_getClassName(liveVC));
	void (^finishCb)(id, id) = ^(id r, id e) {
		NSError *eo = [e isKindOfClass:[NSError class]] ? (NSError *)e : nil;
		rw_log("redwood_store[AppStore]: %s fallback done res=%d err=%s:%ld %.120s\n",
		    taskClsName, r != nil ? 1 : 0,
		    eo != nil && eo.domain.UTF8String != NULL ? eo.domain.UTF8String : "none",
		    eo != nil ? (long)eo.code : 0L,
		    eo != nil && eo.localizedDescription.UTF8String != NULL
		        ? eo.localizedDescription.UTF8String : "");
		origCb(r, e);
	};
	((void (*)(id, SEL, id))objc_msgSend)(promise, sel_registerName("addFinishBlock:"), finishCb);
	return true;
}

static void
rw_cdh_invoke_handle(id self, SEL _cmd, id req, id completion, bool allow_retry)
{
	typedef void (*cdh_fn_t)(id, SEL, id, id);
	cdh_fn_t orig_fn = (cdh_fn_t)rw_cdh_find_orig_handle(object_getClass(self), _cmd);
	if (orig_fn == NULL) {
		return;
	}
	if ([NSThread isMainThread]) {
		rw_repair_dialog_handler_pvc(self, sel_getName(_cmd));
	}
	if (completion == nil) {
		orig_fn(self, _cmd, req, completion);
		return;
	}
	void (^origCb)(id, id) = [(void (^)(id, id))completion copy];
	void (^wrapped)(id, id) = ^(id res, id err) {
		NSError *errObj = [err isKindOfClass:[NSError class]] ? (NSError *)err : nil;
		const char *edom = (errObj != nil && errObj.domain.UTF8String != NULL)
		    ? errObj.domain.UTF8String : "none";
		long ecode = errObj != nil ? (long)errObj.code : 0L;
		if (errObj != nil && rw_is_vc_not_in_window_err(edom, ecode)) {
			if (allow_retry) {
				if (__atomic_fetch_add(&g_cdh_diag_log_cnt, 1u, __ATOMIC_RELAXED) < 24u) {
					rw_log("redwood_store[AppStore]: CommerceDialogHandler %s caught %s:%ld -> retrying on main window VC\n",
					    sel_getName(_cmd), edom, ecode);
				}
				dispatch_async(dispatch_get_main_queue(), ^{
					rw_cdh_invoke_handle(self, _cmd, req, origCb, false);
				});
				return;
			}
			if ([NSThread isMainThread]) {
				if (rw_cdh_amsui_fallback(req, origCb)) {
					return;
				}
			} else {
				dispatch_async(dispatch_get_main_queue(), ^{
					if (!rw_cdh_amsui_fallback(req, origCb)) {
						origCb(res, err);
					}
				});
				return;
			}
		}
		if (errObj != nil && __atomic_fetch_add(&g_cdh_diag_log_cnt, 1u, __ATOMIC_RELAXED) < 24u) {
			rw_log("redwood_store[AppStore]: CommerceDialogHandler %s done res=%d err=%s:%ld %.120s\n",
			    sel_getName(_cmd), res != nil ? 1 : 0, edom, ecode,
			    errObj.localizedDescription.UTF8String != NULL
			        ? errObj.localizedDescription.UTF8String : "");
		}
		origCb(res, err);
	};
	orig_fn(self, _cmd, req, wrapped);
}

static void
hook_cdh_handle_req_comp(id self, SEL _cmd, id req, id completion)
{
	rw_cdh_invoke_handle(self, _cmd, req, completion, true);
}

static void
rw_hook_commerce_dialog_class(Class cls)
{
	if (cls == Nil) {
		return;
	}
	pthread_mutex_lock(&g_cdh_mu);
	for (unsigned i = 0u; i < g_cdh_pvc_count; i++) {
		if (g_cdh_pvc_classes[i] == cls) {
			pthread_mutex_unlock(&g_cdh_mu);
			return;
		}
	}
	pthread_mutex_unlock(&g_cdh_mu);

	const char *cname = class_getName(cls);
	int hooked = 0;
	SEL pvcSel = sel_registerName("presentingViewController");
	Method pvcM = class_getInstanceMethod(cls, pvcSel);
	if (pvcM != NULL) {
		char *retType = method_copyReturnType(pvcM);
		bool retOk = (retType != NULL && retType[0] == '@');
		if (retType != NULL) free(retType);
		if (retOk && method_getNumberOfArguments(pvcM) == 2u) {
			IMP orig = NULL;
			if (rw_hook_method(cname, "presentingViewController", false,
			        (IMP)hook_cdh_presenting_vc, &orig)) {
				pthread_mutex_lock(&g_cdh_mu);
				if (g_cdh_pvc_count < 8u) {
					g_cdh_pvc_classes[g_cdh_pvc_count] = cls;
					g_cdh_pvc_origs[g_cdh_pvc_count] = orig;
					g_cdh_pvc_count++;
				}
				pthread_mutex_unlock(&g_cdh_mu);
				hooked++;
			}
		}
	}

	unsigned int icnt = 0u;
	Ivar *ivl = class_copyIvarList(cls, &icnt);
	NSMutableString *foundIvars = [NSMutableString string];
	for (unsigned int i = 0u; i < icnt; i++) {
		const char *ivn = ivar_getName(ivl[i]);
		if (ivn != NULL) {
			if (foundIvars.length > 0) [foundIvars appendString:@","];
			[foundIvars appendFormat:@"%s", ivn];
		}
	}
	if (ivl != NULL) free(ivl);

	unsigned int mcnt = 0u;
	Method *ml = class_copyMethodList(cls, &mcnt);
	NSMutableString *foundSels = [NSMutableString string];
	for (unsigned int i = 0u; i < mcnt; i++) {
		SEL s = method_getName(ml[i]);
		const char *sn = sel_getName(s);
		if (sn == NULL) {
			continue;
		}
		if (foundSels.length > 0) [foundSels appendString:@","];
		[foundSels appendFormat:@"%s", sn];
		if (strncmp(sn, "handle", 6u) != 0) {
			continue;
		}
		char *retType = method_copyReturnType(ml[i]);
		char *arg3Type = method_getNumberOfArguments(ml[i]) == 4u
		    ? method_copyArgumentType(ml[i], 3u) : NULL;
		bool sigOk = (retType != NULL && retType[0] == 'v' &&
		    arg3Type != NULL && arg3Type[0] == '@');
		if (retType != NULL) free(retType);
		if (arg3Type != NULL) free(arg3Type);
		if (!sigOk) {
			continue;
		}
		IMP orig = NULL;
		if (rw_hook_method(cname, sn, false, (IMP)hook_cdh_handle_req_comp, &orig)) {
			pthread_mutex_lock(&g_cdh_mu);
			if (g_cdh_handle_count < 24u) {
				g_cdh_handle_slots[g_cdh_handle_count].cls = cls;
				g_cdh_handle_slots[g_cdh_handle_count].sel = s;
				g_cdh_handle_slots[g_cdh_handle_count].orig = orig;
				g_cdh_handle_count++;
			}
			pthread_mutex_unlock(&g_cdh_mu);
			hooked++;
		}
	}
	if (ml != NULL) free(ml);
	if (hooked > 0 || foundSels.length > 0) {
		rw_log("redwood_store[AppStore]: CommerceDialogHandler cls=%s hooked=%d ivars=[%.120s] methods=[%.240s]\n",
		    cname, hooked,
		    foundIvars.UTF8String != NULL ? foundIvars.UTF8String : "",
		    foundSels.UTF8String != NULL ? foundSels.UTF8String : "");
	}
}

static id (*orig_amsui_alert_pvc)(id, SEL);
static id (*orig_amsui_dlg_pvc)(id, SEL);
static id (*orig_amsui_auth_pvc)(id, SEL);
static id (*orig_amsui_ps_pvc)(id, SEL);

static id
rw_amsui_repair_pvc_if_detached(id was, const char *tag)
{
	if (was == nil || ![NSThread isMainThread] || rw_vc_is_in_window_hierarchy(was)) {
		return was;
	}
	id live = rw_find_live_presenting_vc();
	if (live != nil) {
		if (__atomic_fetch_add(&g_cdh_diag_log_cnt, 1u, __ATOMIC_RELAXED) < 16u) {
			rw_log("redwood_store[AppStore]: %s detached presentingVC (%s -> %s)\n",
			    tag, object_getClassName(was), object_getClassName(live));
		}
		return live;
	}
	return was;
}

static id hook_amsui_alert_pvc(id self, SEL _cmd) {
	id was = orig_amsui_alert_pvc != NULL ? orig_amsui_alert_pvc(self, _cmd) : nil;
	return rw_amsui_repair_pvc_if_detached(was, "AMSUIAlertDialogTask");
}
static id hook_amsui_dlg_pvc(id self, SEL _cmd) {
	id was = orig_amsui_dlg_pvc != NULL ? orig_amsui_dlg_pvc(self, _cmd) : nil;
	return rw_amsui_repair_pvc_if_detached(was, "AMSUIDialogPresentationTask");
}
static id hook_amsui_auth_pvc(id self, SEL _cmd) {
	id was = orig_amsui_auth_pvc != NULL ? orig_amsui_auth_pvc(self, _cmd) : nil;
	return rw_amsui_repair_pvc_if_detached(was, "AMSUIAuthenticateTask");
}
static id hook_amsui_ps_pvc(id self, SEL _cmd) {
	id was = orig_amsui_ps_pvc != NULL ? orig_amsui_ps_pvc(self, _cmd) : nil;
	return rw_amsui_repair_pvc_if_detached(was, "AMSUIPaymentSheetTask");
}

/* Purchase History & FamilyCircle diagnostics for AppStore / appstored */
static void (*orig_asd_ph_exec)(id, SEL, id, id);
static void (*orig_asd_ph_upd)(id, SEL, NSUInteger, id);
static void (*orig_asd_ph_upd_acct)(id, SEL, id, NSUInteger, id);
static void (*orig_fa_fetch_start)(id, SEL, id);
static uint32_t g_ph_diag_cnt = 0u;

static void
hook_asd_ph_exec(id self, SEL _cmd, id query, id handler)
{
	uint32_t seq = __atomic_fetch_add(&g_ph_diag_cnt, 1u, __ATOMIC_RELAXED);
	if (seq < 24u) {
		rw_log("redwood_store[%s]: ASDPurchaseHistory[%u] executeQuery start (%s)\n",
		    g_proc, seq, query != nil ? object_getClassName(query) : "nil");
	}
	if (orig_asd_ph_exec == NULL) {
		return;
	}
	if (handler == nil) {
		orig_asd_ph_exec(self, _cmd, query, handler);
		return;
	}
	void (^origCb)(id, id) = [(void (^)(id, id))handler copy];
	void (^wrapped)(id, id) = ^(id results, id error) {
		if (seq < 24u) {
			unsigned long cnt = [results isKindOfClass:[NSArray class]]
			    ? (unsigned long)[(NSArray *)results count] : 0UL;
			NSError *errObj = [error isKindOfClass:[NSError class]] ? (NSError *)error : nil;
			char detail[384] = "";
			if (errObj != nil) {
				rw_format_error_detail(errObj, detail, sizeof(detail));
			}
			rw_log("redwood_store[%s]: ASDPurchaseHistory[%u] executeQuery done cnt=%lu err=%s:%ld %.120s %s\n",
			    g_proc, seq, cnt,
			    errObj != nil && errObj.domain.UTF8String != NULL ? errObj.domain.UTF8String : "none",
			    errObj != nil ? (long)errObj.code : 0L,
			    errObj != nil && errObj.localizedDescription.UTF8String != NULL
			        ? errObj.localizedDescription.UTF8String : "",
			    detail);
		}
		origCb(results, error);
	};
	orig_asd_ph_exec(self, _cmd, query, wrapped);
}

static void
hook_asd_ph_upd(id self, SEL _cmd, NSUInteger ctx, id handler)
{
	uint32_t seq = __atomic_fetch_add(&g_ph_diag_cnt, 1u, __ATOMIC_RELAXED);
	if (seq < 24u) {
		rw_log("redwood_store[%s]: ASDPurchaseHistory[%u] updateWithContext(%lu) start\n",
		    g_proc, seq, (unsigned long)ctx);
	}
	if (orig_asd_ph_upd == NULL) {
		return;
	}
	if (handler == nil) {
		orig_asd_ph_upd(self, _cmd, ctx, handler);
		return;
	}
	void (^origCb)(id) = [(void (^)(id))handler copy];
	void (^wrapped)(id) = ^(id error) {
		if (seq < 24u) {
			NSError *errObj = [error isKindOfClass:[NSError class]] ? (NSError *)error : nil;
			char detail[384] = "";
			if (errObj != nil) {
				rw_format_error_detail(errObj, detail, sizeof(detail));
			}
			rw_log("redwood_store[%s]: ASDPurchaseHistory[%u] updateWithContext done err=%s:%ld %.120s %s\n",
			    g_proc, seq,
			    errObj != nil && errObj.domain.UTF8String != NULL ? errObj.domain.UTF8String : "none",
			    errObj != nil ? (long)errObj.code : 0L,
			    errObj != nil && errObj.localizedDescription.UTF8String != NULL
			        ? errObj.localizedDescription.UTF8String : "",
			    detail);
		}
		origCb(error);
	};
	orig_asd_ph_upd(self, _cmd, ctx, wrapped);
}

static void
hook_asd_ph_upd_acct(id self, SEL _cmd, id accountID, NSUInteger ctx, id handler)
{
	uint32_t seq = __atomic_fetch_add(&g_ph_diag_cnt, 1u, __ATOMIC_RELAXED);
	if (seq < 24u) {
		rw_log("redwood_store[%s]: ASDPurchaseHistory[%u] updateForAccountID(%llu, ctx=%lu) start\n",
		    g_proc, seq, (unsigned long long)rw_extract_dsid(accountID), (unsigned long)ctx);
	}
	if (orig_asd_ph_upd_acct == NULL) {
		return;
	}
	if (handler == nil) {
		orig_asd_ph_upd_acct(self, _cmd, accountID, ctx, handler);
		return;
	}
	void (^origCb)(id) = [(void (^)(id))handler copy];
	void (^wrapped)(id) = ^(id error) {
		if (seq < 24u) {
			NSError *errObj = [error isKindOfClass:[NSError class]] ? (NSError *)error : nil;
			char detail[384] = "";
			if (errObj != nil) {
				rw_format_error_detail(errObj, detail, sizeof(detail));
			}
			rw_log("redwood_store[%s]: ASDPurchaseHistory[%u] updateForAccountID done err=%s:%ld %.120s %s\n",
			    g_proc, seq,
			    errObj != nil && errObj.domain.UTF8String != NULL ? errObj.domain.UTF8String : "none",
			    errObj != nil ? (long)errObj.code : 0L,
			    errObj != nil && errObj.localizedDescription.UTF8String != NULL
			        ? errObj.localizedDescription.UTF8String : "",
			    detail);
		}
		origCb(error);
	};
	orig_asd_ph_upd_acct(self, _cmd, accountID, ctx, wrapped);
}

static void
hook_fa_fetch_start(id self, SEL _cmd, id handler)
{
	uint32_t seq = __atomic_fetch_add(&g_ph_diag_cnt, 1u, __ATOMIC_RELAXED);
	if (seq < 16u) {
		rw_log("redwood_store[AppStore]: FAFetchFamilyCircleRequest[%u] start\n", seq);
	}
	if (orig_fa_fetch_start == NULL) {
		return;
	}
	if (handler == nil) {
		orig_fa_fetch_start(self, _cmd, handler);
		return;
	}
	void (^origCb)(id, id) = [(void (^)(id, id))handler copy];
	void (^wrapped)(id, id) = ^(id fc, id error) {
		if (seq < 16u) {
			NSError *errObj = [error isKindOfClass:[NSError class]] ? (NSError *)error : nil;
			rw_log("redwood_store[AppStore]: FAFetchFamilyCircleRequest[%u] done fc=%d err=%s:%ld %.120s\n",
			    seq, fc != nil ? 1 : 0,
			    errObj != nil && errObj.domain.UTF8String != NULL ? errObj.domain.UTF8String : "none",
			    errObj != nil ? (long)errObj.code : 0L,
			    errObj != nil && errObj.localizedDescription.UTF8String != NULL
			        ? errObj.localizedDescription.UTF8String : "");
		}
		origCb(fc, error);
	};
	orig_fa_fetch_start(self, _cmd, wrapped);
}

static void
rw_install_appstore_ui_hooks(void)
{
	if (!g_is_appstore) {
		return;
	}
	static bool done_nc = false;
	static bool done_amsui_pvc = false;
	static bool done_fa = false;
	static uint32_t last_cdh_scan_epoch = UINT32_MAX;

	if (!done_nc && objc_getClass("NSNotificationCenter") != Nil) {
		int cnt = 0;
		cnt += rw_hook_method("NSNotificationCenter", "postNotificationName:object:userInfo:",
		    false, (IMP)hook_nc_post_name, (IMP *)&orig_nc_post_name) ? 1 : 0;
		cnt += rw_hook_method("NSNotificationCenter", "postNotification:",
		    false, (IMP)hook_nc_post_notif, (IMP *)&orig_nc_post_notif) ? 1 : 0;
		if (cnt > 0) {
			done_nc = true;
			rw_log("redwood_store[AppStore]: account notification dedup armed (%d)\n", cnt);
		}
	}
	if (!done_amsui_pvc && objc_getClass("AMSUIAlertDialogTask") != Nil) {
		int cnt = 0;
		cnt += rw_hook_method("AMSUIAlertDialogTask", "presentingViewController",
		    false, (IMP)hook_amsui_alert_pvc, (IMP *)&orig_amsui_alert_pvc) ? 1 : 0;
		cnt += rw_hook_method("AMSUIDialogPresentationTask", "presentingViewController",
		    false, (IMP)hook_amsui_dlg_pvc, (IMP *)&orig_amsui_dlg_pvc) ? 1 : 0;
		cnt += rw_hook_method("AMSUIAuthenticateTask", "presentingViewController",
		    false, (IMP)hook_amsui_auth_pvc, (IMP *)&orig_amsui_auth_pvc) ? 1 : 0;
		cnt += rw_hook_method("AMSUIPaymentSheetTask", "presentingViewController",
		    false, (IMP)hook_amsui_ps_pvc, (IMP *)&orig_amsui_ps_pvc) ? 1 : 0;
		if (cnt > 0) {
			done_amsui_pvc = true;
			rw_log("redwood_store[AppStore]: AMSUI presentingVC guard armed (%d)\n", cnt);
		}
	}
	if (!done_fa && objc_getClass("FAFetchFamilyCircleRequest") != Nil) {
		Method m = class_getInstanceMethod(objc_getClass("FAFetchFamilyCircleRequest"),
		    sel_registerName("startRequestWithCompletionHandler:"));
		if (m != NULL && method_getNumberOfArguments(m) == 3u &&
		    rw_hook_method("FAFetchFamilyCircleRequest", "startRequestWithCompletionHandler:",
		        false, (IMP)hook_fa_fetch_start, (IMP *)&orig_fa_fetch_start)) {
			done_fa = true;
			rw_log("redwood_store[AppStore]: FAFetchFamilyCircleRequest trace armed\n");
		}
	}
	pthread_mutex_lock(&g_cdh_mu);
	bool have_cdh = (g_cdh_pvc_count > 0u || g_cdh_handle_count > 0u);
	pthread_mutex_unlock(&g_cdh_mu);
	uint32_t epoch = __atomic_load_n(&g_late_image_epoch, __ATOMIC_ACQUIRE);
	if (!have_cdh && last_cdh_scan_epoch != epoch) {
		last_cdh_scan_epoch = epoch;
		const char *known[3] = {
			"CommerceDialogHandler",
			"AppStore.CommerceDialogHandler",
			"AppStoreKit.CommerceDialogHandler",
		};
		for (int i = 0; i < 3; i++) {
			Class c = objc_getClass(known[i]);
			if (c != Nil) {
				rw_hook_commerce_dialog_class(c);
			}
		}
		pthread_mutex_lock(&g_cdh_mu);
		have_cdh = (g_cdh_pvc_count > 0u || g_cdh_handle_count > 0u);
		pthread_mutex_unlock(&g_cdh_mu);
		if (!have_cdh) {
			unsigned int ncls = 0u;
			Class *cl = objc_copyClassList(&ncls);
			if (cl != NULL) {
				for (unsigned int i = 0u; i < ncls; i++) {
					const char *nm = class_getName(cl[i]);
					if (rw_class_name_is_commerce_dialog_handler(nm)) {
						rw_hook_commerce_dialog_class(cl[i]);
					}
				}
				free(cl);
			}
		}
	}
}

static void
install_store_hooks(void)
{
	if (!g_is_store_proc) {
		return;
	}
	static bool done_acd = false;
	static bool done_acd_ams = false;
	static bool done_ams = false;
	static bool done_ams_recv_data = false;
	static bool done_rp = false;
	static bool done_req = false;
	static bool done_asd = false;
	static bool done_asd_ph = false;
	static bool done_shim = false;
	static bool done_serial = false;

	rw_install_appstore_ui_hooks();

	if (!g_is_accountsd && !done_serial && objc_getClass("AMSDevice") != Nil) {
		if (rw_hook_method("AMSDevice", "serialNumber", true,
		        (IMP)hook_ams_device_serial, (IMP *)&orig_ams_device_serial)) {
			done_serial = true;
		}
	}

	if (g_is_accountsd && !done_acd) {
		if (rw_hook_method("ACDDatabaseConnection", "managedObjectContext", false,
		        (IMP)hook_acd_moc, (IMP *)&orig_acd_moc)) {
			done_acd = true;
			rw_record_boot_hooks(RW_GRP_ACD, 1);
			if (g_store_verbose) {
				rw_log("redwood_store[accountsd]: hooked ACDDatabaseConnection\n");
			}
		}
	}
	if ((g_is_accountsd || g_is_appstored) && !done_ams_recv_data &&
	    objc_getClass("AMSURLSession") != Nil) {
		if (rw_hook_method("AMSURLSession", "URLSession:dataTask:didReceiveData:", false,
		        (IMP)hook_ams_did_recv_data, (IMP *)&orig_ams_did_recv_data)) {
			done_ams_recv_data = true;
		}
	}
	if (g_is_accountsd && !done_acd_ams && objc_getClass("AMSURLSession") != Nil) {
		int cnt = 0;
		cnt += rw_hook_method("AMSURLSession",
		    "createDataTaskWithRequest:signpostID:activity:dataTaskCreationCompletionHandler:requestCompletionHandler:",
		    false, (IMP)hook_sess_create, (IMP *)&orig_sess_create) ? 1 : 0;
		cnt += rw_hook_method("AMSDefaults", "enableRemoteSecuritySigning", true,
		    (IMP)hook_no_remote_signing, NULL) ? 1 : 0;
		cnt += rw_hook_method("AMSURLRequestEncoder", "enableRemoteSecuritySigning", false,
		    (IMP)hook_no_remote_signing, NULL) ? 1 : 0;
		cnt += rw_hook_method("AMSUserAgent", "_sharedComponentFairPlayDeviceType", false,
		    (IMP)hook_fp_devtype_accountsd, (IMP *)&orig_fp_devtype_acd) ? 1 : 0;
		rw_hook_method("AMSURLProtocolHandler", "decodeMutableData:task:error:", false,
		    (IMP)hook_ph_decode_mut, (IMP *)&orig_ph_decode_mut);
		rw_hook_method("AMSURLProtocolHandler", "decodeData:task:error:", false,
		    (IMP)hook_ph_decode_data, (IMP *)&orig_ph_decode_data);
		rw_hook_method("AMSURLProtocolHandler", "decodeMutableData:task:properties:error:", false,
		    (IMP)hook_ph_decode_mut4, (IMP *)&orig_ph_decode_mut4);
		rw_hook_method("AMSURLProtocolHandler", "decodeData:task:properties:error:", false,
		    (IMP)hook_ph_decode_data4, (IMP *)&orig_ph_decode_data4);
		if (rw_hook_method("AMSURLSession",
		        "URLSession:task:willPerformHTTPRedirection:newRequest:completionHandler:",
		        false, (IMP)hook_ams_sess_redirect, (IMP *)&orig_ams_sess_redirect)) {
			cnt += 1;
		} else {
			Class sessCls = objc_getClass("AMSURLSession");
			SEL redirSel = sel_registerName(
			    "URLSession:task:willPerformHTTPRedirection:newRequest:completionHandler:");
			if (sessCls != Nil && class_getInstanceMethod(sessCls, redirSel) == NULL &&
			    class_addMethod(sessCls, redirSel, (IMP)hook_ams_sess_redirect, "v@:@@@@@?")) {
				cnt += 1;
			}
		}
		if (cnt > 0) {
			done_acd_ams = true;
			rw_record_boot_hooks(RW_GRP_ACD_AMS, cnt);
			if (g_store_verbose) {
				rw_log("redwood_store[accountsd]: auth_native/AMS hooks installed (%d)\n", cnt);
			}
		}
	}
	if (g_is_appstored) {
		static bool done_appstored_ph = false;
		if (!done_appstored_ph &&
		    (objc_getClass("AMSURLProtocolHandler") != Nil ||
		     objc_getClass("AMSURLResponseDecoder") != Nil)) {
			int phcnt = 0;
			phcnt += rw_hook_method("AMSURLResponseDecoder", "resultFromResult:error:", false,
			    (IMP)hook_ams_decoder_result, (IMP *)&orig_ams_decoder_result) ? 1 : 0;
			phcnt += rw_hook_method("AMSURLProtocolHandler",
			    "handleCompletionWithTask:metrics:decodedObject:completionHandler:", false,
			    (IMP)hook_ph_handle_completion, (IMP *)&orig_ph_handle_completion) ? 1 : 0;
			phcnt += rw_hook_method("AMSURLProtocolHandler", "decodeMutableData:task:error:", false,
			    (IMP)hook_ph_decode_mut, (IMP *)&orig_ph_decode_mut) ? 1 : 0;
			phcnt += rw_hook_method("AMSURLProtocolHandler", "decodeData:task:error:", false,
			    (IMP)hook_ph_decode_data, (IMP *)&orig_ph_decode_data) ? 1 : 0;
			phcnt += rw_hook_method("AMSURLProtocolHandler", "decodeMutableData:task:properties:error:", false,
			    (IMP)hook_ph_decode_mut4, (IMP *)&orig_ph_decode_mut4) ? 1 : 0;
			phcnt += rw_hook_method("AMSURLProtocolHandler", "decodeData:task:properties:error:", false,
			    (IMP)hook_ph_decode_data4, (IMP *)&orig_ph_decode_data4) ? 1 : 0;
			phcnt += rw_hook_method("AMSURLResult", "object", false,
			    (IMP)hook_result_object, (IMP *)&orig_result_object) ? 1 : 0;
			if (phcnt > 0) {
				done_appstored_ph = true;
				const char *k_dbg_classes[2] = { "AMSURLResponseDecoder", "AMSURLProtocolHandler" };
				for (size_t ci = 0u; ci < 2u; ci++) {
					Class dc = objc_getClass(k_dbg_classes[ci]);
					if (dc == Nil) continue;
					unsigned int mc = 0u;
					Method *ml = class_copyMethodList(dc, &mc);
					NSMutableString *ms = [NSMutableString string];
					for (unsigned int mi = 0u; mi < mc && ml != NULL; mi++) {
						const char *sn = sel_getName(method_getName(ml[mi]));
						if (sn == NULL) continue;
						if (strstr(sn, "decode") != NULL || strstr(sn, "result") != NULL ||
						    strstr(sn, "Result") != NULL || strstr(sn, "Completion") != NULL ||
						    strstr(sn, "complete") != NULL || strstr(sn, "Dialog") != NULL ||
						    strstr(sn, "Response") != NULL) {
							if (ms.length > 0u) [ms appendString:@","];
							[ms appendFormat:@"%s", sn];
							if (ms.length >= 220u) break;
						}
					}
					if (ml != NULL) free(ml);
					rw_log("redwood_store[appstored]: %s methods=[%s]\n",
					    k_dbg_classes[ci], ms.UTF8String != NULL ? ms.UTF8String : "");
				}
				rw_log("redwood_store[appstored]: AMSURLProtocolHandler buy decode hooks armed (%d)\n", phcnt);
			}
		}
	}
	if (!done_rp &&
	    (objc_getClass("AMSDefaults") != Nil || objc_getClass("AMSURLProtocolHandler") != Nil)) {
		int cnt = 0;
		cnt += rw_hook_method("AMSDefaults", "reversePushEnabled", true,
		    (IMP)hook_ams_reverse_push_enabled, (IMP *)&orig_ams_reverse_push_enabled) ? 1 : 0;
		cnt += rw_hook_method("AMSURLProtocolHandler", "shouldEnableReversePushForTask:", false,
		    (IMP)hook_ams_should_enable_rp, (IMP *)&orig_ams_should_enable_rp) ? 1 : 0;
		if (cnt > 0) {
			done_rp = true;
			rw_record_boot_hooks(RW_GRP_RP, cnt);
			if (g_store_verbose) {
				rw_log("redwood_store[%s]: AMS Reverse Push disabled (%d)\n", g_proc, cnt);
			}
		}
	}
	if (!done_req) {
		install_http3_session_hooks();
		done_req = (orig_mreq_initURL != NULL && orig_urlcfg_default != NULL);
	}
	if (!g_is_accountsd && !done_ams && objc_getClass("AMSBagNetworkDataSource") != Nil) {
		int cnt = 0;
		cnt += rw_hook_method("ACAccount", "ams_storefront", false, (IMP)hook_ams_storefront, (IMP *)&orig_ams_storefront) ? 1 : 0;
		cnt += rw_hook_method("ACAccount", "ams_storefrontForMediaType:", false, (IMP)hook_ams_storefront_media, (IMP *)&orig_ams_storefront_media) ? 1 : 0;
		cnt += rw_hook_method("ACAccount", "ams_setStorefront:", false, (IMP)hook_ams_set_storefront, (IMP *)&orig_ams_set_storefront) ? 1 : 0;
		cnt += rw_hook_method("ACAccount", "ams_setStorefront:forMediaType:", false, (IMP)hook_ams_set_storefront_media, (IMP *)&orig_ams_set_storefront_media) ? 1 : 0;
		cnt += rw_hook_method("AMSBagNetworkDataSource", "cachedStorefront", false, (IMP)hook_cached_storefront, (IMP *)&orig_cached_storefront) ? 1 : 0;
		cnt += rw_hook_method("AMSBagFixedAccountProvider", "bagStorefrontForAccountMediaType:", false, (IMP)hook_bag_storefront_fixed, (IMP *)&orig_bag_storefront_fixed) ? 1 : 0;
		cnt += rw_hook_method("AMSBagActiveAccountProvider", "bagStorefrontForAccountMediaType:", false, (IMP)hook_bag_storefront_active, (IMP *)&orig_bag_storefront_active) ? 1 : 0;
		cnt += rw_hook_method("AMSUserAgent", "_sharedComponentFairPlayDeviceType", false, (IMP)hook_fp_devtype, (IMP *)&orig_fp_devtype) ? 1 : 0;
		cnt += rw_hook_method("ACAccountStore", "_ams_localiTunesAccountForAccountMediaType:updateStorefront:", false, (IMP)hook_acct_for_media, (IMP *)&orig_acct_for_media) ? 1 : 0;
		cnt += rw_hook_method("ACAccountStore", "_updateStorefrontInLocalAccount:", false, (IMP)hook_update_sf, (IMP *)&orig_update_sf) ? 1 : 0;
		cnt += rw_hook_method("NSMutableURLRequest", "ams_addCookiesForAccount:clientInfo:bag:cleanupGlobalCookies:", false, (IMP)hook_add_cookies4, (IMP *)&orig_add_cookies4) ? 1 : 0;
		cnt += rw_hook_method("AMSDefaults", "enableRemoteSecuritySigning", true, (IMP)hook_no_remote_signing, NULL) ? 1 : 0;
		cnt += rw_hook_method("AMSURLRequestEncoder", "enableRemoteSecuritySigning", false, (IMP)hook_no_remote_signing, NULL) ? 1 : 0;
		cnt += rw_hook_method("AMSURLSession", "createDataTaskWithRequest:signpostID:activity:dataTaskCreationCompletionHandler:requestCompletionHandler:", false,
		    (IMP)hook_sess_create, (IMP *)&orig_sess_create) ? 1 : 0;
		cnt += rw_hook_method("AMSMediaTokenService", "fetchMediaToken", false, (IMP)hook_fetch_media_token, (IMP *)&orig_fetch_media_token) ? 1 : 0;
		cnt += rw_hook_method("AMSURLResult", "data", false, (IMP)hook_result_data, (IMP *)&orig_result_data) ? 1 : 0;
		cnt += rw_hook_method("AMSPurchaseRequestEncoder", "encodeRequest", false, (IMP)hook_ams_encode_purchase, (IMP *)&orig_ams_encode_purchase) ? 1 : 0;
		cnt += rw_hook_method("AMSPurchaseTask", "performPurchase", false, (IMP)hook_ams_perform_purchase, (IMP *)&orig_ams_perform_purchase) ? 1 : 0;
		if (cnt > 0) {
			done_ams = true;
			rw_record_boot_hooks(RW_GRP_AMS, cnt);
			if (g_store_verbose) {
				NSString *sf = rw_get_storefront();
				rw_log("redwood_store[%s]: store AMS hooks installed (%d, sf=%s)\n", g_proc, cnt, sf.UTF8String);
			}
		}
	}
	if (!g_is_accountsd && !done_asd && objc_getClass("ASDPurchaseManager") != Nil) {
		if (rw_hook_method("ASDPurchaseManager", "startPurchase:withResultHandler:", false,
		        (IMP)hook_asd_start_purchase, (IMP *)&orig_asd_start_purchase)) {
			done_asd = true;
			rw_record_boot_hooks(RW_GRP_ASD, 1);
			if (g_store_verbose) {
				rw_log("redwood_store[%s]: ASDPurchaseManager purchase trace armed\n", g_proc);
			}
		}
	}
	if (!g_is_accountsd && !done_asd_ph && objc_getClass("ASDPurchaseHistory") != Nil) {
		Class phCls = objc_getClass("ASDPurchaseHistory");
		int cnt = 0;
		Method m1 = class_getInstanceMethod(phCls, sel_registerName("executeQuery:withResultHandler:"));
		if (m1 != NULL && method_getNumberOfArguments(m1) == 4u &&
		    rw_hook_method("ASDPurchaseHistory", "executeQuery:withResultHandler:", false,
		        (IMP)hook_asd_ph_exec, (IMP *)&orig_asd_ph_exec)) {
			cnt++;
		}
		Method m2 = class_getInstanceMethod(phCls, sel_registerName("updateWithContext:withCompletionHandler:"));
		if (m2 != NULL && method_getNumberOfArguments(m2) == 4u &&
		    rw_hook_method("ASDPurchaseHistory", "updateWithContext:withCompletionHandler:", false,
		        (IMP)hook_asd_ph_upd, (IMP *)&orig_asd_ph_upd)) {
			cnt++;
		}
		Method m3 = class_getInstanceMethod(phCls, sel_registerName("updateForAccountID:withContext:withCompletionHandler:"));
		if (m3 != NULL && method_getNumberOfArguments(m3) == 5u &&
		    rw_hook_method("ASDPurchaseHistory", "updateForAccountID:withContext:withCompletionHandler:", false,
		        (IMP)hook_asd_ph_upd_acct, (IMP *)&orig_asd_ph_upd_acct)) {
			cnt++;
		}
		if (cnt > 0) {
			done_asd_ph = true;
			rw_record_boot_hooks(RW_GRP_ASD, cnt);
			rw_log("redwood_store[%s]: ASDPurchaseHistory trace armed (%d)\n", g_proc, cnt);
		}
	}
	if (!done_shim && objc_getClass("ISAMSBagShim") != Nil) {
		done_shim = true;
		rw_hook_method("ISAMSBagShim", "arrayForKey:", false, (IMP)hook_shim_arrayForKey, (IMP *)&orig_shim_arrayForKey);
		rw_hook_method("ISAMSBagShim", "_bagValueForKey:valueType:", false, (IMP)hook_shim_bagVal, (IMP *)&orig_shim_bagVal);
	}
}

/* ============================================================================
 * PART 3: akd protection-class compatibility (akpu/SecAccessControl -> cku)
 * ============================================================================ */

static pthread_mutex_t g_kc_hook_mu = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local int t_in_sec_item = 0;

static CFDictionaryRef
rw_adjust_kc_dict(CFDictionaryRef dict)
{
	if (dict == NULL || CFGetTypeID(dict) != CFDictionaryGetTypeID()) {
		return NULL;
	}
	CFTypeRef ac = CFDictionaryGetValue(dict, kSecAttrAccessControl);
	CFTypeRef acc = CFDictionaryGetValue(dict, kSecAttrAccessible);
	CFTypeRef priv = CFDictionaryGetValue(dict, kSecPrivateKeyAttrs);
	CFTypeRef pub = CFDictionaryGetValue(dict, kSecPublicKeyAttrs);
	CFDictionaryRef privAdj = (priv != NULL && CFGetTypeID(priv) == CFDictionaryGetTypeID())
	    ? rw_adjust_kc_dict((CFDictionaryRef)priv) : NULL;
	CFDictionaryRef pubAdj = (pub != NULL && CFGetTypeID(pub) == CFDictionaryGetTypeID())
	    ? rw_adjust_kc_dict((CFDictionaryRef)pub) : NULL;
	bool needTop = (ac != NULL) ||
	    (acc != NULL && CFGetTypeID(acc) == CFStringGetTypeID() &&
	     CFEqual(acc, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly));
	if (!needTop && privAdj == NULL && pubAdj == NULL) {
		return NULL;
	}
	CFMutableDictionaryRef copy = CFDictionaryCreateMutableCopy(NULL, 0, dict);
	if (copy != NULL) {
		if (ac != NULL) {
			CFDictionaryRemoveValue(copy, kSecAttrAccessControl);
			CFDictionarySetValue(copy, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
		} else if (needTop) {
			CFDictionarySetValue(copy, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
		}
		if (privAdj != NULL) {
			CFDictionarySetValue(copy, kSecPrivateKeyAttrs, privAdj);
		}
		if (pubAdj != NULL) {
			CFDictionarySetValue(copy, kSecPublicKeyAttrs, pubAdj);
		}
	}
	if (privAdj != NULL) {
		CFRelease(privAdj);
	}
	if (pubAdj != NULL) {
		CFRelease(pubAdj);
	}
	return copy;
}

static uint32_t g_kc_icloud_fail_logs = 0u;

static bool
rw_is_icloud_kc_diag_proc(void)
{
	return g_is_cloudd || g_is_cdpd ||
	    strcmp(g_proc, "bird") == 0 ||
	    strcmp(g_proc, "ProtectedCloudKeySyncing") == 0 ||
	    strcmp(g_proc, "com.apple.sbd") == 0;
}

static const char *
rw_cf_dict_str_utf8(CFDictionaryRef dict, const void *key, const char *fallback)
{
	if (dict == NULL || key == NULL) {
		return fallback;
	}
	CFTypeRef val = CFDictionaryGetValue(dict, key);
	if (val != NULL && CFGetTypeID(val) == CFStringGetTypeID()) {
		const char *s = [(__bridge NSString *)val UTF8String];
		if (s != NULL && s[0] != '\0') {
			return s;
		}
	}
	return fallback;
}

static void
rw_log_kc_icloud_fail(const char *op, OSStatus st, CFDictionaryRef orig, CFErrorRef err)
{
	if (!rw_is_icloud_kc_diag_proc()) {
		return;
	}
	if (__atomic_fetch_add(&g_kc_icloud_fail_logs, 1u, __ATOMIC_RELAXED) >= 16u) {
		return;
	}
	@autoreleasepool {
		const char *cls = rw_cf_dict_str_utf8(orig, kSecClass, "none");
		const char *svc = rw_cf_dict_str_utf8(orig, kSecAttrService, "none");
		const char *agrp = rw_cf_dict_str_utf8(orig, kSecAttrAccessGroup, "none");
		const char *acc = rw_cf_dict_str_utf8(orig, kSecAttrAccessible, "none");
		int hasAC = (orig != NULL && CFDictionaryGetValue(orig, kSecAttrAccessControl) != NULL) ? 1 : 0;
		int syncVal = -1;
		if (orig != NULL) {
			CFTypeRef syncRef = CFDictionaryGetValue(orig, kSecAttrSynchronizable);
			if (syncRef != NULL) {
				if (CFGetTypeID(syncRef) == CFBooleanGetTypeID()) {
					syncVal = CFBooleanGetValue((CFBooleanRef)syncRef) ? 1 : 0;
				} else if (CFGetTypeID(syncRef) == CFStringGetTypeID()) {
					syncVal = 2;
				}
			}
		}
		long errCode = 0L;
		const char *errDom = "none";
		if (err != NULL) {
			errCode = (long)CFErrorGetCode(err);
			CFStringRef domRef = CFErrorGetDomain(err);
			if (domRef != NULL && CFGetTypeID(domRef) == CFStringGetTypeID()) {
				const char *ds = [(__bridge NSString *)domRef UTF8String];
				if (ds != NULL && ds[0] != '\0') {
					errDom = ds;
				}
			}
		}
		rw_log("redwood_store[%s]: kc_fail op=%s st=%d err=%ld dom=%.48s cls=%.24s svc=%.48s agrp=%.48s acc=%.32s ac=%d sync=%d\n",
		    g_proc, op ?: "?", (int)st, errCode, errDom, cls, svc, agrp, acc, hasAC, syncVal);
	}
}

static bool
rw_kc_should_log_status(OSStatus st)
{
	if (st == errSecSuccess || st == errSecDuplicateItem) {
		return false;
	}
	if (st == errSecItemNotFound) {
		return strcmp(g_proc, "ProtectedCloudKeySyncing") == 0 ||
		       strcmp(g_proc, "com.apple.sbd") == 0;
	}
	return true;
}

static OSStatus
hook_SecItemAdd(CFDictionaryRef attrs, CFTypeRef *result)
{
	if (!g_needs_kc_compat || t_in_sec_item > 0) {
		OSStatus st = SecItemAdd(attrs, result);
		if (t_in_sec_item == 0 && rw_kc_should_log_status(st)) {
			rw_log_kc_icloud_fail("SecItemAdd", st, attrs, NULL);
		}
		return st;
	}
	t_in_sec_item++;
	CFDictionaryRef adj = rw_adjust_kc_dict(attrs);
	OSStatus st;
	if (adj != NULL) {
		st = SecItemAdd(adj, result);
		CFRelease(adj);
	} else {
		st = SecItemAdd(attrs, result);
	}
	t_in_sec_item--;
	if (rw_kc_should_log_status(st)) {
		rw_log_kc_icloud_fail("SecItemAdd", st, attrs, NULL);
	}
	return st;
}

static OSStatus
hook_SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attrs)
{
	if (!g_needs_kc_compat || t_in_sec_item > 0) {
		OSStatus st = SecItemUpdate(query, attrs);
		if (t_in_sec_item == 0 && rw_kc_should_log_status(st)) {
			rw_log_kc_icloud_fail("SecItemUpdate", st, query != NULL ? query : attrs, NULL);
		}
		return st;
	}
	t_in_sec_item++;
	CFDictionaryRef adj = rw_adjust_kc_dict(attrs);
	OSStatus st;
	if (adj != NULL) {
		st = SecItemUpdate(query, adj);
		CFRelease(adj);
	} else {
		st = SecItemUpdate(query, attrs);
	}
	t_in_sec_item--;
	if (rw_kc_should_log_status(st)) {
		rw_log_kc_icloud_fail("SecItemUpdate", st, query != NULL ? query : attrs, NULL);
	}
	return st;
}

static OSStatus
hook_SecItemCopyMatching(CFDictionaryRef query, CFTypeRef *result)
{
	if (!g_needs_kc_compat || t_in_sec_item > 0) {
		OSStatus st = SecItemCopyMatching(query, result);
		if (t_in_sec_item == 0 && rw_kc_should_log_status(st)) {
			rw_log_kc_icloud_fail("SecItemCopyMatching", st, query, NULL);
		}
		return st;
	}
	t_in_sec_item++;
	OSStatus st = SecItemCopyMatching(query, result);
	t_in_sec_item--;
	if (rw_kc_should_log_status(st)) {
		rw_log_kc_icloud_fail("SecItemCopyMatching", st, query, NULL);
	}
	return st;
}

static SecKeyRef
hook_SecKeyCreateRandomKey(CFDictionaryRef params, CFErrorRef *error)
{
	CFErrorRef localErr = NULL;
	CFErrorRef *errPtr = (error != NULL) ? error : &localErr;
	if (!g_needs_kc_compat || t_in_sec_item > 0) {
		SecKeyRef res = SecKeyCreateRandomKey(params, errPtr);
		if (t_in_sec_item == 0 && res == NULL) {
			rw_log_kc_icloud_fail("SecKeyCreateRandomKey", 0, params, *errPtr);
		}
		if (error == NULL && localErr != NULL) {
			CFRelease(localErr);
		}
		return res;
	}
	t_in_sec_item++;
	CFDictionaryRef adj = rw_adjust_kc_dict(params);
	SecKeyRef res = SecKeyCreateRandomKey(adj != NULL ? adj : params, errPtr);
	if (adj != NULL) {
		CFRelease(adj);
	}
	t_in_sec_item--;
	if (res == NULL) {
		rw_log_kc_icloud_fail("SecKeyCreateRandomKey", 0, params, *errPtr);
	}
	if (error == NULL && localErr != NULL) {
		CFRelease(localErr);
	}
	return res;
}

RW_DYLD_INTERPOSE(hook_SecItemAdd, SecItemAdd);
RW_DYLD_INTERPOSE(hook_SecItemUpdate, SecItemUpdate);
RW_DYLD_INTERPOSE(hook_SecItemCopyMatching, SecItemCopyMatching);
RW_DYLD_INTERPOSE(hook_SecKeyCreateRandomKey, SecKeyCreateRandomKey);

static void
install_akd_kc_hooks(void)
{
	static bool kc_done = false;
	if (!g_needs_kc_compat) {
		return;
	}
	pthread_mutex_lock(&g_kc_hook_mu);
	if (kc_done) {
		pthread_mutex_unlock(&g_kc_hook_mu);
		return;
	}
	kc_done = true;
	struct rebinding rebs[4] = {
		{ "SecItemAdd", (void *)hook_SecItemAdd, NULL },
		{ "SecItemUpdate", (void *)hook_SecItemUpdate, NULL },
		{ "SecItemCopyMatching", (void *)hook_SecItemCopyMatching, NULL },
		{ "SecKeyCreateRandomKey", (void *)hook_SecKeyCreateRandomKey, NULL },
	};
	(void)rebind_symbols(rebs, 4);
	pthread_mutex_unlock(&g_kc_hook_mu);
	rw_record_boot_hooks(RW_GRP_KC, 4);
	if (g_store_verbose) {
		rw_log("redwood_store[%s]: installed SecItemAdd/SecItemUpdate/SecItemCopyMatching/SecKeyCreateRandomKey hooks\n", g_proc);
	}
}

static pthread_mutex_t g_store_compat_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_store_compat_last_check_ns = -1;
static bool g_store_compat_cached_on = false;
static bool g_store_compat_mg_done = false;

static bool
rw_store_compat_enabled(void)
{
	struct timespec ts;
	int64_t now_ns = 0;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
		now_ns = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
	}
	pthread_mutex_lock(&g_store_compat_mu);
	if (g_store_compat_last_check_ns >= 0 && now_ns > 0 &&
	    (now_ns - g_store_compat_last_check_ns) < 3000000000LL) {
		bool cached = g_store_compat_cached_on;
		pthread_mutex_unlock(&g_store_compat_mu);
		return cached;
	}
	bool enabled = false;
	int fd = rw_open_retry(RW_STORE_COMPAT_FLAG_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd >= 0) {
		struct stat st;
		if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
			char buf[32];
			ssize_t n;
			do {
				n = read(fd, buf, sizeof(buf) - 1u);
			} while (n < 0 && errno == EINTR);
			if (n > 0) {
				buf[n] = '\0';
				enabled = rw_store_compat_parse_flag(buf, (size_t)n);
			}
		}
		close(fd);
	}
	g_store_compat_cached_on = enabled;
	g_store_compat_last_check_ns = now_ns;
	pthread_mutex_unlock(&g_store_compat_mu);
	return enabled;
}

static bool
rw_cfstring_to_cstr(CFStringRef key, char *buf, size_t cap)
{
	if (key == NULL || buf == NULL || cap == 0u) {
		return false;
	}
	if (CFGetTypeID(key) != CFStringGetTypeID()) {
		return false;
	}
	return CFStringGetCString(key, buf, (CFIndex)cap, kCFStringEncodingUTF8) ? true : false;
}

static CFTypeRef (*orig_MGCopyAnswer)(CFStringRef, CFDictionaryRef);
static CFTypeRef
hook_MGCopyAnswer(CFStringRef key, CFDictionaryRef options)
{
	if (rw_store_compat_enabled()) {
		char kbuf[128];
		if (rw_cfstring_to_cstr(key, kbuf, sizeof(kbuf))) {
			int64_t i64v = 0;
			if (rw_store_compat_i64_override(kbuf, &i64v)) {
				return CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt64Type, &i64v);
			}
			bool bval = false;
			if (rw_store_compat_bool_override(kbuf, &bval)) {
				CFBooleanRef ref = bval ? kCFBooleanTrue : kCFBooleanFalse;
				CFRetain(ref);
				return ref;
			}
		}
	}
	return orig_MGCopyAnswer != NULL ? orig_MGCopyAnswer(key, options) : NULL;
}

static CFTypeRef (*orig_MGCopyAnswerWithError)(CFStringRef, CFDictionaryRef, int *);
static CFTypeRef
hook_MGCopyAnswerWithError(CFStringRef key, CFDictionaryRef options, int *outError)
{
	if (rw_store_compat_enabled()) {
		char kbuf[128];
		if (rw_cfstring_to_cstr(key, kbuf, sizeof(kbuf))) {
			int64_t i64v = 0;
			if (rw_store_compat_i64_override(kbuf, &i64v)) {
				if (outError != NULL) {
					*outError = 0;
				}
				return CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt64Type, &i64v);
			}
			bool bval = false;
			if (rw_store_compat_bool_override(kbuf, &bval)) {
				if (outError != NULL) {
					*outError = 0;
				}
				CFBooleanRef ref = bval ? kCFBooleanTrue : kCFBooleanFalse;
				CFRetain(ref);
				return ref;
			}
		}
	}
	return orig_MGCopyAnswerWithError != NULL ? orig_MGCopyAnswerWithError(key, options, outError) : NULL;
}

static Boolean (*orig_MGGetBoolAnswer)(CFStringRef);
static Boolean
hook_MGGetBoolAnswer(CFStringRef key)
{
	if (rw_store_compat_enabled()) {
		char kbuf[128];
		bool bval = false;
		if (rw_cfstring_to_cstr(key, kbuf, sizeof(kbuf)) &&
		    rw_store_compat_bool_override(kbuf, &bval)) {
			return bval ? true : false;
		}
	}
	return orig_MGGetBoolAnswer != NULL ? orig_MGGetBoolAnswer(key) : false;
}

static SInt32 (*orig_MGGetSInt32Answer)(CFStringRef, SInt32);
static SInt32
hook_MGGetSInt32Answer(CFStringRef key, SInt32 defaultVal)
{
	if (rw_store_compat_enabled()) {
		char kbuf[128];
		int64_t i64v = 0;
		if (rw_cfstring_to_cstr(key, kbuf, sizeof(kbuf)) &&
		    rw_store_compat_i64_override(kbuf, &i64v)) {
			return (SInt32)i64v;
		}
	}
	return orig_MGGetSInt32Answer != NULL ? orig_MGGetSInt32Answer(key, defaultVal) : defaultVal;
}

static SInt64 (*orig_MGGetSInt64Answer)(CFStringRef, SInt64);
static SInt64
hook_MGGetSInt64Answer(CFStringRef key, SInt64 defaultVal)
{
	if (rw_store_compat_enabled()) {
		char kbuf[128];
		int64_t i64v = 0;
		if (rw_cfstring_to_cstr(key, kbuf, sizeof(kbuf)) &&
		    rw_store_compat_i64_override(kbuf, &i64v)) {
			return (SInt64)i64v;
		}
	}
	return orig_MGGetSInt64Answer != NULL ? orig_MGGetSInt64Answer(key, defaultVal) : defaultVal;
}

static CFDictionaryRef (*orig_MICheckCapabilitiesMatch)(CFTypeRef, CFDictionaryRef);
static CFDictionaryRef
hook_MICheckCapabilitiesMatch(CFTypeRef caps, CFDictionaryRef options)
{
	if (rw_store_compat_enabled()) {
		CFStringRef k = CFSTR("CapabilitiesMatch");
		CFBooleanRef v = kCFBooleanTrue;
		return CFDictionaryCreate(kCFAllocatorDefault,
		    (const void **)&k, (const void **)&v, 1,
		    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	}
	return orig_MICheckCapabilitiesMatch != NULL ? orig_MICheckCapabilitiesMatch(caps, options) : NULL;
}

static id (*orig_mi_check_caps)(id, SEL, id, id, NSError *__autoreleasing *);
static id
hook_mi_check_caps(id self, SEL _cmd, id caps, id options, NSError *__autoreleasing *error)
{
	if (rw_store_compat_enabled()) {
		if (error != NULL) {
			*error = nil;
		}
		return @{ @"CapabilitiesMatch": @YES };
	}
	return orig_mi_check_caps != NULL ? orig_mi_check_caps(self, _cmd, caps, options, error) : nil;
}

static int g_mi_caps_objc_hooked = 0;

static void
install_store_compat_mg_hooks(void)
{
	if (!g_is_appstore && !g_is_appstored && !g_is_installd) {
		return;
	}
	pthread_mutex_lock(&g_store_compat_mu);
	if (g_store_compat_mg_done) {
		pthread_mutex_unlock(&g_store_compat_mu);
		return;
	}
	g_store_compat_mg_done = true;
	pthread_mutex_unlock(&g_store_compat_mu);

	int hooked = 0;
	int mi_hooked = 0;
	void *mg = dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_LAZY | RTLD_LOCAL);
	if (mg != NULL) {
		orig_MGCopyAnswer = (CFTypeRef (*)(CFStringRef, CFDictionaryRef))dlsym(mg, "MGCopyAnswer");
		orig_MGCopyAnswerWithError = (CFTypeRef (*)(CFStringRef, CFDictionaryRef, int *))dlsym(mg, "MGCopyAnswerWithError");
		orig_MGGetBoolAnswer = (Boolean (*)(CFStringRef))dlsym(mg, "MGGetBoolAnswer");
		orig_MGGetSInt32Answer = (SInt32 (*)(CFStringRef, SInt32))dlsym(mg, "MGGetSInt32Answer");
		orig_MGGetSInt64Answer = (SInt64 (*)(CFStringRef, SInt64))dlsym(mg, "MGGetSInt64Answer");
		struct rebinding mg_rebs[5] = {
			{ "MGCopyAnswer", (void *)hook_MGCopyAnswer, (void **)&orig_MGCopyAnswer },
			{ "MGCopyAnswerWithError", (void *)hook_MGCopyAnswerWithError, (void **)&orig_MGCopyAnswerWithError },
			{ "MGGetBoolAnswer", (void *)hook_MGGetBoolAnswer, (void **)&orig_MGGetBoolAnswer },
			{ "MGGetSInt32Answer", (void *)hook_MGGetSInt32Answer, (void **)&orig_MGGetSInt32Answer },
			{ "MGGetSInt64Answer", (void *)hook_MGGetSInt64Answer, (void **)&orig_MGGetSInt64Answer },
		};
		if (rebind_symbols(mg_rebs, 5) == 0) {
			hooked = 5;
		}
	} else {
		rw_log("redwood_store[%s]: dlopen libMobileGestalt failed\n", g_proc);
	}

	void *mi = dlopen("/System/Library/PrivateFrameworks/MobileInstallation.framework/MobileInstallation",
	    RTLD_LAZY | RTLD_LOCAL | RTLD_NOLOAD);
	if (mi != NULL) {
		orig_MICheckCapabilitiesMatch =
		    (CFDictionaryRef (*)(CFTypeRef, CFDictionaryRef))dlsym(mi, "MobileInstallationCheckCapabilitiesMatch");
	}
	struct rebinding mi_rebs[1] = {
		{ "MobileInstallationCheckCapabilitiesMatch", (void *)hook_MICheckCapabilitiesMatch,
		    (void **)&orig_MICheckCapabilitiesMatch },
	};
	if (rebind_symbols(mi_rebs, 1) == 0 && orig_MICheckCapabilitiesMatch != NULL) {
		mi_hooked++;
	}

	if (g_is_installd && __atomic_load_n(&g_mi_caps_objc_hooked, __ATOMIC_ACQUIRE) == 0 &&
	    objc_getClass("MICapabilitiesManager") != Nil) {
		int expect = 0;
		if (__atomic_compare_exchange_n(&g_mi_caps_objc_hooked, &expect, 1, false,
		    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
			if (rw_hook_method("MICapabilitiesManager", "checkCapabilities:withOptions:error:",
			    false, (IMP)hook_mi_check_caps, (IMP *)&orig_mi_check_caps)) {
				mi_hooked++;
			}
		}
	}
	bool active = rw_store_compat_enabled();
	rw_log("redwood_store[%s]: store_compat_all mg=%d mi=%d active=%d (chip=0x%llx)\n",
	    g_proc, hooked, mi_hooked, active ? 1 : 0, (unsigned long long)RW_STORE_COMPAT_CHIP_ID);
}

/* ============================================================================
 * PART 3B: mobileactivationd local activation state (strictly scoped to mad)
 * ============================================================================ */

static BOOL (*orig_mad_should_hactivate)(id, SEL);
static BOOL
hook_mad_should_hactivate(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	static int logged = 0;
	if (g_store_verbose && __atomic_exchange_n(&logged, 1, __ATOMIC_ACQ_REL) == 0) {
		rw_log("redwood_store[mobileactivationd]: -[DeviceType should_hactivate] -> YES\n");
	}
	return YES;
}

static void (*orig_mad_get_state)(id, SEL, void (^)(id, id));
static void
hook_mad_get_state(id self, SEL _cmd, void (^completion)(id, id))
{
	if (orig_mad_get_state == NULL) {
		if (completion != nil) {
			completion(@"Activated", nil);
		}
		return;
	}
	if (completion == nil) {
		orig_mad_get_state(self, _cmd, completion);
		return;
	}
	void (^cb)(id, id) = [completion copy];
	void (^wrapped)(id, id) = ^(id state, id err) {
		if ([state isKindOfClass:[NSDictionary class]]) {
			NSDictionary *d = (NSDictionary *)state;
			id cur = d[@"ActivationState"];
			if ([cur isKindOfClass:[NSString class]] && [(NSString *)cur isEqualToString:@"Activated"] && err == nil) {
				cb(state, nil);
				return;
			}
			NSMutableDictionary *md = [d mutableCopy];
			md[@"ActivationState"] = @"Activated";
			cb(md, nil);
			return;
		}
		if ([state isKindOfClass:[NSString class]]) {
			cb(@"Activated", nil);
			return;
		}
		cb(state != nil ? state : @"Activated", state != nil ? err : nil);
	};
	orig_mad_get_state(self, _cmd, wrapped);
}

static void
install_mad_hooks(void)
{
	if (!g_is_mad) {
		return;
	}
	int cnt = 0;
	cnt += rw_hook_method("DeviceType", "should_hactivate", false,
	    (IMP)hook_mad_should_hactivate, (IMP *)&orig_mad_should_hactivate) ? 1 : 0;
	cnt += rw_hook_method("MobileActivationDaemon", "getActivationStateWithCompletionBlock:", false,
	    (IMP)hook_mad_get_state, (IMP *)&orig_mad_get_state) ? 1 : 0;
	rw_record_boot_hooks(RW_GRP_MAD, cnt);
	if (rw_store_should_log_boot_banner(false, false, g_store_verbose)) {
		rw_log("redwood_store[mobileactivationd]: loaded (mad=1 hooks=mad:%d)\n", cnt);
	}
}

/* ============================================================================
 * PART 4: Opt-in Anisette-v3 HTTP Relay (AKNativeAnisetteService /
 *         AKAnisetteProvisioningController / AMSAnisette)
 *
 * Default OFF (when /private/var/hakios_sapd/anisette_url.txt is absent or
 * "off", 100% passthrough to Apple's original implementation).
 * ============================================================================ */

static _Thread_local int t_in_anisette_fetch = 0;

static NSString *
rw_anisette_configured_url(void)
{
	char raw[320] = "";
	char clean[320] = "";
	int fd = rw_open_retry(RW_ANISETTE_URL_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd < 0) {
		return nil;
	}
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		close(fd);
		return nil;
	}
	ssize_t n;
	do {
		n = read(fd, raw, sizeof(raw) - 1u);
	} while (n < 0 && errno == EINTR);
	close(fd);
	if (n <= 0) {
		return nil;
	}
	raw[n] = '\0';
	if (!rw_anisette_sanitize_url(raw, clean, sizeof(clean))) {
		return nil;
	}
	return [NSString stringWithUTF8String:clean];
}

static NSDictionary *
rw_fetch_anisette_headers_ex(bool include_gsa_meta)
{
	if (t_in_anisette_fetch > 0 || rw_cb_is_open(&g_ani_cb_mu, &g_ani_cb)) {
		return nil;
	}
	NSString *urlStr = rw_anisette_configured_url();
	if (urlStr == nil) {
		return nil;
	}
	NSURL *url = [NSURL URLWithString:urlStr];
	if (url == nil) {
		return nil;
	}

	t_in_anisette_fetch++;
	NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
	req.HTTPMethod = @"GET";
	[req setValue:@"RedwoodAnisette/1.0" forHTTPHeaderField:@"User-Agent"];
	[req setValue:@"application/json" forHTTPHeaderField:@"Accept"];

	bool is_loopback = rw_anisette_is_loopback_url(urlStr.UTF8String);
	long status = 0;
	NSData *respData = nil;
	for (int attempt = 0; ; attempt++) {
		status = 0;
		respData = rw_sync_http_request(rw_sapd_session(), req, 18, 65536u, &status, NULL);
		if (!rw_anisette_should_retry_connect(is_loopback, status, attempt)) {
			break;
		}
		usleep(150000);
	}
	t_in_anisette_fetch--;

	if (status == 0 || status == 503) {
		rw_cb_fail(&g_ani_cb_mu, &g_ani_cb, 2000LL, 16000LL);
		return nil;
	}
	rw_cb_ok(&g_ani_cb_mu, &g_ani_cb);
	if (status != 200 || respData == nil) {
		return nil;
	}
	id parsed = [NSJSONSerialization JSONObjectWithData:respData options:0 error:nil];
	if (![parsed isKindOfClass:[NSDictionary class]]) {
		return nil;
	}
	NSDictionary *dict = (NSDictionary *)parsed;
	id otp = dict[@"X-Apple-I-MD"];
	id mid = dict[@"X-Apple-I-MD-M"];
	if (![otp isKindOfClass:[NSString class]] || [(NSString *)otp length] == 0 ||
	    ![mid isKindOfClass:[NSString class]] || [(NSString *)mid length] == 0) {
		return nil;
	}

	NSMutableDictionary *out = [NSMutableDictionary dictionaryWithCapacity:12];
	static NSString *const kCopyKeys[] = {
		@"X-Apple-I-MD", @"X-Apple-I-MD-M", @"X-Apple-I-MD-RINFO",
		@"X-Apple-I-MD-LU", @"X-Apple-I-SRL-NO",
		@"X-Apple-I-Client-Time", @"X-Apple-I-TimeZone", @"X-Apple-Locale",
	};
	for (size_t i = 0; i < sizeof(kCopyKeys) / sizeof(kCopyKeys[0]); i++) {
		id v = dict[kCopyKeys[i]];
		if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
			out[kCopyKeys[i]] = v;
		} else if ([v isKindOfClass:[NSNumber class]]) {
			out[kCopyKeys[i]] = [(NSNumber *)v stringValue];
		}
	}
	/* Only propagate X-MMe-Client-Info when paired with X-Mme-Device-Id and free of edge-blocked "macOS;" */
	id ci = dict[@"X-MMe-Client-Info"];
	id devId = dict[@"X-Mme-Device-Id"];
	if ([ci isKindOfClass:[NSString class]] && [(NSString *)ci length] > 0 &&
	    [devId isKindOfClass:[NSString class]] && [(NSString *)devId length] > 0 &&
	    ![(NSString *)ci containsString:@"<macOS;"]) {
		out[@"X-MMe-Client-Info"] = ci;
		out[@"X-Mme-Device-Id"] = devId;
	}
	/* Opt-in internal GSA provisioning identity metadata (never returned to generic callers) */
	if (include_gsa_meta) {
		id gsaCi = dict[@"X-Redwood-GSA-Client-Info"];
		id gsaDevId = dict[@"X-Redwood-GSA-Device-Id"];
		if ([gsaCi isKindOfClass:[NSString class]] && [gsaDevId isKindOfClass:[NSString class]] &&
		    rw_gsa_prov_headers_valid([(NSString *)gsaCi UTF8String], [(NSString *)gsaDevId UTF8String])) {
			out[@"X-Redwood-GSA-Client-Info"] = gsaCi;
			out[@"X-Redwood-GSA-Device-Id"] = gsaDevId;
		}
	}
	if (out[@"X-Apple-I-MD-RINFO"] == nil) {
		out[@"X-Apple-I-MD-RINFO"] = [NSString stringWithFormat:@"%llu", (unsigned long long)RW_ANISETTE_DEFAULT_RINFO];
	}
	return out;
}

static NSDictionary *
rw_fetch_anisette_headers(void)
{
	return rw_fetch_anisette_headers_ex(false);
}

static id
rw_build_ak_anisette_data(NSDictionary *hdrs)
{
	if (hdrs == nil) {
		return nil;
	}
	Class cls = objc_getClass("AKAnisetteData");
	if (cls == Nil) {
		return nil;
	}
	id allocObj = ((rw_objc_alloc_fn_t)objc_msgSend)((id)cls, sel_registerName("alloc"));
	id data = allocObj != nil ? ((rw_objc_init_fn_t)objc_msgSend)(allocObj, sel_registerName("init")) : nil;
	if (data == nil) {
		return nil;
	}
	NSString *mid = hdrs[@"X-Apple-I-MD-M"];
	NSString *otp = hdrs[@"X-Apple-I-MD"];
	NSString *rinfoStr = hdrs[@"X-Apple-I-MD-RINFO"];
	uint64_t rinfo = rw_anisette_parse_rinfo(rinfoStr != nil ? rinfoStr.UTF8String : NULL);

	((void (*)(id, SEL, id))objc_msgSend)(data, sel_registerName("setMachineID:"), mid);
	((void (*)(id, SEL, id))objc_msgSend)(data, sel_registerName("setOneTimePassword:"), otp);
	((void (*)(id, SEL, uint64_t))objc_msgSend)(data, sel_registerName("setRoutingInfo:"), rinfo);
	return data;
}

static id
rw_build_ak_attestation_data(NSDictionary *hdrs)
{
	if (hdrs == nil) {
		return nil;
	}
	Class cls = objc_getClass("AKAttestationData");
	if (cls == Nil) {
		return nil;
	}
	NSMutableDictionary *attDict = [NSMutableDictionary dictionaryWithCapacity:4];
	static NSString *const kAttKeys[] = {
		@"X-Apple-I-MD", @"X-Apple-I-MD-M", @"X-Apple-I-MD-RINFO", @"X-Apple-I-MD-LU"
	};
	for (size_t i = 0; i < sizeof(kAttKeys) / sizeof(kAttKeys[0]); i++) {
		id v = hdrs[kAttKeys[i]];
		if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
			attDict[kAttKeys[i]] = v;
		}
	}
	if (attDict[@"X-Apple-I-MD"] == nil || attDict[@"X-Apple-I-MD-M"] == nil) {
		return nil;
	}
	id allocObj = ((rw_objc_alloc_fn_t)objc_msgSend)((id)cls, sel_registerName("alloc"));
	return allocObj != nil
	    ? ((rw_objc_init1_fn_t)objc_msgSend)(allocObj, sel_registerName("initWithDictionary:"), attDict)
	    : nil;
}

static id
rw_build_ak_baa_attestation_data(NSDictionary *hdrs)
{
	id akd = rw_build_ak_anisette_data(hdrs);
	if (akd == nil) {
		return nil;
	}
	Class cls = objc_getClass("AKBAAAttestationData");
	if (cls == Nil) {
		return nil;
	}
	id allocObj = ((rw_objc_alloc_fn_t)objc_msgSend)((id)cls, sel_registerName("alloc"));
	id baa = allocObj != nil ? ((rw_objc_init_fn_t)objc_msgSend)(allocObj, sel_registerName("init")) : nil;
	if (baa == nil) {
		return nil;
	}
	SEL updSel = sel_registerName("updateFromAnisetteData:");
	if ([baa respondsToSelector:updSel]) {
		((void (*)(id, SEL, id))objc_msgSend)(baa, updSel, akd);
	} else {
		NSString *mid = hdrs[@"X-Apple-I-MD-M"];
		NSString *otp = hdrs[@"X-Apple-I-MD"];
		NSString *rinfoStr = hdrs[@"X-Apple-I-MD-RINFO"];
		uint64_t rinfo = rw_anisette_parse_rinfo(rinfoStr != nil ? rinfoStr.UTF8String : NULL);
		((void (*)(id, SEL, id))objc_msgSend)(baa, sel_registerName("setMachineID:"), mid);
		((void (*)(id, SEL, id))objc_msgSend)(baa, sel_registerName("setOneTimePassword:"), otp);
		((void (*)(id, SEL, uint64_t))objc_msgSend)(baa, sel_registerName("setRoutingInfo:"), rinfo);
	}
	SEL exclSel = sel_registerName("setClientOrHostExcludesBAA:");
	if ([baa respondsToSelector:exclSel]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(baa, exclSel, YES);
	}
	return baa;
}

_Static_assert(RW_POSIX_MODE_IFMT == (uint32_t)S_IFMT &&
    RW_POSIX_MODE_IFREG == (uint32_t)S_IFREG &&
    RW_POSIX_MODE_IWGRP == (uint32_t)S_IWGRP &&
    RW_POSIX_MODE_IWOTH == (uint32_t)S_IWOTH,
    "POSIX stat mode bit constants mismatch");

/*
 * Stage 1 non-SEP iCloud auth BAA exclusion & AKBAAAttestationData population hooks.
 * Strictly scoped to akd / Preferences / appleaccountd / accountsd when Anisette relay is enabled.
 */
static _Thread_local int t_in_baa_hook = 0;
static uint32_t g_baa_log_cnt = 0;

static bool
rw_baa_has_mid_otp(id obj)
{
	if (obj == nil) {
		return false;
	}
	SEL midSel = sel_registerName("machineID");
	SEL otpSel = sel_registerName("oneTimePassword");
	if (![obj respondsToSelector:midSel] || ![obj respondsToSelector:otpSel]) {
		return false;
	}
	id mid = ((id (*)(id, SEL))objc_msgSend)(obj, midSel);
	id otp = ((id (*)(id, SEL))objc_msgSend)(obj, otpSel);
	return [mid isKindOfClass:[NSString class]] && [(NSString *)mid length] > 0 &&
	       [otp isKindOfClass:[NSString class]] && [(NSString *)otp length] > 0;
}

static void
rw_baa_fill_from_hdrs(id baa, NSDictionary *hdrs)
{
	if (baa == nil || hdrs == nil) {
		return;
	}
	id midObj = hdrs[@"X-Apple-I-MD-M"];
	id otpObj = hdrs[@"X-Apple-I-MD"];
	if (![midObj isKindOfClass:[NSString class]] || [(NSString *)midObj length] == 0 ||
	    ![otpObj isKindOfClass:[NSString class]] || [(NSString *)otpObj length] == 0) {
		return;
	}
	NSString *rinfoStr = [hdrs[@"X-Apple-I-MD-RINFO"] isKindOfClass:[NSString class]]
	    ? (NSString *)hdrs[@"X-Apple-I-MD-RINFO"] : nil;
	uint64_t rinfo = rw_anisette_parse_rinfo(rinfoStr != nil ? rinfoStr.UTF8String : NULL);

	SEL setMid = sel_registerName("setMachineID:");
	SEL setOtp = sel_registerName("setOneTimePassword:");
	SEL setRi = sel_registerName("setRoutingInfo:");
	SEL setExcl = sel_registerName("setClientOrHostExcludesBAA:");
	if ([baa respondsToSelector:setMid]) {
		((void (*)(id, SEL, id))objc_msgSend)(baa, setMid, midObj);
	}
	if ([baa respondsToSelector:setOtp]) {
		((void (*)(id, SEL, id))objc_msgSend)(baa, setOtp, otpObj);
	}
	if ([baa respondsToSelector:setRi]) {
		((void (*)(id, SEL, uint64_t))objc_msgSend)(baa, setRi, rinfo);
	}
	if ([baa respondsToSelector:setExcl]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(baa, setExcl, YES);
	}
}

static BOOL (*orig_ak_device_strong_id)(id, SEL);
static BOOL
hook_ak_device_strong_id(id self, SEL _cmd)
{
	if (rw_baa_should_exclude(rw_proc_wants_baa_hooks(g_proc), rw_anisette_configured_url() != nil)) {
		if (g_store_verbose && __atomic_fetch_add(&g_baa_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("redwood_store[%s]: AKDevice.isStrongDeviceIdentitySupported -> NO\n", g_proc);
		}
		return NO;
	}
	BOOL (*orig_fn)(id, SEL) = __atomic_load_n(&orig_ak_device_strong_id, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd) : NO;
}

static void (*orig_ak_should_exclude_baa)(id, SEL, id, id, void (^)(BOOL, NSError *));
static void
hook_ak_should_exclude_baa(id self, SEL _cmd, id procName, id hostName, void (^completion)(BOOL, NSError *))
{
	if (rw_baa_should_exclude(rw_proc_wants_baa_hooks(g_proc), rw_anisette_configured_url() != nil)) {
		if (completion != nil) {
			void (^cb)(BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(YES, nil);
			});
		}
		if (g_store_verbose && __atomic_fetch_add(&g_baa_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("redwood_store[%s]: AKStrongDeviceIdentitySigner _shouldExcludeBAA -> YES\n", g_proc);
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, id, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_ak_should_exclude_baa, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, procName, hostName, completion);
	}
}

static BOOL (*orig_nat_vm_baa_exempt)(id, SEL);
static BOOL
hook_nat_vm_baa_exempt(id self, SEL _cmd)
{
	if (rw_baa_should_exclude(rw_proc_wants_baa_hooks(g_proc), rw_anisette_configured_url() != nil)) {
		if (g_store_verbose && __atomic_fetch_add(&g_baa_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("redwood_store[%s]: AKNativeAnisetteService._isProcessExemptedFromVMBAA -> YES\n", g_proc);
		}
		return YES;
	}
	BOOL (*orig_fn)(id, SEL) = __atomic_load_n(&orig_nat_vm_baa_exempt, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd) : NO;
}

static void (*orig_baa_update_from_anisette)(id, SEL, id);
static void
hook_baa_update_from_anisette(id self, SEL _cmd, id anisetteData)
{
	void (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_baa_update_from_anisette, __ATOMIC_ACQUIRE);
	if (t_in_baa_hook > 0 || !rw_baa_should_exclude(rw_proc_wants_baa_hooks(g_proc),
	        rw_anisette_configured_url() != nil)) {
		if (orig_fn != NULL) {
			orig_fn(self, _cmd, anisetteData);
		}
		return;
	}
	t_in_baa_hook++;
	NSDictionary *hdrs = nil;
	id useData = anisetteData;
	if (!rw_baa_has_mid_otp(useData)) {
		hdrs = rw_fetch_anisette_headers();
		id made = rw_build_ak_anisette_data(hdrs);
		if (made != nil) {
			useData = made;
		}
	}
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, useData);
	}
	if (!rw_baa_has_mid_otp(self)) {
		if (hdrs == nil) {
			hdrs = rw_fetch_anisette_headers();
		}
		rw_baa_fill_from_hdrs(self, hdrs);
	}
	t_in_baa_hook--;
}

static void (*orig_baa_encode_with_coder)(id, SEL, id);
static void
hook_baa_encode_with_coder(id self, SEL _cmd, id coder)
{
	void (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_baa_encode_with_coder, __ATOMIC_ACQUIRE);
	if (t_in_baa_hook == 0 && rw_baa_should_exclude(rw_proc_wants_baa_hooks(g_proc),
	        rw_anisette_configured_url() != nil)) {
		t_in_baa_hook++;
		if (!rw_baa_has_mid_otp(self)) {
			NSDictionary *hdrs = rw_fetch_anisette_headers();
			if (hdrs != nil) {
				rw_baa_fill_from_hdrs(self, hdrs);
				if (__atomic_fetch_add(&g_baa_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
					rw_log("redwood_store[%s]: AKBAAAttestationData encodeWithCoder filled from Anisette snapshot\n",
					    g_proc);
				}
			}
		}
		t_in_baa_hook--;
	}
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, coder);
	}
}

static NSDictionary *(*orig_baa_all_headers)(id, SEL);
static NSDictionary *
hook_baa_all_headers(id self, SEL _cmd)
{
	NSDictionary *(*orig_fn)(id, SEL) = __atomic_load_n(&orig_baa_all_headers, __ATOMIC_ACQUIRE);
	bool active = (t_in_baa_hook == 0) &&
	    rw_baa_should_exclude(rw_proc_wants_baa_hooks(g_proc), rw_anisette_configured_url() != nil);
	if (!active) {
		return orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	}
	t_in_baa_hook++;
	NSDictionary *hdrs = nil;
	if (!rw_baa_has_mid_otp(self)) {
		hdrs = rw_fetch_anisette_headers();
		rw_baa_fill_from_hdrs(self, hdrs);
	}
	NSDictionary *origDict = orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	bool origIsDict = [origDict isKindOfClass:[NSDictionary class]];
	bool origHasMd = origIsDict &&
	    [origDict[@"X-Apple-I-MD"] isKindOfClass:[NSString class]] &&
	    [(NSString *)origDict[@"X-Apple-I-MD"] length] > 0;
	bool origHasMdm = origIsDict &&
	    [origDict[@"X-Apple-I-MD-M"] isKindOfClass:[NSString class]] &&
	    [(NSString *)origDict[@"X-Apple-I-MD-M"] length] > 0;
	bool origHasRinfo = origIsDict &&
	    (([origDict[@"X-Apple-I-MD-RINFO"] isKindOfClass:[NSString class]] &&
	      [(NSString *)origDict[@"X-Apple-I-MD-RINFO"] length] > 0) ||
	     [origDict[@"X-Apple-I-MD-RINFO"] isKindOfClass:[NSNumber class]]);

	if ((!origIsDict || !origHasMd || !origHasMdm || !origHasRinfo) && hdrs == nil) {
		hdrs = rw_fetch_anisette_headers();
	}
	rw_baa_hdrs_action_t act = rw_baa_all_headers_decide(
	    true, origIsDict, origHasMd, origHasMdm, origHasRinfo, hdrs != nil);
	NSDictionary *result = origDict;
	if (act == RW_BAA_HDRS_USE_SNAPSHOT) {
		if (__atomic_fetch_add(&g_baa_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("redwood_store[%s]: AKBAAAttestationData allHeaders orig=nil -> snapshot fallback\n", g_proc);
		}
		NSMutableDictionary *pub = [NSMutableDictionary dictionaryWithCapacity:hdrs.count];
		for (NSString *k in hdrs) {
			if (![k isKindOfClass:[NSString class]] || rw_hdr_is_redwood_internal(k.UTF8String)) {
				continue;
			}
			id v = hdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				pub[k] = v;
			}
		}
		result = [pub copy];
	} else if (act == RW_BAA_HDRS_MERGE_SNAPSHOT) {
		NSMutableDictionary *merged = [NSMutableDictionary dictionaryWithDictionary:origDict];
		for (NSString *k in hdrs) {
			if (![k isKindOfClass:[NSString class]] || rw_hdr_is_redwood_internal(k.UTF8String)) {
				continue;
			}
			id v = hdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				merged[k] = v;
			}
		}
		if (__atomic_fetch_add(&g_baa_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("redwood_store[%s]: AKBAAAttestationData allHeaders merged missing Anisette keys\n", g_proc);
		}
		result = [merged copy];
	}
	t_in_baa_hook--;
	return result;
}

static NSData *rw_anisette_loopback_req(NSString *method, NSString *pathSuffix,
    NSString *contentType, NSData *reqBody, long *statusOut);

static int64_t g_gsa_id_cache_ts_ms = 0LL;
static int64_t g_ani_reprov_last_ms = 0LL;
static uint32_t g_ani_reprov_log_cnt = 0;

static bool
rw_trigger_anisette_reprovision(const char *reason)
{
	int64_t now_ms = rw_monotonic_ms();
	int64_t last_ms = __atomic_load_n(&g_ani_reprov_last_ms, __ATOMIC_ACQUIRE);
	if (!rw_anisette_reprov_cooldown_allow(now_ms, last_ms, 15000LL)) {
		return rw_fetch_anisette_headers() != nil;
	}
	if (!__atomic_compare_exchange_n(&g_ani_reprov_last_ms, &last_ms, now_ms,
	        false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
		return rw_fetch_anisette_headers() != nil;
	}
	long st = 0;
	NSData *resp = rw_anisette_loopback_req(@"GET", @"/reprovision", nil, nil, &st);
	bool ok = (st == 200 && resp != nil && resp.length > 0);
	__atomic_store_n(&g_gsa_id_cache_ts_ms, 0LL, __ATOMIC_RELEASE);
	if (__atomic_fetch_add(&g_ani_reprov_log_cnt, 1, __ATOMIC_RELAXED) < 12) {
		rw_log("redwood_store[%s]: Anisette /reprovision (%s) -> status=%ld ok=%d\n",
		    g_proc, reason != NULL ? reason : "sync", st, ok ? 1 : 0);
	}
	return ok || (rw_fetch_anisette_headers() != nil);
}

/* AKNativeAnisetteService hooks (inside akd) */
static void (*orig_nat_fetch)(id, SEL, BOOL, void (^)(id, NSError *));
static void
hook_nat_fetch(id self, SEL _cmd, BOOL prov, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			NSDictionary *hdrs = rw_fetch_anisette_headers();
			id akd = rw_build_ak_anisette_data(hdrs);
			if (akd != nil) {
				id riObj = hdrs[@"X-Apple-I-MD-RINFO"];
				const char *ris = ([riObj isKindOfClass:[NSString class]] && [(NSString *)riObj UTF8String] != NULL)
				    ? [(NSString *)riObj UTF8String] : "none";
				rw_log("redwood_store[%s]: AKNativeAnisetteService relay OK (rinfo=%s)\n",
				    g_proc, ris);
				cb(akd, nil);
				return;
			}
			if (orig_nat_fetch != NULL) {
				orig_nat_fetch(self, _cmd, prov, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_nat_fetch != NULL) {
		orig_nat_fetch(self, _cmd, prov, completion);
	}
}

/* AKAnisetteProvisioningService XPC delegate hooks (inside akd) */
static void (*orig_svc_fetch)(id, SEL, id, BOOL, void (^)(id, NSError *));
static void
hook_svc_fetch(id self, SEL _cmd, id ctx, BOOL prov, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			NSDictionary *hdrs = rw_fetch_anisette_headers();
			id akd = rw_build_ak_anisette_data(hdrs);
			if (akd != nil) {
				id riObj = hdrs[@"X-Apple-I-MD-RINFO"];
				const char *ris = ([riObj isKindOfClass:[NSString class]] && [(NSString *)riObj UTF8String] != NULL)
				    ? [(NSString *)riObj UTF8String] : "none";
				rw_log("redwood_store[%s]: AKAnisetteProvisioningService XPC relay OK (rinfo=%s)\n",
				    g_proc, ris);
				cb(akd, nil);
				return;
			}
			if (orig_svc_fetch != NULL) {
				orig_svc_fetch(self, _cmd, ctx, prov, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_svc_fetch != NULL) {
		orig_svc_fetch(self, _cmd, ctx, prov, completion);
	}
}

static void (*orig_svc_prov)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_svc_prov(id self, SEL _cmd, id ctx, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_svc_prov != NULL) {
				orig_svc_prov(self, _cmd, ctx, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_svc_prov != NULL) {
		orig_svc_prov(self, _cmd, ctx, completion);
	}
}

static void (*orig_svc_sync)(id, SEL, id, id, void (^)(BOOL, NSError *));
static void
hook_svc_sync(id self, SEL _cmd, id ctx, id simData, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_svc_sync != NULL) {
				orig_svc_sync(self, _cmd, ctx, simData, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_svc_sync != NULL) {
		orig_svc_sync(self, _cmd, ctx, simData, completion);
	}
}

static void (*orig_nat_prov)(id, SEL, void (^)(BOOL, NSError *));
static void
hook_nat_prov(id self, SEL _cmd, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_nat_prov != NULL) {
				orig_nat_prov(self, _cmd, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_nat_prov != NULL) {
		orig_nat_prov(self, _cmd, completion);
	}
}

static void (*orig_nat_sync)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_nat_sync(id self, SEL _cmd, id simData, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_nat_sync != NULL) {
				orig_nat_sync(self, _cmd, simData, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_nat_sync != NULL) {
		orig_nat_sync(self, _cmd, simData, completion);
	}
}

static void (*orig_nat_erase)(id, SEL, void (^)(BOOL, NSError *));
static void
hook_nat_erase(id self, SEL _cmd, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_trigger_anisette_reprovision("nat_erase")) {
				cb(YES, nil);
				return;
			}
			if (orig_nat_erase != NULL) {
				orig_nat_erase(self, _cmd, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_nat_erase != NULL) {
		orig_nat_erase(self, _cmd, completion);
	}
}

static void (*orig_nat_legacy)(id, SEL, id, void (^)(id, NSError *));
static void
hook_nat_legacy(id self, SEL _cmd, id dsid, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_nat_legacy != NULL) {
				orig_nat_legacy(self, _cmd, dsid, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_nat_legacy != NULL) {
		orig_nat_legacy(self, _cmd, dsid, completion);
	}
}

static void (*orig_nat_att_req)(id, SEL, id, void (^)(id, NSError *));
static void
hook_nat_att_req(id self, SEL _cmd, id reqData, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id baa = rw_build_ak_baa_attestation_data(rw_fetch_anisette_headers());
			if (baa != nil) {
				cb(baa, nil);
				return;
			}
			if (orig_nat_att_req != NULL) {
				orig_nat_att_req(self, _cmd, reqData, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_nat_att_req != NULL) {
		orig_nat_att_req(self, _cmd, reqData, completion);
	}
}

/* iOS 26 AKAnisetteProvisioningDaemonProtocol XPC hooks on AKAnisetteProvisioningService */
static void (*orig_svc_fetch_dev)(id, SEL, BOOL, id, void (^)(id, NSError *));
static void
hook_svc_fetch_dev(id self, SEL _cmd, BOOL prov, id device, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			NSDictionary *hdrs = rw_fetch_anisette_headers();
			id akd = rw_build_ak_anisette_data(hdrs);
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_svc_fetch_dev != NULL) {
				orig_svc_fetch_dev(self, _cmd, prov, device, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_svc_fetch_dev != NULL) {
		orig_svc_fetch_dev(self, _cmd, prov, device, completion);
	}
}

static void (*orig_svc_prov_dev)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_svc_prov_dev(id self, SEL _cmd, id device, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_svc_prov_dev != NULL) {
				orig_svc_prov_dev(self, _cmd, device, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_svc_prov_dev != NULL) {
		orig_svc_prov_dev(self, _cmd, device, completion);
	}
}

static void (*orig_svc_sync_dev)(id, SEL, id, id, void (^)(BOOL, NSError *));
static void
hook_svc_sync_dev(id self, SEL _cmd, id simData, id device, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_svc_sync_dev != NULL) {
				orig_svc_sync_dev(self, _cmd, simData, device, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_svc_sync_dev != NULL) {
		orig_svc_sync_dev(self, _cmd, simData, device, completion);
	}
}

static void (*orig_svc_erase_dev)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_svc_erase_dev(id self, SEL _cmd, id device, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_trigger_anisette_reprovision("svc_erase_dev")) {
				cb(YES, nil);
				return;
			}
			if (orig_svc_erase_dev != NULL) {
				orig_svc_erase_dev(self, _cmd, device, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_svc_erase_dev != NULL) {
		orig_svc_erase_dev(self, _cmd, device, completion);
	}
}

static void (*orig_svc_reset_id)(id, SEL, void (^)(NSError *));
static void
hook_svc_reset_id(id self, SEL _cmd, void (^completion)(NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_trigger_anisette_reprovision("svc_reset_id")) {
				cb(nil);
				return;
			}
			if (orig_svc_reset_id != NULL) {
				orig_svc_reset_id(self, _cmd, cb);
			} else {
				cb(nil);
			}
		});
		return;
	}
	if (orig_svc_reset_id != NULL) {
		orig_svc_reset_id(self, _cmd, completion);
	}
}

/* 23G90 AKAnisetteProvisioningDaemonProtocol: block signature is void (^)(uint64_t, NSError *) */
static void (*orig_svc_set_time_adj)(id, SEL, id, void (^)(uint64_t, NSError *));
static void
hook_svc_set_time_adj(id self, SEL _cmd, id serverTime, void (^completion)(uint64_t, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(uint64_t, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			cb(1ULL, nil);
		});
		return;
	}
	if (orig_svc_set_time_adj != NULL) {
		orig_svc_set_time_adj(self, _cmd, serverTime, completion);
	}
}

static void (*orig_svc_refresh_baa)(id, SEL, void (^)(NSError *));
static void
hook_svc_refresh_baa(id self, SEL _cmd, void (^completion)(NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			cb(nil);
		});
		return;
	}
	if (orig_svc_refresh_baa != NULL) {
		orig_svc_refresh_baa(self, _cmd, completion);
	}
}

static void (*orig_svc_legacy_dev)(id, SEL, id, id, void (^)(id, NSError *));
static void
hook_svc_legacy_dev(id self, SEL _cmd, id dsid, id device, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_svc_legacy_dev != NULL) {
				orig_svc_legacy_dev(self, _cmd, dsid, device, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_svc_legacy_dev != NULL) {
		orig_svc_legacy_dev(self, _cmd, dsid, device, completion);
	}
}

static void (*orig_svc_legacy_ctx)(id, SEL, id, id, void (^)(id, NSError *));
static void
hook_svc_legacy_ctx(id self, SEL _cmd, id ctx, id dsid, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_svc_legacy_ctx != NULL) {
				orig_svc_legacy_ctx(self, _cmd, ctx, dsid, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_svc_legacy_ctx != NULL) {
		orig_svc_legacy_ctx(self, _cmd, ctx, dsid, completion);
	}
}

static void (*orig_svc_att_req)(id, SEL, id, void (^)(id, NSError *));
static void
hook_svc_att_req(id self, SEL _cmd, id reqData, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id baa = rw_build_ak_baa_attestation_data(rw_fetch_anisette_headers());
			if (baa != nil) {
				cb(baa, nil);
				return;
			}
			if (orig_svc_att_req != NULL) {
				orig_svc_att_req(self, _cmd, reqData, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_svc_att_req != NULL) {
		orig_svc_att_req(self, _cmd, reqData, completion);
	}
}

static void (*orig_svc_att_dev)(id, SEL, id, id, void (^)(id, NSError *));
static void
hook_svc_att_dev(id self, SEL _cmd, id device, id req, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id att = rw_build_ak_attestation_data(rw_fetch_anisette_headers());
			if (att != nil) {
				cb(att, nil);
				return;
			}
			if (orig_svc_att_dev != NULL) {
				orig_svc_att_dev(self, _cmd, device, req, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_svc_att_dev != NULL) {
		orig_svc_att_dev(self, _cmd, device, req, completion);
	}
}

/* AKAnisetteProvisioningController hooks (client-side AuthKit.framework) */
static id (*orig_apc_data_err)(id, SEL, NSError *__autoreleasing *);
static id
hook_apc_data_err(id self, SEL _cmd, NSError *__autoreleasing *error)
{
	if (rw_anisette_configured_url() != nil) {
		id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
		if (akd != nil) {
			if (error != NULL) *error = nil;
			return akd;
		}
	}
	return orig_apc_data_err != NULL ? orig_apc_data_err(self, _cmd, error) : nil;
}

static void (*orig_apc_data_comp)(id, SEL, void (^)(id, NSError *));
static void
hook_apc_data_comp(id self, SEL _cmd, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_apc_data_comp != NULL) {
				orig_apc_data_comp(self, _cmd, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_apc_data_comp != NULL) {
		orig_apc_data_comp(self, _cmd, completion);
	}
}

static id (*orig_apc_req_err)(id, SEL, id, NSError *__autoreleasing *);
static id
hook_apc_req_err(id self, SEL _cmd, id req, NSError *__autoreleasing *error)
{
	if (rw_anisette_configured_url() != nil) {
		id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
		if (akd != nil) {
			if (error != NULL) *error = nil;
			return akd;
		}
	}
	return orig_apc_req_err != NULL ? orig_apc_req_err(self, _cmd, req, error) : nil;
}

static void (*orig_apc_req_comp)(id, SEL, id, void (^)(id, NSError *));
static void
hook_apc_req_comp(id self, SEL _cmd, id req, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_apc_req_comp != NULL) {
				orig_apc_req_comp(self, _cmd, req, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_apc_req_comp != NULL) {
		orig_apc_req_comp(self, _cmd, req, completion);
	}
}

static id (*orig_apc_fetch_err)(id, SEL, BOOL, NSError *__autoreleasing *);
static id
hook_apc_fetch_err(id self, SEL _cmd, BOOL prov, NSError *__autoreleasing *error)
{
	if (rw_anisette_configured_url() != nil) {
		id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
		if (akd != nil) {
			if (error != NULL) *error = nil;
			return akd;
		}
	}
	return orig_apc_fetch_err != NULL ? orig_apc_fetch_err(self, _cmd, prov, error) : nil;
}

static void (*orig_apc_fetch_comp)(id, SEL, BOOL, void (^)(id, NSError *));
static void
hook_apc_fetch_comp(id self, SEL _cmd, BOOL prov, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_apc_fetch_comp != NULL) {
				orig_apc_fetch_comp(self, _cmd, prov, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_apc_fetch_comp != NULL) {
		orig_apc_fetch_comp(self, _cmd, prov, completion);
	}
}

static id (*orig_apc_ifetch_err)(id, SEL, BOOL, NSError *__autoreleasing *);
static id
hook_apc_ifetch_err(id self, SEL _cmd, BOOL prov, NSError *__autoreleasing *error)
{
	if (rw_anisette_configured_url() != nil) {
		id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
		if (akd != nil) {
			if (error != NULL) *error = nil;
			return akd;
		}
	}
	return orig_apc_ifetch_err != NULL ? orig_apc_ifetch_err(self, _cmd, prov, error) : nil;
}

static void (*orig_apc_ifetch_comp)(id, SEL, BOOL, void (^)(id, NSError *));
static void
hook_apc_ifetch_comp(id self, SEL _cmd, BOOL prov, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_apc_ifetch_comp != NULL) {
				orig_apc_ifetch_comp(self, _cmd, prov, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_apc_ifetch_comp != NULL) {
		orig_apc_ifetch_comp(self, _cmd, prov, completion);
	}
}

static void (*orig_apc_legacy_comp)(id, SEL, id, void (^)(id, NSError *));
static void
hook_apc_legacy_comp(id self, SEL _cmd, id dsid, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_apc_legacy_comp != NULL) {
				orig_apc_legacy_comp(self, _cmd, dsid, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_apc_legacy_comp != NULL) {
		orig_apc_legacy_comp(self, _cmd, dsid, completion);
	}
}

static void (*orig_apc_sync_comp)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_apc_sync_comp(id self, SEL _cmd, id simData, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_apc_sync_comp != NULL) {
				orig_apc_sync_comp(self, _cmd, simData, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_apc_sync_comp != NULL) {
		orig_apc_sync_comp(self, _cmd, simData, completion);
	}
}

static void (*orig_apc_erase_comp)(id, SEL, void (^)(BOOL, NSError *));
static void
hook_apc_erase_comp(id self, SEL _cmd, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_trigger_anisette_reprovision("apc_erase")) {
				cb(YES, nil);
				return;
			}
			if (orig_apc_erase_comp != NULL) {
				orig_apc_erase_comp(self, _cmd, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_apc_erase_comp != NULL) {
		orig_apc_erase_comp(self, _cmd, completion);
	}
}

static void (*orig_apc_reset_id)(id, SEL, void (^)(NSError *));
static void
hook_apc_reset_id(id self, SEL _cmd, void (^completion)(NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_trigger_anisette_reprovision("apc_reset_id")) {
				cb(nil);
				return;
			}
			if (orig_apc_reset_id != NULL) {
				orig_apc_reset_id(self, _cmd, cb);
			} else {
				cb(nil);
			}
		});
		return;
	}
	if (orig_apc_reset_id != NULL) {
		orig_apc_reset_id(self, _cmd, completion);
	}
}

/* 23G90 AKAnisetteProvisioningController client-side block signature is void (^)(NSError *) */
static void (*orig_apc_set_time_adj)(id, SEL, id, void (^)(NSError *));
static void
hook_apc_set_time_adj(id self, SEL _cmd, id serverTime, void (^completion)(NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			cb(nil);
		});
		return;
	}
	if (orig_apc_set_time_adj != NULL) {
		orig_apc_set_time_adj(self, _cmd, serverTime, completion);
	}
}

static void (*orig_apc_refresh_baa)(id, SEL, void (^)(NSError *));
static void
hook_apc_refresh_baa(id self, SEL _cmd, void (^completion)(NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			cb(nil);
		});
		return;
	}
	if (orig_apc_refresh_baa != NULL) {
		orig_apc_refresh_baa(self, _cmd, completion);
	}
}

static void (*orig_apc_prov_comp)(id, SEL, void (^)(BOOL, NSError *));
static void
hook_apc_prov_comp(id self, SEL _cmd, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_apc_prov_comp != NULL) {
				orig_apc_prov_comp(self, _cmd, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_apc_prov_comp != NULL) {
		orig_apc_prov_comp(self, _cmd, completion);
	}
}

static NSDictionary *
rw_fetch_store_amd_ex(NSString *__autoreleasing *storeGuidOut)
{
	if (storeGuidOut != NULL) {
		*storeGuidOut = nil;
	}
	if (t_in_anisette_fetch > 0 || rw_cb_is_open(&g_ani_cb_mu, &g_ani_cb)) {
		return nil;
	}
	NSString *baseStr = rw_anisette_configured_url();
	if (baseStr == nil) {
		return nil;
	}
	/* Only hit /store on local redwood_anisetted loopback; fallback cleanly for remote servers */
	if (![baseStr hasPrefix:@"http://127.0.0.1:"] && ![baseStr hasPrefix:@"http://localhost:"]) {
		return rw_fetch_anisette_headers();
	}
	NSString *trimmed = [baseStr hasSuffix:@"/"] ? [baseStr substringToIndex:baseStr.length - 1] : baseStr;
	NSURL *url = [NSURL URLWithString:[trimmed stringByAppendingString:@"/store"]];
	if (url == nil) {
		return nil;
	}

	t_in_anisette_fetch++;
	NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
	req.HTTPMethod = @"GET";
	[req setValue:@"RedwoodAnisette/1.0" forHTTPHeaderField:@"User-Agent"];
	[req setValue:@"application/json" forHTTPHeaderField:@"Accept"];

	bool is_loopback = rw_anisette_is_loopback_url(baseStr.UTF8String);
	long status = 0;
	NSData *respData = nil;
	for (int attempt = 0; ; attempt++) {
		status = 0;
		respData = rw_sync_http_request(rw_sapd_session(), req, 18, 65536u, &status, NULL);
		if (!rw_anisette_should_retry_connect(is_loopback, status, attempt)) {
			break;
		}
		usleep(150000);
	}
	t_in_anisette_fetch--;

	if (status == 0 || status == 503) {
		rw_cb_fail(&g_ani_cb_mu, &g_ani_cb, 2000LL, 16000LL);
		return nil;
	}
	rw_cb_ok(&g_ani_cb_mu, &g_ani_cb);
	if (status != 200 || respData == nil) {
		return nil;
	}
	id parsed = [NSJSONSerialization JSONObjectWithData:respData options:0 error:nil];
	if (![parsed isKindOfClass:[NSDictionary class]]) {
		return nil;
	}
	NSDictionary *dict = (NSDictionary *)parsed;
	id sg = dict[@"store_guid"];
	if (storeGuidOut != NULL && [sg isKindOfClass:[NSString class]] && [(NSString *)sg UTF8String] != NULL) {
		char sg12[13] = "";
		if (rw_dd_parse_guid6_hex([(NSString *)sg UTF8String], NULL, sg12)) {
			*storeGuidOut = [NSString stringWithUTF8String:sg12];
		}
	}
	id otp = dict[@"X-Apple-AMD"];
	id mid = dict[@"X-Apple-AMD-M"];
	if (![otp isKindOfClass:[NSString class]] || [(NSString *)otp length] == 0 ||
	    ![mid isKindOfClass:[NSString class]] || [(NSString *)mid length] == 0) {
		return nil;
	}
	/* Stock 23G90 AMSAnisette +_headersForRequest:account:type: (type == 2) emits ONLY X-Apple-AMD and X-Apple-AMD-M. */
	return @{
		@"X-Apple-AMD": otp,
		@"X-Apple-AMD-M": mid,
	};
}

static NSDictionary *
rw_fetch_store_amd_headers(void)
{
	return rw_fetch_store_amd_ex(NULL);
}

/* AMSAnisette + AMSAnisetteProvisionTask hooks:
 * - Stock 23G90 +[AMSAnisette headersForRequest:account:type:bag:] (0x193402844) checks BOTH
 *   md-domains (type=1) and amd-domains (type=2), calls +_headersForRequest:account:type:, and merges both.
 *   Do NOT short-circuit headersForRequest:account:type:bag:; hook ONLY +_headersForRequest:account:type:
 *   so buyProduct receives both X-Apple-AMD* (type=2, dsid=-1) and per-DSID Store V1 X-Apple-MD* (type=1).
 * - Hook AMSAnisetteProvisionTask's two CoreADI leaves (_startProvisioningWithOutputSessionID:error: and
 *   _processFinishProvisioningResult:sessionID:error:) so stock AMS executes md-finish-provisioning /
 *   amd-finish-provisioning with genuine account tokens, cookies, guid, kbsync, and keybag import. */

static uint64_t
rw_account_extract_dsid(id account)
{
	if (account == nil) {
		return 0ULL;
	}
	SEL dsidSel = sel_registerName("ams_DSID");
	if (![account respondsToSelector:dsidSel]) {
		return 0ULL;
	}
	id d = ((id (*)(id, SEL))objc_msgSend)(account, dsidSel);
	if ([d isKindOfClass:[NSNumber class]]) {
		return [(NSNumber *)d unsignedLongLongValue];
	}
	if ([d isKindOfClass:[NSString class]]) {
		uint64_t v = 0ULL;
		if (rw_anisette_parse_u64_strict([(NSString *)d UTF8String], &v)) {
			return v;
		}
	}
	return 0ULL;
}

static NSData *
rw_anisette_loopback_req(NSString *method, NSString *pathSuffix, NSString *contentType,
    NSData *reqBody, long *statusOut)
{
	if (statusOut != NULL) {
		*statusOut = 0;
	}
	if (t_in_anisette_fetch > 0 || method == nil || pathSuffix == nil) {
		return nil;
	}
	if (rw_cb_is_open(&g_ani_cb_mu, &g_ani_cb) && [method isEqualToString:@"GET"]) {
		return nil;
	}
	NSString *baseStr = rw_anisette_configured_url();
	if (baseStr == nil || !rw_anisette_is_loopback_url(baseStr.UTF8String)) {
		return nil;
	}
	NSString *trimmed = [baseStr hasSuffix:@"/"] ? [baseStr substringToIndex:baseStr.length - 1] : baseStr;
	NSURL *url = [NSURL URLWithString:[trimmed stringByAppendingString:pathSuffix]];
	if (url == nil) {
		return nil;
	}

	t_in_anisette_fetch++;
	NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
	req.HTTPMethod = method;
	[req setValue:@"RedwoodAnisette/1.0" forHTTPHeaderField:@"User-Agent"];
	[req setValue:@"application/json" forHTTPHeaderField:@"Accept"];
	if (contentType != nil) {
		[req setValue:contentType forHTTPHeaderField:@"Content-Type"];
	}
	if (reqBody != nil) {
		req.HTTPBody = reqBody;
	}

	long respStatus = 0;
	NSData *respData = rw_sync_http_request(rw_sapd_session(), req, 18, 65536u, &respStatus, NULL);
	t_in_anisette_fetch--;

	if (respStatus == 0 || respStatus == 503) {
		rw_cb_fail(&g_ani_cb_mu, &g_ani_cb, 2000LL, 16000LL);
	} else {
		rw_cb_ok(&g_ani_cb_mu, &g_ani_cb);
	}
	if (statusOut != NULL) {
		*statusOut = respStatus;
	}
	return respData;
}

static uint32_t g_md_unprov_log_cnt = 0;

static NSDictionary *
rw_ams_anisette_headers_for_type(long type, id account)
{
	NSString *baseStr = rw_anisette_configured_url();
	rw_ams_ani_mode_t mode = rw_ams_anisette_decide(baseStr != nil, type);
	if (mode == RW_AMS_ANI_TYPE2_AMD) {
		return rw_fetch_store_amd_headers();
	}
	if (mode == RW_AMS_ANI_TYPE1_MD && baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String)) {
		uint64_t dsid = rw_account_extract_dsid(account);
		if (dsid == 0ULL || dsid == UINT64_MAX || dsid == (UINT64_MAX - 1ULL)) {
			return @{};
		}
		long st = 0;
		NSString *suffix = [NSString stringWithFormat:@"/md?dsid=%llu", (unsigned long long)dsid];
		NSData *resp = rw_anisette_loopback_req(@"GET", suffix, nil, nil, &st);
		id otp = nil, mid = nil;
		if (st == 200 && resp.length > 0) {
			id parsed = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
			if ([parsed isKindOfClass:[NSDictionary class]]) {
				otp = ((NSDictionary *)parsed)[@"X-Apple-MD"];
				mid = ((NSDictionary *)parsed)[@"X-Apple-MD-M"];
			}
		}
		bool hasOtp = [otp isKindOfClass:[NSString class]] && [(NSString *)otp length] > 0;
		bool hasMid = [mid isKindOfClass:[NSString class]] && [(NSString *)mid length] > 0;
		rw_ams_md_http_action_t act = rw_ams_md_http_decide(st, hasMid, hasOtp);
		if (act == RW_AMS_MD_RETURN_HEADERS) {
			/* Stock 23G90 +[AMSAnisette _headersForRequest:account:type:] (0x1938bb24c..0x1938bb2e0, type == 1)
			 * emits ONLY X-Apple-MD and X-Apple-MD-M (24B Store V4 OTP envelope for account.ams_DSID). */
			return @{
				@"X-Apple-MD": otp,
				@"X-Apple-MD-M": mid,
			};
		}
		if (act == RW_AMS_MD_RETURN_EMPTY) {
			if (__atomic_fetch_add(&g_md_unprov_log_cnt, 1, __ATOMIC_RELAXED) < 6) {
				rw_log("redwood_store[%s]: AMSAnisette type=1 dsid=%llu unprovisioned (404) -> empty dict (await SP)\n",
				    g_proc, (unsigned long long)dsid);
			}
			return @{};
		}
	}
	return nil;
}

static id (*orig_ams_anisette_ihdrs)(id, SEL, id, id, long);
static id
hook_ams_anisette_ihdrs(id self, SEL _cmd, id req, id account, long type)
{
	NSDictionary *hdrs = rw_ams_anisette_headers_for_type(type, account);
	if (hdrs != nil) {
		return hdrs;
	}
	return orig_ams_anisette_ihdrs != NULL ? orig_ams_anisette_ihdrs(self, _cmd, req, account, type) : nil;
}

static id (*orig_ams_ani_handle_action)(id, SEL, id, id, id, long, id);
static uint32_t g_ams_act_log_cnt = 0;
static id
hook_ams_ani_handle_action(id self, SEL _cmd, id actionName, id actionData, id account, long type, id bag)
{
	if (__atomic_fetch_add(&g_ams_act_log_cnt, 1, __ATOMIC_RELAXED) < 12) {
		const char *an = [actionName isKindOfClass:[NSString class]] ? [(NSString *)actionName UTF8String] : "(nil)";
		unsigned long dlen = [actionData isKindOfClass:[NSData class]] ? (unsigned long)[(NSData *)actionData length] : 0UL;
		uint64_t dsid = rw_account_extract_dsid(account);
		rw_log("redwood_store[%s]: AMSAnisette _handleActionName=%s type=%ld data=%lu B dsid=%llu\n",
		    g_proc, an ? an : "(nil)", type, dlen, (unsigned long long)dsid);
	}
	return orig_ams_ani_handle_action != NULL
	    ? orig_ams_ani_handle_action(self, _cmd, actionName, actionData, account, type, bag) : nil;
}

static pthread_mutex_t g_reprov_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_last_reprov[4] = { 0, 0, 0, 0 };

static bool
rw_trigger_local_erase(long type, id account, bool *rate_limited_out)
{
	if (rate_limited_out != NULL) {
		*rate_limited_out = false;
	}
	if (t_in_anisette_fetch > 0 || (type != 1 && type != 2)) {
		return false;
	}
	NSString *baseStr = rw_anisette_configured_url();
	if (baseStr == nil || !rw_anisette_is_loopback_url(baseStr.UTF8String)) {
		return false;
	}
	uint64_t dsid = (type == 1) ? rw_account_extract_dsid(account) : 0ULL;
	if (type == 1 && (dsid == 0ULL || dsid == UINT64_MAX || dsid == (UINT64_MAX - 1ULL))) {
		return false;
	}
	int64_t now = (int64_t)time(NULL);
	pthread_mutex_lock(&g_reprov_mu);
	if (!rw_ams_rp_rate_allow(g_last_reprov[type], now, 15LL)) {
		pthread_mutex_unlock(&g_reprov_mu);
		if (rate_limited_out != NULL) {
			*rate_limited_out = true;
		}
		return false;
	}
	g_last_reprov[type] = now;
	pthread_mutex_unlock(&g_reprov_mu);

	NSString *suffix = (type == 2)
	    ? @"/store/erase"
	    : [NSString stringWithFormat:@"/md/erase?dsid=%llu", (unsigned long long)dsid];
	long st = 0;
	(void)rw_anisette_loopback_req(@"POST", suffix, nil, nil, &st);
	if (st == 200) {
		rw_log("redwood_store[%s]: AMSAnisette local erase OK (type=%ld dsid=%llu)\n",
		    g_proc, type, (unsigned long long)dsid);
		return true;
	}
	return false;
}

static id (*orig_ams_ani_erase)(id, SEL, long, id);
static id
hook_ams_ani_erase(id self, SEL _cmd, long type, id account)
{
	NSString *baseStr = rw_anisette_configured_url();
	if (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String) && (type == 1 || type == 2)) {
		bool limited = false;
		if (rw_trigger_local_erase(type, account, &limited)) {
			Class actCls = objc_getClass("AMSURLAction");
			if (actCls != Nil) {
				id retry = ((id (*)(id, SEL))objc_msgSend)((id)actCls, sel_registerName("retryAction"));
				if (retry != nil) {
					return retry;
				}
			}
		}
		if (limited) {
			rw_log("redwood_store[%s]: AMSAnisette RP rate-limited (type=%ld) -> stop retry loop\n", g_proc, type);
			return nil;
		}
	}
	return orig_ams_ani_erase != NULL ? orig_ams_ani_erase(self, _cmd, type, account) : nil;
}

static id (*orig_ams_ani_sync)(id, SEL, id, long, id, id);
static id
hook_ams_ani_sync(id self, SEL _cmd, id actionData, long type, id account, id bag)
{
	NSString *baseStr = rw_anisette_configured_url();
	if (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String) && (type == 1 || type == 2)) {
		bool limited = false;
		if (rw_trigger_local_erase(type, account, &limited)) {
			Class actCls = objc_getClass("AMSURLAction");
			if (actCls != Nil) {
				id retry = ((id (*)(id, SEL))objc_msgSend)((id)actCls, sel_registerName("retryAction"));
				if (retry != nil) {
					return retry;
				}
			}
		}
		if (limited) {
			rw_log("redwood_store[%s]: AMSAnisette SM rate-limited (type=%ld) -> stop retry loop\n", g_proc, type);
			return nil;
		}
	}
	return orig_ams_ani_sync != NULL ? orig_ams_ani_sync(self, _cmd, actionData, type, account, bag) : nil;
}

/*
 * AMSAnisetteProvisionTask CoreADI leaves (23G90 0x1938bc920 & 0x1938bc484):
 * Stock AMSAnisetteProvisionTask performs POST md-finish-provisioning / amd-finish-provisioning
 * with real account tokens, cookies, guid, kbsync and dsId; we bridge ONLY the two CoreADI leaves
 * to redwood_anisetted (/md/start + /md/finish for type=1, /store/start + /store/finish for type=2).
 */
static NSData *(*orig_ams_prov_start)(id, SEL, uint32_t *, NSError *__autoreleasing *);
static NSData *
hook_ams_prov_start(id self, SEL _cmd, uint32_t *outSessionID, NSError *__autoreleasing *error)
{
	NSString *baseStr = rw_anisette_configured_url();
	bool loopback = (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String));
	long type = [self respondsToSelector:sel_registerName("type")]
	    ? ((long (*)(id, SEL))objc_msgSend)(self, sel_registerName("type")) : 0L;
	id account = [self respondsToSelector:sel_registerName("account")]
	    ? ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("account")) : nil;
	id dataObj = [self respondsToSelector:sel_registerName("data")]
	    ? ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("data")) : nil;
	NSData *spim = [dataObj isKindOfClass:[NSData class]] ? (NSData *)dataObj : nil;
	uint64_t dsid = (type == 1L) ? rw_account_extract_dsid(account) : 0ULL;

	if (!rw_ams_prov_task_should_relay(loopback, type, dsid, spim != nil ? (size_t)spim.length : 0u)) {
		return orig_ams_prov_start != NULL ? orig_ams_prov_start(self, _cmd, outSessionID, error) : nil;
	}

	NSString *suffix = (type == 2L)
	    ? @"/store/start"
	    : [NSString stringWithFormat:@"/md/start?dsid=%llu", (unsigned long long)dsid];
	long st = 0;
	NSData *resp = rw_anisette_loopback_req(@"POST", suffix, @"application/octet-stream", spim, &st);
	if (st == 200 && resp.length > 0) {
		id parsed = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
		if ([parsed isKindOfClass:[NSDictionary class]]) {
			id sidObj = ((NSDictionary *)parsed)[@"session_id"];
			id cpimB64 = ((NSDictionary *)parsed)[@"cpim"];
			uint32_t sid = [sidObj isKindOfClass:[NSNumber class]] ? [(NSNumber *)sidObj unsignedIntValue] : 0u;
			NSData *cpim = [cpimB64 isKindOfClass:[NSString class]]
			    ? [[NSData alloc] initWithBase64EncodedString:(NSString *)cpimB64 options:NSDataBase64DecodingIgnoreUnknownCharacters] : nil;
			if (sid > 0u && cpim.length > 0) {
				if (outSessionID != NULL) *outSessionID = sid;
				if (error != NULL) *error = nil;
				rw_log("redwood_store[%s]: AMSAnisetteProvisionTask start OK (type=%ld dsid=%llu sid=%u spim=%lu -> cpim=%lu B)\n",
				    g_proc, type, (unsigned long long)dsid, sid, (unsigned long)spim.length, (unsigned long)cpim.length);
				return cpim;
			}
		}
	}
	NSString *detail = resp.length > 0 ? [[NSString alloc] initWithData:resp encoding:NSUTF8StringEncoding] : @"";
	rw_log("redwood_store[%s]: AMSAnisetteProvisionTask start FAIL (type=%ld dsid=%llu http=%ld %.120s)\n",
	    g_proc, type, (unsigned long long)dsid, st, detail.UTF8String ? detail.UTF8String : "");
	if (error != NULL) {
		*error = [NSError errorWithDomain:@"AMSErrorDomain"
		                             code:307
		                         userInfo:@{ NSLocalizedDescriptionKey: @"redwood_anisetted start provisioning failed" }];
	}
	return nil;
}

static BOOL (*orig_ams_prov_finish)(id, SEL, id, uint32_t, NSError *__autoreleasing *);
static BOOL
hook_ams_prov_finish(id self, SEL _cmd, id result, uint32_t sessionID, NSError *__autoreleasing *error)
{
	NSString *baseStr = rw_anisette_configured_url();
	bool loopback = (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String));
	long type = [self respondsToSelector:sel_registerName("type")]
	    ? ((long (*)(id, SEL))objc_msgSend)(self, sel_registerName("type")) : 0L;
	id account = [self respondsToSelector:sel_registerName("account")]
	    ? ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("account")) : nil;
	uint64_t dsid = (type == 1L) ? rw_account_extract_dsid(account) : 0ULL;

	if (!rw_ams_prov_task_should_relay(loopback, type, dsid, sessionID > 0u ? 1u : 0u)) {
		return orig_ams_prov_finish != NULL ? orig_ams_prov_finish(self, _cmd, result, sessionID, error) : NO;
	}

	id obj = (result != nil && [result respondsToSelector:sel_registerName("object")])
	    ? ((id (*)(id, SEL))objc_msgSend)(result, sel_registerName("object")) : nil;
	NSDictionary *dict = [obj isKindOfClass:[NSDictionary class]] ? (NSDictionary *)obj : nil;
	id si = dict[@"settingInfo"];
	id tk = dict[@"transportKey"];
	id kb = dict[@"keybag"];

	/* Exact match to 23G90 0x1938bc5f8..0x1938bc638: import optional keybag into AMSKeybag */
	NSData *kbData = nil;
	if ([kb isKindOfClass:[NSData class]] && [(NSData *)kb length] > 0) {
		kbData = (NSData *)kb;
	} else if ([kb isKindOfClass:[NSString class]] && [(NSString *)kb length] > 0) {
		kbData = [[NSData alloc] initWithBase64EncodedString:(NSString *)kb options:NSDataBase64DecodingIgnoreUnknownCharacters];
	}
	if (kbData.length > 0) {
		Class kbCls = objc_getClass("AMSKeybag");
		if (kbCls != Nil) {
			id kbInst = ((id (*)(id, SEL))objc_msgSend)((id)kbCls, sel_registerName("sharedInstance"));
			if (kbInst != nil && [kbInst respondsToSelector:sel_registerName("importKeybagWithData:error:")]) {
				NSError *kbErr = nil;
				BOOL kbOk = ((BOOL (*)(id, SEL, id, NSError *__autoreleasing *))objc_msgSend)(
				    kbInst, sel_registerName("importKeybagWithData:error:"), kbData, &kbErr);
				if (!kbOk) {
					rw_log("redwood_store[%s]: AMSAnisetteProvisionTask importKeybag failed\n", g_proc);
					if (error != NULL) *error = kbErr;
					return NO;
				}
			}
		}
	}

	NSString *siStr = [si isKindOfClass:[NSString class]] ? (NSString *)si
	    : ([si isKindOfClass:[NSData class]] ? [(NSData *)si base64EncodedStringWithOptions:0] : nil);
	NSString *tkStr = [tk isKindOfClass:[NSString class]] ? (NSString *)tk
	    : ([tk isKindOfClass:[NSData class]] ? [(NSData *)tk base64EncodedStringWithOptions:0] : nil);
	if (siStr.length == 0 || tkStr.length == 0) {
		rw_log("redwood_store[%s]: AMSAnisetteProvisionTask finish missing settingInfo/transportKey (type=%ld dsid=%llu)\n",
		    g_proc, type, (unsigned long long)dsid);
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"AMSErrorDomain"
			                             code:307
			                         userInfo:@{ NSLocalizedDescriptionKey: @"finish provisioning response missing settingInfo/transportKey" }];
		}
		return NO;
	}

	NSDictionary *payload = @{ @"settingInfo": siStr, @"transportKey": tkStr };
	NSData *jsonBody = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
	NSString *suffix = (type == 2L)
	    ? [NSString stringWithFormat:@"/store/finish?session_id=%u", sessionID]
	    : [NSString stringWithFormat:@"/md/finish?dsid=%llu&session_id=%u", (unsigned long long)dsid, sessionID];
	long st = 0;
	NSData *resp = rw_anisette_loopback_req(@"POST", suffix, @"application/json", jsonBody, &st);
	if (st == 200) {
		if (error != NULL) *error = nil;
		rw_log("redwood_store[%s]: AMSAnisetteProvisionTask finish OK (type=%ld dsid=%llu sid=%u)\n",
		    g_proc, type, (unsigned long long)dsid, sessionID);
		return YES;
	}
	NSString *detail = resp.length > 0 ? [[NSString alloc] initWithData:resp encoding:NSUTF8StringEncoding] : @"";
	rw_log("redwood_store[%s]: AMSAnisetteProvisionTask finish FAIL (type=%ld dsid=%llu sid=%u http=%ld %.140s)\n",
	    g_proc, type, (unsigned long long)dsid, sessionID, st, detail.UTF8String ? detail.UTF8String : "");
	if (error != NULL) {
		*error = [NSError errorWithDomain:@"AMSErrorDomain"
		                             code:307
		                         userInfo:@{ NSLocalizedDescriptionKey: @"redwood_anisetted finish provisioning failed" }];
	}
	return NO;
}

/* ============================================================================
 * PART 4B: Opt-in AMSKeybag (kbsync / importKeybag) loopback fallback
 * Only activates when local loopback redwood_anisetted is enabled AND native
 * FairPlay keybag fails (AMSErrorDomain/505 on non-FairPlay silicon).
 * ============================================================================ */

static _Thread_local int t_in_kb_sync = 0;
static _Thread_local int t_in_kb_import = 0;

static NSData *
rw_fetch_local_kbsync_for_hw(uint64_t dsid, NSString *explicitHw, bool force_store_guid,
    char *guid_out, size_t guid_cap)
{
	if (guid_out != NULL && guid_cap > 0u) {
		guid_out[0] = '\0';
	}
	if (dsid == 0ULL || t_in_anisette_fetch > 0 || rw_cb_is_open(&g_ani_cb_mu, &g_ani_cb)) {
		return nil;
	}
	NSString *baseStr = rw_anisette_configured_url();
	if (baseStr == nil || !rw_anisette_is_loopback_url(baseStr.UTF8String)) {
		return nil;
	}
	NSString *trimmed = [baseStr hasSuffix:@"/"] ? [baseStr substringToIndex:baseStr.length - 1] : baseStr;
	char hw_buf[41] = "";
	if (!force_store_guid && [explicitHw isKindOfClass:[NSString class]] && explicitHw.length > 0) {
		(void)rw_kbsync_select_hw_mode(explicitHw.UTF8String, false, hw_buf, sizeof(hw_buf));
	}
	if (!force_store_guid && hw_buf[0] == '\0') {
		Class devCls = objc_getClass("AMSDevice");
		SEL guidSel = sel_registerName("deviceGUID");
		if (devCls != Nil && [(id)devCls respondsToSelector:guidSel]) {
			id guidObj = ((id (*)(id, SEL))objc_msgSend)((id)devCls, guidSel);
			if ([guidObj isKindOfClass:[NSString class]]) {
				(void)rw_kbsync_select_hw_mode([(NSString *)guidObj UTF8String],
				    false, hw_buf, sizeof(hw_buf));
			}
		}
	}
	NSString *full = (hw_buf[0] != '\0')
	    ? [NSString stringWithFormat:@"%@/kbsync?dsid=%llu&hw=%s", trimmed, (unsigned long long)dsid, hw_buf]
	    : [NSString stringWithFormat:@"%@/kbsync?dsid=%llu", trimmed, (unsigned long long)dsid];
	NSURL *url = [NSURL URLWithString:full];
	if (url == nil) {
		return nil;
	}

	t_in_anisette_fetch++;
	NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
	req.HTTPMethod = @"GET";
	[req setValue:@"RedwoodAnisette/1.0" forHTTPHeaderField:@"User-Agent"];
	[req setValue:@"application/json" forHTTPHeaderField:@"Accept"];

	long status = 0;
	NSData *respData = rw_sync_http_request(rw_sapd_session(), req, 4, 16384u, &status, NULL);
	t_in_anisette_fetch--;

	if (status == 0 || status == 503) {
		rw_cb_fail(&g_ani_cb_mu, &g_ani_cb, 2000LL, 16000LL);
		return nil;
	}
	rw_cb_ok(&g_ani_cb_mu, &g_ani_cb);
	if (status != 200 || respData == nil) {
		return nil;
	}
	id parsed = [NSJSONSerialization JSONObjectWithData:respData options:0 error:nil];
	if (![parsed isKindOfClass:[NSDictionary class]]) {
		return nil;
	}
	NSDictionary *dict = (NSDictionary *)parsed;
	id b64 = dict[@"kbsync"];
	if (![b64 isKindOfClass:[NSString class]] || [(NSString *)b64 length] < 64) {
		return nil;
	}
	NSData *pkt = [[NSData alloc] initWithBase64EncodedString:(NSString *)b64 options:0];
	if (pkt.length < 64) {
		return nil;
	}
	if (guid_out != NULL && guid_cap > 0u) {
		id g = dict[@"guid"];
		if ([g isKindOfClass:[NSString class]] && [(NSString *)g UTF8String] != NULL) {
			strlcpy(guid_out, [(NSString *)g UTF8String], guid_cap);
		}
	}
	return pkt;
}

static NSData *
rw_fetch_local_kbsync_ex(uint64_t dsid, bool force_store_guid, char *guid_out, size_t guid_cap)
{
	return rw_fetch_local_kbsync_for_hw(dsid, nil, force_store_guid, guid_out, guid_cap);
}

static NSData *
rw_fetch_local_kbsync(uint64_t dsid)
{
	return rw_fetch_local_kbsync_ex(dsid, false, NULL, 0u);
}

static uint64_t
rw_extract_dsid(id accountID)
{
	if ([accountID isKindOfClass:[NSNumber class]]) {
		return [(NSNumber *)accountID unsignedLongLongValue];
	}
	if ([accountID isKindOfClass:[NSString class]]) {
		uint64_t v = 0ULL;
		if (rw_anisette_parse_u64_strict([(NSString *)accountID UTF8String], &v)) {
			return v;
		}
	}
	return 0ULL;
}

typedef id (*rw_kb_sync_fn_t)(id, SEL, id, unsigned int, NSError *__autoreleasing *);
static rw_kb_sync_fn_t orig_kb_sync_acct = NULL;
static rw_kb_sync_fn_t orig_kb_sync_legacy = NULL;
static rw_kb_sync_fn_t orig_kb_sync_swift = NULL;

static id
rw_kb_sync_common(rw_kb_sync_fn_t orig_fn, id self, SEL _cmd, id accountID,
    unsigned int txType, NSError *__autoreleasing *error)
{
	if (orig_fn == NULL) {
		return nil;
	}
	if (t_in_kb_sync > 0) {
		return orig_fn(self, _cmd, accountID, txType, error);
	}
	NSError *origErr = nil;
	uint64_t dsid = rw_extract_dsid(accountID);
	NSString *baseStr = rw_anisette_configured_url();
	bool loopback = (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String));
	bool can_probe = rw_fp_can_probe_native();
	if (!rw_store_kb_should_call_orig(can_probe)) {
		if (loopback && dsid != 0ULL) {
			NSData *pkt = rw_fetch_local_kbsync(dsid);
			if (pkt.length > 0) {
				rw_log("redwood_store[%s]: AMSKeybag kbsync fallback OK (dsid=%llu tx=%u -> %lu B)\n",
				    g_proc, (unsigned long long)dsid, txType, (unsigned long)pkt.length);
				if (error != NULL) *error = nil;
				return pkt;
			}
		}
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"AMSErrorDomain"
			                             code:505
			                         userInfo:@{ NSLocalizedDescriptionKey: @"FairPlay keybag unavailable" }];
		}
		return nil;
	}
	t_in_kb_sync++;
	id res = orig_fn(self, _cmd, accountID, txType, &origErr);
	t_in_kb_sync--;
	if (res != nil && [res isKindOfClass:[NSData class]] && [(NSData *)res length] > 0) {
		rw_cb_ok(&g_fp_cb_mu, &g_fp_native_cb);
		if (error != NULL) *error = origErr;
		return res;
	}
	rw_fp_cb_record_fail();
	if (dsid != 0ULL) {
		NSData *pkt = rw_fetch_local_kbsync(dsid);
		if (pkt.length > 0) {
			rw_log("redwood_store[%s]: AMSKeybag kbsync fallback OK (dsid=%llu tx=%u -> %lu B)\n",
			    g_proc, (unsigned long long)dsid, txType, (unsigned long)pkt.length);
			if (error != NULL) *error = nil;
			return pkt;
		}
	}
	if (error != NULL) *error = origErr;
	return res;
}

static id hook_kb_sync_acct(id self, SEL _cmd, id accountID, unsigned int txType, NSError *__autoreleasing *error) {
	return rw_kb_sync_common(orig_kb_sync_acct, self, _cmd, accountID, txType, error);
}
static id hook_kb_sync_legacy(id self, SEL _cmd, id accountID, unsigned int txType, NSError *__autoreleasing *error) {
	return rw_kb_sync_common(orig_kb_sync_legacy, self, _cmd, accountID, txType, error);
}
static id hook_kb_sync_swift(id self, SEL _cmd, id accountID, unsigned int txType, NSError *__autoreleasing *error) {
	return rw_kb_sync_common(orig_kb_sync_swift, self, _cmd, accountID, txType, error);
}

typedef BOOL (*rw_kb_import_fn_t)(id, SEL, id, NSError *__autoreleasing *);
static rw_kb_import_fn_t orig_kb_import = NULL;
static rw_kb_import_fn_t orig_kb_import_legacy = NULL;

static BOOL
rw_kb_import_common(rw_kb_import_fn_t orig_fn, id self, SEL _cmd, id data, NSError *__autoreleasing *error)
{
	if (orig_fn == NULL) {
		return NO;
	}
	if (t_in_kb_import > 0) {
		return orig_fn(self, _cmd, data, error);
	}
	NSString *baseStr = rw_anisette_configured_url();
	bool loopback = (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String));
	bool can_probe = rw_fp_can_probe_native();
	if (!rw_store_kb_should_call_orig(can_probe)) {
		if (loopback &&
		    [data isKindOfClass:[NSData class]] && [(NSData *)data length] > 0) {
			if (error != NULL) *error = nil;
			return YES;
		}
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"AMSErrorDomain"
			                             code:505
			                         userInfo:@{ NSLocalizedDescriptionKey: @"FairPlay keybag unavailable" }];
		}
		return NO;
	}
	NSError *origErr = nil;
	t_in_kb_import++;
	BOOL ok = orig_fn(self, _cmd, data, &origErr);
	t_in_kb_import--;
	if (ok) {
		rw_cb_ok(&g_fp_cb_mu, &g_fp_native_cb);
		if (error != NULL) *error = origErr;
		return YES;
	}
	rw_fp_cb_record_fail();
	if (loopback &&
	    [data isKindOfClass:[NSData class]] && [(NSData *)data length] > 0) {
		static int logged = 0;
		if (__atomic_fetch_add(&logged, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("redwood_store[%s]: AMSKeybag importKeybag accepted (%lu B)\n",
			    g_proc, (unsigned long)[(NSData *)data length]);
		}
		if (error != NULL) *error = nil;
		return YES;
	}
	if (error != NULL) *error = origErr;
	return NO;
}

static BOOL hook_kb_import(id self, SEL _cmd, id data, NSError *__autoreleasing *error) {
	return rw_kb_import_common(orig_kb_import, self, _cmd, data, error);
}
static BOOL hook_kb_import_legacy(id self, SEL _cmd, id data, NSError *__autoreleasing *error) {
	return rw_kb_import_common(orig_kb_import_legacy, self, _cmd, data, error);
}

#define RW_AKD_GSA_DIAG_LOG_PATH "/private/var/tmp/akd_gsa_diag.log"
#define RW_AKD_GSA_DIAG_MAX_BYTES 131072LL
#define RW_AKD_GSA_DIAG_MAX_LINES 1024u

static pthread_mutex_t g_gsa_id_mu = PTHREAD_MUTEX_INITIALIZER;
static NSString *g_gsa_cached_ci = nil;
static NSString *g_gsa_cached_did = nil;
static NSString *g_gsa_cached_lu = nil;
static pthread_mutex_t g_gsa_diag_mu = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_gsa_diag_lines = 0;

static void
rw_gsa_diag_write_line(const char *line, size_t wlen)
{
	if (line == NULL || wlen == 0u) {
		return;
	}
	pthread_mutex_lock(&g_gsa_diag_mu);
	int fd = rw_open_retry(RW_AKD_GSA_DIAG_LOG_PATH,
	    O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0644);
	if (fd >= 0) {
		struct stat st;
		if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size < RW_AKD_GSA_DIAG_MAX_BYTES) {
			ssize_t wr = write(fd, line, wlen);
			(void)wr;
		}
		close(fd);
	}
	pthread_mutex_unlock(&g_gsa_diag_mu);
}

static void
rw_gsa_diag_append(const char *hook_name, const char *url_cstr, const char *op_cstr,
    int has_cpd, int aligned)
{
	if (!(g_is_akd || g_is_preferences || g_is_appleaccountd || g_is_accountsd)) {
		return;
	}
	if (__atomic_fetch_add(&g_gsa_diag_lines, 1, __ATOMIC_RELAXED) >= RW_AKD_GSA_DIAG_MAX_LINES) {
		return;
	}
	char spath[104];
	rw_gsa_format_safe_path(url_cstr, spath, sizeof(spath));
	char line[256];
	int n = snprintf(line, sizeof(line), "[%s] %s path=%s op=%s cpd=%d aligned=%d\n",
	    g_proc, hook_name != NULL ? hook_name : "gsa",
	    spath[0] != '\0' ? spath : "none",
	    rw_gsa_safe_op_name(op_cstr), has_cpd, aligned);
	if (n <= 0) {
		return;
	}
	size_t wlen = (size_t)n >= sizeof(line) ? (sizeof(line) - 1u) : (size_t)n;
	rw_gsa_diag_write_line(line, wlen);
}

static void
rw_aa_login_diag_append(const char *tag, const char *ep, long http_st, long plist_st, int nac_flag)
{
	if (!rw_proc_wants_nac_signer_hooks(g_proc)) {
		return;
	}
	if (__atomic_fetch_add(&g_gsa_diag_lines, 1, __ATOMIC_RELAXED) >= RW_AKD_GSA_DIAG_MAX_LINES) {
		return;
	}
	char line[256];
	int n = snprintf(line, sizeof(line), "[%s] %s ep=%s http=%ld status=%ld nac=%d\n",
	    g_proc, tag != NULL ? tag : "aa_login",
	    ep != NULL ? ep : "none", http_st, plist_st, nac_flag);
	if (n <= 0) {
		return;
	}
	size_t wlen = (size_t)n >= sizeof(line) ? (sizeof(line) - 1u) : (size_t)n;
	rw_gsa_diag_write_line(line, wlen);
}

static void
rw_aa_delegates_diag_append(long http_st, long plist_st, int mobileme_ok)
{
	if (!rw_proc_wants_aa_login_delegates_align(g_proc)) {
		return;
	}
	if (__atomic_fetch_add(&g_gsa_diag_lines, 1, __ATOMIC_RELAXED) >= RW_AKD_GSA_DIAG_MAX_LINES) {
		return;
	}
	char line[256];
	int n = snprintf(line, sizeof(line),
	    "[%s] AALoginDelegatesResp ep=loginDelegates http=%ld status=%ld mobileme_ok=%d\n",
	    g_proc, http_st, plist_st, mobileme_ok);
	if (n <= 0) {
		return;
	}
	size_t wlen = (size_t)n >= sizeof(line) ? (sizeof(line) - 1u) : (size_t)n;
	rw_gsa_diag_write_line(line, wlen);
}

static void
rw_aa_raw_diag_append(const char *tag, const char *body)
{
	if (!rw_proc_wants_aa_login_delegates_align(g_proc) || body == NULL) {
		return;
	}
	if (__atomic_fetch_add(&g_gsa_diag_lines, 1, __ATOMIC_RELAXED) >= RW_AKD_GSA_DIAG_MAX_LINES) {
		return;
	}
	char line[384];
	int n = snprintf(line, sizeof(line), "[%s] %s %s\n",
	    g_proc, tag != NULL ? tag : "AADiag", body);
	if (n <= 0) {
		return;
	}
	size_t wlen = (size_t)n >= sizeof(line) ? (sizeof(line) - 1u) : (size_t)n;
	rw_gsa_diag_write_line(line, wlen);
}

static bool
rw_get_cached_gsa_identity(NSString *__autoreleasing *ciOut, NSString *__autoreleasing *didOut,
    NSString *__autoreleasing *luOut)
{
	int64_t now_ms = rw_monotonic_ms();
	int64_t cached_ts = __atomic_load_n(&g_gsa_id_cache_ts_ms, __ATOMIC_ACQUIRE);
	if (cached_ts > 0LL && (now_ms - cached_ts) >= 0LL && (now_ms - cached_ts) < 60000LL) {
		pthread_mutex_lock(&g_gsa_id_mu);
		NSString *ci = g_gsa_cached_ci;
		NSString *did = g_gsa_cached_did;
		NSString *lu = g_gsa_cached_lu;
		pthread_mutex_unlock(&g_gsa_id_mu);
		if (ci.length > 0 && did.length > 0) {
			if (ciOut != NULL) *ciOut = ci;
			if (didOut != NULL) *didOut = did;
			if (luOut != NULL) *luOut = lu;
			return true;
		}
	}
	NSDictionary *hdrs = rw_fetch_anisette_headers_ex(true);
	id ciObj = hdrs[@"X-Redwood-GSA-Client-Info"];
	id didObj = hdrs[@"X-Redwood-GSA-Device-Id"];
	id luObj = hdrs[@"X-Apple-I-MD-LU"];
	if (![ciObj isKindOfClass:[NSString class]] || [(NSString *)ciObj length] == 0 ||
	    ![didObj isKindOfClass:[NSString class]] || [(NSString *)didObj length] == 0) {
		return false;
	}
	NSString *ciStr = [(NSString *)ciObj copy];
	NSString *didStr = [(NSString *)didObj copy];
	NSString *luStr = ([luObj isKindOfClass:[NSString class]] && [(NSString *)luObj length] > 0)
	    ? [(NSString *)luObj copy] : nil;
	pthread_mutex_lock(&g_gsa_id_mu);
	g_gsa_cached_ci = ciStr;
	g_gsa_cached_did = didStr;
	g_gsa_cached_lu = luStr;
	pthread_mutex_unlock(&g_gsa_id_mu);
	__atomic_store_n(&g_gsa_id_cache_ts_ms, now_ms, __ATOMIC_RELEASE);
	if (ciOut != NULL) *ciOut = ciStr;
	if (didOut != NULL) *didOut = didStr;
	if (luOut != NULL) *luOut = luStr;
	return true;
}

static bool
rw_url_wants_aligned_identity(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return false;
	}
	if (rw_url_is_gsa_host(url)) {
		return true;
	}
	return rw_proc_wants_icloud_identity_align(g_proc) && rw_url_is_icloud_host(url);
}

static uint32_t g_icloud_align_log_cnt = 0u;

static void
rw_apply_gsa_identity_to_mreq(NSMutableURLRequest *mreq, NSDictionary *hdrs, const char *hook_name)
{
	if (mreq == nil) {
		return;
	}
	NSString *reqUrlStr = mreq.URL.absoluteString;
	if (reqUrlStr == nil || !rw_url_wants_aligned_identity(reqUrlStr.UTF8String)) {
		return;
	}
	bool isIcloud = rw_url_is_icloud_host(reqUrlStr.UTF8String);
	NSString *gsaCi = nil;
	NSString *gsaDevId = nil;
	NSString *gsaLu = nil;
	if (hdrs != nil) {
		id ciObj = hdrs[@"X-Redwood-GSA-Client-Info"];
		id didObj = hdrs[@"X-Redwood-GSA-Device-Id"];
		id luObj = hdrs[@"X-Apple-I-MD-LU"];
		if ([ciObj isKindOfClass:[NSString class]] && [(NSString *)ciObj length] > 0) {
			gsaCi = (NSString *)ciObj;
		}
		if ([didObj isKindOfClass:[NSString class]] && [(NSString *)didObj length] > 0) {
			gsaDevId = (NSString *)didObj;
		}
		if ([luObj isKindOfClass:[NSString class]] && [(NSString *)luObj length] > 0) {
			gsaLu = (NSString *)luObj;
		}
	}
	if (gsaCi == nil || gsaDevId == nil) {
		(void)rw_get_cached_gsa_identity(&gsaCi, &gsaDevId, &gsaLu);
	}
	if (gsaCi.length > 0 && gsaDevId.length > 0) {
		[mreq setValue:gsaCi forHTTPHeaderField:@"X-MMe-Client-Info"];
		[mreq setValue:gsaDevId forHTTPHeaderField:@"X-Mme-Device-Id"];
		[mreq setValue:gsaDevId forHTTPHeaderField:@"X-Apple-I-Provisioning-Device-Id"];
		if (isIcloud) {
			[mreq setValue:gsaDevId forHTTPHeaderField:@"Device-UDID"];
			[mreq setValue:gsaDevId forHTTPHeaderField:@"X-Apple-Device-Id"];
			if ([mreq valueForHTTPHeaderField:@"X-Client-UDID"] != nil) {
				[mreq setValue:gsaDevId forHTTPHeaderField:@"X-Client-UDID"];
			}
		}
		if (gsaLu.length > 0) {
			[mreq setValue:gsaLu forHTTPHeaderField:@"X-Apple-I-MD-LU"];
		}
		if (!isIcloud || __atomic_fetch_add(&g_icloud_align_log_cnt, 1u, __ATOMIC_RELAXED) < 20u) {
			rw_gsa_diag_append(hook_name, reqUrlStr.UTF8String, NULL, 0, 1);
		}
	}
}

/* NSMutableURLRequest (AuthKit) -ak_addAnisetteHeaders: injects paired MD/MD-M/RINFO/LU/SRL/Client-Info */
static void (*orig_ak_add_anisette_hdrs)(id, SEL);
static void
hook_ak_add_anisette_hdrs(id self, SEL _cmd)
{
	if (rw_anisette_configured_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]]) {
		NSMutableURLRequest *mreq = (NSMutableURLRequest *)self;
		NSString *reqUrlStr = mreq.URL.absoluteString;
		bool wantAlign = (reqUrlStr != nil && rw_url_wants_aligned_identity(reqUrlStr.UTF8String));
		NSDictionary *hdrs = rw_fetch_anisette_headers_ex(wantAlign);
		if (hdrs != nil) {
			for (NSString *k in hdrs) {
				if (![k isKindOfClass:[NSString class]] || rw_hdr_is_redwood_internal(k.UTF8String)) {
					continue;
				}
				id v = hdrs[k];
				if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
					[mreq setValue:(NSString *)v forHTTPHeaderField:k];
				}
			}
			if (wantAlign) {
				rw_apply_gsa_identity_to_mreq(mreq, hdrs, "ak_addAnisette");
			}
			return;
		}
	}
	if (orig_ak_add_anisette_hdrs != NULL) {
		orig_ak_add_anisette_hdrs(self, _cmd);
	}
}

/*
 * NSMutableURLRequest (AuthKit) GSA/iCloud identity alignment hooks for
 * AKAppleIDServerResourceLoadDelegate & iCloudQuota (p158-quota.icloud.com).
 * Strictly no-op on AppStore / appstored / non-iCloud hosts.
 */
static void (*orig_ak_add_attest_hdrs)(id, SEL);
static void
hook_ak_add_attest_hdrs(id self, SEL _cmd)
{
	if (orig_ak_add_attest_hdrs != NULL) {
		orig_ak_add_attest_hdrs(self, _cmd);
	}
	if (rw_anisette_configured_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]]) {
		NSMutableURLRequest *mreq = (NSMutableURLRequest *)self;
		NSString *reqUrlStr = mreq.URL.absoluteString;
		if (reqUrlStr != nil && rw_url_wants_aligned_identity(reqUrlStr.UTF8String)) {
			NSDictionary *hdrs = rw_fetch_anisette_headers_ex(true);
			if (hdrs != nil) {
				static NSString *const kAttAniKeys[] = {
					@"X-Apple-I-MD", @"X-Apple-I-MD-M",
					@"X-Apple-I-MD-RINFO", @"X-Apple-I-MD-LU",
				};
				for (size_t i = 0; i < sizeof(kAttAniKeys) / sizeof(kAttAniKeys[0]); i++) {
					id v = hdrs[kAttAniKeys[i]];
					if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
						[mreq setValue:(NSString *)v forHTTPHeaderField:kAttAniKeys[i]];
					}
				}
				rw_apply_gsa_identity_to_mreq(mreq, hdrs, "ak_addAttest");
			}
		}
	}
}

static void (*orig_ak_add_client_info_hdr)(id, SEL);
static void
hook_ak_add_client_info_hdr(id self, SEL _cmd)
{
	if (orig_ak_add_client_info_hdr != NULL) {
		orig_ak_add_client_info_hdr(self, _cmd);
	}
	if (rw_anisette_configured_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]]) {
		NSMutableURLRequest *mreq = (NSMutableURLRequest *)self;
		NSString *reqUrlStr = mreq.URL.absoluteString;
		if (reqUrlStr != nil && rw_url_wants_aligned_identity(reqUrlStr.UTF8String)) {
			NSString *gsaCi = nil;
			if (rw_get_cached_gsa_identity(&gsaCi, NULL, NULL) && gsaCi.length > 0) {
				[mreq setValue:gsaCi forHTTPHeaderField:@"X-MMe-Client-Info"];
				if (!rw_url_is_icloud_host(reqUrlStr.UTF8String) ||
				    __atomic_fetch_add(&g_icloud_align_log_cnt, 1u, __ATOMIC_RELAXED) < 20u) {
					rw_gsa_diag_append("ak_addClientInfo", reqUrlStr.UTF8String, NULL, 0, 1);
				}
			}
		}
	}
}

static void (*orig_ak_add_device_udid_hdr)(id, SEL);
static void
hook_ak_add_device_udid_hdr(id self, SEL _cmd)
{
	if (orig_ak_add_device_udid_hdr != NULL) {
		orig_ak_add_device_udid_hdr(self, _cmd);
	}
	if (rw_anisette_configured_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]]) {
		NSMutableURLRequest *mreq = (NSMutableURLRequest *)self;
		NSString *reqUrlStr = mreq.URL.absoluteString;
		if (reqUrlStr != nil && rw_url_wants_aligned_identity(reqUrlStr.UTF8String)) {
			rw_apply_gsa_identity_to_mreq(mreq, nil, "ak_addDeviceUDID");
		}
	}
}

static void (*orig_ak_add_prov_udid_hdr)(id, SEL);
static void
hook_ak_add_prov_udid_hdr(id self, SEL _cmd)
{
	if (orig_ak_add_prov_udid_hdr != NULL) {
		orig_ak_add_prov_udid_hdr(self, _cmd);
	}
	if (rw_anisette_configured_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]]) {
		NSMutableURLRequest *mreq = (NSMutableURLRequest *)self;
		NSString *reqUrlStr = mreq.URL.absoluteString;
		if (reqUrlStr != nil && rw_url_wants_aligned_identity(reqUrlStr.UTF8String)) {
			NSString *gsaDevId = nil;
			if (rw_get_cached_gsa_identity(NULL, &gsaDevId, NULL) && gsaDevId.length > 0) {
				[mreq setValue:gsaDevId forHTTPHeaderField:@"X-Apple-I-Provisioning-Device-Id"];
				if (!rw_url_is_icloud_host(reqUrlStr.UTF8String) ||
				    __atomic_fetch_add(&g_icloud_align_log_cnt, 1u, __ATOMIC_RELAXED) < 20u) {
					rw_gsa_diag_append("ak_addProvUDID", reqUrlStr.UTF8String, NULL, 0, 1);
				}
			}
		}
	}
}

static void
rw_dict_set_key_ci(NSMutableDictionary *dict, NSString *key, id val)
{
	if (dict == nil || key == nil) {
		return;
	}
	NSMutableArray<NSString *> *dups = nil;
	for (id ek in dict) {
		if ([ek isKindOfClass:[NSString class]] &&
		    [(NSString *)ek caseInsensitiveCompare:key] == NSOrderedSame &&
		    ![(NSString *)ek isEqualToString:key]) {
			if (dups == nil) {
				dups = [NSMutableArray arrayWithCapacity:2];
			}
			[dups addObject:(NSString *)ek];
		}
	}
	for (NSString *dk in dups) {
		[dict removeObjectForKey:dk];
	}
	if (val != nil) {
		dict[key] = val;
	}
}

/*
 * AppleIDAuthSupport.framework AIASSession GsService2 identity alignment (strictly akd-only).
 * 23G90 akd sends SRP init/complete requests through -[AIASSession requestWithURL:data:clientInfo:...]
 * to https://gsa.apple.com/grandslam/GsService2. Apple GSA enforces that both HTTP headers
 * (X-MMe-Client-Info, X-Mme-Device-Id) and Request.cpd match the ADI provisioning identity from
 * redwood_anisetted (otherwise returning ec=-22410 or ec=-80044). Scoped strictly to g_is_akd +
 * gsa.apple.com/grandslam/... so AppStore/appstored/setup.icloud.com preserve native iOS headers.
 */
static id (*orig_aias_req_with_url)(id, SEL, id, id, id, id, id, id, id, id);
static _Thread_local int t_in_aias_hook = 0;
static uint32_t g_aias_gsa_log_cnt = 0;

static id
hook_aias_request_with_url(id self, SEL _cmd, id url, id data, id clientInfo,
    id proxiedClientInfo, id companionClientInfo, id teamId, id clientId, id additionalHeaders)
{
	id (*orig_fn)(id, SEL, id, id, id, id, id, id, id, id) =
	    __atomic_load_n(&orig_aias_req_with_url, __ATOMIC_ACQUIRE);
	id effData = data;
	id effClientInfo = clientInfo;
	id effAddHdrs = additionalHeaders;

	if (t_in_aias_hook == 0 && g_is_akd && rw_anisette_configured_url() != nil &&
	    [url isKindOfClass:[NSURL class]]) {
		NSString *urlStr = [(NSURL *)url absoluteString];
		if (urlStr != nil && rw_url_is_gsa_host(urlStr.UTF8String)) {
			t_in_aias_hook++;
			NSDictionary *hdrs = rw_fetch_anisette_headers_ex(true);
			id gsaCi = hdrs[@"X-Redwood-GSA-Client-Info"];
			id gsaDevId = hdrs[@"X-Redwood-GSA-Device-Id"];
			const char *opCstr = NULL;
			if ([data isKindOfClass:[NSDictionary class]]) {
				id oObj = [(NSDictionary *)data objectForKey:@"o"];
				if ([oObj isKindOfClass:[NSString class]]) {
					opCstr = [(NSString *)oObj UTF8String];
				}
			}
			if ([gsaCi isKindOfClass:[NSString class]] && [(NSString *)gsaCi length] > 0 &&
			    [gsaDevId isKindOfClass:[NSString class]] && [(NSString *)gsaDevId length] > 0) {
				effClientInfo = gsaCi;

				NSMutableDictionary *mHdrs = [additionalHeaders isKindOfClass:[NSDictionary class]]
				    ? [(NSDictionary *)additionalHeaders mutableCopy]
				    : [NSMutableDictionary dictionaryWithCapacity:8];
				rw_dict_set_key_ci(mHdrs, @"X-MMe-Client-Info", gsaCi);
				rw_dict_set_key_ci(mHdrs, @"X-Mme-Device-Id", gsaDevId);
				if (mHdrs[@"X-Apple-I-Provisioning-Device-Id"] != nil) {
					rw_dict_set_key_ci(mHdrs, @"X-Apple-I-Provisioning-Device-Id", gsaDevId);
				}
				static NSString *const kGsaAniKeys[] = {
					@"X-Apple-I-MD", @"X-Apple-I-MD-M",
					@"X-Apple-I-MD-RINFO", @"X-Apple-I-MD-LU",
				};
				for (size_t i = 0; i < sizeof(kGsaAniKeys) / sizeof(kGsaAniKeys[0]); i++) {
					id v = hdrs[kGsaAniKeys[i]];
					if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
						rw_dict_set_key_ci(mHdrs, kGsaAniKeys[i], v);
					}
				}
				effAddHdrs = [mHdrs copy];

				bool hasCpd = false;
				if ([data isKindOfClass:[NSDictionary class]]) {
					NSDictionary *dataDict = (NSDictionary *)data;
					id cpdObj = dataDict[@"cpd"];
					if ([cpdObj isKindOfClass:[NSDictionary class]]) {
						hasCpd = true;
						NSMutableDictionary *mData = [dataDict mutableCopy];
						NSMutableDictionary *mCpd = [(NSDictionary *)cpdObj mutableCopy];
						rw_dict_set_key_ci(mCpd, @"X-Mme-Device-Id", gsaDevId);
						if (mCpd[@"X-MMe-Client-Info"] != nil) {
							rw_dict_set_key_ci(mCpd, @"X-MMe-Client-Info", gsaCi);
						}
						if (mCpd[@"X-Apple-I-Provisioning-Device-Id"] != nil) {
							rw_dict_set_key_ci(mCpd, @"X-Apple-I-Provisioning-Device-Id", gsaDevId);
						}
						for (size_t i = 0; i < sizeof(kGsaAniKeys) / sizeof(kGsaAniKeys[0]); i++) {
							NSString *k = kGsaAniKeys[i];
							id v = hdrs[k];
							if (![v isKindOfClass:[NSString class]] || [(NSString *)v length] == 0) {
								continue;
							}
							if ([k isEqualToString:@"X-Apple-I-MD-RINFO"] &&
							    [mCpd[k] isKindOfClass:[NSNumber class]]) {
								uint64_t rv = rw_anisette_parse_rinfo([(NSString *)v UTF8String]);
								rw_dict_set_key_ci(mCpd, k, @(rv));
							} else {
								rw_dict_set_key_ci(mCpd, k, v);
							}
						}
						mData[@"cpd"] = [mCpd copy];
						effData = [mData copy];
					}
				}
				rw_gsa_diag_append("AIASSession", urlStr.UTF8String, opCstr, hasCpd ? 1 : 0, 1);
				if (__atomic_fetch_add(&g_aias_gsa_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
					rw_log("redwood_store[%s]: AIASSession aligned GSA identity (has_cpd=%d)\n",
					    g_proc, hasCpd ? 1 : 0);
				}
			} else {
				rw_gsa_diag_append("AIASSession", urlStr.UTF8String, opCstr, 0, 0);
			}
			t_in_aias_hook--;
		}
	}
	return orig_fn != NULL
	    ? orig_fn(self, _cmd, url, effData, effClientInfo, proxiedClientInfo,
	          companionClientInfo, teamId, clientId, effAddHdrs)
	    : nil;
}

/*
 * akd: -[AKAppleIDPushHelperService _publicAPSToken] fast-nil guard.
 * 23G90 akd (0x100195ea4 / sub_1001964d8) calls dispatch_sync(_pushServiceQueue, ...) and
 * waits up to AKTimeout (30s) on _apsTokenSemaphore whenever _apsConnection != nil and
 * [_apsConnection publicToken] == nil. Probe [_apsConnection publicToken] on _pushServiceQueue:
 * if non-nil, pass through 100% to orig (zero regression if APNs works); if nil, return nil
 * immediately (identical return value to post-30s timeout without touching AKTimeout).
 */
static NSData *(*orig_ak_public_aps_token)(id, SEL);
static _Thread_local int t_in_ak_aps_probe = 0;
static uint32_t g_ak_aps_skip_log_cnt = 0;

static NSData *
hook_ak_public_aps_token(id self, SEL _cmd)
{
	if (t_in_ak_aps_probe > 0 || self == nil) {
		return orig_ak_public_aps_token != NULL ? orig_ak_public_aps_token(self, _cmd) : nil;
	}
	Class cls = object_getClass(self);
	Ivar q_ivar = cls != Nil ? class_getInstanceVariable(cls, "_pushServiceQueue") : NULL;
	Ivar conn_ivar = cls != Nil ? class_getInstanceVariable(cls, "_apsConnection") : NULL;
	bool has_ivars = (q_ivar != NULL && conn_ivar != NULL &&
	    ivar_getOffset(q_ivar) > 0 && ivar_getOffset(conn_ivar) > 0);
	if (!has_ivars) {
		return orig_ak_public_aps_token != NULL ? orig_ak_public_aps_token(self, _cmd) : nil;
	}
	id q_obj = object_getIvar(self, q_ivar);
	if (q_obj == nil) {
		return orig_ak_public_aps_token != NULL ? orig_ak_public_aps_token(self, _cmd) : nil;
	}
	dispatch_queue_t q = (dispatch_queue_t)q_obj;
	__block bool has_conn = false;
	__block bool has_tok = false;
	SEL pub_sel = sel_registerName("publicToken");

	t_in_ak_aps_probe++;
	const char *cur_lbl = dispatch_queue_get_label(DISPATCH_CURRENT_QUEUE_LABEL);
	const char *q_lbl = dispatch_queue_get_label(q);
	if (cur_lbl != NULL && q_lbl != NULL && q_lbl[0] != '\0' && strcmp(cur_lbl, q_lbl) == 0) {
		id conn = object_getIvar(self, conn_ivar);
		has_conn = (conn != nil);
		if (conn != nil && [conn respondsToSelector:pub_sel]) {
			NSData *tok = ((NSData *(*)(id, SEL))objc_msgSend)(conn, pub_sel);
			has_tok = (tok != nil);
		}
	} else {
		dispatch_sync(q, ^{
			id conn = object_getIvar(self, conn_ivar);
			has_conn = (conn != nil);
			if (conn != nil && [conn respondsToSelector:pub_sel]) {
				NSData *tok = ((NSData *(*)(id, SEL))objc_msgSend)(conn, pub_sel);
				has_tok = (tok != nil);
			}
		});
	}
	t_in_ak_aps_probe--;

	if (rw_akd_aps_token_decide(false, true, true, has_conn, has_tok) == RW_APS_ACTION_PASSTHROUGH) {
		return orig_ak_public_aps_token != NULL ? orig_ak_public_aps_token(self, _cmd) : nil;
	}
	if (__atomic_fetch_add(&g_ak_aps_skip_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
		rw_log("redwood_store[akd]: _publicAPSToken fast-nil (conn=%d, skip 30s APSTokenPopulate wait)\n",
		    has_conn ? 1 : 0);
	}
	return nil;
}

/*
 * akd: -[AKAppleIDPushHelperService _shouldProcessPushMessage:withAccount:] (0x1001976ec).
 * With native standalone APNs active on non-SEP hardware, Apple delivers 2FA login-code push
 * notifications (command == 0x64 / 100) to this device. Approving the prompt calls
 * +[AKAppleIDCodeGenerator generateLoginCode:] -> com.apple.adid (ADIGenerateOTPCode), which
 * always fails -45017 -> AKAnisetteError -8004 ("Unable to generate verification code").
 * Suppress ONLY command == 100 via Apple's native gate so FollowUp/device-list/PCS/circle
 * pushes pass through untouched while 2FA approval cleanly stays on real trusted devices/SMS.
 */
static BOOL (*orig_ak_should_process_push)(id, SEL, id, id);
static uint32_t g_ak_push_suppress_log_cnt = 0;

static BOOL
hook_ak_should_process_push(id self, SEL _cmd, id message, id account)
{
	if (g_is_akd && message != nil) {
		SEL cmd_sel = sel_registerName("command");
		if ([message respondsToSelector:cmd_sel]) {
			uint64_t cmd = ((NSUInteger (*)(id, SEL))objc_msgSend)(message, cmd_sel);
			if (rw_ak_push_should_suppress_cmd(rw_anisette_configured_url() != nil, cmd)) {
				if (__atomic_fetch_add(&g_ak_push_suppress_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
					rw_log("redwood_store[akd]: suppress 2FA login-code push cmd=%llu (non-SEP adid unavailable)\n",
					    (unsigned long long)cmd);
				}
				rw_gsa_diag_append("push_suppress", "akd/push/login_code", "none", 0, 1);
				return NO;
			}
		}
	}
	BOOL (*orig_fn)(id, SEL, id, id) = __atomic_load_n(&orig_ak_should_process_push, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd, message, account) : NO;
}

/*
 * Stage 1 APNs Token injection for -[AKAppleIDPushHelperService publicAPSTokenString].
 * Reads /private/var/hakios_sapd/apns_token.txt (0644, 64..128 even hex chars) with a
 * short 5s monotonic TTL cache. When absent or invalid, transparently delegates to orig
 * without ever fabricating an invalid token string.
 */
static pthread_mutex_t g_apns_tok_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_apns_tok_cached_at_ms = 0LL;
static bool g_apns_tok_valid = false;
static char g_apns_tok_buf[RW_APNS_TOKEN_MAX_HEX + 1u];
static uint32_t g_apns_tok_log_cnt = 0;

static bool
rw_read_cached_apns_token(char *out, size_t cap)
{
	if (out == NULL || cap <= RW_APNS_TOKEN_MAX_HEX) {
		return false;
	}
	out[0] = '\0';
	int64_t now_ms = rw_monotonic_ms();
	pthread_mutex_lock(&g_apns_tok_mu);
	if (rw_cache_is_fresh(g_apns_tok_cached_at_ms, now_ms, RW_APNS_TOKEN_CACHE_TTL_MS)) {
		bool ok = g_apns_tok_valid;
		if (ok) {
			strlcpy(out, g_apns_tok_buf, cap);
		}
		pthread_mutex_unlock(&g_apns_tok_mu);
		return ok;
	}
	pthread_mutex_unlock(&g_apns_tok_mu);

	char parsed[RW_APNS_TOKEN_MAX_HEX + 1u];
	parsed[0] = '\0';
	bool valid = false;
	int fd = rw_open_retry(RW_APNS_TOKEN_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd >= 0) {
		struct stat st;
		if (fstat(fd, &st) == 0 &&
		    rw_apns_token_validate_stat((uint32_t)st.st_mode, (int64_t)st.st_size)) {
			char raw[RW_APNS_TOKEN_MAX_FILE_BYTES + 1];
			ssize_t n;
			do {
				n = read(fd, raw, (size_t)RW_APNS_TOKEN_MAX_FILE_BYTES);
			} while (n < 0 && errno == EINTR);
			if (n > 0) {
				raw[n] = '\0';
				valid = rw_apns_parse_token_hex(raw, parsed, sizeof(parsed));
			}
		}
		close(fd);
	}

	pthread_mutex_lock(&g_apns_tok_mu);
	g_apns_tok_cached_at_ms = now_ms;
	g_apns_tok_valid = valid;
	if (valid) {
		strlcpy(g_apns_tok_buf, parsed, sizeof(g_apns_tok_buf));
		strlcpy(out, parsed, cap);
	} else {
		g_apns_tok_buf[0] = '\0';
	}
	pthread_mutex_unlock(&g_apns_tok_mu);
	return valid;
}

static NSString *(*orig_ak_public_aps_token_string)(id, SEL);
static NSString *
hook_ak_public_aps_token_string(id self, SEL _cmd)
{
	char tok[RW_APNS_TOKEN_MAX_HEX + 1u];
	if (rw_read_cached_apns_token(tok, sizeof(tok))) {
		NSString *nsTok = [NSString stringWithUTF8String:tok];
		if (nsTok != nil && nsTok.length >= RW_APNS_TOKEN_MIN_HEX) {
			if (__atomic_fetch_add(&g_apns_tok_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
				rw_log("redwood_store[%s]: AKAppleIDPushHelperService publicAPSTokenString -> file (len=%lu)\n",
				    g_proc, (unsigned long)nsTok.length);
			}
			return nsTok;
		}
	}
	NSString *(*orig_fn)(id, SEL) = __atomic_load_n(&orig_ak_public_aps_token_string, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd) : nil;
}

/*
 * AppleAccount (Preferences / appleaccountd / accountsd):
 * 23G90 -[AADeviceProvisioningSession deviceProvisioningInfo] (0x1b953417c) calls static
 * CoreADI _qi864985u0 in-process and returns @{@"mid_data": b64NSString, @"otp_data": b64NSString}
 * consumed by addProvisioningInfoToURLRequest:sendEmptyValues: (X-Apple-MD-M / X-Apple-MD) and
 * addProvisioningInfoToAARequest:withFallback:. Relay paired GSA MID/OTP when opt-in enabled.
 */
static NSDictionary *(*orig_aa_dev_prov_info)(id, SEL);
static uint32_t g_aa_prov_log_cnt = 0;

static NSDictionary *
hook_aa_dev_prov_info(id self, SEL _cmd)
{
	bool enabled = (rw_anisette_configured_url() != nil);
	if (!enabled) {
		return orig_aa_dev_prov_info != NULL ? orig_aa_dev_prov_info(self, _cmd) : nil;
	}
	Class cls = object_getClass(self);
	Ivar dsid_ivar = cls != Nil ? class_getInstanceVariable(cls, "_dsid") : NULL;
	bool has_dsid_ivar = (dsid_ivar != NULL && ivar_getOffset(dsid_ivar) > 0);
	bool dsid_nonnil = has_dsid_ivar ? (object_getIvar(self, dsid_ivar) != nil) : true;
	if (has_dsid_ivar && !dsid_nonnil) {
		return nil;
	}
	NSDictionary *hdrs = rw_fetch_anisette_headers();
	NSString *mid = [hdrs[@"X-Apple-I-MD-M"] isKindOfClass:[NSString class]] ? hdrs[@"X-Apple-I-MD-M"] : nil;
	NSString *otp = [hdrs[@"X-Apple-I-MD"] isKindOfClass:[NSString class]] ? hdrs[@"X-Apple-I-MD"] : nil;
	rw_aa_prov_action_t act = rw_aa_dev_prov_decide(enabled, has_dsid_ivar, dsid_nonnil,
	    mid != nil ? (size_t)mid.length : 0, otp != nil ? (size_t)otp.length : 0);
	if (act == RW_AA_PROV_NIL_NO_DSID) {
		return nil;
	}
	if (act == RW_AA_PROV_RELAY_DICT) {
		if (__atomic_fetch_add(&g_aa_prov_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("redwood_store[%s]: AADeviceProvisioningSession relay OK (mid_len=%lu otp_len=%lu)\n",
			    g_proc, (unsigned long)mid.length, (unsigned long)otp.length);
		}
		return @{
			@"mid_data": mid,
			@"otp_data": otp,
		};
	}
	return orig_aa_dev_prov_info != NULL ? orig_aa_dev_prov_info(self, _cmd) : nil;
}

/*
 * Stage 1 AAAbsintheSigner diagnostic observer + optional loopback NAC signer bridge
 * (Preferences / appleaccountd only). Default OFF: activates only when root-owned
 * /private/var/hakios_sapd/nac_signer.conf explicitly configures 127.0.0.1:<port> + nonce.
 * Never logs account identifiers, passwords, nonces, request bodies, or raw signatures.
 */
static pthread_mutex_t g_nac_conf_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_nac_conf_cached_at_ms = 0LL;
static rw_nac_signer_conf_t g_nac_conf_cache;
static pthread_mutex_t g_nac_cb_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_backoff_state_t g_nac_cb = { 0u, 0LL };
static uint64_t g_nac_req_seq = 0ULL;
static uint32_t g_nac_diag_log_cnt = 0;

static void
rw_read_cached_nac_conf(rw_nac_signer_conf_t *out)
{
	if (out == NULL) {
		return;
	}
	memset(out, 0, sizeof(*out));
	int64_t now_ms = rw_monotonic_ms();
	pthread_mutex_lock(&g_nac_conf_mu);
	if (rw_cache_is_fresh(g_nac_conf_cached_at_ms, now_ms, RW_NAC_SIGNER_CONF_CACHE_MS)) {
		*out = g_nac_conf_cache;
		pthread_mutex_unlock(&g_nac_conf_mu);
		return;
	}
	pthread_mutex_unlock(&g_nac_conf_mu);

	rw_nac_signer_conf_t parsed;
	memset(&parsed, 0, sizeof(parsed));
	int fd = rw_open_retry(RW_NAC_SIGNER_CONF_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd >= 0) {
		struct stat st;
		if (fstat(fd, &st) == 0 &&
		    rw_nac_conf_validate_stat((uint32_t)st.st_mode, (uint32_t)st.st_uid, (int64_t)st.st_size)) {
			char raw[RW_NAC_SIGNER_CONF_MAX_BYTES + 1];
			ssize_t n;
			do {
				n = read(fd, raw, (size_t)RW_NAC_SIGNER_CONF_MAX_BYTES);
			} while (n < 0 && errno == EINTR);
			if (n > 0) {
				raw[n] = '\0';
				(void)rw_nac_signer_parse_conf(raw, (size_t)n, &parsed);
			}
		}
		close(fd);
	}

	pthread_mutex_lock(&g_nac_conf_mu);
	g_nac_conf_cached_at_ms = now_ms;
	g_nac_conf_cache = parsed;
	*out = parsed;
	pthread_mutex_unlock(&g_nac_conf_mu);
}

static bool
rw_nac_read_all(int fd, void *buf, size_t len)
{
	uint8_t *p = (uint8_t *)buf;
	size_t off = 0u;
	while (off < len) {
		ssize_t nr = read(fd, p + off, len - off);
		if (nr < 0 && errno == EINTR) {
			continue;
		}
		if (nr <= 0) {
			return false;
		}
		off += (size_t)nr;
	}
	return true;
}

static bool
rw_nac_write_all(int fd, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	size_t off = 0u;
	while (off < len) {
		ssize_t nw = write(fd, p + off, len - off);
		if (nw < 0 && errno == EINTR) {
			continue;
		}
		if (nw <= 0) {
			return false;
		}
		off += (size_t)nw;
	}
	return true;
}

static NSData *
rw_nac_bridge_sign(const rw_nac_signer_conf_t *conf, NSData *body)
{
	if (conf == NULL || !conf->bridge_enabled || conf->port == 0u || conf->nonce[0] == '\0' ||
	    body == nil || body.length == 0u || body.length > RW_NAC_SIGNER_MAX_BODY_BYTES) {
		return nil;
	}
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		return nil;
	}
	int one = 1;
	(void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
	int flags = fcntl(fd, F_GETFL, 0);
	if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
		close(fd);
		return nil;
	}

	struct sockaddr_in addr;
	memset(&addr, 0, sizeof(addr));
	addr.sin_len = sizeof(addr);
	addr.sin_family = AF_INET;
	addr.sin_port = htons(conf->port);
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
	if (rc != 0) {
		if (errno != EINPROGRESS) {
			close(fd);
			return nil;
		}
		struct pollfd pfd;
		pfd.fd = fd;
		pfd.events = POLLOUT;
		pfd.revents = 0;
		int pr;
		do {
			pr = poll(&pfd, 1, 2000);
		} while (pr < 0 && errno == EINTR);
		int so_err = 0;
		socklen_t so_len = sizeof(so_err);
		if (pr <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0 || so_err != 0) {
			close(fd);
			return nil;
		}
	}
	if (fcntl(fd, F_SETFL, flags) != 0) {
		close(fd);
		return nil;
	}
	struct timeval snd_tv = { 4, 0 };
	struct timeval rcv_tv = { 8, 0 };
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &snd_tv, sizeof(snd_tv));
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rcv_tv, sizeof(rcv_tv));

	uint64_t req_id = __atomic_add_fetch(&g_nac_req_seq, 1ULL, __ATOMIC_RELAXED);
	NSString *nonceStr = [NSString stringWithUTF8String:conf->nonce];
	NSString *bodyEnc = [body base64EncodedStringWithOptions:0];
	if (nonceStr == nil || bodyEnc == nil) {
		close(fd);
		return nil;
	}
	NSDictionary *reqObj = @{
		@"op": @"nac-sign",
		@"nonce": nonceStr,
		@"request": @(req_id),
		@"body": bodyEnc,
	};
	NSData *wireReq = [NSJSONSerialization dataWithJSONObject:reqObj options:0 error:nil];
	if (wireReq == nil || wireReq.length == 0u || wireReq.length > 1500000u) {
		close(fd);
		return nil;
	}
	uint32_t reqLenNet = htonl((uint32_t)wireReq.length);
	if (!rw_nac_write_all(fd, &reqLenNet, sizeof(reqLenNet)) ||
	    !rw_nac_write_all(fd, wireReq.bytes, wireReq.length)) {
		close(fd);
		return nil;
	}

	uint32_t repLenNet = 0u;
	if (!rw_nac_read_all(fd, &repLenNet, sizeof(repLenNet))) {
		close(fd);
		return nil;
	}
	uint32_t repLen = ntohl(repLenNet);
	if (repLen == 0u || repLen > RW_NAC_SIGNER_MAX_REPLY_BYTES) {
		close(fd);
		return nil;
	}
	NSMutableData *wireRep = [NSMutableData dataWithLength:repLen];
	if (wireRep == nil || !rw_nac_read_all(fd, wireRep.mutableBytes, repLen)) {
		close(fd);
		return nil;
	}
	close(fd);

	id parsed = [NSJSONSerialization JSONObjectWithData:wireRep options:0 error:nil];
	if (![parsed isKindOfClass:[NSDictionary class]]) {
		return nil;
	}
	NSDictionary *rep = (NSDictionary *)parsed;
	id repNonce = rep[@"nonce"];
	id repReq = rep[@"request"];
	id repSig = rep[@"signature"];
	if (![repNonce isKindOfClass:[NSString class]] || ![(NSString *)repNonce isEqualToString:nonceStr] ||
	    ![repReq isKindOfClass:[NSNumber class]] || [(NSNumber *)repReq unsignedLongLongValue] != req_id ||
	    ![repSig isKindOfClass:[NSString class]] || [(NSString *)repSig length] == 0u) {
		return nil;
	}
	NSData *outSig = [[NSData alloc] initWithBase64EncodedString:(NSString *)repSig options:0];
	if (outSig == nil || outSig.length == 0u || outSig.length > 16384u) {
		return nil;
	}
	return outSig;
}

static void (*orig_aa_absinthe_signer_sig)(id, SEL, NSData *, void (^)(NSData *, NSError *));
static void
hook_aa_absinthe_signer_sig(id self, SEL _cmd, NSData *data, void (^completion)(NSData *, NSError *))
{
	void (*orig_fn)(id, SEL, NSData *, void (^)(NSData *, NSError *)) =
	    __atomic_load_n(&orig_aa_absinthe_signer_sig, __ATOMIC_ACQUIRE);
	rw_nac_signer_conf_t conf;
	rw_read_cached_nac_conf(&conf);
	bool diag = conf.diag_enabled || g_store_verbose;
	size_t in_len = [data isKindOfClass:[NSData class]] ? (size_t)data.length : 0u;

	if (conf.bridge_enabled && completion != nil &&
	    [data isKindOfClass:[NSData class]] && in_len > 0u && in_len <= RW_NAC_SIGNER_MAX_BODY_BYTES &&
	    !rw_cb_is_open(&g_nac_cb_mu, &g_nac_cb)) {
		void (^cb)(NSData *, NSError *) = [completion copy];
		NSData *bodyCopy = [data copy];
		rw_nac_signer_conf_t confCopy = conf;
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			@autoreleasepool {
				NSData *outSig = rw_nac_bridge_sign(&confCopy, bodyCopy);
				if (outSig != nil) {
					rw_cb_ok(&g_nac_cb_mu, &g_nac_cb);
					rw_aa_login_diag_append("AAAbsintheBridge", "absinthe_sign",
					    1L, (long)in_len, (int)outSig.length);
					if (diag && __atomic_fetch_add(&g_nac_diag_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
						rw_log("redwood_store[%s]: AAAbsintheSigner bridge OK (in_len=%zu out_len=%lu)\n",
						    g_proc, in_len, (unsigned long)outSig.length);
					}
					cb(outSig, nil);
					return;
				}
				rw_cb_fail(&g_nac_cb_mu, &g_nac_cb, 2000LL, 15000LL);
				rw_aa_login_diag_append("AAAbsintheBridge", "absinthe_sign",
				    0L, (long)in_len, 0);
				if (diag && __atomic_fetch_add(&g_nac_diag_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
					rw_log("redwood_store[%s]: AAAbsintheSigner bridge unavailable/timeout -> orig fallback (in_len=%zu)\n",
					    g_proc, in_len);
				}
				if (orig_fn != NULL) {
					orig_fn(self, _cmd, bodyCopy, cb);
				} else {
					cb(nil, nil);
				}
			}
		});
		return;
	}

	if (rw_aa_absinthe_signer_should_skip_local(g_proc, rw_anisette_configured_url() != nil,
	        completion != nil, conf.bridge_enabled)) {
		if (diag && __atomic_fetch_add(&g_nac_diag_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
			rw_log("redwood_store[%s]: AAAbsintheSigner skip local Absinthe (in_len=%zu)\n",
			    g_proc, in_len);
		}
		void (^cb)(NSData *, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			cb(nil, nil);
		});
		return;
	}

	if (diag && completion != nil && orig_fn != NULL) {
		void (^orig_cb)(NSData *, NSError *) = [completion copy];
		orig_fn(self, _cmd, data, ^(NSData *sigOut, NSError *errOut) {
			if (__atomic_fetch_add(&g_nac_diag_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
				const char *edom = (errOut != nil && errOut.domain != nil && errOut.domain.UTF8String != NULL)
				    ? errOut.domain.UTF8String : "none";
				long ecode = errOut != nil ? (long)errOut.code : 0L;
				unsigned long slen = [sigOut isKindOfClass:[NSData class]] ? (unsigned long)sigOut.length : 0UL;
				rw_log("redwood_store[%s]: AAAbsintheSigner orig done (in_len=%zu sig_len=%lu err=%s:%ld)\n",
				    g_proc, in_len, slen, edom, ecode);
			}
			orig_cb(sigOut, errOut);
		});
		return;
	}

	if (orig_fn != NULL) {
		orig_fn(self, _cmd, data, completion);
	}
}

/*
 * AppleAccount (Preferences / appleaccountd / accountsd):
 * 23G90 -[AAURLSessionContext _additionalAbsintheHeadersForData:withFlowID:completion:] (0x1b950dfd0)
 * runs in-process static NAC _KxmB0CKvgWt (fails -42184) and its callback (0x1b950e0b8) injects
 * poison header X-MMe-Nas-E: -42184. Caller's completion block_invoke_2 (0x1b950de68) calls
 * dispatch_sync(self->_signingQueue, ...), so invoke completion(nil, nil) asynchronously to
 * guarantee zero deadlock while cleanly omitting X-MMe-Nas-E.
 * When loopback nac_signer.conf bridge is explicitly active in Preferences/appleaccountd,
 * allow execution to proceed into hooked -[AAAbsintheSigner signatureForData:completion:].
 */
static void (*orig_aa_absinthe_hdrs)(id, SEL, id, id, void (^)(NSDictionary *, NSError *));
static uint32_t g_aa_absinthe_log_cnt = 0;

static void
hook_aa_absinthe_hdrs(id self, SEL _cmd, id data, id flowID, void (^completion)(NSDictionary *, NSError *))
{
	bool nac_bridge_active = false;
	if (rw_proc_wants_nac_signer_hooks(g_proc)) {
		rw_nac_signer_conf_t nac_conf;
		rw_read_cached_nac_conf(&nac_conf);
		nac_bridge_active = nac_conf.bridge_enabled;
	}
	if (rw_aa_should_skip_absinthe_ex(rw_anisette_configured_url() != nil, completion != nil, nac_bridge_active)) {
		if (__atomic_fetch_add(&g_aa_absinthe_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("redwood_store[%s]: AAURLSessionContext skip local Absinthe (omit X-MMe-Nas-E)\n",
			    g_proc);
		}
		void (^cb)(NSDictionary *, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			cb(nil, nil);
		});
		return;
	}
	if (orig_aa_absinthe_hdrs != NULL) {
		orig_aa_absinthe_hdrs(self, _cmd, data, flowID, completion);
	}
}

/*
 * Zero-PII observer for 23G90 -[AALoginAccountResponse _parseResponse:responseBody:]
 * (0x1b94f95fc: (NSInteger httpStatus, NSDictionary *responseBody) -> void).
 * Records only allowlisted endpoint label, HTTP status, numeric plist status, and
 * whether loopback NAC bridge is configured; never reads or logs credentials/PII.
 */
static void (*orig_aa_login_acct_parse)(id, SEL, NSInteger, id);
static void
hook_aa_login_acct_parse(id self, SEL _cmd, NSInteger httpStatus, id responseBody)
{
	void (*orig_fn)(id, SEL, NSInteger, id) =
	    __atomic_load_n(&orig_aa_login_acct_parse, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, httpStatus, responseBody);
	}
	if (!rw_proc_wants_nac_signer_hooks(g_proc) || self == nil) {
		return;
	}
	const char *ep = "signin_v2_login";
	SEL hrSel = sel_registerName("httpResponse");
	if ([self respondsToSelector:hrSel]) {
		id hrObj = ((id (*)(id, SEL))objc_msgSend)(self, hrSel);
		if ([hrObj isKindOfClass:[NSHTTPURLResponse class]]) {
			NSString *u = [(NSHTTPURLResponse *)hrObj URL].absoluteString;
			if (u != nil && u.UTF8String != NULL) {
				ep = rw_aa_login_safe_endpoint(u.UTF8String);
			}
		}
	}
	long plistSt = -9999L;
	SEL stSel = sel_registerName("status");
	if ([self respondsToSelector:stSel]) {
		id stObj = ((id (*)(id, SEL))objc_msgSend)(self, stSel);
		if ([stObj respondsToSelector:@selector(integerValue)]) {
			plistSt = (long)[stObj integerValue];
		}
	}
	if (plistSt == -9999L && [responseBody isKindOfClass:[NSDictionary class]]) {
		NSDictionary *rb = (NSDictionary *)responseBody;
		id altSt = rb[@"status"];
		if (altSt == nil) {
			altSt = rb[@"errorCode"];
		}
		if (altSt == nil) {
			altSt = rb[@"error"];
		}
		if ([altSt respondsToSelector:@selector(integerValue)]) {
			plistSt = (long)[altSt integerValue];
		}
	}
	rw_nac_signer_conf_t nac_conf;
	rw_read_cached_nac_conf(&nac_conf);
	rw_aa_login_diag_append("AALoginAccountResp", ep, (long)httpStatus, plistSt,
	    nac_conf.bridge_enabled ? 1 : 0);
}

/*
 * AppleAccount PET->iCloud token-exchange GSA/ADI identity alignment (strictly
 * accountsd / appleaccountd / Preferences + exact setup.icloud.com
 * /setup/iosbuddy/loginDelegates and /setup/signin/v2/login):
 * akd mints the GSA PET on gsa.apple.com using redwood_anisetted's ADI identity
 * (X-Redwood-GSA-Client-Info + X-Redwood-GSA-Device-Id + X-Apple-I-MD*). Aligning
 * ONLY these two token-exchange requests keeps all other setup.icloud.com,
 * AppStore, appstored, and cloudd traffic 100% native iOS.
 */
static id
rw_align_aa_token_exchange_req(id reqObj, const char *hookTag)
{
	if (reqObj == nil || !rw_proc_wants_aa_login_delegates_align(g_proc) ||
	    rw_anisette_configured_url() == nil || ![reqObj isKindOfClass:[NSURLRequest class]]) {
		return reqObj;
	}
	NSString *reqUrlStr = [(NSURLRequest *)reqObj URL].absoluteString;
	if (reqUrlStr == nil || !rw_url_is_aa_token_exchange(reqUrlStr.UTF8String)) {
		return reqObj;
	}
	NSDictionary *hdrs = rw_fetch_anisette_headers_ex(true);
	id ciObj = hdrs[@"X-Redwood-GSA-Client-Info"];
	id didObj = hdrs[@"X-Redwood-GSA-Device-Id"];
	id luObj = hdrs[@"X-Apple-I-MD-LU"];
	id mdObj = hdrs[@"X-Apple-I-MD"];
	id mdmObj = hdrs[@"X-Apple-I-MD-M"];
	if (![ciObj isKindOfClass:[NSString class]] || [(NSString *)ciObj length] == 0 ||
	    ![didObj isKindOfClass:[NSString class]] || [(NSString *)didObj length] == 0) {
		rw_gsa_diag_append(hookTag, reqUrlStr.UTF8String, NULL, 0, 0);
		return reqObj;
	}
	NSMutableURLRequest *mreq = [reqObj isKindOfClass:[NSMutableURLRequest class]]
	    ? (NSMutableURLRequest *)reqObj
	    : [(NSURLRequest *)reqObj mutableCopy];
	if (mreq == nil) {
		return reqObj;
	}
	[mreq setValue:(NSString *)ciObj forHTTPHeaderField:@"X-MMe-Client-Info"];
	[mreq setValue:(NSString *)didObj forHTTPHeaderField:@"X-Mme-Device-Id"];
	[mreq setValue:(NSString *)didObj forHTTPHeaderField:@"Device-UDID"];
	[mreq setValue:(NSString *)didObj forHTTPHeaderField:@"X-Apple-I-Provisioning-Device-Id"];
	if ([mreq valueForHTTPHeaderField:@"X-Client-UDID"] != nil) {
		[mreq setValue:(NSString *)didObj forHTTPHeaderField:@"X-Client-UDID"];
	}
	if ([mreq valueForHTTPHeaderField:@"X-Apple-Device-Id"] != nil) {
		[mreq setValue:(NSString *)didObj forHTTPHeaderField:@"X-Apple-Device-Id"];
	}
	if ([luObj isKindOfClass:[NSString class]] && [(NSString *)luObj length] > 0) {
		[mreq setValue:(NSString *)luObj forHTTPHeaderField:@"X-Apple-I-MD-LU"];
	}
	if ([mdObj isKindOfClass:[NSString class]] && [(NSString *)mdObj length] > 0 &&
	    [mdmObj isKindOfClass:[NSString class]] && [(NSString *)mdmObj length] > 0) {
		[mreq setValue:(NSString *)mdObj forHTTPHeaderField:@"X-Apple-MD"];
		[mreq setValue:(NSString *)mdmObj forHTTPHeaderField:@"X-Apple-MD-M"];
	}
	rw_gsa_diag_append(hookTag, reqUrlStr.UTF8String, NULL, 0, 1);
	return mreq;
}

static id (*orig_aa_base_req_url_req)(id, SEL);
static id
hook_aa_base_req_url_req(id self, SEL _cmd)
{
	id (*orig_fn)(id, SEL) = __atomic_load_n(&orig_aa_base_req_url_req, __ATOMIC_ACQUIRE);
	id reqObj = orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	if (reqObj == nil || !rw_proc_wants_icloud_identity_align(g_proc) ||
	    rw_anisette_configured_url() == nil || ![reqObj isKindOfClass:[NSURLRequest class]]) {
		return reqObj;
	}
	NSString *reqUrlStr = [(NSURLRequest *)reqObj URL].absoluteString;
	if (reqUrlStr == nil || !rw_url_is_icloud_host(reqUrlStr.UTF8String)) {
		return reqObj;
	}
	NSMutableURLRequest *mreq = [reqObj isKindOfClass:[NSMutableURLRequest class]]
	    ? (NSMutableURLRequest *)reqObj
	    : [(NSURLRequest *)reqObj mutableCopy];
	if (mreq == nil) {
		return reqObj;
	}
	rw_apply_gsa_identity_to_mreq(mreq, nil, "AAReqAlign");
	return mreq;
}

static void (*orig_aa_add_devid_hdr)(id, SEL);
static void
hook_aa_add_devid_hdr(id self, SEL _cmd)
{
	void (*orig_fn)(id, SEL) = __atomic_load_n(&orig_aa_add_devid_hdr, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd);
	}
	if (rw_proc_wants_icloud_identity_align(g_proc) &&
	    rw_anisette_configured_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]]) {
		rw_apply_gsa_identity_to_mreq((NSMutableURLRequest *)self, nil, "aa_addDeviceID");
	}
}

static id (*orig_aa_login_delegates_url_req)(id, SEL);
static id
hook_aa_login_delegates_url_req(id self, SEL _cmd)
{
	id (*orig_fn)(id, SEL) = __atomic_load_n(&orig_aa_login_delegates_url_req, __ATOMIC_ACQUIRE);
	id reqObj = orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	return rw_align_aa_token_exchange_req(reqObj, "AALoginDelegatesReq");
}

static id (*orig_aa_login_acct_url_req)(id, SEL);
static id
hook_aa_login_acct_url_req(id self, SEL _cmd)
{
	id (*orig_fn)(id, SEL) = __atomic_load_n(&orig_aa_login_acct_url_req, __ATOMIC_ACQUIRE);
	id reqObj = orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	return rw_align_aa_token_exchange_req(reqObj, "AALoginAccountReq");
}

static id
rw_dict_get_key_ci(NSDictionary *dict, NSString *key)
{
	if (dict == nil || key == nil) {
		return nil;
	}
	id direct = dict[key];
	if (direct != nil) {
		return direct;
	}
	for (id ek in dict) {
		if ([ek isKindOfClass:[NSString class]] &&
		    [(NSString *)ek caseInsensitiveCompare:key] == NSOrderedSame) {
			return dict[ek];
		}
	}
	return nil;
}

/*
 * Verified 23G90 ABI (0x1b950e41c / 0x1b950e67c):
 * -[AAURLSessionContext URLSession:task:getAppleIDHeadersForResponse:completionHandler:]
 * completionHandler is void (^)(BOOL shouldRetry, NSDictionary *headers).
 */
static void (*orig_aa_ctx_appleid_hdrs)(id, SEL, id, id, id, void (^)(BOOL, NSDictionary *));
static void
hook_aa_ctx_appleid_hdrs(id self, SEL _cmd, id session, id task, id response,
    void (^completionHandler)(BOOL, NSDictionary *))
{
	void (*orig_fn)(id, SEL, id, id, id, void (^)(BOOL, NSDictionary *)) =
	    __atomic_load_n(&orig_aa_ctx_appleid_hdrs, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		if (completionHandler != nil) {
			completionHandler(NO, nil);
		}
		return;
	}
	NSString *taskUrlStr = nil;
	bool hasClientUdid = false;
	int reqHasAuth = 0;
	int reqHasMd = 0;
	unsigned long reqBodyLen = 0UL;
	if (rw_proc_wants_icloud_identity_align(g_proc) &&
	    rw_anisette_configured_url() != nil && completionHandler != nil && task != nil) {
		id req = nil;
		if ([task respondsToSelector:@selector(currentRequest)]) {
			req = ((id (*)(id, SEL))objc_msgSend)(task, @selector(currentRequest));
		}
		if (req == nil && [task respondsToSelector:@selector(originalRequest)]) {
			req = ((id (*)(id, SEL))objc_msgSend)(task, @selector(originalRequest));
		}
		if ([req isKindOfClass:[NSURLRequest class]]) {
			NSURLRequest *ureq = (NSURLRequest *)req;
			taskUrlStr = ureq.URL.absoluteString;
			hasClientUdid = ([ureq valueForHTTPHeaderField:@"X-Client-UDID"] != nil);
			NSString *authHdr = [ureq valueForHTTPHeaderField:@"Authorization"];
			reqHasAuth = (authHdr != nil && authHdr.length > 0) ? 1 : 0;
			NSString *mdHdr = [ureq valueForHTTPHeaderField:@"X-Apple-MD"];
			reqHasMd = (mdHdr != nil && mdHdr.length > 0) ? 1 : 0;
			reqBodyLen = (unsigned long)ureq.HTTPBody.length;
		}
	}
	if (taskUrlStr == nil || !rw_url_is_icloud_host(taskUrlStr.UTF8String)) {
		orig_fn(self, _cmd, session, task, response, completionHandler);
		return;
	}
	void (^cb)(BOOL, NSDictionary *) = [completionHandler copy];
	NSString *urlCopy = [taskUrlStr copy];
	orig_fn(self, _cmd, session, task, response, ^(BOOL shouldRetry, NSDictionary *hdrsIn) {
		if (shouldRetry) {
			NSString *gsaCi = nil;
			NSString *gsaDevId = nil;
			NSString *gsaLu = nil;
			if (rw_get_cached_gsa_identity(&gsaCi, &gsaDevId, &gsaLu) &&
			    gsaCi.length > 0 && gsaDevId.length > 0) {
				NSMutableDictionary *m = [hdrsIn isKindOfClass:[NSDictionary class]]
				    ? [hdrsIn mutableCopy]
				    : [NSMutableDictionary dictionaryWithCapacity:10];
				int hadDevId = (rw_dict_get_key_ci(m, @"X-Apple-Device-Id") != nil) ? 1 : 0;
				id srlObj = rw_dict_get_key_ci(m, @"X-Apple-I-SRL-NO");
				unsigned long srlLen = [srlObj isKindOfClass:[NSString class]]
				    ? (unsigned long)[(NSString *)srlObj length] : 0UL;
				int hasNas = (rw_dict_get_key_ci(m, @"X-MMe-Nas-Qualify") != nil) ? 1 : 0;
				int hasNasE = (rw_dict_get_key_ci(m, @"X-MMe-Nas-E") != nil) ? 1 : 0;
				int hasImd = (rw_dict_get_key_ci(m, @"X-Apple-I-MD") != nil &&
				    rw_dict_get_key_ci(m, @"X-Apple-I-MD-M") != nil) ? 1 : 0;
				int hasRinfo = (rw_dict_get_key_ci(m, @"X-Apple-I-MD-RINFO") != nil) ? 1 : 0;

				rw_dict_set_key_ci(m, @"X-MMe-Client-Info", gsaCi);
				rw_dict_set_key_ci(m, @"X-Mme-Device-Id", gsaDevId);
				rw_dict_set_key_ci(m, @"Device-UDID", gsaDevId);
				rw_dict_set_key_ci(m, @"X-Apple-I-Provisioning-Device-Id", gsaDevId);
				if (hadDevId || rw_url_is_icloud_host(urlCopy.UTF8String)) {
					rw_dict_set_key_ci(m, @"X-Apple-Device-Id", gsaDevId);
				}
				if (hasClientUdid) {
					rw_dict_set_key_ci(m, @"X-Client-UDID", gsaDevId);
				}
				if (gsaLu.length > 0) {
					rw_dict_set_key_ci(m, @"X-Apple-I-MD-LU", gsaLu);
				}
				if (rw_url_is_aa_token_exchange(urlCopy.UTF8String) ||
				    __atomic_fetch_add(&g_icloud_align_log_cnt, 1u, __ATOMIC_RELAXED) < 20u) {
					rw_gsa_diag_append("AAURLSessionCtx", urlCopy.UTF8String, NULL, 0, 1);
				}
				if (rw_url_is_aa_signin_login(urlCopy.UTF8String) ||
				    rw_url_is_aa_login_or_create(urlCopy.UTF8String)) {
					char wbuf[224];
					snprintf(wbuf, sizeof(wbuf),
					    "ep=%s auth=%d md=%d imd=%d rinfo=%d nas=%d nas_e=%d had_devid=%d srl_len=%lu body=%lu",
					    rw_aa_login_safe_endpoint(urlCopy.UTF8String),
					    reqHasAuth, reqHasMd, hasImd, hasRinfo,
					    hasNas, hasNasE, hadDevId, srlLen, reqBodyLen);
					rw_aa_raw_diag_append("AATokenExchWire", wbuf);
				}
				cb(shouldRetry, [m copy]);
				return;
			}
			rw_gsa_diag_append("AAURLSessionCtx", urlCopy.UTF8String, NULL, 0, 0);
		}
		cb(shouldRetry, hdrsIn);
	});
}

/*
 * Extract strictly zero-PII com.apple.mobileme sub-status & token lengths/FNV24 fingerprints
 * from AALoginDelegatesResponse / AALoginAccountResponse responseDictionary.
 */
static void
rw_aa_extract_mm_token_diag(NSDictionary *rd, long *mmStOut,
    unsigned long *mmLenOut, uint32_t *mmH6Out,
    unsigned long *ckLenOut, uint32_t *ckH6Out)
{
	*mmStOut = -9999L;
	*mmLenOut = 0UL;
	*mmH6Out = 0u;
	*ckLenOut = 0UL;
	*ckH6Out = 0u;
	if (![rd isKindOfClass:[NSDictionary class]]) {
		return;
	}
	id dels = rd[@"delegates"];
	id mmObj = [dels isKindOfClass:[NSDictionary class]]
	    ? ((NSDictionary *)dels)[@"com.apple.mobileme"] : nil;
	if (![mmObj isKindOfClass:[NSDictionary class]]) {
		return;
	}
	NSDictionary *mm = (NSDictionary *)mmObj;
	id stObj = mm[@"status"];
	if ([stObj respondsToSelector:@selector(integerValue)]) {
		*mmStOut = (long)[stObj integerValue];
	}
	id sdObj = mm[@"service-data"];
	id tokObj = [sdObj isKindOfClass:[NSDictionary class]]
	    ? ((NSDictionary *)sdObj)[@"tokens"] : nil;
	if (![tokObj isKindOfClass:[NSDictionary class]]) {
		tokObj = mm[@"tokens"];
	}
	if (![tokObj isKindOfClass:[NSDictionary class]]) {
		return;
	}
	NSDictionary *toks = (NSDictionary *)tokObj;
	id mmeTok = toks[@"mmeAuthToken"];
	if ([mmeTok isKindOfClass:[NSString class]] && [(NSString *)mmeTok UTF8String] != NULL) {
		const char *s = [(NSString *)mmeTok UTF8String];
		size_t n = strlen(s);
		*mmLenOut = (unsigned long)n;
		*mmH6Out = rw_diag_fnv24(s, n);
	}
	id ckTok = toks[@"cloudKitToken"];
	if ([ckTok isKindOfClass:[NSString class]] && [(NSString *)ckTok UTF8String] != NULL) {
		const char *s = [(NSString *)ckTok UTF8String];
		size_t n = strlen(s);
		*ckLenOut = (unsigned long)n;
		*ckH6Out = rw_diag_fnv24(s, n);
	}
}

static void (*orig_aa_set_auth_token)(id, SEL, id);
static uint32_t g_aa_set_tok_cnt = 0u;
static void
hook_aa_set_auth_token(id self, SEL _cmd, id token)
{
	void (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_aa_set_auth_token, __ATOMIC_ACQUIRE);
	if (rw_proc_wants_aa_login_delegates_align(g_proc) &&
	    __atomic_fetch_add(&g_aa_set_tok_cnt, 1u, __ATOMIC_RELAXED) < 48u) {
		unsigned long tlen = 0UL;
		uint32_t th6 = 0u;
		if ([token isKindOfClass:[NSString class]] && [(NSString *)token UTF8String] != NULL) {
			const char *s = [(NSString *)token UTF8String];
			size_t n = strlen(s);
			tlen = (unsigned long)n;
			th6 = rw_diag_fnv24(s, n);
		}
		char buf[96];
		snprintf(buf, sizeof(buf), "len=%lu h6=%06x", tlen, th6);
		rw_aa_raw_diag_append("AASetAuthToken", buf);
	}
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, token);
	}
}

static id (*orig_aa_get_auth_token)(id, SEL);
static uint64_t g_aa_get_tok_last = UINT64_MAX;
static id
hook_aa_get_auth_token(id self, SEL _cmd)
{
	id (*orig_fn)(id, SEL) = __atomic_load_n(&orig_aa_get_auth_token, __ATOMIC_ACQUIRE);
	id ret = orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	if (rw_proc_wants_aa_login_delegates_align(g_proc)) {
		unsigned long tlen = 0UL;
		uint32_t th6 = 0u;
		if ([ret isKindOfClass:[NSString class]] && [(NSString *)ret UTF8String] != NULL) {
			const char *s = [(NSString *)ret UTF8String];
			size_t n = strlen(s);
			tlen = (unsigned long)n;
			th6 = rw_diag_fnv24(s, n);
		}
		uint64_t sig = (((uint64_t)tlen) << 24) | (uint64_t)th6;
		if (__atomic_exchange_n(&g_aa_get_tok_last, sig, __ATOMIC_RELAXED) != sig) {
			char buf[96];
			snprintf(buf, sizeof(buf), "len=%lu h6=%06x", tlen, th6);
			rw_aa_raw_diag_append("AAGetAuthToken", buf);
		}
	}
	return ret;
}

static uint32_t g_aa_http401_cnt = 0u;
static uint32_t g_aa_http200_cnt = 0u;

/*
 * ARC-safe zero-PII observer for 23G90 -[AAResponse initWithHTTPResponse:data:mediaType:]
 * (0x1b951bdb8): records ONLY HTTP status, numeric plist status, safe plist key names,
 * irreversible 24-bit token fingerprints, and strictly sanitized error text.
 */
typedef id (*rw_aa_resp_init_media_fn_t)(__attribute__((ns_consumed)) id, SEL, id, id, id)
    __attribute__((ns_returns_retained));
static rw_aa_resp_init_media_fn_t orig_aa_resp_init_media = NULL;

__attribute__((ns_returns_retained))
static id
hook_aa_resp_init_media(__attribute__((ns_consumed)) id self, SEL _cmd,
    id httpResponse, id data, id mediaType)
{
	rw_aa_resp_init_media_fn_t orig_fn =
	    __atomic_load_n(&orig_aa_resp_init_media, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		return nil;
	}
	id ret = orig_fn(self, _cmd, httpResponse, data, mediaType);
	if (ret != nil && rw_proc_wants_aa_login_delegates_align(g_proc) &&
	    [httpResponse isKindOfClass:[NSHTTPURLResponse class]]) {
		NSHTTPURLResponse *hr = (NSHTTPURLResponse *)httpResponse;
		NSString *u = hr.URL.absoluteString;
		SEL rdSel = sel_registerName("responseDictionary");
		id rdObj = [ret respondsToSelector:rdSel]
		    ? ((id (*)(id, SEL))objc_msgSend)(ret, rdSel) : nil;
		if (u != nil && rw_url_is_aa_login_delegates(u.UTF8String)) {
			long httpSt = (long)hr.statusCode;
			long plistSt = -9999L;
			int mmOk = -1;
			SEL stSel = sel_registerName("status");
			if ([ret respondsToSelector:stSel]) {
				id stObj = ((id (*)(id, SEL))objc_msgSend)(ret, stSel);
				if ([stObj respondsToSelector:@selector(integerValue)]) {
					plistSt = (long)[stObj integerValue];
				}
			}
			SEL rpSel = sel_registerName("responseParametersForServiceIdentifier:");
			if ([ret respondsToSelector:rpSel]) {
				id mmDict = ((id (*)(id, SEL, id))objc_msgSend)(ret, rpSel, @"com.apple.mobileme");
				if ([mmDict isKindOfClass:[NSDictionary class]]) {
					id mmSt = [(NSDictionary *)mmDict objectForKey:@"status"];
					if ([mmSt respondsToSelector:@selector(integerValue)]) {
						mmOk = ([(id)mmSt integerValue] == 0) ? 1 : 0;
					}
				}
			}
			rw_aa_delegates_diag_append(httpSt, plistSt, mmOk);
			long mmSt2 = -9999L;
			unsigned long mmLen = 0UL, ckLen = 0UL;
			uint32_t mmH6 = 0u, ckH6 = 0u;
			rw_aa_extract_mm_token_diag([rdObj isKindOfClass:[NSDictionary class]] ? (NSDictionary *)rdObj : nil,
			    &mmSt2, &mmLen, &mmH6, &ckLen, &ckH6);
			char tbuf[160];
			snprintf(tbuf, sizeof(tbuf), "ep=loginDelegates mm_st=%ld mm_len=%lu mm_h6=%06x ck_len=%lu ck_h6=%06x",
			    mmSt2, mmLen, mmH6, ckLen, ckH6);
			rw_aa_raw_diag_append("AATokenExchTokens", tbuf);
		} else if (u != nil && (rw_url_is_aa_signin_login(u.UTF8String) ||
		    rw_url_is_aa_login_or_create(u.UTF8String))) {
			long httpSt = (long)hr.statusCode;
			unsigned long dlen = [data isKindOfClass:[NSData class]]
			    ? (unsigned long)[(NSData *)data length] : 0UL;
			char ctBuf[40] = "none";
			NSString *ctStr = [hr valueForHTTPHeaderField:@"Content-Type"];
			if ([ctStr isKindOfClass:[NSString class]] && ctStr.UTF8String != NULL) {
				const char *cs = ctStr.UTF8String;
				size_t cl = strcspn(cs, "; \t\r\n");
				rw_aa_sanitize_diag_text(cs, cl, ctBuf, sizeof(ctBuf));
			}
			char keysBuf[96] = "none";
			char msgBuf[112] = "none";
			if ([rdObj isKindOfClass:[NSDictionary class]]) {
				NSDictionary *rd = (NSDictionary *)rdObj;
				size_t kp = 0u;
				keysBuf[0] = '\0';
				for (id k in rd) {
					if (![k isKindOfClass:[NSString class]]) {
						continue;
					}
					const char *ks = [(NSString *)k UTF8String];
					if (ks == NULL) {
						continue;
					}
					char sk[32];
					rw_aa_sanitize_diag_text(ks, strlen(ks), sk, sizeof(sk));
					if (sk[0] == '\0') {
						continue;
					}
					int wn = snprintf(keysBuf + kp, sizeof(keysBuf) - kp, "%s%s",
					    kp > 0u ? "," : "", sk);
					if (wn <= 0 || kp + (size_t)wn >= sizeof(keysBuf) - 1u) {
						break;
					}
					kp += (size_t)wn;
				}
				if (keysBuf[0] == '\0') {
					strlcpy(keysBuf, "empty", sizeof(keysBuf));
				}
				static NSString *const kMsgKeys[] = {
					@"status-message", @"localizedError", @"errorMessage",
					@"message", @"error", @"title",
				};
				for (size_t mi = 0u; mi < sizeof(kMsgKeys) / sizeof(kMsgKeys[0]); mi++) {
					id mv = rd[kMsgKeys[mi]];
					if ([mv isKindOfClass:[NSString class]] && [(NSString *)mv UTF8String] != NULL) {
						const char *ms = [(NSString *)mv UTF8String];
						rw_aa_sanitize_diag_text(ms, strlen(ms), msgBuf, sizeof(msgBuf));
						if (msgBuf[0] != '\0') {
							break;
						}
					}
				}
			}
			if (strcmp(msgBuf, "none") == 0 && httpSt != 200L &&
			    [data isKindOfClass:[NSData class]] && dlen > 0UL) {
				NSData *nd = (NSData *)data;
				size_t scanLen = (size_t)(dlen > 512UL ? 512UL : dlen);
				rw_aa_sanitize_diag_text((const char *)nd.bytes, scanLen, msgBuf, sizeof(msgBuf));
				if (msgBuf[0] == '\0') {
					strlcpy(msgBuf, "binary", sizeof(msgBuf));
				}
			}
			long mmSt2 = -9999L;
			unsigned long mmLen = 0UL, ckLen = 0UL;
			uint32_t mmH6 = 0u, ckH6 = 0u;
			rw_aa_extract_mm_token_diag([rdObj isKindOfClass:[NSDictionary class]] ? (NSDictionary *)rdObj : nil,
			    &mmSt2, &mmLen, &mmH6, &ckLen, &ckH6);
			char rbuf[352];
			snprintf(rbuf, sizeof(rbuf),
			    "ep=%s http=%ld bytes=%lu ct=%s keys=%s mm_st=%ld mm_len=%lu mm_h6=%06x ck_len=%lu ck_h6=%06x msg=%s",
			    rw_aa_login_safe_endpoint(u.UTF8String),
			    httpSt, dlen, ctBuf, keysBuf, mmSt2, mmLen, mmH6, ckLen, ckH6, msgBuf);
			rw_aa_raw_diag_append("AATokenExchResp", rbuf);
		} else if (u != nil && (long)hr.statusCode == 401L &&
		    strstr(u.UTF8String, "icloud.com") != NULL &&
		    __atomic_fetch_add(&g_aa_http401_cnt, 1u, __ATOMIC_RELAXED) < 24u) {
			char safePath[96] = "other";
			rw_gsa_format_safe_path(u.UTF8String, safePath, sizeof(safePath));
			char msgBuf[96] = "none";
			unsigned long dlen = [data isKindOfClass:[NSData class]]
			    ? (unsigned long)[(NSData *)data length] : 0UL;
			if ([rdObj isKindOfClass:[NSDictionary class]]) {
				NSDictionary *rd = (NSDictionary *)rdObj;
				id mv = rd[@"status-message"] ?: rd[@"localizedError"] ?: rd[@"errorMessage"] ?: rd[@"error"];
				if ([mv isKindOfClass:[NSString class]] && [(NSString *)mv UTF8String] != NULL) {
					rw_aa_sanitize_diag_text([(NSString *)mv UTF8String],
					    strlen([(NSString *)mv UTF8String]), msgBuf, sizeof(msgBuf));
				}
			}
			char ebuf[256];
			snprintf(ebuf, sizeof(ebuf), "path=%s bytes=%lu msg=%s", safePath, dlen, msgBuf);
			rw_aa_raw_diag_append("AAHttp401", ebuf);
		} else if (u != nil && (long)hr.statusCode == 200L &&
		    rw_url_is_icloud_host(u.UTF8String) &&
		    __atomic_fetch_add(&g_aa_http200_cnt, 1u, __ATOMIC_RELAXED) < 16u) {
			char safePath[96] = "other";
			rw_gsa_format_safe_path(u.UTF8String, safePath, sizeof(safePath));
			unsigned long dlen = [data isKindOfClass:[NSData class]]
			    ? (unsigned long)[(NSData *)data length] : 0UL;
			char ebuf[192];
			snprintf(ebuf, sizeof(ebuf), "path=%s bytes=%lu", safePath, dlen);
			rw_aa_raw_diag_append("AAHttp200", ebuf);
		}
	}
	return ret;
}

static volatile int g_passd_all_done = 0;
static volatile int g_pref_all_done = 0;
static volatile int g_akd_all_done = 0;
static bool g_wants_vfx = false;

static void
install_anisette_hooks(void)
{
	static bool done_nat = false;
	static bool done_svc = false;
	static bool done_apc = false;
	static bool done_ams_ani = false;
	static bool done_ams_kb = false;
	static bool done_req_ani = false;
	static bool done_aias = false;
	static bool done_akd_aps = false;
	static bool done_ak_aps_str = false;
	static bool done_baa_dev = false;
	static bool done_baa_signer = false;
	static bool done_baa_data = false;
	static bool done_aa_prov = false;
	static bool done_aa_abs = false;
	static bool done_aa_nac = false;
	static bool done_aa_login_diag = false;
	static bool done_aa_ld_req = false;
	static bool done_aa_la_req = false;
	static bool done_aa_ctx_hdr = false;
	static bool done_aa_resp_diag = false;
	static bool done_aa_set_tok = false;
	static bool done_aa_get_tok = false;
	static bool done_aa_base_req = false;
	static bool done_aa_add_devid = false;

	if (g_is_akd && !done_akd_aps && objc_getClass("AKAppleIDPushHelperService") != Nil) {
		done_akd_aps = true;
		int pcnt = 0;
		if (rw_hook_method("AKAppleIDPushHelperService", "_publicAPSToken",
		        false, (IMP)hook_ak_public_aps_token, (IMP *)&orig_ak_public_aps_token)) {
			pcnt++;
		}
		if (rw_hook_method("AKAppleIDPushHelperService", "_shouldProcessPushMessage:withAccount:",
		        false, (IMP)hook_ak_should_process_push, (IMP *)&orig_ak_should_process_push)) {
			pcnt++;
		}
		if (pcnt > 0) {
			rw_record_boot_hooks(RW_GRP_AK_APS, pcnt);
			if (g_store_verbose) {
				rw_log("redwood_store[akd]: AKAppleIDPushHelperService hooks armed (%d)\n", pcnt);
			}
		}
	}
	if (rw_proc_wants_baa_hooks(g_proc)) {
		if (!done_ak_aps_str && objc_getClass("AKAppleIDPushHelperService") != Nil) {
			done_ak_aps_str = true;
			if (rw_hook_method("AKAppleIDPushHelperService", "publicAPSTokenString",
			        false, (IMP)hook_ak_public_aps_token_string, (IMP *)&orig_ak_public_aps_token_string)) {
				rw_record_boot_hooks(RW_GRP_AK_APS, 1);
				if (g_store_verbose) {
					rw_log("redwood_store[%s]: AKAppleIDPushHelperService publicAPSTokenString token-file hook armed\n",
					    g_proc);
				}
			}
		}
		if (!done_baa_dev && objc_getClass("AKDevice") != Nil) {
			done_baa_dev = true;
			if (rw_hook_method("AKDevice", "isStrongDeviceIdentitySupported",
			        false, (IMP)hook_ak_device_strong_id, (IMP *)&orig_ak_device_strong_id)) {
				rw_record_boot_hooks(RW_GRP_AK_NAT, 1);
				if (g_store_verbose) {
					rw_log("redwood_store[%s]: AKDevice isStrongDeviceIdentitySupported->NO armed\n", g_proc);
				}
			}
		}
		if (!done_baa_signer && objc_getClass("AKStrongDeviceIdentitySigner") != Nil) {
			done_baa_signer = true;
			if (rw_hook_method("AKStrongDeviceIdentitySigner",
			        "_shouldExcludeBAAForProcessName:requestHostName:completion:",
			        false, (IMP)hook_ak_should_exclude_baa, (IMP *)&orig_ak_should_exclude_baa)) {
				rw_record_boot_hooks(RW_GRP_AK_NAT, 1);
				if (g_store_verbose) {
					rw_log("redwood_store[%s]: AKStrongDeviceIdentitySigner _shouldExcludeBAA->YES armed\n", g_proc);
				}
			}
		}
		if (!done_baa_data && objc_getClass("AKBAAAttestationData") != Nil) {
			done_baa_data = true;
			int bcnt = 0;
			bcnt += rw_hook_method("AKBAAAttestationData", "updateFromAnisetteData:",
			    false, (IMP)hook_baa_update_from_anisette, (IMP *)&orig_baa_update_from_anisette) ? 1 : 0;
			bcnt += rw_hook_method("AKBAAAttestationData", "encodeWithCoder:",
			    false, (IMP)hook_baa_encode_with_coder, (IMP *)&orig_baa_encode_with_coder) ? 1 : 0;
			bcnt += rw_hook_method("AKBAAAttestationData", "allHeaders",
			    false, (IMP)hook_baa_all_headers, (IMP *)&orig_baa_all_headers) ? 1 : 0;
			rw_record_boot_hooks(RW_GRP_AK_NAT, bcnt);
			if (g_store_verbose && bcnt > 0) {
				rw_log("redwood_store[%s]: AKBAAAttestationData Anisette fill/fallback hooks armed (%d)\n",
				    g_proc, bcnt);
			}
		}
	}
	if (rw_proc_wants_aa_hooks(g_proc)) {
		if (!done_aa_prov && objc_getClass("AADeviceProvisioningSession") != Nil) {
			done_aa_prov = true;
			if (rw_hook_method("AADeviceProvisioningSession", "deviceProvisioningInfo",
			        false, (IMP)hook_aa_dev_prov_info, (IMP *)&orig_aa_dev_prov_info)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
				if (g_store_verbose) {
					rw_log("redwood_store[%s]: AADeviceProvisioningSession opt-in relay armed\n", g_proc);
				}
			}
		}
		if (!done_aa_abs && objc_getClass("AAURLSessionContext") != Nil) {
			done_aa_abs = true;
			if (rw_hook_method("AAURLSessionContext", "_additionalAbsintheHeadersForData:withFlowID:completion:",
			        false, (IMP)hook_aa_absinthe_hdrs, (IMP *)&orig_aa_absinthe_hdrs)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
				if (g_store_verbose) {
					rw_log("redwood_store[%s]: AAURLSessionContext opt-in Absinthe skip armed\n", g_proc);
				}
			}
		}
	}
	if (rw_proc_wants_nac_signer_hooks(g_proc)) {
		if (!done_aa_nac && objc_getClass("AAAbsintheSigner") != Nil) {
			done_aa_nac = true;
			if (rw_hook_method("AAAbsintheSigner", "signatureForData:completion:",
			        false, (IMP)hook_aa_absinthe_signer_sig, (IMP *)&orig_aa_absinthe_signer_sig)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
				if (g_store_verbose) {
					rw_log("redwood_store[%s]: AAAbsintheSigner diag+optional loopback bridge armed\n", g_proc);
				}
			}
		}
		if (!done_aa_login_diag && objc_getClass("AALoginAccountResponse") != Nil) {
			done_aa_login_diag = true;
			if (rw_hook_method("AALoginAccountResponse", "_parseResponse:responseBody:",
			        false, (IMP)hook_aa_login_acct_parse, (IMP *)&orig_aa_login_acct_parse)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
	}
	if (rw_proc_wants_icloud_identity_align(g_proc) && !g_is_cloudd) {
		if (!done_aa_base_req && objc_getClass("AARequest") != Nil) {
			done_aa_base_req = true;
			if (rw_hook_method("AARequest", "urlRequest",
			        false, (IMP)hook_aa_base_req_url_req, (IMP *)&orig_aa_base_req_url_req)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aa_add_devid && objc_getClass("NSMutableURLRequest") != Nil) {
			if (rw_hook_method("NSMutableURLRequest", "aa_addDeviceIDHeader",
			        false, (IMP)hook_aa_add_devid_hdr, (IMP *)&orig_aa_add_devid_hdr)) {
				done_aa_add_devid = true;
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aa_ctx_hdr && objc_getClass("AAURLSessionContext") != Nil) {
			done_aa_ctx_hdr = true;
			if (rw_hook_method("AAURLSessionContext",
			        "URLSession:task:getAppleIDHeadersForResponse:completionHandler:",
			        false, (IMP)hook_aa_ctx_appleid_hdrs, (IMP *)&orig_aa_ctx_appleid_hdrs)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
	}
	if (rw_proc_wants_aa_login_delegates_align(g_proc)) {
		if (!done_aa_ld_req && objc_getClass("AALoginDelegatesRequest") != Nil) {
			done_aa_ld_req = true;
			if (rw_hook_method("AALoginDelegatesRequest", "urlRequest",
			        false, (IMP)hook_aa_login_delegates_url_req, (IMP *)&orig_aa_login_delegates_url_req)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aa_la_req && objc_getClass("AALoginAccountRequest") != Nil) {
			done_aa_la_req = true;
			if (rw_hook_method("AALoginAccountRequest", "urlRequest",
			        false, (IMP)hook_aa_login_acct_url_req, (IMP *)&orig_aa_login_acct_url_req)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aa_resp_diag && objc_getClass("AAResponse") != Nil) {
			done_aa_resp_diag = true;
			if (rw_hook_method("AAResponse", "initWithHTTPResponse:data:mediaType:",
			        false, (IMP)hook_aa_resp_init_media, (IMP *)&orig_aa_resp_init_media)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aa_set_tok && objc_getClass("ACAccount") != Nil) {
			if (rw_hook_method("ACAccount", "aa_setAuthToken:",
			        false, (IMP)hook_aa_set_auth_token, (IMP *)&orig_aa_set_auth_token)) {
				done_aa_set_tok = true;
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aa_get_tok && objc_getClass("ACAccount") != Nil) {
			if (rw_hook_method("ACAccount", "aa_authToken",
			        false, (IMP)hook_aa_get_auth_token, (IMP *)&orig_aa_get_auth_token)) {
				done_aa_get_tok = true;
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
	}

	if (!done_nat && objc_getClass("AKNativeAnisetteService") != Nil) {
		done_nat = true;
		int cnt = 0;
		cnt += rw_hook_method("AKNativeAnisetteService", "fetchAnisetteDataAndProvisionIfNecessary:withCompletion:",
		    false, (IMP)hook_nat_fetch, (IMP *)&orig_nat_fetch) ? 1 : 0;
		cnt += rw_hook_method("AKNativeAnisetteService", "provisionAnisetteWithCompletion:",
		    false, (IMP)hook_nat_prov, (IMP *)&orig_nat_prov) ? 1 : 0;
		cnt += rw_hook_method("AKNativeAnisetteService", "syncAnisetteWithSIMData:completion:",
		    false, (IMP)hook_nat_sync, (IMP *)&orig_nat_sync) ? 1 : 0;
		cnt += rw_hook_method("AKNativeAnisetteService", "eraseAnisetteWithCompletion:",
		    false, (IMP)hook_nat_erase, (IMP *)&orig_nat_erase) ? 1 : 0;
		cnt += rw_hook_method("AKNativeAnisetteService", "legacyAnisetteDataForDSID:withCompletion:",
		    false, (IMP)hook_nat_legacy, (IMP *)&orig_nat_legacy) ? 1 : 0;
		cnt += rw_hook_method("AKNativeAnisetteService", "fetchAttestationDataForRequestData:completion:",
		    false, (IMP)hook_nat_att_req, (IMP *)&orig_nat_att_req) ? 1 : 0;
		if (rw_proc_wants_baa_hooks(g_proc)) {
			cnt += rw_hook_method("AKNativeAnisetteService", "_isProcessExemptedFromVMBAA",
			    false, (IMP)hook_nat_vm_baa_exempt, (IMP *)&orig_nat_vm_baa_exempt) ? 1 : 0;
		}
		rw_record_boot_hooks(RW_GRP_AK_NAT, cnt);
		if (g_store_verbose) {
			rw_log("redwood_store[%s]: AKNativeAnisetteService opt-in relay armed (%d)\n", g_proc, cnt);
		}
	}
	if (!done_svc && objc_getClass("AKAnisetteProvisioningService") != Nil) {
		done_svc = true;
		int cnt = 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "fetchAnisetteDataForContext:provisionIfNecessary:withCompletion:",
		    false, (IMP)hook_svc_fetch, (IMP *)&orig_svc_fetch) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "provisionAnisetteForContext:withCompletion:",
		    false, (IMP)hook_svc_prov, (IMP *)&orig_svc_prov) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "syncAnisetteForContext:withSIMData:completion:",
		    false, (IMP)hook_svc_sync, (IMP *)&orig_svc_sync) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "fetchAnisetteDataAndProvisionIfNecessary:device:completion:",
		    false, (IMP)hook_svc_fetch_dev, (IMP *)&orig_svc_fetch_dev) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "provisionAnisetteForDevice:completion:",
		    false, (IMP)hook_svc_prov_dev, (IMP *)&orig_svc_prov_dev) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "syncAnisetteWithSIMData:device:completion:",
		    false, (IMP)hook_svc_sync_dev, (IMP *)&orig_svc_sync_dev) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "eraseAnisetteForDevice:completion:",
		    false, (IMP)hook_svc_erase_dev, (IMP *)&orig_svc_erase_dev) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "resetDeviceIdentityWithCompletion:",
		    false, (IMP)hook_svc_reset_id, (IMP *)&orig_svc_reset_id) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "setTimeAdjustmentWithServerTime:completion:",
		    false, (IMP)hook_svc_set_time_adj, (IMP *)&orig_svc_set_time_adj) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "refreshBAADeviceTokenWithCompletion:",
		    false, (IMP)hook_svc_refresh_baa, (IMP *)&orig_svc_refresh_baa) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "legacyAnisetteDataForDSID:device:completion:",
		    false, (IMP)hook_svc_legacy_dev, (IMP *)&orig_svc_legacy_dev) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "legacyAnisetteDataForContext:DSID:withCompletion:",
		    false, (IMP)hook_svc_legacy_ctx, (IMP *)&orig_svc_legacy_ctx) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "attestationDataForRequestData:completion:",
		    false, (IMP)hook_svc_att_req, (IMP *)&orig_svc_att_req) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "attestationDataForDevice:withRequest:completion:",
		    false, (IMP)hook_svc_att_dev, (IMP *)&orig_svc_att_dev) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_AK_SVC, cnt);
		if (g_store_verbose) {
			rw_log("redwood_store[%s]: AKAnisetteProvisioningService XPC relay armed (%d)\n", g_proc, cnt);
		}
	}
	if (!done_apc && objc_getClass("AKAnisetteProvisioningController") != Nil) {
		done_apc = true;
		int cnt = 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "anisetteDataWithError:",
		    false, (IMP)hook_apc_data_err, (IMP *)&orig_apc_data_err) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "anisetteDataWithCompletion:",
		    false, (IMP)hook_apc_data_comp, (IMP *)&orig_apc_data_comp) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "anisetteDataForURLRequest:error:",
		    false, (IMP)hook_apc_req_err, (IMP *)&orig_apc_req_err) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "anisetteDataForURLRequest:completion:",
		    false, (IMP)hook_apc_req_comp, (IMP *)&orig_apc_req_comp) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "fetchAnisetteDataAndProvisionIfNecessary:error:",
		    false, (IMP)hook_apc_fetch_err, (IMP *)&orig_apc_fetch_err) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "fetchAnisetteDataAndProvisionIfNecessary:withCompletion:",
		    false, (IMP)hook_apc_fetch_comp, (IMP *)&orig_apc_fetch_comp) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "_fetchAnisetteDataAndProvisionIfNecessary:error:",
		    false, (IMP)hook_apc_ifetch_err, (IMP *)&orig_apc_ifetch_err) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "_fetchAnisetteDataAndProvisionIfNecessary:withCompletion:",
		    false, (IMP)hook_apc_ifetch_comp, (IMP *)&orig_apc_ifetch_comp) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "legacyAnisetteDataForDSID:withCompletion:",
		    false, (IMP)hook_apc_legacy_comp, (IMP *)&orig_apc_legacy_comp) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "syncWithSIMData:completion:",
		    false, (IMP)hook_apc_sync_comp, (IMP *)&orig_apc_sync_comp) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "eraseWithCompletion:",
		    false, (IMP)hook_apc_erase_comp, (IMP *)&orig_apc_erase_comp) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "resetDeviceIdentityWithCompletion:",
		    false, (IMP)hook_apc_reset_id, (IMP *)&orig_apc_reset_id) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "setTimeAdjustmentWithServerTime:completion:",
		    false, (IMP)hook_apc_set_time_adj, (IMP *)&orig_apc_set_time_adj) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "refreshBAADeviceTokenWithCompletion:",
		    false, (IMP)hook_apc_refresh_baa, (IMP *)&orig_apc_refresh_baa) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "provisionWithCompletion:",
		    false, (IMP)hook_apc_prov_comp, (IMP *)&orig_apc_prov_comp) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_AK_APC, cnt);
		if (g_store_verbose) {
			rw_log("redwood_store[%s]: AKAnisetteProvisioningController opt-in relay armed (%d)\n", g_proc, cnt);
		}
	}
	if (!done_req_ani && objc_getClass("AKAnisetteData") != Nil) {
		int rcnt = 0;
		rcnt += rw_hook_method("NSMutableURLRequest", "ak_addAnisetteHeaders",
		    false, (IMP)hook_ak_add_anisette_hdrs, (IMP *)&orig_ak_add_anisette_hdrs) ? 1 : 0;
		rcnt += rw_hook_method("NSMutableURLRequest", "ak_addAttestationDataHeaders",
		    false, (IMP)hook_ak_add_attest_hdrs, (IMP *)&orig_ak_add_attest_hdrs) ? 1 : 0;
		rcnt += rw_hook_method("NSMutableURLRequest", "ak_addClientInfoHeader",
		    false, (IMP)hook_ak_add_client_info_hdr, (IMP *)&orig_ak_add_client_info_hdr) ? 1 : 0;
		rcnt += rw_hook_method("NSMutableURLRequest", "ak_addDeviceUDIDHeader",
		    false, (IMP)hook_ak_add_device_udid_hdr, (IMP *)&orig_ak_add_device_udid_hdr) ? 1 : 0;
		rcnt += rw_hook_method("NSMutableURLRequest", "ak_addProvisioningUDIDHeader",
		    false, (IMP)hook_ak_add_prov_udid_hdr, (IMP *)&orig_ak_add_prov_udid_hdr) ? 1 : 0;
		if (rcnt > 0) {
			done_req_ani = true;
			rw_record_boot_hooks(RW_GRP_AK_REQ, rcnt);
			if (g_store_verbose) {
				rw_log("redwood_store[%s]: NSMutableURLRequest AuthKit GSA header hooks armed (%d)\n",
				    g_proc, rcnt);
			}
		}
	}
	if (g_is_akd && !done_aias && objc_getClass("AIASSession") != Nil) {
		if (rw_hook_method("AIASSession",
		        "requestWithURL:data:clientInfo:proxiedClientInfo:companionClientInfo:appleITeamId:appleIClientId:additionalHeaders:",
		        false, (IMP)hook_aias_request_with_url, (IMP *)&orig_aias_req_with_url)) {
			done_aias = true;
			rw_record_boot_hooks(RW_GRP_AK_REQ, 1);
			if (g_store_verbose) {
				rw_log("redwood_store[akd]: AIASSession GSA identity alignment hook armed\n");
			}
		}
	}
	if (!done_ams_ani && !g_is_preferences && objc_getClass("AMSAnisette") != Nil) {
		int cnt = 0;
		/* Do NOT short-circuit +headersForRequest:account:type:bag: so stock AMS merges both V1 MD & V1.5 AMD */
		cnt += rw_hook_method("AMSAnisette", "_headersForRequest:account:type:",
		    true, (IMP)hook_ams_anisette_ihdrs, (IMP *)&orig_ams_anisette_ihdrs) ? 1 : 0;
		cnt += rw_hook_method("AMSAnisette", "_handleActionName:actionData:account:type:bag:",
		    true, (IMP)hook_ams_ani_handle_action, (IMP *)&orig_ams_ani_handle_action) ? 1 : 0;
		cnt += rw_hook_method("AMSAnisette", "_eraseProvisioningForType:account:",
		    true, (IMP)hook_ams_ani_erase, (IMP *)&orig_ams_ani_erase) ? 1 : 0;
		cnt += rw_hook_method("AMSAnisette", "_syncMachineWithActionData:type:account:bag:",
		    true, (IMP)hook_ams_ani_sync, (IMP *)&orig_ams_ani_sync) ? 1 : 0;
		if (objc_getClass("AMSAnisetteProvisionTask") != Nil) {
			cnt += rw_hook_method("AMSAnisetteProvisionTask", "_startProvisioningWithOutputSessionID:error:",
			    false, (IMP)hook_ams_prov_start, (IMP *)&orig_ams_prov_start) ? 1 : 0;
			cnt += rw_hook_method("AMSAnisetteProvisionTask", "_processFinishProvisioningResult:sessionID:error:",
			    false, (IMP)hook_ams_prov_finish, (IMP *)&orig_ams_prov_finish) ? 1 : 0;
		}
		if (cnt > 0) {
			done_ams_ani = true;
			rw_record_boot_hooks(RW_GRP_AMS_ANI, cnt);
			if (g_store_verbose) {
				rw_log("redwood_store[%s]: AMSAnisette V1+V1.5 & ProvisionTask opt-in relay armed (%d)\n", g_proc, cnt);
			}
		}
	}
	if (!done_ams_kb && g_is_store_proc && objc_getClass("AMSKeybag") != Nil) {
		int cnt = 0;
		cnt += rw_hook_method("AMSKeybag", "keybagSyncDataWithAccountID:transactionType:error:",
		    false, (IMP)hook_kb_sync_acct, (IMP *)&orig_kb_sync_acct) ? 1 : 0;
		cnt += rw_hook_method("AMSKeybag", "keybagSyncData:transactionType:outError:",
		    false, (IMP)hook_kb_sync_legacy, (IMP *)&orig_kb_sync_legacy) ? 1 : 0;
		cnt += rw_hook_method("AMSKeybag", "keybagSyncDataWithAccountID:transactionType:errorForSwift:",
		    false, (IMP)hook_kb_sync_swift, (IMP *)&orig_kb_sync_swift) ? 1 : 0;
		cnt += rw_hook_method("AMSKeybag", "importKeybagWithData:error:",
		    false, (IMP)hook_kb_import, (IMP *)&orig_kb_import) ? 1 : 0;
		cnt += rw_hook_method("AMSKeybag", "importKeybagData:outError:",
		    false, (IMP)hook_kb_import_legacy, (IMP *)&orig_kb_import_legacy) ? 1 : 0;
		if (cnt > 0) {
			done_ams_kb = true;
			rw_record_boot_hooks(RW_GRP_AMS_KB, cnt);
			if (g_store_verbose) {
				rw_log("redwood_store[%s]: AMSKeybag opt-in kbsync fallback armed (%d)\n", g_proc, cnt);
			}
		}
	}
	if (g_is_preferences && done_aa_prov && done_aa_abs && done_aa_nac && done_aa_login_diag &&
	    done_aa_ld_req && done_aa_la_req && done_aa_ctx_hdr && done_aa_resp_diag &&
	    done_baa_dev && done_apc && done_req_ani) {
		__atomic_store_n(&g_pref_all_done, 1, __ATOMIC_RELEASE);
	}
	if (g_is_akd && done_akd_aps && done_ak_aps_str && done_baa_dev && done_baa_signer && done_baa_data &&
	    done_nat && done_svc && done_apc && done_req_ani && done_aias) {
		__atomic_store_n(&g_akd_all_done, 1, __ATOMIC_RELEASE);
	}
}

/* ============================================================================
 * PART 4C: appstored Plaintext .ipa DownloadDispatch Compat (Path B, Wave 9+11)
 * Strictly scoped to g_is_appstored + active loopback redwood_anisetted.
 * When iOS buyProduct returns FairPlay dp_info ("hi32"), transparently fetches
 * a non-dpInfo plaintext universal .ipa using session-bound GUID (matching
 * appstored's winning buyProduct / AMSDevice.deviceGUID), full allowlisted
 * winning auth headers (X-Token, X-Dsid, iCloud-DSID, X-Apple-ADSID,
 * X-Apple-GS-Token*, Store AMD, general ADI X-Apple-I-MD*), and unpolluted
 * winning buyProduct Cookie header across a 6-stage upstream waterfall:
 *   1. DownloadDispatch ent/download (Configurator/2.21 + paired kbsync/tail4 serial)
 *   2. volumeStoreDownloadProduct on account's exact pod (pXX-buy.itunes.apple.com)
 *   3. DownloadDispatch /r/redownload (appExtVrsId)
 *   4. DownloadDispatch /up/updateProduct (appExtVrsId, when evid > 0)
 *   5. ConfiguratorBuy MZFinance.woa/wa/buyProduct (STDRDL + sapd ActionSignature)
 *   6. ClonedAppStoreBuy (appstored's exact winning buyProduct URL/UA/auth/cookie + needDiv=0)
 * Updates AppPackage->_propertyValues so stock appstored skips DecryptDataConsumer
 * and StreamingUnzipService extracts natively via non-streamable ZIP passthrough.
 * ============================================================================ */

#define RW_DD_CONFIGURATOR_UA \
	"Configurator/2.21 (Macintosh; OS X 27.0.1; 26A434) AppleWebKit/0625.2.5.11.6"
#define RW_DD_DOWNLOAD_DISPATCH_URL \
	"https://downloaddispatch.itunes.apple.com/WebObjects/DownloadDispatch.woa/wa/ent/download"
#define RW_DD_VOLUME_STORE_PATH \
	"/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct"
#define RW_DD_REDOWNLOAD_URL \
	"https://downloaddispatch.itunes.apple.com/r/redownload"
#define RW_DD_UPDATE_PRODUCT_URL \
	"https://downloaddispatch.itunes.apple.com/up/updateProduct"
#define RW_DD_FINANCE_BUY_PRODUCT_PATH \
	"/WebObjects/MZFinance.woa/wa/buyProduct"
#define RW_DD_BUY_PRODUCT_PATH \
	"/WebObjects/MZBuy.woa/wa/buyProduct"
#define RW_DD_DEFAULT_BUY_HOST "p25-buy.itunes.apple.com"

@interface RWDDNoRedirectDelegate : NSObject <NSURLSessionTaskDelegate>
@end

@implementation RWDDNoRedirectDelegate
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

static pthread_mutex_t g_dd_cache_mu = PTHREAD_MUTEX_INITIALIZER;
static NSMutableDictionary<NSString *, NSString *> *g_dd_cookies = nil;
static NSMutableDictionary<NSString *, NSString *> *g_dd_buy_cookies = nil;
static NSString *g_dd_xtoken = nil;
static NSString *g_dd_buy_xtoken = nil;
static NSString *g_dd_adsid = nil;
static NSString *g_dd_storefront = nil;
static uint64_t g_dd_dsid = 0ULL;
static NSString *g_dd_buy_host = nil;
static NSMutableDictionary<NSString *, NSString *> *g_dd_win_buy_hdrs = nil;
static NSMutableDictionary<NSString *, NSString *> *g_dd_win_buy_all_hdrs = nil;
static NSDictionary *g_dd_win_buy_body = nil;
static id g_dd_win_buy_bag = nil;
static NSString *g_dd_win_buy_cookie_raw = nil;
static NSString *g_dd_win_buy_ua = nil;
static NSString *g_dd_win_buy_url = nil;
static NSString *g_dd_win_buy_guid = nil;
static NSString *g_dd_win_buy_guid_raw = nil;
static NSString *g_dd_win_buy_hdr_names = nil;
static NSString *g_dd_win_buy_body_keys = nil;
static NSString *g_dd_win_buy_thin_hdrs = nil;
static NSString *g_dd_win_buy_resp_summary = nil;

static void
rw_dd_capture_purchase_bag(id bag)
{
	if (!g_is_appstored || bag == nil) {
		return;
	}
	pthread_mutex_lock(&g_dd_cache_mu);
	g_dd_win_buy_bag = bag;
	pthread_mutex_unlock(&g_dd_cache_mu);
}

static bool
rw_dd_cookie_name_valid(const char *s)
{
	if (!rw_dd_header_value_safe(s, 256u)) {
		return false;
	}
	for (size_t i = 0u; s[i] != '\0'; i++) {
		char c = s[i];
		if (c == '=' || c == ';' || c == ',' || c == ' ' || c == '\t') {
			return false;
		}
	}
	return true;
}

static bool
rw_dd_cookie_val_valid(const char *s)
{
	if (s == NULL) {
		return false;
	}
	size_t len = 0u;
	for (; s[len] != '\0'; len++) {
		unsigned char c = (unsigned char)s[len];
		if (len >= 8192u || c < 0x20u || c == 0x7fu || c == ';') {
			return false;
		}
	}
	return true;
}

static void
rw_dd_store_cookie_pair(NSMutableDictionary<NSString *, NSString *> *dst, NSString *name, NSString *val)
{
	if (dst == nil || name == nil || val == nil) {
		return;
	}
	if (dst.count >= 128 && dst[name] == nil) {
		return;
	}
	const char *ns = name.UTF8String;
	const char *vs = val.UTF8String;
	if (!rw_dd_cookie_name_valid(ns) || !rw_dd_cookie_val_valid(vs)) {
		return;
	}
	dst[name] = val;
}

static void
rw_dd_merge_cookie_header(NSMutableDictionary<NSString *, NSString *> *dst, NSString *hdr)
{
	if (dst == nil || ![hdr isKindOfClass:[NSString class]] || hdr.length == 0 || hdr.length > 65536) {
		return;
	}
	NSCharacterSet *ws = [NSCharacterSet whitespaceAndNewlineCharacterSet];
	NSArray<NSString *> *parts = [hdr componentsSeparatedByString:@";"];
	for (NSString *part in parts) {
		NSString *trimmed = [part stringByTrimmingCharactersInSet:ws];
		NSRange eq = [trimmed rangeOfString:@"="];
		if (eq.location == NSNotFound || eq.location == 0) {
			continue;
		}
		NSString *k = [[trimmed substringToIndex:eq.location] stringByTrimmingCharactersInSet:ws];
		NSString *v = [[trimmed substringFromIndex:eq.location + 1] stringByTrimmingCharactersInSet:ws];
		rw_dd_store_cookie_pair(dst, k, v);
	}
}

static bool
rw_dd_cookie_not_expired(NSHTTPCookie *c, NSDate *now)
{
	if (c == nil) {
		return false;
	}
	NSDate *exp = c.expiresDate;
	if (exp != nil && [exp compare:now] != NSOrderedDescending) {
		return false;
	}
	return true;
}

static void
rw_dd_merge_cookie_collection(NSMutableDictionary<NSString *, NSString *> *dst, id obj,
    const char *filterTargetHost)
{
	if (dst == nil || obj == nil) {
		return;
	}
	NSDate *now = [NSDate date];
	if ([obj isKindOfClass:[NSArray class]]) {
		for (id elem in (NSArray *)obj) {
			if ([elem isKindOfClass:[NSHTTPCookie class]]) {
				NSHTTPCookie *c = (NSHTTPCookie *)elem;
				if (!rw_dd_cookie_not_expired(c, now)) {
					continue;
				}
				if (filterTargetHost != NULL &&
				    !rw_dd_cookie_domain_matches_host(c.domain.UTF8String, filterTargetHost)) {
					continue;
				}
				rw_dd_store_cookie_pair(dst, c.name, c.value);
			}
		}
	} else if ([obj isKindOfClass:[NSDictionary class]]) {
		NSDictionary *d = (NSDictionary *)obj;
		for (id k in d) {
			id v = d[k];
			if ([v isKindOfClass:[NSHTTPCookie class]]) {
				NSHTTPCookie *c = (NSHTTPCookie *)v;
				if (!rw_dd_cookie_not_expired(c, now)) {
					continue;
				}
				if (filterTargetHost != NULL &&
				    !rw_dd_cookie_domain_matches_host(c.domain.UTF8String, filterTargetHost)) {
					continue;
				}
				rw_dd_store_cookie_pair(dst, c.name, c.value);
			} else if ([k isKindOfClass:[NSString class]] && [v isKindOfClass:[NSString class]]) {
				rw_dd_store_cookie_pair(dst, (NSString *)k, (NSString *)v);
			}
		}
	}
}

static void
rw_dd_set_header_ci(NSMutableDictionary<NSString *, NSString *> *dict, NSString *key, NSString *val)
{
	if (dict == nil || key == nil) {
		return;
	}
	NSMutableArray<NSString *> *dups = nil;
	for (NSString *ek in dict) {
		if ([ek caseInsensitiveCompare:key] == NSOrderedSame && ![ek isEqualToString:key]) {
			if (dups == nil) {
				dups = [NSMutableArray arrayWithCapacity:2];
			}
			[dups addObject:ek];
		}
	}
	for (NSString *dk in dups) {
		[dict removeObjectForKey:dk];
	}
	if (val != nil && val.length > 0) {
		dict[key] = val;
	} else {
		[dict removeObjectForKey:key];
	}
}

static NSString *
rw_dd_collect_safe_key_csv(NSArray *keys, bool (*filter_fn)(const char *))
{
	if (keys.count == 0) {
		return nil;
	}
	NSArray *sorted = [keys sortedArrayUsingComparator:^NSComparisonResult(id a, id b) {
		NSString *sa = [a isKindOfClass:[NSString class]] ? (NSString *)a : @"";
		NSString *sb = [b isKindOfClass:[NSString class]] ? (NSString *)b : @"";
		return [sa caseInsensitiveCompare:sb];
	}];
	char buf[320] = "";
	size_t pos = 0u;
	size_t skipped = 0u;
	for (id k in sorted) {
		if (![k isKindOfClass:[NSString class]]) {
			skipped++;
			continue;
		}
		const char *ks = [(NSString *)k UTF8String];
		char clean[64];
		if (ks == NULL || !rw_dd_sanitize_key_name(ks, clean, sizeof(clean))) {
			skipped++;
			continue;
		}
		if (filter_fn != NULL && !filter_fn(clean)) {
			continue;
		}
		size_t kl = strlen(clean);
		if (pos + kl + 2u < sizeof(buf) - 12u) {
			if (pos > 0u) {
				buf[pos++] = ',';
			}
			memcpy(buf + pos, clean, kl);
			pos += kl;
			buf[pos] = '\0';
		} else {
			skipped++;
		}
	}
	if (skipped > 0u && pos < sizeof(buf) - 10u) {
		snprintf(buf + pos, sizeof(buf) - pos, "%s+%zu", pos > 0u ? "," : "", skipped);
	}
	return (buf[0] != '\0') ? [NSString stringWithUTF8String:buf] : nil;
}

static void rw_dd_capture_buy_resp_diag(NSData *data, long httpStatus);

static void
rw_dd_capture_request_headers(id req)
{
	if (!g_is_appstored || t_in_dd_fetch > 0 || req == nil || ![req isKindOfClass:[NSURLRequest class]]) {
		return;
	}
	NSURLRequest *urlReq = (NSURLRequest *)req;
	NSURL *reqURL = urlReq.URL;
	NSString *host = reqURL.host;
	if (host == nil || !rw_dd_cookie_host_allowed(host.UTF8String)) {
		return;
	}
	bool isBuyHost = rw_dd_is_buy_host(host.UTF8String);
	NSString *path = reqURL.path;
	bool isBuyProduct = isBuyHost && path != nil && rw_dd_is_buy_product_path(path.UTF8String);
	NSDictionary<NSString *, NSString *> *hdrs = urlReq.allHTTPHeaderFields;

	NSString *parsedWinURL = nil;
	NSString *parsedWinGuid = nil;
	NSString *parsedWinGuidRaw = nil;
	NSString *parsedWinHdrNames = nil;
	NSString *parsedWinThinNames = nil;
	NSString *parsedWinBodyKeys = nil;
	NSDictionary *parsedWinBody = nil;
	if (isBuyProduct) {
		NSString *candURL = [NSString stringWithFormat:@"https://%@%@", [host lowercaseString], path];
		if (rw_dd_redirect_url_allowed(candURL.UTF8String, NULL, 0u)) {
			parsedWinURL = candURL;
		}
		NSURLComponents *comps = [NSURLComponents componentsWithURL:reqURL resolvingAgainstBaseURL:NO];
		for (NSURLQueryItem *qi in comps.queryItems) {
			if ([qi.name isKindOfClass:[NSString class]] &&
			    [qi.name caseInsensitiveCompare:@"guid"] == NSOrderedSame &&
			    [qi.value isKindOfClass:[NSString class]]) {
				if (rw_dd_header_value_safe(qi.value.UTF8String, 64u)) {
					parsedWinGuidRaw = [qi.value copy];
				}
				char cleanG[41] = "";
				if (rw_dd_parse_hw_tail4_hex(qi.value.UTF8String, NULL, cleanG, NULL)) {
					parsedWinGuid = [NSString stringWithUTF8String:cleanG];
				}
				break;
			}
		}
		if (hdrs.count > 0) {
			parsedWinHdrNames = rw_dd_collect_safe_key_csv([hdrs allKeys], NULL);
			parsedWinThinNames = rw_dd_collect_safe_key_csv([hdrs allKeys], rw_dd_is_thinning_header);
		}
		NSData *body = urlReq.HTTPBody;
		if (body.length > 0 && body.length <= 262144) {
			id pl = [NSPropertyListSerialization propertyListWithData:body
			                                                  options:NSPropertyListImmutable
			                                                   format:NULL
			                                                    error:nil];
			if ([pl isKindOfClass:[NSDictionary class]]) {
				NSDictionary *bd = (NSDictionary *)pl;
				if (bd.count <= 64) {
					parsedWinBody = [bd copy];
				}
				parsedWinBodyKeys = rw_dd_collect_safe_key_csv([bd allKeys], NULL);
				if ([bd[@"guid"] isKindOfClass:[NSString class]]) {
					NSString *bg = (NSString *)bd[@"guid"];
					if (parsedWinGuidRaw == nil && rw_dd_header_value_safe(bg.UTF8String, 64u)) {
						parsedWinGuidRaw = [bg copy];
					}
					if (parsedWinGuid == nil) {
						char cleanG[41] = "";
						if (rw_dd_parse_hw_tail4_hex(bg.UTF8String, NULL, cleanG, NULL)) {
							parsedWinGuid = [NSString stringWithUTF8String:cleanG];
						}
					}
				}
			}
		}
	}

	pthread_mutex_lock(&g_dd_cache_mu);
	if (g_dd_cookies == nil) {
		g_dd_cookies = [NSMutableDictionary dictionaryWithCapacity:24];
	}
	if (g_dd_buy_cookies == nil) {
		g_dd_buy_cookies = [NSMutableDictionary dictionaryWithCapacity:24];
	}
	if (g_dd_win_buy_hdrs == nil) {
		g_dd_win_buy_hdrs = [NSMutableDictionary dictionaryWithCapacity:16];
	}
	if (g_dd_win_buy_all_hdrs == nil) {
		g_dd_win_buy_all_hdrs = [NSMutableDictionary dictionaryWithCapacity:24];
	}
	if (isBuyHost) {
		g_dd_buy_host = [host lowercaseString];
	}
	if (isBuyProduct) {
		if (parsedWinURL.length > 0) {
			g_dd_win_buy_url = parsedWinURL;
		}
		if (parsedWinGuid.length > 0) {
			g_dd_win_buy_guid = parsedWinGuid;
		}
		if (parsedWinGuidRaw.length > 0) {
			g_dd_win_buy_guid_raw = parsedWinGuidRaw;
		}
		if (parsedWinHdrNames.length > 0 &&
		    (g_dd_win_buy_hdr_names == nil || parsedWinHdrNames.length >= g_dd_win_buy_hdr_names.length)) {
			g_dd_win_buy_hdr_names = parsedWinHdrNames;
		}
		if (parsedWinThinNames.length > 0) {
			g_dd_win_buy_thin_hdrs = parsedWinThinNames;
		}
		if (parsedWinBodyKeys.length > 0) {
			g_dd_win_buy_body_keys = parsedWinBodyKeys;
		}
		if (parsedWinBody.count > 0) {
			g_dd_win_buy_body = parsedWinBody;
		}
	}
	for (NSString *k in hdrs) {
		id vo = hdrs[k];
		if (![k isKindOfClass:[NSString class]] || ![vo isKindOfClass:[NSString class]]) {
			continue;
		}
		NSString *v = (NSString *)vo;
		if ([k caseInsensitiveCompare:@"Cookie"] == NSOrderedSame) {
			rw_dd_merge_cookie_header(g_dd_cookies, v);
			if (isBuyHost) {
				rw_dd_merge_cookie_header(g_dd_buy_cookies, v);
				if (isBuyProduct && rw_dd_header_value_safe(v.UTF8String, 65536u)) {
					g_dd_win_buy_cookie_raw = [v copy];
				}
			}
		} else if ([k caseInsensitiveCompare:@"User-Agent"] == NSOrderedSame) {
			if (isBuyProduct && rw_dd_header_value_safe(v.UTF8String, 512u)) {
				g_dd_win_buy_ua = [v copy];
			}
		} else if ([k caseInsensitiveCompare:@"X-Token"] == NSOrderedSame) {
			if (rw_dd_header_value_safe(v.UTF8String, 4096u)) {
				g_dd_xtoken = [v copy];
				if (isBuyHost) {
					g_dd_buy_xtoken = [v copy];
				}
			}
		} else if ([k caseInsensitiveCompare:@"X-Apple-ADSID"] == NSOrderedSame) {
			if (rw_dd_header_value_safe(v.UTF8String, 128u)) {
				g_dd_adsid = [v copy];
			}
		} else if ([k caseInsensitiveCompare:@"X-Apple-Store-Front"] == NSOrderedSame) {
			if (rw_dd_header_value_safe(v.UTF8String, 64u)) {
				g_dd_storefront = [v copy];
			}
		} else if ([k caseInsensitiveCompare:@"X-Dsid"] == NSOrderedSame ||
		           [k caseInsensitiveCompare:@"iCloud-DSID"] == NSOrderedSame) {
			uint64_t parsed = 0ULL;
			if (rw_anisette_parse_u64_strict(v.UTF8String, &parsed)) {
				if (g_dd_dsid != 0ULL && parsed != g_dd_dsid) {
					[g_dd_cookies removeAllObjects];
					[g_dd_buy_cookies removeAllObjects];
					[g_dd_win_buy_hdrs removeAllObjects];
					[g_dd_win_buy_all_hdrs removeAllObjects];
					g_dd_win_buy_body = nil;
					g_dd_xtoken = nil;
					g_dd_buy_xtoken = nil;
					g_dd_win_buy_cookie_raw = nil;
				}
				g_dd_dsid = parsed;
			}
		}
		if (isBuyProduct && rw_dd_is_cloneable_auth_header(k.UTF8String) &&
		    rw_dd_header_value_safe(v.UTF8String, 4096u) &&
		    (g_dd_win_buy_hdrs.count < 128 || g_dd_win_buy_hdrs[k] != nil)) {
			rw_dd_set_header_ci(g_dd_win_buy_hdrs, k, [v copy]);
		}
		if (isBuyProduct && rw_dd_is_cloneable_buy_header(k.UTF8String) &&
		    rw_dd_header_value_safe(v.UTF8String, 4096u) &&
		    (g_dd_win_buy_all_hdrs.count < 128 || g_dd_win_buy_all_hdrs[k] != nil)) {
			rw_dd_set_header_ci(g_dd_win_buy_all_hdrs, k, [v copy]);
		}
	}
	pthread_mutex_unlock(&g_dd_cache_mu);
}

static void
rw_dd_capture_response_cookies(id result)
{
	if (!g_is_appstored || t_in_dd_fetch > 0 || result == nil) {
		return;
	}
	/* Capture final wire headers added by AMSURLSession _prepareRequest:logUUID: */
	if ([result respondsToSelector:@selector(task)]) {
		id taskObj = ((id (*)(id, SEL))objc_msgSend)(result, @selector(task));
		if (taskObj != nil) {
			if ([taskObj respondsToSelector:@selector(originalRequest)]) {
				rw_dd_capture_request_headers(
				    ((id (*)(id, SEL))objc_msgSend)(taskObj, @selector(originalRequest)));
			}
			if ([taskObj respondsToSelector:@selector(currentRequest)]) {
				rw_dd_capture_request_headers(
				    ((id (*)(id, SEL))objc_msgSend)(taskObj, @selector(currentRequest)));
			}
		}
	}
	if (![result respondsToSelector:@selector(response)]) {
		return;
	}
	id respObj = ((id (*)(id, SEL))objc_msgSend)(result, @selector(response));
	if (![respObj isKindOfClass:[NSHTTPURLResponse class]]) {
		return;
	}
	NSHTTPURLResponse *httpResp = (NSHTTPURLResponse *)respObj;
	NSURL *u = httpResp.URL;
	if (u == nil || u.host == nil || !rw_dd_cookie_host_allowed(u.host.UTF8String)) {
		return;
	}
	bool isBuyHost = rw_dd_is_buy_host(u.host.UTF8String);
	NSDictionary *fields = httpResp.allHeaderFields;
	if (![fields isKindOfClass:[NSDictionary class]] || fields.count == 0) {
		return;
	}
	NSArray<NSHTTPCookie *> *cookies = [NSHTTPCookie cookiesWithResponseHeaderFields:fields forURL:u];
	NSString *podHost = nil;
	NSString *respSf = nil;
	for (id rk in fields) {
		if (![rk isKindOfClass:[NSString class]]) {
			continue;
		}
		NSString *ks = (NSString *)rk;
		id rv = fields[rk];
		if (![rv isKindOfClass:[NSString class]]) {
			continue;
		}
		if ([ks caseInsensitiveCompare:@"pod"] == NSOrderedSame) {
			char pbuf[64] = "";
			if (rw_dd_build_pod_buy_host([(NSString *)rv UTF8String], pbuf, sizeof(pbuf))) {
				podHost = [NSString stringWithUTF8String:pbuf];
			}
		} else if ([ks caseInsensitiveCompare:@"X-Set-Apple-Store-Front"] == NSOrderedSame) {
			if (rw_dd_header_value_safe([(NSString *)rv UTF8String], 64u)) {
				respSf = [(NSString *)rv copy];
			}
		}
	}

	pthread_mutex_lock(&g_dd_cache_mu);
	if (g_dd_cookies == nil) {
		g_dd_cookies = [NSMutableDictionary dictionaryWithCapacity:24];
	}
	if (g_dd_buy_cookies == nil) {
		g_dd_buy_cookies = [NSMutableDictionary dictionaryWithCapacity:24];
	}
	if (cookies.count > 0) {
		rw_dd_merge_cookie_collection(g_dd_cookies, cookies, NULL);
		if (isBuyHost) {
			rw_dd_merge_cookie_collection(g_dd_buy_cookies, cookies, NULL);
		}
	}
	if (podHost != nil) {
		g_dd_buy_host = podHost;
	} else if (isBuyHost) {
		g_dd_buy_host = [u.host lowercaseString];
	}
	if (respSf != nil) {
		g_dd_storefront = respSf;
	}
	pthread_mutex_unlock(&g_dd_cache_mu);
	if (isBuyHost && u.path != nil && rw_dd_is_buy_product_path(u.path.UTF8String) &&
	    [result respondsToSelector:sel_registerName("data")]) {
		NSData *respBody = ((NSData *(*)(id, SEL))objc_msgSend)(result, sel_registerName("data"));
		if ([respBody isKindOfClass:[NSData class]] && respBody.length > 0 && respBody.length <= 2 * 1024 * 1024) {
			rw_dd_capture_buy_resp_diag(respBody, httpResp.statusCode);
		}
	}
}

static NSURLSession *
rw_dd_session(void)
{
	static NSURLSession *session = nil;
	static RWDDNoRedirectDelegate *delegate = nil;
	static dispatch_once_t onceToken;

	dispatch_once(&onceToken, ^{
		NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
		cfg.timeoutIntervalForRequest = 10.0;
		cfg.timeoutIntervalForResource = 12.0;
		cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
		cfg.HTTPShouldSetCookies = NO;
		cfg.HTTPCookieStorage = nil;
		cfg.URLCredentialStorage = nil;
		cfg.URLCache = nil;
		cfg.HTTPShouldUsePipelining = NO;
		cfg.HTTPMaximumConnectionsPerHost = 4;
		delegate = [[RWDDNoRedirectDelegate alloc] init];
		session = [NSURLSession sessionWithConfiguration:cfg delegate:delegate delegateQueue:nil];
	});
	return session;
}

static id
rw_get_ivar_obj(id obj, const char *ivar_name)
{
	if (obj == nil || ivar_name == NULL) {
		return nil;
	}
	Class cls = object_getClass(obj);
	Ivar iv = (cls != Nil) ? class_getInstanceVariable(cls, ivar_name) : NULL;
	if (iv == NULL || ivar_getOffset(iv) <= 0) {
		return nil;
	}
	return object_getIvar(obj, iv);
}

static uint64_t
rw_obj_to_u64(id obj)
{
	if ([obj isKindOfClass:[NSNumber class]]) {
		long long sv = [(NSNumber *)obj longLongValue];
		return (sv > 0) ? (uint64_t)sv : 0ULL;
	}
	if ([obj isKindOfClass:[NSString class]]) {
		uint64_t v = 0ULL;
		if (rw_anisette_parse_u64_strict([(NSString *)obj UTF8String], &v)) {
			return v;
		}
	}
	return 0ULL;
}

static id
rw_dd_find_itunes_account(uint64_t dsid)
{
	Class storeCls = objc_getClass("ACAccountStore");
	if (storeCls == Nil) {
		return nil;
	}
	SEL sharedSel = sel_registerName("ams_sharedAccountStore");
	if (![(id)storeCls respondsToSelector:sharedSel]) {
		return nil;
	}
	id store = ((id (*)(id, SEL))objc_msgSend)((id)storeCls, sharedSel);
	if (store == nil) {
		return nil;
	}
	if (dsid > 0ULL) {
		SEL byDsidSel = sel_registerName("ams_iTunesAccountWithDSID:");
		if ([store respondsToSelector:byDsidSel]) {
			id acct = ((id (*)(id, SEL, id))objc_msgSend)(store, byDsidSel, @(dsid));
			if (acct != nil) {
				return acct;
			}
		}
	}
	SEL activeSel = sel_registerName("ams_activeiTunesAccount");
	if ([store respondsToSelector:activeSel]) {
		return ((id (*)(id, SEL))objc_msgSend)(store, activeSel);
	}
	return nil;
}

/*
 * Resolve genuine Store X-Token (passwordToken) matching 23G90
 * -[NSMutableURLRequest(AppleMediaServices) ams_addXTokenHeaderWithAccount:] (0x193ab2a68):
 *   1. Wire-captured X-Token from appstored's own *-buy.itunes.apple.com request
 *   2. -[ACAccount ams_secureToken] (Keychain secure token, NEVER raw account password!)
 *   3. -[ACAccountStore ams_secureTokenForAccount:]
 *   4. Any wire-captured *.itunes.apple.com X-Token
 */
static NSString *
rw_dd_resolve_secure_token(id acct, NSString *buyXtok, NSString *anyXtok, const char **srcOut)
{
	if (srcOut != NULL) {
		*srcOut = "none";
	}
	if (acct != nil) {
		SEL secSel = sel_registerName("ams_secureToken");
		if ([acct respondsToSelector:secSel]) {
			id tok = ((id (*)(id, SEL))objc_msgSend)(acct, secSel);
			if ([tok isKindOfClass:[NSString class]] &&
			    rw_dd_header_value_safe([(NSString *)tok UTF8String], 4096u)) {
				if (srcOut != NULL) *srcOut = "sec_tok";
				return (NSString *)tok;
			}
		}
		Class storeCls = objc_getClass("ACAccountStore");
		SEL sharedSel = sel_registerName("ams_sharedAccountStore");
		SEL storeSecSel = sel_registerName("ams_secureTokenForAccount:");
		if (storeCls != Nil && [(id)storeCls respondsToSelector:sharedSel]) {
			id store = ((id (*)(id, SEL))objc_msgSend)((id)storeCls, sharedSel);
			if (store != nil && [store respondsToSelector:storeSecSel]) {
				id tok = ((id (*)(id, SEL, id))objc_msgSend)(store, storeSecSel, acct);
				if ([tok isKindOfClass:[NSString class]] &&
				    rw_dd_header_value_safe([(NSString *)tok UTF8String], 4096u)) {
					if (srcOut != NULL) *srcOut = "store_sec";
					return (NSString *)tok;
				}
			}
		}
	}
	if (buyXtok.length > 0 && rw_dd_header_value_safe(buyXtok.UTF8String, 4096u)) {
		if (srcOut != NULL) *srcOut = "buy_hdr";
		return buyXtok;
	}
	if (anyXtok.length > 0 && rw_dd_header_value_safe(anyXtok.UTF8String, 4096u)) {
		if (srcOut != NULL) *srcOut = "any_hdr";
		return anyXtok;
	}
	return nil;
}

static uint32_t g_daap_enrich_log_cnt = 0u;

static id
rw_enrich_mzpurchase_daap_request(id req)
{
	if (!g_is_appstored || req == nil || ![req isKindOfClass:[NSURLRequest class]]) {
		return req;
	}
	NSURL *u = [(NSURLRequest *)req URL];
	if (u == nil || u.host == nil || u.host.UTF8String == NULL ||
	    u.path == nil || u.path.UTF8String == NULL ||
	    !rw_is_mzpurchase_daap_url(u.host.UTF8String, u.path.UTF8String)) {
		return req;
	}
	NSDictionary *hdrs = [(NSURLRequest *)req allHTTPHeaderFields];
	NSString *origXtok = rw_auth_req_header_ci(hdrs, @"X-Token");
	bool has_xtok = origXtok.length > 0u;
	bool has_amd = (rw_auth_req_header_ci(hdrs, @"X-Apple-AMD").length > 0u &&
	    rw_auth_req_header_ci(hdrs, @"X-Apple-AMD-M").length > 0u);
	bool has_sf = rw_auth_req_header_ci(hdrs, @"X-Apple-Store-Front").length > 0u;

	uint64_t dsid = 0ULL;
	NSString *xdsidStr = rw_auth_req_header_ci(hdrs, @"X-DSID");
	if (xdsidStr.length > 0u) {
		dsid = rw_obj_to_dsid_u64(xdsidStr);
	}
	NSString *cachedBuyXtok = nil;
	NSString *cachedAnyXtok = nil;
	pthread_mutex_lock(&g_dd_cache_mu);
	if (dsid == 0ULL) {
		dsid = g_dd_dsid;
	}
	cachedBuyXtok = g_dd_buy_xtoken;
	cachedAnyXtok = g_dd_xtoken;
	pthread_mutex_unlock(&g_dd_cache_mu);
	id acct = rw_dd_find_itunes_account(dsid);
	const char *secSrc = "none";
	NSString *secToken = rw_dd_resolve_secure_token(acct, cachedBuyXtok, cachedAnyXtok, &secSrc);
	if (secToken == nil || secToken.length == 0u) {
		NSString *pet = rw_ps_copy_recent_pet(120000LL);
		if (pet.length > 0u) {
			secToken = pet;
			secSrc = "ps_pet";
		}
	}
	uint32_t orig_h = (has_xtok && origXtok.UTF8String != NULL)
	    ? rw_diag_fnv24(origXtok.UTF8String, strlen(origXtok.UTF8String)) : 0u;
	uint32_t sec_h = (secToken.length > 0u && secToken.UTF8String != NULL)
	    ? rw_diag_fnv24(secToken.UTF8String, strlen(secToken.UTF8String)) : 0u;
	bool same_tok = (has_xtok && secToken.length > 0u && [origXtok isEqualToString:secToken]);
	bool fresh_src = (strcmp(secSrc, "sec_tok") == 0 || strcmp(secSrc, "store_sec") == 0 ||
	    strcmp(secSrc, "buy_hdr") == 0 || strcmp(secSrc, "ps_pet") == 0);
	bool replace_xtok = (secToken.length > 0u && (!has_xtok || (!same_tok && fresh_src)));

	char xtokSrc[32];
	if (replace_xtok) {
		snprintf(xtokSrc, sizeof(xtokSrc), "%s_%s", has_xtok ? "repl" : "set", secSrc);
	} else if (has_xtok) {
		strlcpy(xtokSrc, same_tok ? "orig_eq" : "orig_diff", sizeof(xtokSrc));
	} else {
		strlcpy(xtokSrc, "none", sizeof(xtokSrc));
	}

	NSMutableURLRequest *mreq = nil;
	if (replace_xtok || !has_amd || !has_sf) {
		mreq = [(NSURLRequest *)req mutableCopy];
	}
	int added_xtok = has_xtok ? 1 : 0;
	int added_amd = has_amd ? 1 : 0;
	if (mreq != nil) {
		if (replace_xtok) {
			rw_auth_req_set_header_ci(mreq, @"X-Token", secToken);
			added_xtok = 1;
		}
		if (!has_amd) {
			NSDictionary *amdHdrs = rw_fetch_store_amd_headers();
			if ([amdHdrs isKindOfClass:[NSDictionary class]] && amdHdrs.count > 0u) {
				NSString *amd = amdHdrs[@"X-Apple-AMD"];
				NSString *amdm = amdHdrs[@"X-Apple-AMD-M"];
				if (amd.length > 0u &&
				    rw_auth_req_header_ci(mreq.allHTTPHeaderFields, @"X-Apple-AMD").length == 0u) {
					rw_auth_req_set_header_ci(mreq, @"X-Apple-AMD", amd);
				}
				if (amdm.length > 0u &&
				    rw_auth_req_header_ci(mreq.allHTTPHeaderFields, @"X-Apple-AMD-M").length == 0u) {
					rw_auth_req_set_header_ci(mreq, @"X-Apple-AMD-M", amdm);
				}
				added_amd = (rw_auth_req_header_ci(mreq.allHTTPHeaderFields, @"X-Apple-AMD").length > 0u) ? 1 : 0;
			}
		}
		if (!has_sf) {
			NSString *sf = rw_get_storefront();
			if (sf.length > 0u && rw_dd_header_value_safe(sf.UTF8String, 64u)) {
				rw_auth_req_set_header_ci(mreq, @"X-Apple-Store-Front", sf);
			}
		}
	}
	if (__atomic_fetch_add(&g_daap_enrich_log_cnt, 1u, __ATOMIC_RELAXED) < 32u) {
		rw_log("redwood_store[appstored]: MZPurchaseDaap enrich %.64s xtok=%d(%s) orig=%06x sec=%06x(%s) amd=%d\n",
		    u.path.UTF8String, added_xtok, xtokSrc, orig_h, sec_h, secSrc, added_amd);
	}
	return mreq != nil ? (id)mreq : req;
}

static NSString *
rw_dd_build_cookie_header_for_host(id acct, NSString *targetHost,
    NSDictionary<NSString *, NSString *> *genCookies,
    NSDictionary<NSString *, NSString *> *buyCookies,
    NSMutableDictionary<NSString *, NSString *> *outMap,
    size_t *countOut, bool *hasMzAtOut)
{
	NSMutableDictionary<NSString *, NSString *> *m = (outMap != nil)
	    ? outMap : [NSMutableDictionary dictionaryWithCapacity:24];
	[m removeAllObjects];
	const char *hostC = (targetHost != nil) ? targetHost.UTF8String : "downloaddispatch.itunes.apple.com";
	NSURL *targetURL = [NSURL URLWithString:[NSString stringWithFormat:@"https://%s/", hostC]];
	NSURL *buyRootURL = [NSURL URLWithString:@"https://buy.itunes.apple.com/"];

	NSHTTPCookieStorage *cs = [NSHTTPCookieStorage sharedHTTPCookieStorage];
	if (cs != nil) {
		if (buyRootURL != nil) {
			rw_dd_merge_cookie_collection(m, [cs cookiesForURL:buyRootURL], hostC);
		}
		if (targetURL != nil) {
			rw_dd_merge_cookie_collection(m, [cs cookiesForURL:targetURL], hostC);
		}
	}
	if (acct != nil) {
		SEL cAllSel = sel_registerName("ams_cookies");
		if ([acct respondsToSelector:cAllSel]) {
			rw_dd_merge_cookie_collection(m, ((id (*)(id, SEL))objc_msgSend)(acct, cAllSel), hostC);
		}
		SEL cUrlSel = sel_registerName("ams_cookiesForURL:");
		if ([acct respondsToSelector:cUrlSel]) {
			if (buyRootURL != nil) {
				rw_dd_merge_cookie_collection(m,
				    ((id (*)(id, SEL, id))objc_msgSend)(acct, cUrlSel, buyRootURL), hostC);
			}
			if (targetURL != nil) {
				rw_dd_merge_cookie_collection(m,
				    ((id (*)(id, SEL, id))objc_msgSend)(acct, cUrlSel, targetURL), hostC);
			}
		}
	}
	if (genCookies != nil) {
		for (NSString *k in genCookies) {
			rw_dd_store_cookie_pair(m, k, genCookies[k]);
		}
	}
	if (buyCookies != nil) {
		for (NSString *k in buyCookies) {
			rw_dd_store_cookie_pair(m, k, buyCookies[k]);
		}
	}

	bool hasMzAt = false;
	NSMutableString *hdr = [NSMutableString stringWithCapacity:512];
	for (NSString *k in m) {
		if (rw_dd_is_mzat_cookie_name(k.UTF8String)) {
			hasMzAt = true;
		}
		if (hdr.length > 0) {
			[hdr appendString:@"; "];
		}
		[hdr appendFormat:@"%@=%@", k, m[k]];
	}
	if (countOut != NULL) *countOut = (size_t)m.count;
	if (hasMzAtOut != NULL) *hasMzAtOut = hasMzAt;
	return hdr;
}

static NSString *
rw_dd_sign_request(NSMutableURLRequest *req, NSData *xmlBody, id bag,
    rw_dd_sign_mode_t mode, const char **sigUsedOut)
{
	if (sigUsedOut != NULL) {
		*sigUsedOut = "none";
	}
	if (mode == RW_DD_SIGN_NONE || req == nil || xmlBody.length == 0) {
		return nil;
	}
	if (mode == RW_DD_SIGN_AMS_BAG && bag != nil) {
		Class mescalCls = objc_getClass("AMSMescal");
		SEL reqSigSel = sel_registerName("signaturePromiseFromRequest:type:bag:");
		if (mescalCls != Nil && [(id)mescalCls respondsToSelector:reqSigSel]) {
			id prom = ((id (*)(id, SEL, id, NSInteger, id))objc_msgSend)(
			    (id)mescalCls, reqSigSel, req, (NSInteger)1, bag);
			if (prom != nil && [prom respondsToSelector:sel_registerName("addFinishBlock:")]) {
				__block NSString *sigStr = nil;
				__block bool timedOut = false;
				dispatch_semaphore_t sem = dispatch_semaphore_create(0);
				void (^fin)(id, id) = ^(id res, id err) {
					(void)err;
					NSString *cand = nil;
					if ([res isKindOfClass:[NSString class]] && [(NSString *)res length] > 0 &&
					    rw_dd_header_value_safe([(NSString *)res UTF8String], 4096u)) {
						cand = [(NSString *)res copy];
					} else if ([res isKindOfClass:[NSData class]] && [(NSData *)res length] > 0) {
						cand = [(NSData *)res base64EncodedStringWithOptions:0];
					}
					pthread_mutex_lock(&g_sync_http_mu);
					if (!timedOut) {
						sigStr = cand;
					}
					pthread_mutex_unlock(&g_sync_http_mu);
					dispatch_semaphore_signal(sem);
				};
				((void (*)(id, SEL, id))objc_msgSend)(prom, sel_registerName("addFinishBlock:"), fin);
				long waited = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 4LL * NSEC_PER_SEC));
				NSString *outSig = nil;
				pthread_mutex_lock(&g_sync_http_mu);
				if (waited != 0) {
					timedOut = true;
				} else {
					outSig = sigStr;
				}
				pthread_mutex_unlock(&g_sync_http_mu);
				if (outSig.length > 0) {
					if (sigUsedOut != NULL) {
						*sigUsedOut = "ams_bag";
					}
					return outSig;
				}
			}
		}
	}
	/* Fallback (or explicit SHA1_20): sapd hashes internally (matches CommerceKit _Fc3vhtJDvr and hook_sess_create) */
	NSData *sig = rw_sapd_sign(xmlBody);
	if (sig.length > 0) {
		NSString *sigB64 = [sig base64EncodedStringWithOptions:0];
		if (sigB64.length > 0) {
			if (sigUsedOut != NULL) {
				*sigUsedOut = "sapd_raw";
			}
			return sigB64;
		}
	}
	return nil;
}

static NSData *
rw_dd_post_plist_signed(NSString *urlStr, NSDictionary<NSString *, NSString *> *headers,
    NSDictionary *bodyDict, bool allowAppleRedirects, rw_dd_sign_mode_t signMode, id bag,
    const char **sigUsedOut, long *httpStatusOut)
{
	if (httpStatusOut != NULL) {
		*httpStatusOut = 0;
	}
	if (sigUsedOut != NULL) {
		*sigUsedOut = "none";
	}
	if (urlStr == nil || bodyDict == nil) {
		return nil;
	}
	NSError *serErr = nil;
	NSData *xmlBody = [NSPropertyListSerialization dataWithPropertyList:bodyDict
	                                                             format:NSPropertyListXMLFormat_v1_0
	                                                            options:0
	                                                              error:&serErr];
	if (xmlBody.length == 0) {
		return nil;
	}

	NSURL *curURL = [NSURL URLWithString:urlStr];
	if (curURL == nil) {
		return nil;
	}
	NSMutableDictionary<NSString *, NSString *> *effHdrs = (headers != nil)
	    ? [headers mutableCopy] : [NSMutableDictionary dictionary];
	if (signMode != RW_DD_SIGN_NONE) {
		NSMutableURLRequest *signReq = [NSMutableURLRequest requestWithURL:curURL];
		signReq.HTTPMethod = @"POST";
		signReq.HTTPBody = xmlBody;
		for (NSString *k in effHdrs) {
			NSString *v = effHdrs[k];
			if ([v isKindOfClass:[NSString class]] && v.length > 0) {
				[signReq setValue:v forHTTPHeaderField:k];
			}
		}
		NSString *sigHdr = rw_dd_sign_request(signReq, xmlBody, bag, signMode, sigUsedOut);
		if (sigHdr.length > 0) {
			rw_dd_set_header_ci(effHdrs, @"X-Apple-ActionSignature", sigHdr);
		}
	}
	NSString *origHost = curURL.host.lowercaseString;
	NSData *finalResp = nil;
	long finalStatus = 0;

	int maxHops = allowAppleRedirects ? 4 : 1;
	for (int hop = 0; hop < maxHops; hop++) {
		NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:curURL];
		req.HTTPMethod = @"POST";
		req.HTTPBody = xmlBody;
		for (NSString *k in effHdrs) {
			NSString *v = effHdrs[k];
			if ([v isKindOfClass:[NSString class]] && v.length > 0) {
				[req setValue:v forHTTPHeaderField:k];
			}
		}

		t_in_dd_fetch++;
		long status = 0;
		NSString *redirLoc = nil;
		NSData *respData = rw_sync_http_request(rw_dd_session(), req, 12, 2u * 1024u * 1024u, &status, &redirLoc);
		t_in_dd_fetch--;

		finalStatus = status;
		finalResp = respData;
		if (!allowAppleRedirects || redirLoc.length == 0 || hop + 1 >= maxHops) {
			break;
		}
		NSURL *nextURL = [NSURL URLWithString:redirLoc relativeToURL:curURL].absoluteURL;
		char nextHost[256] = "";
		if (nextURL == nil || !rw_dd_redirect_url_allowed(nextURL.absoluteString.UTF8String, nextHost, sizeof(nextHost))) {
			break;
		}
		/* Never forward X-Token or X-Apple-GS-Token across host boundary on redirect */
		if (origHost != nil && !rw_dd_str_eq_ci(origHost.UTF8String, nextHost)) {
			rw_dd_set_header_ci(effHdrs, @"X-Token", nil);
			rw_dd_set_header_ci(effHdrs, @"X-Apple-GS-Token", nil);
			rw_dd_set_header_ci(effHdrs, @"X-Apple-GS-Token-Identifier", nil);
		}
		curURL = nextURL;
	}

	if (httpStatusOut != NULL) {
		*httpStatusOut = finalStatus;
	}
	return finalResp;
}

static NSData *
rw_dd_post_plist_ex(NSString *urlStr, NSDictionary<NSString *, NSString *> *headers,
    NSDictionary *bodyDict, bool allowAppleRedirects, bool signMescal, long *httpStatusOut)
{
	return rw_dd_post_plist_signed(urlStr, headers, bodyDict, allowAppleRedirects,
	    signMescal ? RW_DD_SIGN_SHA1_20 : RW_DD_SIGN_NONE, nil, NULL, httpStatusOut);
}

static NSData *
rw_dd_post_plist_with_bag(NSString *urlStr, NSDictionary<NSString *, NSString *> *headers,
    NSDictionary *bodyDict, bool allowAppleRedirects, id bag, long *httpStatusOut)
{
	return rw_dd_post_plist_signed(urlStr, headers, bodyDict, allowAppleRedirects,
	    bag != nil ? RW_DD_SIGN_AMS_BAG : RW_DD_SIGN_SHA1_20, bag, NULL, httpStatusOut);
}

typedef struct {
	char fail[32];
	long plist_status;
	size_t songs_count;
	size_t dp_len;
	uint64_t uncompressed_size;
	char keys[128];
	char msg[128];
	char jingle_doc_type[32];
} rw_dd_diag_t;

static void
rw_dd_diag_init(rw_dd_diag_t *d)
{
	if (d == NULL) {
		return;
	}
	memset(d, 0, sizeof(*d));
	strlcpy(d->fail, "none", sizeof(d->fail));
	d->plist_status = -1;
	strlcpy(d->keys, "none", sizeof(d->keys));
	strlcpy(d->msg, "none", sizeof(d->msg));
	strlcpy(d->jingle_doc_type, "none", sizeof(d->jingle_doc_type));
}

static void
rw_dd_collect_diag_from_root(NSDictionary *root, rw_dd_diag_t *diag)
{
	if (root == nil || diag == NULL) {
		return;
	}
	/* Collect strictly allowlisted structural top-level key names only */
	char kbuf[128] = "";
	size_t kpos = 0u;
	size_t other_cnt = 0u;
	NSArray *sortedKeys = [[root allKeys] sortedArrayUsingComparator:^NSComparisonResult(id a, id b) {
		NSString *sa = [a isKindOfClass:[NSString class]] ? (NSString *)a : @"";
		NSString *sb = [b isKindOfClass:[NSString class]] ? (NSString *)b : @"";
		return [sa compare:sb];
	}];
	for (id k in sortedKeys) {
		if (![k isKindOfClass:[NSString class]]) {
			other_cnt++;
			continue;
		}
		const char *ks = [(NSString *)k UTF8String];
		if (!rw_dd_is_safe_diag_key(ks)) {
			other_cnt++;
			continue;
		}
		size_t kl = strlen(ks);
		if (kpos + kl + 2u < sizeof(kbuf) - 12u) {
			if (kpos > 0u) {
				kbuf[kpos++] = ',';
			}
			memcpy(kbuf + kpos, ks, kl);
			kpos += kl;
			kbuf[kpos] = '\0';
		}
	}
	if (other_cnt > 0u) {
		snprintf(kbuf + kpos, sizeof(kbuf) - kpos, "%s+%zu", kpos > 0u ? "," : "", other_cnt);
	}
	strlcpy(diag->keys, kbuf[0] != '\0' ? kbuf : "empty", sizeof(diag->keys));

	id cm = root[@"customerMessage"];
	if ([cm isKindOfClass:[NSString class]] && [(NSString *)cm length] > 0) {
		rw_dd_sanitize_customer_msg([(NSString *)cm UTF8String], diag->msg, sizeof(diag->msg));
	}
	id jdt = root[@"jingleDocType"];
	if ([jdt isKindOfClass:[NSString class]] && [(NSString *)jdt length] > 0) {
		rw_dd_sanitize_customer_msg([(NSString *)jdt UTF8String],
		    diag->jingle_doc_type, sizeof(diag->jingle_doc_type));
	}
	id stObj = root[@"status"];
	if ([stObj isKindOfClass:[NSNumber class]]) {
		diag->plist_status = (long)[(NSNumber *)stObj integerValue];
	}
	id songsObj = root[@"songList"];
	if ([songsObj isKindOfClass:[NSArray class]]) {
		diag->songs_count = (size_t)[(NSArray *)songsObj count];
	}
}

static bool
rw_dd_parse_asset_plist(NSData *respData, const char *sourceTag,
    NSString *__autoreleasing *outURL, uint64_t *outFileSize,
    NSArray<NSString *> *__autoreleasing *outChunkHashes, uint32_t *outChunkSize,
    NSData *__autoreleasing *outSinf, const char **outSourceTag,
    rw_dd_diag_t *diagOut)
{
	rw_dd_diag_t localDiag;
	rw_dd_diag_t *diag = (diagOut != NULL) ? diagOut : &localDiag;
	rw_dd_diag_init(diag);

	if (respData.length == 0) {
		strlcpy(diag->fail, "empty_body", sizeof(diag->fail));
		return false;
	}
	id plist = [NSPropertyListSerialization propertyListWithData:respData
	                                                     options:NSPropertyListImmutable
	                                                      format:NULL
	                                                       error:nil];
	if (![plist isKindOfClass:[NSDictionary class]]) {
		strlcpy(diag->fail, "not_plist", sizeof(diag->fail));
		return false;
	}
	NSDictionary *root = (NSDictionary *)plist;
	rw_dd_collect_diag_from_root(root, diag);

	id ft = root[@"failureType"];
	if ([ft isKindOfClass:[NSString class]] && [(NSString *)ft length] > 0) {
		char sft[24];
		rw_dd_sanitize_customer_msg([(NSString *)ft UTF8String], sft, sizeof(sft));
		for (size_t i = 0u; sft[i] != '\0'; i++) {
			if (sft[i] == ' ') sft[i] = '_';
		}
		strlcpy(diag->fail, sft[0] != '\0' ? sft : "fail", sizeof(diag->fail));
		return false;
	}
	if ([ft isKindOfClass:[NSNumber class]] && [(NSNumber *)ft longLongValue] != 0) {
		snprintf(diag->fail, sizeof(diag->fail), "%lld", [(NSNumber *)ft longLongValue]);
		return false;
	}
	id metricsObj = root[@"metrics"];
	if ([metricsObj isKindOfClass:[NSDictionary class]]) {
		id mc = ((NSDictionary *)metricsObj)[@"messageCode"];
		if ([mc isKindOfClass:[NSNumber class]] && [(NSNumber *)mc longLongValue] != 0) {
			snprintf(diag->fail, sizeof(diag->fail), "mc=%lld", [(NSNumber *)mc longLongValue]);
		} else if ([mc isKindOfClass:[NSString class]] && [(NSString *)mc length] > 0 &&
		           ![(NSString *)mc isEqualToString:@"0"]) {
			char smc[20];
			rw_dd_sanitize_customer_msg([(NSString *)mc UTF8String], smc, sizeof(smc));
			for (size_t i = 0u; smc[i] != '\0'; i++) {
				if (smc[i] == ' ') smc[i] = '_';
			}
			snprintf(diag->fail, sizeof(diag->fail), "mc=%s", smc[0] != '\0' ? smc : "err");
		}
	}
	id stObj = root[@"status"];
	if ([stObj isKindOfClass:[NSNumber class]] && [(NSNumber *)stObj integerValue] != 0) {
		if (strcmp(diag->fail, "none") == 0) {
			snprintf(diag->fail, sizeof(diag->fail), "st=%ld", (long)[(NSNumber *)stObj integerValue]);
		}
		return false;
	}
	id songsObj = root[@"songList"];
	if (![songsObj isKindOfClass:[NSArray class]] || [(NSArray *)songsObj count] == 0) {
		if (strcmp(diag->fail, "none") == 0) {
			strlcpy(diag->fail, "no_songs", sizeof(diag->fail));
		}
		return false;
	}
	id firstObj = [(NSArray *)songsObj objectAtIndex:0];
	if (![firstObj isKindOfClass:[NSDictionary class]]) {
		strlcpy(diag->fail, "bad_item", sizeof(diag->fail));
		return false;
	}
	NSDictionary *item = (NSDictionary *)firstObj;
	id urlObj = item[@"URL"];
	if (![urlObj isKindOfClass:[NSString class]]) {
		strlcpy(diag->fail, "no_url", sizeof(diag->fail));
		return false;
	}
	NSString *urlStr = (NSString *)urlObj;
	id dpObj = item[@"dpInfo"] != nil ? item[@"dpInfo"] : item[@"dp-info"];
	size_t dpLen = 0u;
	if ([dpObj isKindOfClass:[NSData class]]) {
		dpLen = (size_t)[(NSData *)dpObj length];
	} else if ([dpObj isKindOfClass:[NSString class]]) {
		dpLen = (size_t)[(NSString *)dpObj length];
	}
	diag->dp_len = dpLen;

	uint64_t fileSize = 0ULL;
	uint64_t uncompressedSize = 0ULL;
	id assetInfo = item[@"asset-info"];
	if ([assetInfo isKindOfClass:[NSDictionary class]]) {
		NSDictionary *ai = (NSDictionary *)assetInfo;
		fileSize = rw_obj_to_u64(ai[@"file-size"]);
		uncompressedSize = rw_obj_to_u64(ai[@"uncompressedSize"]);
		if (uncompressedSize == 0ULL) {
			uncompressedSize = rw_obj_to_u64(ai[@"uncompressed-size"]);
		}
	}
	if (uncompressedSize == 0ULL) {
		uncompressedSize = rw_obj_to_u64(item[@"uncompressedSize"]);
	}
	if (uncompressedSize == 0ULL) {
		uncompressedSize = rw_obj_to_u64(item[@"uncompressed-size"]);
	}
	id metaObj = item[@"metadata"];
	if (uncompressedSize == 0ULL && [metaObj isKindOfClass:[NSDictionary class]]) {
		NSDictionary *md = (NSDictionary *)metaObj;
		uncompressedSize = rw_obj_to_u64(md[@"uncompressedSize"]);
		if (uncompressedSize == 0ULL) {
			uncompressedSize = rw_obj_to_u64(md[@"uncompressed-size"]);
		}
	}
	diag->uncompressed_size = uncompressedSize;
	if (!rw_dd_validate_asset(urlStr.UTF8String, dpLen, fileSize)) {
		strlcpy(diag->fail, dpLen > 0u ? "has_dpinfo" : "bad_url", sizeof(diag->fail));
		return false;
	}

	NSArray<NSString *> *chunkHashes = nil;
	uint32_t chunkSize = 0u;
	id chunksObj = item[@"chunks"];
	if ([chunksObj isKindOfClass:[NSDictionary class]]) {
		NSDictionary *cd = (NSDictionary *)chunksObj;
		uint64_t csz = rw_obj_to_u64(cd[@"chunkSize"]);
		id hObj = cd[@"hashes"];
		if (csz > 0ULL && csz <= (uint64_t)UINT32_MAX &&
		    [hObj isKindOfClass:[NSArray class]] && [(NSArray *)hObj count] > 0) {
			BOOL allStr = YES;
			for (id h in (NSArray *)hObj) {
				if (![h isKindOfClass:[NSString class]] || [(NSString *)h length] < 32) {
					allStr = NO;
					break;
				}
			}
			if (allStr) {
				chunkHashes = (NSArray<NSString *> *)hObj;
				chunkSize = (uint32_t)csz;
			}
		}
	}

	NSData *sinfData = nil;
	id sinfsObj = item[@"sinfs"];
	if ([sinfsObj isKindOfClass:[NSArray class]]) {
		for (id sEntry in (NSArray *)sinfsObj) {
			if ([sEntry isKindOfClass:[NSDictionary class]]) {
				id sd = ((NSDictionary *)sEntry)[@"sinf"];
				if ([sd isKindOfClass:[NSData class]] && [(NSData *)sd length] > 0) {
					sinfData = (NSData *)sd;
					break;
				}
			}
		}
	}

	if (outURL == NULL) {
		return false;
	}
	*outURL = urlStr;
	if (outFileSize != NULL) *outFileSize = fileSize;
	if (outChunkHashes != NULL) *outChunkHashes = chunkHashes;
	if (outChunkSize != NULL) *outChunkSize = chunkSize;
	if (outSinf != NULL) *outSinf = sinfData;
	if (outSourceTag != NULL) *outSourceTag = sourceTag;
	return true;
}

static void
rw_dd_capture_buy_resp_diag(NSData *data, long httpStatus)
{
	if (data.length == 0) {
		return;
	}
	rw_dd_diag_t d;
	(void)rw_dd_parse_asset_plist(data, "NativeBuy",
	    NULL, NULL, NULL, NULL, NULL, NULL, &d);
	NSString *sum = [NSString stringWithFormat:@"http=%ld,fail=%.16s,st=%ld,songs=%zu,dp=%zu,keys=%.64s,msg=\"%.48s\"",
	    httpStatus, d.fail, d.plist_status, d.songs_count, d.dp_len, d.keys, d.msg];
	rw_log("redwood_store[%s]: NativeBuy %s\n", g_proc,
	    sum.UTF8String != NULL ? sum.UTF8String : "?");
	if (d.songs_count == 0u) {
		id parsed = [NSPropertyListSerialization propertyListWithData:data
		                                                    options:NSPropertyListImmutable
		                                                     format:NULL
		                                                      error:nil];
		if ([parsed isKindOfClass:[NSDictionary class]]) {
			id dlgObj = ((NSDictionary *)parsed)[@"dialog"];
			if ([dlgObj isKindOfClass:[NSDictionary class]]) {
				NSDictionary *dlg = (NSDictionary *)dlgObj;
				char dkeys[192] = "none", pskeys[128] = "none", bpkeys[128] = "none";
				rw_diag_collect_dict_keys(dlg, dkeys, sizeof(dkeys));
				id ps = dlg[@"paymentSheetInfo"];
				if ([ps isKindOfClass:[NSDictionary class]]) {
					rw_diag_collect_dict_keys((NSDictionary *)ps, pskeys, sizeof(pskeys));
				}
				id oba = dlg[@"okButtonAction"];
				const char *akind = "-";
				if ([oba isKindOfClass:[NSDictionary class]]) {
					NSDictionary *obad = (NSDictionary *)oba;
					if ([obad[@"kind"] isKindOfClass:[NSString class]] && ((NSString *)obad[@"kind"]).UTF8String != NULL) {
						akind = ((NSString *)obad[@"kind"]).UTF8String;
					}
					if ([obad[@"buyParams"] isKindOfClass:[NSDictionary class]]) {
						rw_diag_collect_dict_keys((NSDictionary *)obad[@"buyParams"], bpkeys, sizeof(bpkeys));
					} else if ([obad[@"buyParams"] isKindOfClass:[NSString class]]) {
						NSString *bpStr = (NSString *)obad[@"buyParams"];
						NSMutableString *flags = [NSMutableString string];
						for (NSString *part in [bpStr componentsSeparatedByString:@"&"]) {
							NSRange eq = [part rangeOfString:@"="];
							NSString *k = (eq.location != NSNotFound) ? [part substringToIndex:eq.location] : part;
							NSString *v = (eq.location != NSNotFound) ? [part substringFromIndex:eq.location + 1u] : @"";
							if (k.length == 0u || k.UTF8String == NULL) continue;
							char kn[40];
							if (!rw_dd_sanitize_key_name(k.UTF8String, kn, sizeof(kn))) continue;
							if (flags.length > 0u && flags.length < sizeof(bpkeys) - 12u) {
								[flags appendString:@","];
							}
							if (flags.length >= sizeof(bpkeys) - 12u) break;
							bool safeFlag = ([k isEqualToString:@"confirmed"] ||
							    [k isEqualToString:@"needDiv"] ||
							    [k isEqualToString:@"hasDoneAgeCheck"] ||
							    [k isEqualToString:@"buyWithoutAuthorization"] ||
							    [k isEqualToString:@"hasBeenAuthedForBuy"] ||
							    [k isEqualToString:@"pricingParameters"] ||
							    [k isEqualToString:@"productType"]);
							if (safeFlag && v.UTF8String != NULL && rw_dd_header_value_safe(v.UTF8String, 24u)) {
								[flags appendFormat:@"%s=%.16s", kn, v.UTF8String];
							} else {
								[flags appendFormat:@"%s", kn];
							}
						}
						strlcpy(bpkeys, flags.UTF8String != NULL ? flags.UTF8String : "<str>", sizeof(bpkeys));
					}
				}
				id kind = dlg[@"kind"];
				id okStr = dlg[@"okButtonString"];
				id cancelStr = dlg[@"cancelButtonString"];
				id isFree = dlg[@"isFree"];
				id mAllowed = dlg[@"m-allowed"] ?: ((NSDictionary *)parsed)[@"m-allowed"];
				id ftObj = ((NSDictionary *)parsed)[@"failureType"];
				id authObj = [ps isKindOfClass:[NSDictionary class]] ? ((NSDictionary *)ps)[@"authorizing"] : nil;
				id expObj = dlg[@"explanation"] ?: dlg[@"message"];
				char expBuf[96] = "-";
				if ([expObj isKindOfClass:[NSString class]] && ((NSString *)expObj).UTF8String != NULL) {
					rw_dd_sanitize_customer_msg(((NSString *)expObj).UTF8String, expBuf, sizeof(expBuf));
				}
				rw_log("redwood_store[%s]: NativeBuy dialog keys=[%s] kind=%.32s free=%s ma=%s ft=%.24s auth=%.24s ok=%.32s cancel=%.32s ps=[%s] actKind=%.32s bp=[%s] exp=%s\n",
				    g_proc, dkeys,
				    [kind isKindOfClass:[NSString class]] && ((NSString *)kind).UTF8String ? ((NSString *)kind).UTF8String : "-",
				    [isFree respondsToSelector:@selector(description)] ? [[isFree description] UTF8String] : "-",
				    [mAllowed respondsToSelector:@selector(description)] ? [[mAllowed description] UTF8String] : "-",
				    [ftObj respondsToSelector:@selector(description)] ? [[ftObj description] UTF8String] : "-",
				    [authObj respondsToSelector:@selector(description)] ? [[authObj description] UTF8String] : "-",
				    [okStr isKindOfClass:[NSString class]] && ((NSString *)okStr).UTF8String ? ((NSString *)okStr).UTF8String : "-",
				    [cancelStr isKindOfClass:[NSString class]] && ((NSString *)cancelStr).UTF8String ? ((NSString *)cancelStr).UTF8String : "-",
				    pskeys, akind, bpkeys, expBuf);
			}
		}
	}
	pthread_mutex_lock(&g_dd_cache_mu);
	g_dd_win_buy_resp_summary = sum;
	pthread_mutex_unlock(&g_dd_cache_mu);
}

static void
rw_dd_set_header_ci_if_missing(NSMutableDictionary<NSString *, NSString *> *dict,
    NSString *key, NSString *val)
{
	if (dict == nil || key == nil || val.length == 0) {
		return;
	}
	for (NSString *ek in dict) {
		if ([ek caseInsensitiveCompare:key] == NSOrderedSame && dict[ek].length > 0) {
			return;
		}
	}
	dict[key] = val;
}

static NSMutableDictionary *
rw_dd_build_cloned_body(NSDictionary *winBuyBody, NSString *itemStr, NSString *evidStr,
    NSString *effGuid, NSString *kbsyncB64, NSString *serialB64,
    NSString *pricingParamOverride, NSString *corrSuffix)
{
	NSMutableDictionary *b = nil;
	if (winBuyBody.count > 0) {
		b = [winBuyBody mutableCopy];
		if (b[@"salableAdamId"] == nil && itemStr.length > 0) {
			b[@"salableAdamId"] = itemStr;
		}
		if (b[@"guid"] == nil && effGuid.length > 0) {
			b[@"guid"] = effGuid;
		}
		if (b[@"kbsync"] == nil && kbsyncB64.length > 0) {
			b[@"kbsync"] = kbsyncB64;
		}
		if (pricingParamOverride.length > 0) {
			b[@"pricingParameters"] = pricingParamOverride;
		}
		b[@"needDiv"] = @"0";
		if (evidStr.length > 0 && b[@"appExtVrsId"] == nil && b[@"externalVersionId"] == nil) {
			b[@"appExtVrsId"] = evidStr;
		}
		/* Refresh mtEventTime & clientCorrelationKey to avoid duplicate-tx Error 1004 replay */
		if (b[@"mtEventTime"] != nil) {
			struct timeval tv;
			gettimeofday(&tv, NULL);
			unsigned long long nowMs = (unsigned long long)tv.tv_sec * 1000ULL +
			    (unsigned long long)(tv.tv_usec / 1000);
			if ([b[@"mtEventTime"] isKindOfClass:[NSNumber class]]) {
				b[@"mtEventTime"] = @(nowMs);
			} else {
				b[@"mtEventTime"] = [NSString stringWithFormat:@"%llu", nowMs];
			}
		}
		if (corrSuffix.length > 0 && [b[@"clientCorrelationKey"] isKindOfClass:[NSString class]]) {
			NSString *origCk = (NSString *)b[@"clientCorrelationKey"];
			if (origCk.length > 0 && origCk.length + corrSuffix.length <= 128) {
				b[@"clientCorrelationKey"] = [origCk stringByAppendingString:corrSuffix];
			}
		}
	} else {
		b = [NSMutableDictionary dictionaryWithDictionary:@{
			@"buyWithoutAuthorization": @"true",
			@"creditDisplay": @"",
			@"guid": effGuid ?: @"",
			@"hasAskedToFulfillPreorder": @"true",
			@"hasDoneAgeCheck": @"true",
			@"kbsync": kbsyncB64 ?: @"",
			@"needDiv": @"0",
			@"pricingParameters": pricingParamOverride.length > 0 ? pricingParamOverride : @"STDRDL",
			@"productType": @"C",
			@"salableAdamId": itemStr ?: @"",
			@"serialNumber": serialB64 ?: @"",
		}];
		if (evidStr.length > 0) {
			b[@"appExtVrsId"] = evidStr;
		}
	}
	return b;
}

static bool
rw_dd_fetch_plaintext_asset(uint64_t itemId, uint64_t evid, uint64_t dsidHint,
    NSString *storefrontHint,
    NSString *__autoreleasing *outURL, uint64_t *outFileSize, uint64_t *outUncompressedSize,
    NSArray<NSString *> *__autoreleasing *outChunkHashes, uint32_t *outChunkSize,
    NSData *__autoreleasing *outSinf, const char **outSourceTag)
{
	if (outUncompressedSize != NULL) {
		*outUncompressedSize = 0ULL;
	}
	if (itemId == 0ULL || outURL == NULL) {
		return false;
	}
	int64_t t0_ms = rw_monotonic_ms();

	id acct = rw_dd_find_itunes_account(dsidHint);
	uint64_t dsid = dsidHint;
	if (dsid == 0ULL && acct != nil) {
		dsid = rw_account_extract_dsid(acct);
	}

	NSString *cachedSf = nil;
	NSString *cachedAnyXtok = nil;
	NSString *cachedBuyXtok = nil;
	NSString *cachedAdsid = nil;
	NSString *cachedBuyHost = nil;
	NSDictionary<NSString *, NSString *> *snapGenCookies = nil;
	NSDictionary<NSString *, NSString *> *snapBuyCookies = nil;
	NSDictionary<NSString *, NSString *> *winBuyHdrs = nil;
	NSDictionary<NSString *, NSString *> *winBuyAllHdrs = nil;
	NSDictionary *winBuyBody = nil;
	id winBuyBag = nil;
	NSString *winBuyCookieRaw = nil;
	NSString *winBuyUA = nil;
	NSString *winBuyURL = nil;
	NSString *winBuyGuid = nil;
	NSString *winBuyGuidRaw = nil;
	NSString *winHdrNames = nil;
	NSString *winBodyKeys = nil;
	NSString *winThinHdrs = nil;
	NSString *winRespSummary = nil;

	pthread_mutex_lock(&g_dd_cache_mu);
	if (dsid == 0ULL) {
		dsid = g_dd_dsid;
	}
	cachedSf = g_dd_storefront;
	cachedAnyXtok = g_dd_xtoken;
	cachedBuyXtok = g_dd_buy_xtoken;
	cachedAdsid = g_dd_adsid;
	cachedBuyHost = g_dd_buy_host;
	snapGenCookies = (g_dd_cookies != nil) ? [g_dd_cookies copy] : nil;
	snapBuyCookies = (g_dd_buy_cookies != nil) ? [g_dd_buy_cookies copy] : nil;
	winBuyHdrs = (g_dd_win_buy_hdrs != nil) ? [g_dd_win_buy_hdrs copy] : nil;
	winBuyAllHdrs = (g_dd_win_buy_all_hdrs != nil) ? [g_dd_win_buy_all_hdrs copy] : nil;
	winBuyBody = g_dd_win_buy_body;
	winBuyBag = g_dd_win_buy_bag;
	winBuyCookieRaw = g_dd_win_buy_cookie_raw;
	winBuyUA = g_dd_win_buy_ua;
	winBuyURL = g_dd_win_buy_url;
	winBuyGuid = g_dd_win_buy_guid;
	winBuyGuidRaw = g_dd_win_buy_guid_raw;
	winHdrNames = g_dd_win_buy_hdr_names;
	winBodyKeys = g_dd_win_buy_body_keys;
	winThinHdrs = g_dd_win_buy_thin_hdrs;
	winRespSummary = g_dd_win_buy_resp_summary;
	pthread_mutex_unlock(&g_dd_cache_mu);

	if (dsid == 0ULL) {
		rw_log("redwood_store[appstored]: DownloadDispatch skip item=%llu (no dsid)\n",
		    (unsigned long long)itemId);
		return false;
	}

	/* Obtain session-bound GUID & paired kbsync:
	 *   1. Exact winning buyProduct GUID (12/24/32/40-hex, matches X-Token & mz_at0 session binding!)
	 *   2. AMSDevice.deviceGUID
	 *   3. Fallback store_guid (12-hex) only if device GUID unavailable
	 */
	char rawGuid[48] = "";
	const char *guidSrc = "none";
	NSData *kbsyncData = nil;
	char hwCheck[41] = "";
	if (winBuyGuid.length > 0 && winBuyGuid.UTF8String != NULL &&
	    rw_kbsync_sanitize_hw_guid(winBuyGuid.UTF8String, hwCheck, sizeof(hwCheck))) {
		kbsyncData = rw_fetch_local_kbsync_for_hw(dsid, winBuyGuid, false, rawGuid, sizeof(rawGuid));
		if (kbsyncData.length >= 64) {
			guidSrc = rw_dd_guids_hex_equal(winBuyGuid.UTF8String, rawGuid) ? "win_buy" : "store_guid";
		}
	}
	if (kbsyncData.length < 64) {
		kbsyncData = rw_fetch_local_kbsync_for_hw(dsid, nil, false, rawGuid, sizeof(rawGuid));
		if (kbsyncData.length >= 64) {
			Class devCls = objc_getClass("AMSDevice");
			SEL guidSel = sel_registerName("deviceGUID");
			id devGuidObj = (devCls != Nil && [(id)devCls respondsToSelector:guidSel])
			    ? ((id (*)(id, SEL))objc_msgSend)((id)devCls, guidSel) : nil;
			const char *devGuidS = ([devGuidObj isKindOfClass:[NSString class]])
			    ? [(NSString *)devGuidObj UTF8String] : NULL;
			guidSrc = (devGuidS != NULL && rw_dd_guids_hex_equal(devGuidS, rawGuid))
			    ? "dev_guid" : "store_guid";
		}
	}
	if (kbsyncData.length < 64) {
		kbsyncData = rw_fetch_local_kbsync_ex(dsid, true, rawGuid, sizeof(rawGuid));
		if (kbsyncData.length >= 64) {
			guidSrc = "store_guid";
		}
	}
	uint8_t tail4[4] = { 0u, 0u, 0u, 0u };
	char cleanGuid[41] = "";
	size_t guidHexLen = 0u;
	if (kbsyncData.length < 64 || !rw_dd_parse_hw_tail4_hex(rawGuid, tail4, cleanGuid, &guidHexLen)) {
		rw_log("redwood_store[appstored]: DownloadDispatch skip item=%llu (kbsync/guid unavailable)\n",
		    (unsigned long long)itemId);
		return false;
	}
	uint8_t serial9[9];
	rw_dd_build_serial_bytes_tail4(tail4, serial9);
	NSString *serialB64 = [[NSData dataWithBytes:serial9 length:sizeof(serial9)] base64EncodedStringWithOptions:0];
	NSString *kbsyncB64 = [kbsyncData base64EncodedStringWithOptions:0];
	NSString *guidStr = [NSString stringWithUTF8String:cleanGuid];
	const char *effGuidC = rw_dd_select_eff_guid(
	    guidSrc,
	    winBuyGuidRaw.length > 0 ? winBuyGuidRaw.UTF8String : NULL,
	    guidStr.UTF8String);
	NSString *effGuid = [NSString stringWithUTF8String:effGuidC];
	NSString *dsidStr = [NSString stringWithFormat:@"%llu", (unsigned long long)dsid];
	NSString *itemStr = [NSString stringWithFormat:@"%llu", (unsigned long long)itemId];
	NSString *evidStr = (evid > 0ULL) ? [NSString stringWithFormat:@"%llu", (unsigned long long)evid] : nil;

	NSString *storefront = nil;
	if ([storefrontHint isKindOfClass:[NSString class]] && rw_dd_header_value_safe(storefrontHint.UTF8String, 64u)) {
		storefront = storefrontHint;
	} else if (acct != nil && [acct respondsToSelector:sel_registerName("ams_storefront")]) {
		id asf = ((id (*)(id, SEL))objc_msgSend)(acct, sel_registerName("ams_storefront"));
		if ([asf isKindOfClass:[NSString class]] && rw_dd_header_value_safe([(NSString *)asf UTF8String], 64u)) {
			storefront = (NSString *)asf;
		}
	}
	if (storefront == nil) {
		storefront = (cachedSf.length > 0) ? cachedSf : rw_get_storefront();
	}

	const char *xtokSrc = "none";
	NSString *secToken = rw_dd_resolve_secure_token(acct, cachedBuyXtok, cachedAnyXtok, &xtokSrc);

	NSString *adsid = cachedAdsid;
	if (adsid.length == 0 && acct != nil && [acct respondsToSelector:sel_registerName("ams_altDSID")]) {
		id ad = ((id (*)(id, SEL))objc_msgSend)(acct, sel_registerName("ams_altDSID"));
		if ([ad isKindOfClass:[NSString class]] && rw_dd_header_value_safe([(NSString *)ad UTF8String], 128u)) {
			adsid = (NSString *)ad;
		}
	}

	NSMutableDictionary<NSString *, NSString *> *ddCookieMap = [NSMutableDictionary dictionaryWithCapacity:24];
	size_t ddCkCount = 0u;
	bool ddHasMzAt = false;
	NSString *ddCookieHdr = rw_dd_build_cookie_header_for_host(
	    acct, @"downloaddispatch.itunes.apple.com", snapGenCookies, snapBuyCookies,
	    ddCookieMap, &ddCkCount, &ddHasMzAt);

	NSString *buyHost = nil;
	if (cachedBuyHost.length > 0 && rw_dd_is_buy_host(cachedBuyHost.UTF8String)) {
		buyHost = cachedBuyHost;
	} else {
		NSString *itspodVal = ddCookieMap[@"itspod"];
		if (itspodVal.length > 0) {
			char pbuf[64] = "";
			if (rw_dd_build_pod_buy_host(itspodVal.UTF8String, pbuf, sizeof(pbuf))) {
				buyHost = [NSString stringWithUTF8String:pbuf];
			}
		}
	}
	if (buyHost == nil) {
		buyHost = @RW_DD_DEFAULT_BUY_HOST;
	}
	char podTag[16] = "none";
	rw_dd_extract_pod_tag(buyHost.UTF8String, podTag, sizeof(podTag));

	NSMutableDictionary<NSString *, NSString *> *buyCookieMap = [NSMutableDictionary dictionaryWithCapacity:24];
	size_t buyCkCount = 0u;
	bool buyHasMzAt = false;
	NSDictionary<NSString *, NSString *> *buyGenFallback =
	    (snapBuyCookies.count > 0) ? nil : snapGenCookies;
	NSString *buyCookieHdr = rw_dd_build_cookie_header_for_host(
	    acct, buyHost, buyGenFallback, snapBuyCookies,
	    buyCookieMap, &buyCkCount, &buyHasMzAt);

	int hasRawCk = (winBuyCookieRaw.length > 0 &&
	    rw_dd_header_value_safe(winBuyCookieRaw.UTF8String, 65536u)) ? 1 : 0;
	NSString *effBuyCookie = (hasRawCk != 0) ? winBuyCookieRaw : buyCookieHdr;
	NSString *effDdCookie = (hasRawCk != 0) ? winBuyCookieRaw : ddCookieHdr;

	/* Attach all 3 Anisette channels: Store AMD (type=2), Store V1 MD (type=1),
	 * and persistent general GSA ADI (X-Apple-I-MD* via GET /) so md=0 never starves. */
	NSDictionary *amdHdrs = rw_fetch_store_amd_headers();
	NSDictionary *mdHdrs = (acct != nil) ? rw_ams_anisette_headers_for_type(1L, acct) : nil;
	NSDictionary *imdHdrs = rw_fetch_anisette_headers();
	int hasAmd = (amdHdrs != nil && amdHdrs[@"X-Apple-AMD"] != nil && amdHdrs[@"X-Apple-AMD-M"] != nil) ? 1 : 0;
	int hasMd = (mdHdrs != nil && mdHdrs[@"X-Apple-MD"] != nil && mdHdrs[@"X-Apple-MD-M"] != nil) ? 1 : 0;
	int hasImd = (imdHdrs != nil && imdHdrs[@"X-Apple-I-MD"] != nil && imdHdrs[@"X-Apple-I-MD-M"] != nil) ? 1 : 0;
	int hasBag = (winBuyBag != nil) ? 1 : 0;

	/* Configurator base headers for Stages 1..5 */
	NSMutableDictionary<NSString *, NSString *> *baseHdrs = [NSMutableDictionary dictionaryWithCapacity:24];
	if (winBuyHdrs != nil) {
		for (NSString *k in winBuyHdrs) {
			if (!rw_dd_is_cloneable_auth_header(k.UTF8String)) {
				continue;
			}
			NSString *v = winBuyHdrs[k];
			if ([v isKindOfClass:[NSString class]] && rw_dd_header_value_safe(v.UTF8String, 4096u)) {
				rw_dd_set_header_ci(baseHdrs, k, v);
			}
		}
	}
	rw_dd_set_header_ci(baseHdrs, @"User-Agent", @RW_DD_CONFIGURATOR_UA);
	rw_dd_set_header_ci(baseHdrs, @"Accept", @"*/*");
	rw_dd_set_header_ci_if_missing(baseHdrs, @"Accept-Language", @"en-US");
	rw_dd_set_header_ci(baseHdrs, @"X-Dsid", dsidStr);
	rw_dd_set_header_ci(baseHdrs, @"iCloud-DSID", dsidStr);
	rw_dd_set_header_ci_if_missing(baseHdrs, @"X-Apple-Store-Front", storefront);
	rw_dd_set_header_ci_if_missing(baseHdrs, @"X-Apple-Tz", @"0");
	rw_dd_set_header_ci(baseHdrs, @"X-Guid", effGuid);
	if (secToken.length > 0) {
		rw_dd_set_header_ci(baseHdrs, @"X-Token", secToken);
	}
	if (adsid.length > 0) {
		rw_dd_set_header_ci(baseHdrs, @"X-Apple-ADSID", adsid);
	}
	if (imdHdrs != nil) {
		for (NSString *k in imdHdrs) {
			id v = imdHdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				rw_dd_set_header_ci(baseHdrs, k, (NSString *)v);
			}
		}
	}
	if (amdHdrs != nil) {
		for (NSString *k in amdHdrs) {
			id v = amdHdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				rw_dd_set_header_ci(baseHdrs, k, (NSString *)v);
			}
		}
	}
	if (mdHdrs != nil) {
		for (NSString *k in mdHdrs) {
			id v = mdHdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				rw_dd_set_header_ci(baseHdrs, k, (NSString *)v);
			}
		}
	}

	/* Full cloned headers for Stage 6 (preserves exact winning buyProduct headers minus thinning/hop-by-hop) */
	NSMutableDictionary<NSString *, NSString *> *cloneHdrs = [NSMutableDictionary dictionaryWithCapacity:28];
	if (winBuyAllHdrs != nil) {
		for (NSString *k in winBuyAllHdrs) {
			if (!rw_dd_is_cloneable_buy_header(k.UTF8String)) {
				continue;
			}
			NSString *v = winBuyAllHdrs[k];
			if ([v isKindOfClass:[NSString class]] && rw_dd_header_value_safe(v.UTF8String, 4096u)) {
				rw_dd_set_header_ci(cloneHdrs, k, v);
			}
		}
	}
	rw_dd_set_header_ci_if_missing(cloneHdrs, @"Accept", @"*/*");
	rw_dd_set_header_ci_if_missing(cloneHdrs, @"Accept-Language", @"en-US");
	rw_dd_set_header_ci_if_missing(cloneHdrs, @"X-Dsid", dsidStr);
	rw_dd_set_header_ci_if_missing(cloneHdrs, @"iCloud-DSID", dsidStr);
	rw_dd_set_header_ci_if_missing(cloneHdrs, @"X-Apple-Store-Front", storefront);
	rw_dd_set_header_ci_if_missing(cloneHdrs, @"X-Apple-Tz", @"0");
	if (secToken.length > 0) {
		rw_dd_set_header_ci_if_missing(cloneHdrs, @"X-Token", secToken);
	}
	if (adsid.length > 0) {
		rw_dd_set_header_ci_if_missing(cloneHdrs, @"X-Apple-ADSID", adsid);
	}
	if (winBuyUA.length > 0) {
		rw_dd_set_header_ci(cloneHdrs, @"User-Agent", winBuyUA);
	}
	rw_dd_set_header_ci(cloneHdrs, @"Content-Type", @"application/x-apple-plist");
	if (effBuyCookie.length > 0) {
		rw_dd_set_header_ci(cloneHdrs, @"Cookie", effBuyCookie);
	}
	if (imdHdrs != nil) {
		for (NSString *k in imdHdrs) {
			id v = imdHdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				rw_dd_set_header_ci(cloneHdrs, k, (NSString *)v);
			}
		}
	}
	if (amdHdrs != nil) {
		for (NSString *k in amdHdrs) {
			id v = amdHdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				rw_dd_set_header_ci(cloneHdrs, k, (NSString *)v);
			}
		}
	}
	if (mdHdrs != nil) {
		for (NSString *k in mdHdrs) {
			id v = mdHdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				rw_dd_set_header_ci(cloneHdrs, k, (NSString *)v);
			}
		}
	}

	int hasGs = 0;
	for (NSString *k in cloneHdrs) {
		if ([k caseInsensitiveCompare:@"X-Apple-GS-Token"] == NSOrderedSame && cloneHdrs[k].length > 0) {
			hasGs = 1;
			break;
		}
	}

	const char *kbType = "none";
	if (winBuyBody[@"kbsync"] != nil) {
		kbType = [winBuyBody[@"kbsync"] isKindOfClass:[NSData class]] ? "data"
		    : ([winBuyBody[@"kbsync"] isKindOfClass:[NSString class]] ? "str" : "other");
	}
	const char *hdrNamesC = (winHdrNames.length > 0) ? winHdrNames.UTF8String : "none";
	const char *bodyKeysC = (winBodyKeys.length > 0) ? winBodyKeys.UTF8String : "none";
	const char *thinHdrsC = (winThinHdrs.length > 0) ? winThinHdrs.UTF8String : "none";
	const char *respSumC = (winRespSummary.length > 0) ? winRespSummary.UTF8String : "none";
	rw_log("redwood_store[appstored]: DownloadDispatch ctx item=%llu pod=%s guid_len=%zu guid_src=%s xtok=%s gs=%d amd=%d md=%d imd=%d raw_ck=%d win_hdrs=%.240s win_body=%.240s bag=%d guid_raw=%zu kb_t=%s win_thin=%.80s win_resp=%.120s\n",
	    (unsigned long long)itemId, podTag, guidHexLen, guidSrc, xtokSrc,
	    hasGs, hasAmd, hasMd, hasImd, hasRawCk, hdrNamesC, bodyKeysC,
	    hasBag, (size_t)winBuyGuidRaw.length, kbType, thinHdrsC, respSumC);

	rw_dd_diag_t diag;

	/* Stage 6 FIRST (v58-wave12): Deep-cloned winning buyProduct with exact plist types,
	 * preserved headers (zero thinning), refreshed correlation/timestamp, and real AMSMescal
	 * bag/SHA-1 signing — runs immediately while winning buyProduct tokens & OTPs are <1s fresh. */
	if (winBuyBody.count > 0 || winBuyUA.length > 0 || hasRawCk != 0) {
		NSString *baseBuyURL = (winBuyURL.length > 0)
		    ? winBuyURL
		    : [NSString stringWithFormat:@"https://%@%s", buyHost, RW_DD_BUY_PRODUCT_PATH];
		bool sawDpOnClone = false;

		/* Stage 6a: Deep-clone + STDRDL + needDiv=0 + AMSMescal bag sign (fallback SHA1_20) */
		if ((rw_monotonic_ms() - t0_ms) < 24000LL) {
			NSMutableDictionary *b6a = rw_dd_build_cloned_body(
			    winBuyBody, itemStr, evidStr, effGuid, kbsyncB64, serialB64, @"STDRDL", @".r1");
			const char *sigUsed = "none";
			long st6a = 0;
			NSData *r6a = rw_dd_post_plist_signed(baseBuyURL, cloneHdrs, b6a, false,
			    rw_dd_select_sign_mode(hasBag != 0, 0), winBuyBag, &sigUsed, &st6a);
			if (st6a == 200 && rw_dd_parse_asset_plist(r6a, "ClonedAppStoreBuy",
			        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
				if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
				return true;
			}
			if (st6a != 200) {
				(void)rw_dd_parse_asset_plist(r6a, "ClonedAppStoreBuy",
				    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
			}
			if (diag.songs_count > 0 && diag.dp_len > 0) {
				sawDpOnClone = true;
			}
			rw_log("redwood_store[appstored]: DownloadDispatch stage6a(deep) miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu sig=%s xtok=%s gs=%d amd=%d imd=%d raw_ck=%d keys=%.80s msg=\"%.48s\"\n",
			    (unsigned long long)itemId, podTag, st6a, diag.fail, diag.plist_status,
			    diag.songs_count, diag.dp_len, sigUsed, xtokSrc, hasGs, hasAmd, hasImd, hasRawCk, diag.keys, diag.msg);
		}

		/* Stage 6b: Deep-clone preserving original pricingParameters + needDiv=0 + alt sign mode */
		if ((rw_monotonic_ms() - t0_ms) < 24000LL) {
			NSMutableDictionary *b6b = rw_dd_build_cloned_body(
			    winBuyBody, itemStr, evidStr, effGuid, kbsyncB64, serialB64, nil, @".r2");
			const char *sigUsed = "none";
			long st6b = 0;
			NSData *r6b = rw_dd_post_plist_signed(baseBuyURL, cloneHdrs, b6b, false,
			    rw_dd_select_sign_mode(hasBag != 0, 1), winBuyBag, &sigUsed, &st6b);
			if (st6b == 200 && rw_dd_parse_asset_plist(r6b, "ClonedAppStoreBuy",
			        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
				if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
				return true;
			}
			if (st6b != 200) {
				(void)rw_dd_parse_asset_plist(r6b, "ClonedAppStoreBuy",
				    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
			}
			if (diag.songs_count > 0 && diag.dp_len > 0) {
				sawDpOnClone = true;
			}
			rw_log("redwood_store[appstored]: DownloadDispatch stage6b(native) miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu sig=%s xtok=%s gs=%d amd=%d imd=%d raw_ck=%d keys=%.80s msg=\"%.48s\"\n",
			    (unsigned long long)itemId, podTag, st6b, diag.fail, diag.plist_status,
			    diag.songs_count, diag.dp_len, sigUsed, xtokSrc, hasGs, hasAmd, hasImd, hasRawCk, diag.keys, diag.msg);
		}

		/* Stage 6c: Deep-clone on MZFinance.woa/wa/buyProduct (STDRDL + needDiv=0; if MZBuy returned dpInfo, switch UA to Configurator/2.21) */
		if ((rw_monotonic_ms() - t0_ms) < 24000LL) {
			NSMutableDictionary<NSString *, NSString *> *h6c = [cloneHdrs mutableCopy];
			if (sawDpOnClone) {
				rw_dd_set_header_ci(h6c, @"User-Agent", @RW_DD_CONFIGURATOR_UA);
			}
			NSMutableDictionary *b6c = rw_dd_build_cloned_body(
			    winBuyBody, itemStr, evidStr, effGuid, kbsyncB64, serialB64, @"STDRDL", @".r3");
			NSString *u6c = [NSString stringWithFormat:@"https://%@%s", buyHost, RW_DD_FINANCE_BUY_PRODUCT_PATH];
			const char *sigUsed = "none";
			long st6c = 0;
			NSData *r6c = rw_dd_post_plist_signed(u6c, h6c, b6c, false,
			    rw_dd_select_sign_mode(hasBag != 0, 0), winBuyBag, &sigUsed, &st6c);
			if (st6c == 200 && rw_dd_parse_asset_plist(r6c, "ClonedAppStoreBuy",
			        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
				if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
				return true;
			}
			if (st6c != 200) {
				(void)rw_dd_parse_asset_plist(r6c, "ClonedAppStoreBuy",
				    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
			}
			rw_log("redwood_store[appstored]: DownloadDispatch stage6c(fin) miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu sig=%s xtok=%s gs=%d amd=%d imd=%d raw_ck=%d keys=%.80s msg=\"%.48s\"\n",
			    (unsigned long long)itemId, podTag, st6c, diag.fail, diag.plist_status,
			    diag.songs_count, diag.dp_len, sigUsed, xtokSrc, hasGs, hasAmd, hasImd, hasRawCk, diag.keys, diag.msg);
		}
	}

	/* Stage 1: DownloadDispatch ent/download (Configurator/2.21 + session GUID + kbsync + AMD/ADI) */
	if ((rw_monotonic_ms() - t0_ms) < 24000LL) {
		NSMutableDictionary<NSString *, NSString *> *h1 = [baseHdrs mutableCopy];
		h1[@"Content-Type"] = @"application/x-www-form-urlencoded; charset=utf-8";
		if (effDdCookie.length > 0) {
			h1[@"Cookie"] = effDdCookie;
		}
		NSMutableDictionary *b1 = [NSMutableDictionary dictionaryWithDictionary:@{
			@"creditDisplay": @"",
			@"guid": effGuid,
			@"salableAdamId": itemStr,
			@"serialNumber": serialB64,
			@"kbsync": kbsyncB64,
		}];
		if (evidStr != nil) {
			b1[@"externalVersionId"] = evidStr;
		}
		NSString *u1 = [NSString stringWithFormat:@"%s?guid=%@", RW_DD_DOWNLOAD_DISPATCH_URL, effGuid];
		long st1 = 0;
		NSData *r1 = rw_dd_post_plist_ex(u1, h1, b1, false, false, &st1);
		if (st1 == 200 && rw_dd_parse_asset_plist(r1, "DownloadDispatch",
		        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
			if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
			return true;
		}
		if (st1 != 200) {
			(void)rw_dd_parse_asset_plist(r1, "DownloadDispatch",
			    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
		}
		rw_log("redwood_store[appstored]: DownloadDispatch stage1 miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu xtok=%s amd=%d md=%d imd=%d gs=%d cookies=%zu mzat=%d evid=%d keys=%.80s msg=\"%.48s\"\n",
		    (unsigned long long)itemId, podTag, st1, diag.fail, diag.plist_status,
		    diag.songs_count, diag.dp_len, xtokSrc, hasAmd, hasMd, hasImd, hasGs,
		    ddCkCount, ddHasMzAt ? 1 : 0, evid > 0ULL ? 1 : 0, diag.keys, diag.msg);
	}

	/* Stage 2: volumeStoreDownloadProduct on account pod (canonical ipatool & Asspp primary) */
	if ((rw_monotonic_ms() - t0_ms) < 24000LL) {
		NSMutableDictionary<NSString *, NSString *> *h2 = [baseHdrs mutableCopy];
		h2[@"Content-Type"] = @"application/x-apple-plist";
		if (effBuyCookie.length > 0) {
			h2[@"Cookie"] = effBuyCookie;
		}
		NSMutableDictionary *b2 = [NSMutableDictionary dictionaryWithDictionary:@{
			@"creditDisplay": @"",
			@"guid": effGuid,
			@"salableAdamId": @(itemId),
			@"serialNumber": @"0",
		}];
		if (evidStr != nil) {
			b2[@"externalVersionId"] = evidStr;
		}
		NSString *u2 = [NSString stringWithFormat:@"https://%@%s?guid=%@",
		    buyHost, RW_DD_VOLUME_STORE_PATH, effGuid];
		long st2 = 0;
		NSData *r2 = rw_dd_post_plist_ex(u2, h2, b2, true, false, &st2);
		if (st2 == 200 && rw_dd_parse_asset_plist(r2, "VolumeStore",
		        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
			if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
			return true;
		}
		if (st2 != 200) {
			(void)rw_dd_parse_asset_plist(r2, "VolumeStore",
			    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
		}
		rw_log("redwood_store[appstored]: DownloadDispatch stage2(vol) miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu xtok=%s amd=%d md=%d imd=%d gs=%d cookies=%zu mzat=%d keys=%.80s msg=\"%.48s\"\n",
		    (unsigned long long)itemId, podTag, st2, diag.fail, diag.plist_status,
		    diag.songs_count, diag.dp_len, xtokSrc, hasAmd, hasMd, hasImd, hasGs,
		    buyCkCount, buyHasMzAt ? 1 : 0, diag.keys, diag.msg);
	}

	/* Stage 3: DownloadDispatch /r/redownload (canonical ipatool & Asspp fallback; appExtVrsId) */
	if ((rw_monotonic_ms() - t0_ms) < 24000LL) {
		NSMutableDictionary<NSString *, NSString *> *h3 = [baseHdrs mutableCopy];
		h3[@"Content-Type"] = @"application/x-apple-plist";
		if (effDdCookie.length > 0) {
			h3[@"Cookie"] = effDdCookie;
		}
		NSMutableDictionary *b3 = [NSMutableDictionary dictionaryWithDictionary:@{
			@"creditDisplay": @"",
			@"guid": effGuid,
			@"salableAdamId": @(itemId),
			@"serialNumber": @"0",
		}];
		if (evidStr != nil) {
			b3[@"appExtVrsId"] = evidStr;
		}
		NSString *u3 = [NSString stringWithFormat:@"%s?guid=%@", RW_DD_REDOWNLOAD_URL, effGuid];
		long st3 = 0;
		NSData *r3 = rw_dd_post_plist_ex(u3, h3, b3, true, false, &st3);
		if (st3 == 200 && rw_dd_parse_asset_plist(r3, "Redownload",
		        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
			if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
			return true;
		}
		if (st3 != 200) {
			(void)rw_dd_parse_asset_plist(r3, "Redownload",
			    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
		}
		rw_log("redwood_store[appstored]: DownloadDispatch stage3(rdl) miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu xtok=%s amd=%d imd=%d keys=%.80s msg=\"%.48s\"\n",
		    (unsigned long long)itemId, podTag, st3, diag.fail, diag.plist_status,
		    diag.songs_count, diag.dp_len, xtokSrc, hasAmd, hasImd, diag.keys, diag.msg);
	}

	/* Stage 4: DownloadDispatch /up/updateProduct (when evid is known) */
	if (evidStr != nil && (rw_monotonic_ms() - t0_ms) < 24000LL) {
		NSMutableDictionary<NSString *, NSString *> *h4 = [baseHdrs mutableCopy];
		h4[@"Content-Type"] = @"application/x-apple-plist";
		if (effDdCookie.length > 0) {
			h4[@"Cookie"] = effDdCookie;
		}
		NSDictionary *b4 = @{
			@"creditDisplay": @"",
			@"guid": effGuid,
			@"salableAdamId": @(itemId),
			@"serialNumber": @"0",
			@"appExtVrsId": evidStr,
		};
		NSString *u4 = [NSString stringWithFormat:@"%s?guid=%@", RW_DD_UPDATE_PRODUCT_URL, effGuid];
		long st4 = 0;
		NSData *r4 = rw_dd_post_plist_ex(u4, h4, b4, true, false, &st4);
		if (st4 == 200 && rw_dd_parse_asset_plist(r4, "UpdateProduct",
		        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
			if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
			return true;
		}
		if (st4 != 200) {
			(void)rw_dd_parse_asset_plist(r4, "UpdateProduct",
			    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
		}
		rw_log("redwood_store[appstored]: DownloadDispatch stage4(upd) miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu keys=%.80s msg=\"%.48s\"\n",
		    (unsigned long long)itemId, podTag, st4, diag.fail, diag.plist_status,
		    diag.songs_count, diag.dp_len, diag.keys, diag.msg);
	}

	/* Stage 5: ConfiguratorBuy on MZFinance.woa/wa/buyProduct (STDRDL + SHA-1 Mescal signature) */
	if ((rw_monotonic_ms() - t0_ms) < 24000LL) {
		NSMutableDictionary<NSString *, NSString *> *h5 = [baseHdrs mutableCopy];
		h5[@"Content-Type"] = @"application/x-apple-plist";
		if (effBuyCookie.length > 0) {
			h5[@"Cookie"] = effBuyCookie;
		}
		NSMutableDictionary *b5 = [NSMutableDictionary dictionaryWithDictionary:@{
			@"buyWithoutAuthorization": @"true",
			@"creditDisplay": @"",
			@"guid": effGuid,
			@"hasAskedToFulfillPreorder": @"true",
			@"hasDoneAgeCheck": @"true",
			@"kbsync": kbsyncB64,
			@"needDiv": @"0",
			@"pricingParameters": @"STDRDL",
			@"productType": @"C",
			@"salableAdamId": @(itemId),
			@"serialNumber": serialB64,
		}];
		if (evidStr != nil) {
			b5[@"appExtVrsId"] = evidStr;
		}
		NSString *u5 = [NSString stringWithFormat:@"https://%@%s?guid=%@",
		    buyHost, RW_DD_FINANCE_BUY_PRODUCT_PATH, effGuid];
		long st5 = 0;
		NSData *r5 = rw_dd_post_plist_ex(u5, h5, b5, false, true, &st5);
		if (st5 == 200 && rw_dd_parse_asset_plist(r5, "ConfiguratorBuy",
		        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
			if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
			return true;
		}
		if (st5 != 200) {
			(void)rw_dd_parse_asset_plist(r5, "ConfiguratorBuy",
			    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
		}
		rw_log("redwood_store[appstored]: DownloadDispatch stage5(buy) miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu xtok=%s amd=%d imd=%d gs=%d keys=%.80s msg=\"%.48s\"\n",
		    (unsigned long long)itemId, podTag, st5, diag.fail, diag.plist_status,
		    diag.songs_count, diag.dp_len, xtokSrc, hasAmd, hasImd, hasGs, diag.keys, diag.msg);
	}
	return false;
}

static bool
rw_dd_plist_val_truthy(id val)
{
	if ([val isKindOfClass:[NSNumber class]]) {
		return [(NSNumber *)val boolValue];
	}
	if ([val isKindOfClass:[NSString class]]) {
		NSString *s = (NSString *)val;
		return [s caseInsensitiveCompare:@"true"] == NSOrderedSame ||
		       [s caseInsensitiveCompare:@"yes"] == NSOrderedSame ||
		       [s isEqualToString:@"1"];
	}
	return false;
}

static pthread_mutex_t g_cfg_2fa_prompt_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_cfg_2fa_last_prompt_ms = 0LL;
static uint64_t g_cfg_2fa_last_dsid = 0ULL;

static void
rw_zero_buf(void *p, size_t n)
{
	if (p == NULL) {
		return;
	}
	volatile unsigned char *vp = (volatile unsigned char *)p;
	while (n-- > 0u) {
		*vp++ = 0u;
	}
}

static int64_t
rw_2fa_mono_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
		return (int64_t)ts.tv_sec * 1000LL + (int64_t)ts.tv_nsec / 1000000LL;
	}
	return 0LL;
}

static NSString *
rw_cf_notif_key(const char *sym_name, NSString *fallback)
{
	void *p = (sym_name != NULL) ? dlsym(RTLD_DEFAULT, sym_name) : NULL;
	if (p != NULL) {
		CFStringRef s = *(CFStringRef *)p;
		if (s != NULL && CFGetTypeID(s) == CFStringGetTypeID()) {
			return (__bridge NSString *)s;
		}
	}
	return fallback;
}

typedef enum {
	RW_2FA_PROMPT_CANCEL = 0,
	RW_2FA_PROMPT_SUBMIT = 1,
	RW_2FA_PROMPT_PUSH_TRUSTED = 2,
} rw_2fa_prompt_res_t;

static rw_2fa_prompt_res_t
rw_prompt_cfg_2fa_action(uint64_t dsid, NSString *customMsg, bool bypassCooldown,
    bool allowPushBtn, char *out6, size_t out_cap)
{
	if (out6 == NULL || out_cap < 7u) {
		return RW_2FA_PROMPT_CANCEL;
	}
	out6[0] = '\0';

	typedef CFTypeRef (*rw_cf_notif_create_fn)(CFAllocatorRef, CFTimeInterval, CFOptionFlags, SInt32 *, CFDictionaryRef);
	typedef SInt32 (*rw_cf_notif_recv_fn)(CFTypeRef, CFTimeInterval, CFOptionFlags *);
	typedef CFStringRef (*rw_cf_notif_val_fn)(CFTypeRef, CFStringRef, CFIndex);

	rw_cf_notif_create_fn fn_create = (rw_cf_notif_create_fn)dlsym(RTLD_DEFAULT, "CFUserNotificationCreate");
	rw_cf_notif_recv_fn fn_recv = (rw_cf_notif_recv_fn)dlsym(RTLD_DEFAULT, "CFUserNotificationReceiveResponse");
	rw_cf_notif_val_fn fn_val = (rw_cf_notif_val_fn)dlsym(RTLD_DEFAULT, "CFUserNotificationGetResponseValue");
	if (fn_create == NULL || fn_recv == NULL || fn_val == NULL) {
		rw_log("redwood_store[appstored]: NativeBuyFallback cfg_2fa_prompt unavailable (missing CFUserNotification symbols)\n");
		return RW_2FA_PROMPT_CANCEL;
	}

	pthread_mutex_lock(&g_cfg_2fa_prompt_mu);
	int64_t now_ms = rw_2fa_mono_ms();
	if (!bypassCooldown && g_cfg_2fa_last_prompt_ms > 0LL && now_ms >= g_cfg_2fa_last_prompt_ms &&
	    (now_ms - g_cfg_2fa_last_prompt_ms) < 15000LL && g_cfg_2fa_last_dsid == dsid) {
		pthread_mutex_unlock(&g_cfg_2fa_prompt_mu);
		rw_log("redwood_store[appstored]: NativeBuyFallback cfg_2fa_prompt skipped (cooldown dsid=%llu)\n",
		    (unsigned long long)dsid);
		return RW_2FA_PROMPT_CANCEL;
	}

	rw_2fa_prompt_res_t res = RW_2FA_PROMPT_CANCEL;
	SInt32 createErr = 0;
	SInt32 recvSt = -1;
	CFOptionFlags respFlags = 0u;
	char tmp6[8] = "";

	@autoreleasepool {
		NSString *kHdr = rw_cf_notif_key("kCFUserNotificationAlertHeaderKey", @"AlertHeader");
		NSString *kMsg = rw_cf_notif_key("kCFUserNotificationAlertMessageKey", @"AlertMessage");
		NSString *kDefBtn = rw_cf_notif_key("kCFUserNotificationDefaultButtonTitleKey", @"DefaultButtonTitle");
		NSString *kAltBtn = rw_cf_notif_key("kCFUserNotificationAlternateButtonTitleKey", @"AlternateButtonTitle");
		NSString *kOtherBtn = rw_cf_notif_key("kCFUserNotificationOtherButtonTitleKey", @"OtherButtonTitle");
		NSString *kTxtTitles = rw_cf_notif_key("kCFUserNotificationTextFieldTitlesKey", @"TextFieldTitles");
		NSString *kTxtVals = rw_cf_notif_key("kCFUserNotificationTextFieldValuesKey", @"TextFieldValues");

		NSString *msg = (customMsg.length > 0u) ? customMsg
		    : @"已向你的受信任苹果设备推送登录验证（若未收到，可点「重新推送到其他设备」或在另一台苹果设备「设置 → Apple 账户 → 登录与安全性 → 获取验证码」查看），请输入 6 位验证码：";
		NSMutableDictionary *opts = [NSMutableDictionary dictionaryWithDictionary:@{
			kHdr: @"Apple ID 双重认证",
			kMsg: msg,
			kDefBtn: @"确认",
			kAltBtn: @"取消",
			kTxtTitles: @[@"6 位验证码"],
			kTxtVals: @[@""],
		}];
		if (allowPushBtn) {
			opts[kOtherBtn] = @"重新推送到其他设备";
		}

		CFTypeRef notif = fn_create(kCFAllocatorDefault, 90.0, 3u, &createErr, (__bridge CFDictionaryRef)opts);
		if (notif != NULL) {
			recvSt = fn_recv(notif, 90.0, &respFlags);
			unsigned long btn = (unsigned long)(respFlags & 0x3u);
			if (recvSt == 0) {
				if (allowPushBtn && btn == 2ul) {
					res = RW_2FA_PROMPT_PUSH_TRUSTED;
				} else if (btn == 0ul) {
					CFStringRef val = fn_val(notif, (__bridge CFStringRef)kTxtVals, 0);
					if (val != NULL && CFGetTypeID(val) == CFStringGetTypeID()) {
						const char *u8 = [(__bridge NSString *)val UTF8String];
						if (rw_cfg_auth_normalize_2fa_code(u8, tmp6, sizeof(tmp6))) {
							memcpy(out6, tmp6, 7u);
							res = RW_2FA_PROMPT_SUBMIT;
						}
					}
				}
			}
			CFRelease(notif);
		}
	}
	rw_zero_buf(tmp6, sizeof(tmp6));

	g_cfg_2fa_last_prompt_ms = rw_2fa_mono_ms();
	g_cfg_2fa_last_dsid = dsid;
	pthread_mutex_unlock(&g_cfg_2fa_prompt_mu);

	rw_log("redwood_store[appstored]: NativeBuyFallback cfg_2fa_prompt dsid=%llu cerr=%d recv=%d btn=%lu act=%d\n",
	    (unsigned long long)dsid, (int)createErr, (int)recvSt, (unsigned long)(respFlags & 0x3u), (int)res);
	return res;
}

static long
rw_poll_cfg_session(uint64_t dsid, int max_polls, NSString **outReason, NSString **outTok,
    NSString **outCookie, NSString **outGuid, NSString **outBuyURL, NSString **outSf)
{
	long cfgSessionHttp = 0L;
	NSString *reason = @"none";
	NSString *aniBase = rw_anisette_configured_url();
	if (aniBase != nil && rw_anisette_is_loopback_url(aniBase.UTF8String)) {
		NSString *cfgPath = [NSString stringWithFormat:@"/store/cfg_session?dsid=%llu",
		    (unsigned long long)dsid];
		for (int poll = 0; poll < max_polls; poll++) {
			long cst = 0L;
			NSData *cresp = rw_anisette_loopback_req(@"GET", cfgPath, nil, nil, &cst);
			cfgSessionHttp = cst;
			id cobj = (cresp.length > 0u)
			    ? [NSJSONSerialization JSONObjectWithData:cresp options:0 error:nil] : nil;
			if ([cobj isKindOfClass:[NSDictionary class]]) {
				NSDictionary *cd = (NSDictionary *)cobj;
				id rsnV = cd[@"reason"];
				if ([rsnV isKindOfClass:[NSString class]] && [(NSString *)rsnV length] > 0u &&
				    rw_dd_header_value_safe([(NSString *)rsnV UTF8String], 64u)) {
					reason = (NSString *)rsnV;
				}
				if (cst == 200L) {
					id tokV = cd[@"passwordToken"];
					id ckV = cd[@"cookie"];
					id gV = cd[@"guid"];
					id puV = cd[@"purchase_url"];
					id sfV = cd[@"storefront"];
					if (outTok != NULL && [tokV isKindOfClass:[NSString class]] &&
					    rw_dd_header_value_safe([(NSString *)tokV UTF8String], 4096u)) {
						*outTok = (NSString *)tokV;
					}
					if (outCookie != NULL && [ckV isKindOfClass:[NSString class]] &&
					    rw_dd_header_value_safe([(NSString *)ckV UTF8String], 65536u)) {
						*outCookie = (NSString *)ckV;
					}
					if (outGuid != NULL && [gV isKindOfClass:[NSString class]] && [(NSString *)gV length] == 12u) {
						*outGuid = (NSString *)gV;
					}
					if (outBuyURL != NULL && [puV isKindOfClass:[NSString class]]) {
						NSURL *pu = [NSURL URLWithString:(NSString *)puV];
						if (pu != nil && pu.host.UTF8String != NULL &&
						    rw_auth_is_buy_host_ci(pu.host.UTF8String)) {
							*outBuyURL = (NSString *)puV;
						}
					}
					if (outSf != NULL && [sfV isKindOfClass:[NSString class]] &&
					    rw_dd_header_value_safe([(NSString *)sfV UTF8String], 64u)) {
						*outSf = (NSString *)sfV;
					}
				}
			}
			if (cst == 200L || cst != 202L) {
				break;
			}
			usleep(150000);
		}
	}
	if (outReason != NULL) {
		*outReason = reason;
	}
	return cfgSessionHttp;
}

static id
rw_dd_maybe_rewrite_native_buy_dialog(id data, id task, NSURL *fallbackURL, bool want_mutable)
{
	if (!g_is_appstored || t_in_dd_fetch > 0 || (task == nil && fallbackURL == nil) ||
	    ![data isKindOfClass:[NSData class]] || [(NSData *)data length] == 0u) {
		return data;
	}
	NSURLRequest *cur = (task != nil && [task respondsToSelector:@selector(currentRequest)])
	    ? ((NSURLRequest *(*)(id, SEL))objc_msgSend)(task, @selector(currentRequest)) : nil;
	NSURLRequest *origReq = (task != nil && [task respondsToSelector:@selector(originalRequest)])
	    ? ((NSURLRequest *(*)(id, SEL))objc_msgSend)(task, @selector(originalRequest)) : nil;
	NSURL *u = cur.URL ?: origReq.URL ?: fallbackURL;
	const char *hostC = (u.host != nil) ? u.host.UTF8String : NULL;
	const char *pathC = (u.path != nil) ? u.path.UTF8String : NULL;
	if (hostC == NULL || pathC == NULL ||
	    !rw_dd_is_buy_host(hostC) || !rw_dd_is_buy_product_path(pathC)) {
		return data;
	}

	if (task != nil) {
		id cached = objc_getAssociatedObject(task, &kRwTaskNativeBuyFallbackKey);
		if ([cached isKindOfClass:[NSData class]]) {
			return want_mutable ? (id)[(NSData *)cached mutableCopy] : cached;
		}
		if (cached == (id)[NSNull null]) {
			return data;
		}
	}

	NSData *nd = (NSData *)data;
	id parsed = [NSPropertyListSerialization propertyListWithData:nd
	                                                    options:NSPropertyListImmutable
	                                                     format:NULL
	                                                      error:nil];
	if (![parsed isKindOfClass:[NSDictionary class]]) {
		return data;
	}
	NSDictionary *root = (NSDictionary *)parsed;
	id songsObj = root[@"songList"];
	bool has_songs = ([songsObj isKindOfClass:[NSArray class]] && [(NSArray *)songsObj count] > 0u);
	id dlgObj = root[@"dialog"];
	bool has_auth_dialog = false;
	bool dlg_is_free = false;
	if ([dlgObj isKindOfClass:[NSDictionary class]]) {
		NSDictionary *dlg = (NSDictionary *)dlgObj;
		id kindObj = dlg[@"kind"];
		const char *kindC = ([kindObj isKindOfClass:[NSString class]]) ? [(NSString *)kindObj UTF8String] : NULL;
		id oba = dlg[@"okButtonAction"];
		bool hasOkBuy = false;
		if ([oba isKindOfClass:[NSDictionary class]]) {
			id ak = ((NSDictionary *)oba)[@"kind"];
			hasOkBuy = ([ak isKindOfClass:[NSString class]] &&
			    ([(NSString *)ak isEqualToString:@"Buy"] || [(NSString *)ak isEqualToString:@"Authenticate"]));
		}
		has_auth_dialog = rw_dd_dialog_kind_eligible(kindC, hasOkBuy);
		dlg_is_free = rw_dd_plist_val_truthy(dlg[@"isFree"]);
	}
	if (has_songs || !has_auth_dialog) {
		return data;
	}

	rw_dd_capture_buy_resp_diag(nd, 200L);
	if (cur != nil) {
		rw_dd_capture_request_headers(cur);
	}
	if (origReq != nil) {
		rw_dd_capture_request_headers(origReq);
	}

	NSDictionary *bd = nil;
	NSData *reqBody = (cur.HTTPBody.length > 0u) ? cur.HTTPBody : origReq.HTTPBody;
	if (reqBody.length > 0u && reqBody.length <= 262144u) {
		id bpl = [NSPropertyListSerialization propertyListWithData:reqBody
		                                                 options:NSPropertyListImmutable
		                                                  format:NULL
		                                                   error:nil];
		if ([bpl isKindOfClass:[NSDictionary class]]) {
			bd = (NSDictionary *)bpl;
		}
	}
	NSDictionary *snapWinBody = nil;
	id snapWinBag = nil;
	NSString *snapAnyXtok = nil;
	NSString *snapBuyXtok = nil;
	NSString *snapAdsid = nil;
	NSString *snapSf = nil;
	NSString *snapBuyHost = nil;
	NSString *snapWinGuid = nil;
	NSString *snapWinGuidRaw = nil;
	NSString *snapWinCkRaw = nil;
	NSDictionary<NSString *, NSString *> *snapGenCookies = nil;
	NSDictionary<NSString *, NSString *> *snapBuyCookies = nil;
	uint64_t snapDsid = 0ULL;
	pthread_mutex_lock(&g_dd_cache_mu);
	snapWinBody = [g_dd_win_buy_body copy];
	snapWinBag = g_dd_win_buy_bag;
	snapAnyXtok = g_dd_xtoken;
	snapBuyXtok = g_dd_buy_xtoken;
	snapAdsid = g_dd_adsid;
	snapSf = g_dd_storefront;
	snapBuyHost = g_dd_buy_host;
	snapWinGuid = g_dd_win_buy_guid;
	snapWinGuidRaw = g_dd_win_buy_guid_raw;
	snapWinCkRaw = g_dd_win_buy_cookie_raw;
	snapGenCookies = [g_dd_cookies copy];
	snapBuyCookies = [g_dd_buy_cookies copy];
	snapDsid = g_dd_dsid;
	pthread_mutex_unlock(&g_dd_cache_mu);

	if (bd == nil) {
		bd = snapWinBody;
	}
	bool req_has_authed = (bd != nil &&
	    (rw_dd_plist_val_truthy(bd[@"hasBeenAuthedForBuy"]) ||
	     rw_dd_plist_val_truthy(bd[@"hasConfirmedPaymentSheet"])));

	NSDictionary<NSString *, NSString *> *reqHdrs = cur.allHTTPHeaderFields ?: origReq.allHTTPHeaderFields;
	uint64_t dsid = 0ULL;
	NSString *hdrDsid = rw_auth_req_header_ci(reqHdrs, @"X-Dsid")
	    ?: rw_auth_req_header_ci(reqHdrs, @"iCloud-DSID");
	if (hdrDsid.length > 0u && hdrDsid.UTF8String != NULL) {
		(void)rw_anisette_parse_u64_strict(hdrDsid.UTF8String, &dsid);
	}
	if (dsid == 0ULL) {
		dsid = snapDsid;
	}
	if (dsid == 0ULL) {
		pthread_mutex_lock(&g_auth_native_dsid_mu);
		dsid = g_last_auth_native_x_dsid;
		pthread_mutex_unlock(&g_auth_native_dsid_mu);
	}
	id acct = rw_dd_find_itunes_account(dsid);
	if (dsid == 0ULL && acct != nil) {
		dsid = rw_account_extract_dsid(acct);
	}

	NSString *cfgCs0Tok = nil;
	NSString *cfgCs0Cookie = nil;
	NSString *cfgCs0Guid = nil;
	NSString *cfgCs0BuyURL = nil;
	NSString *cfgCs0Sf = nil;
	NSString *cfgSessionReason = @"none";
	long cfgSessionHttp = 0L;
	bool cfgSessionPolled = false;
	if (!req_has_authed && g_is_appstored && t_in_dd_fetch == 0 &&
	    !has_songs && has_auth_dialog && dlg_is_free && dsid > 0ULL) {
		cfgSessionHttp = rw_poll_cfg_session(dsid, 1, &cfgSessionReason,
		    &cfgCs0Tok, &cfgCs0Cookie, &cfgCs0Guid, &cfgCs0BuyURL, &cfgCs0Sf);
		cfgSessionPolled = true;
	}
	if (!rw_dd_should_fallback_native_buy_dialog_ex(
	        g_is_appstored, t_in_dd_fetch > 0, has_songs, has_auth_dialog,
	        req_has_authed, dlg_is_free, (cfgSessionHttp == 200L), false)) {
		if (task != nil) objc_setAssociatedObject(task, &kRwTaskNativeBuyFallbackKey, [NSNull null], OBJC_ASSOCIATION_RETAIN);
		return data;
	}

	uint64_t itemId = rw_obj_to_u64(bd[@"salableAdamId"]);
	if (itemId == 0ULL) {
		itemId = rw_obj_to_u64(bd[@"appAdamId"]);
	}
	if (itemId == 0ULL || dsid == 0ULL) {
		if (task != nil) objc_setAssociatedObject(task, &kRwTaskNativeBuyFallbackKey, [NSNull null], OBJC_ASSOCIATION_RETAIN);
		return data;
	}
	if (!req_has_authed) {
		rw_log("redwood_store[appstored]: NativeBuyFallback auto_takeover_free_round1 dsid=%llu item=%llu\n",
		    (unsigned long long)dsid, (unsigned long long)itemId);
	}

	NSString *evidStr = nil;
	uint64_t evidU64 = rw_obj_to_u64(bd[@"appExtVrsId"]);
	if (evidU64 > 0ULL) {
		evidStr = [NSString stringWithFormat:@"%llu", (unsigned long long)evidU64];
	}
	NSString *ppOrig = ([bd[@"pricingParameters"] isKindOfClass:[NSString class]] &&
	    [(NSString *)bd[@"pricingParameters"] length] > 0u)
	    ? (NSString *)bd[@"pricingParameters"] : @"STDQ";

	NSString *buyHost = [u.host lowercaseString];
	if (buyHost.length == 0u || buyHost.UTF8String == NULL || !rw_dd_is_buy_host(buyHost.UTF8String)) {
		buyHost = (snapBuyHost.length > 0u) ? snapBuyHost : @"p25-buy.itunes.apple.com";
	}
	char podTag[32] = "default";
	rw_dd_extract_pod_tag(buyHost.UTF8String, podTag, sizeof(podTag));

	char rawGuid[48] = "";
	const char *guidSrc = "none";
	NSData *kbsyncData = nil;
	char hwCheck[41] = "";
	if (snapWinGuid.length > 0u && snapWinGuid.UTF8String != NULL &&
	    rw_kbsync_sanitize_hw_guid(snapWinGuid.UTF8String, hwCheck, sizeof(hwCheck))) {
		kbsyncData = rw_fetch_local_kbsync_for_hw(dsid, snapWinGuid, false, rawGuid, sizeof(rawGuid));
		if (kbsyncData.length >= 64u) {
			guidSrc = rw_dd_guids_hex_equal(snapWinGuid.UTF8String, rawGuid) ? "win_buy" : "store_guid";
		}
	}
	if (kbsyncData.length < 64u) {
		kbsyncData = rw_fetch_local_kbsync_ex(dsid, true, rawGuid, sizeof(rawGuid));
		if (kbsyncData.length >= 64u) {
			guidSrc = "store_guid";
		}
	}
	uint8_t tail4[4] = { 0u, 0u, 0u, 0u };
	char cleanGuid[41] = "";
	size_t guidHexLen = 0u;
	if (kbsyncData.length < 64u || !rw_dd_parse_hw_tail4_hex(rawGuid, tail4, cleanGuid, &guidHexLen)) {
		rw_log("redwood_store[appstored]: NativeBuyFallback skip item=%llu (kbsync/guid unavailable)\n",
		    (unsigned long long)itemId);
		if (task != nil) objc_setAssociatedObject(task, &kRwTaskNativeBuyFallbackKey, [NSNull null], OBJC_ASSOCIATION_RETAIN);
		return data;
	}
	uint8_t serial9[9];
	rw_dd_build_serial_bytes_tail4(tail4, serial9);
	NSString *serialB64 = [[NSData dataWithBytes:serial9 length:sizeof(serial9)] base64EncodedStringWithOptions:0];
	NSString *kbsyncB64 = [kbsyncData base64EncodedStringWithOptions:0];
	NSString *guidStr = [NSString stringWithUTF8String:cleanGuid];
	const char *effGuidC = rw_dd_select_eff_guid(guidSrc,
	    snapWinGuidRaw.length > 0u ? snapWinGuidRaw.UTF8String : NULL, guidStr.UTF8String);
	NSString *effGuid = (effGuidC != NULL && effGuidC[0] != '\0')
	    ? [NSString stringWithUTF8String:effGuidC] : guidStr;
	size_t effGuidLen = (effGuid.UTF8String != NULL) ? strlen(effGuid.UTF8String) : 0u;
	uint32_t effGuidH = (effGuidLen > 0u) ? rw_diag_fnv24(effGuid.UTF8String, effGuidLen) : 0u;
	const char *kbC = (kbsyncB64.UTF8String != NULL) ? kbsyncB64.UTF8String : "";
	uint32_t kbH = (kbC[0] != '\0') ? rw_diag_fnv24(kbC, strlen(kbC)) : 0u;

	/* Poll RAM-only Configurator cs=0 session from redwood_anisetted if available/in-flight */
	if (!cfgSessionPolled) {
		cfgSessionHttp = rw_poll_cfg_session(dsid, 120, &cfgSessionReason,
		    &cfgCs0Tok, &cfgCs0Cookie, &cfgCs0Guid, &cfgCs0BuyURL, &cfgCs0Sf);
	}
	rw_log("redwood_store[appstored]: NativeBuyFallback cfg_session dsid=%llu http=%ld reason=%.48s has_tok=%d ck=%d\n",
	    (unsigned long long)dsid, cfgSessionHttp, cfgSessionReason.UTF8String ?: "none",
	    cfgCs0Tok.length > 0u ? 1 : 0, cfgCs0Cookie.length > 0u ? 1 : 0);
	if (cfgSessionHttp == 404L && [cfgSessionReason isEqualToString:@"needs_2fa"]) {
		char code6[8] = "";
		NSString *promptMsg = nil;
		rw_2fa_prompt_res_t pact = RW_2FA_PROMPT_CANCEL;
		for (int pushPass = 0; pushPass < 2; pushPass++) {
			pact = rw_prompt_cfg_2fa_action(dsid, promptMsg, pushPass > 0, pushPass == 0,
			    code6, sizeof(code6));
			if (pact != RW_2FA_PROMPT_PUSH_TRUSTED) {
				break;
			}
			NSString *pushBodyStr = [NSString stringWithFormat:@"{\"dsid\":%llu}",
			    (unsigned long long)dsid];
			NSData *pushReq = [pushBodyStr dataUsingEncoding:NSUTF8StringEncoding];
			long stPush = 0L;
			NSData *pushResp = rw_anisette_loopback_req(@"POST", @"/store/cfg_auth_push",
			    @"application/json", pushReq, &stPush);
			bool alreadySent = false;
			NSString *pushErr = nil;
			id pobj = (pushResp.length > 0u)
			    ? [NSJSONSerialization JSONObjectWithData:pushResp options:0 error:nil] : nil;
			if ([pobj isKindOfClass:[NSDictionary class]]) {
				id av = ((NSDictionary *)pobj)[@"already_sent"];
				id ev = ((NSDictionary *)pobj)[@"error"];
				if ([av respondsToSelector:@selector(boolValue)]) alreadySent = [av boolValue];
				if ([ev isKindOfClass:[NSString class]]) pushErr = (NSString *)ev;
			}
			rw_log("redwood_store[appstored]: NativeBuyFallback cfg_push_req dsid=%llu http=%ld already=%d err=%.32s\n",
			    (unsigned long long)dsid, stPush, alreadySent ? 1 : 0,
			    pushErr.UTF8String ?: "none");
			if (stPush == 200L) {
				promptMsg = @"已重新向你的受信任苹果设备推送登录验证，请在其他苹果设备上点「允许」并输入 6 位验证码（或打开「设置 → Apple 账户 → 登录与安全性 → 获取验证码」）：";
			} else {
				promptMsg = [NSString stringWithFormat:@"推送失败 (%@，HTTP %ld)，请在其他苹果设备「设置 → Apple 账户 → 登录与安全性 → 获取验证码」手动查看并输入 6 位验证码：",
				    pushErr ?: @"error", stPush];
			}
		}
		if (pact == RW_2FA_PROMPT_SUBMIT) {
			char json2fa[128] = "";
			int jn = snprintf(json2fa, sizeof(json2fa), "{\"dsid\":%llu,\"code\":\"%s\"}",
			    (unsigned long long)dsid, code6);
			rw_zero_buf(code6, sizeof(code6));
			NSData *req2fa = (jn > 0 && (size_t)jn < sizeof(json2fa))
			    ? [NSData dataWithBytes:json2fa length:(size_t)jn] : nil;
			rw_zero_buf(json2fa, sizeof(json2fa));
			if (req2fa != nil) {
				long st2fa = 0L;
				(void)rw_anisette_loopback_req(@"POST", @"/store/cfg_auth_2fa",
				    @"application/json", req2fa, &st2fa);
				rw_log("redwood_store[appstored]: NativeBuyFallback cfg_2fa_submit dsid=%llu http=%ld\n",
				    (unsigned long long)dsid, st2fa);
				if (st2fa == 202L || st2fa == 200L) {
					cfgSessionHttp = rw_poll_cfg_session(dsid, 200, &cfgSessionReason,
					    &cfgCs0Tok, &cfgCs0Cookie, &cfgCs0Guid, &cfgCs0BuyURL, &cfgCs0Sf);
					rw_log("redwood_store[appstored]: NativeBuyFallback cfg_session_after_2fa dsid=%llu http=%ld reason=%.48s has_tok=%d ck=%d\n",
					    (unsigned long long)dsid, cfgSessionHttp, cfgSessionReason.UTF8String ?: "none",
					    cfgCs0Tok.length > 0u ? 1 : 0, cfgCs0Cookie.length > 0u ? 1 : 0);
				}
			}
		} else {
			rw_zero_buf(code6, sizeof(code6));
			/* Another concurrent thread may have just finished 2FA during cooldown: re-check once */
			cfgSessionHttp = rw_poll_cfg_session(dsid, 10, &cfgSessionReason,
			    &cfgCs0Tok, &cfgCs0Cookie, &cfgCs0Guid, &cfgCs0BuyURL, &cfgCs0Sf);
		}
	}

	NSString *preOrig = rw_ps_copy_recent_authed_orig_xtok(120000LL);
	NSString *origXtok = rw_auth_req_header_ci(reqHdrs, @"X-Token");
	NSString *pet = rw_ps_copy_recent_pet(120000LL);
	const char *acctSrc = "none";
	NSString *acctTok = rw_dd_resolve_secure_token(acct, snapBuyXtok, snapAnyXtok, &acctSrc);
	const char *tokCands[5] = { NULL, NULL, NULL, NULL, NULL };
	const char *srcCands[5] = { NULL, NULL, NULL, NULL, NULL };
	size_t tokCount = rw_dd_collect_fallback_tokens_ex(
	    cfgCs0Tok.UTF8String, preOrig.UTF8String, origXtok.UTF8String,
	    pet.UTF8String, acctTok.UTF8String, tokCands, srcCands);
	NSString *tok0 = (tokCount > 0u && tokCands[0] != NULL) ? [NSString stringWithUTF8String:tokCands[0]] : nil;
	const char *src0 = (tokCount > 0u && srcCands[0] != NULL) ? srcCands[0] : "none";
	uint32_t h0 = (tokCands[0] != NULL) ? rw_diag_fnv24(tokCands[0], strlen(tokCands[0])) : 0u;

	NSString *storefront = rw_auth_req_header_ci(reqHdrs, @"X-Apple-Store-Front") ?: snapSf ?: rw_get_storefront();
	if (storefront.length == 0u) {
		storefront = @DEFAULT_STOREFRONT;
	}
	NSString *adsid = rw_auth_req_header_ci(reqHdrs, @"X-Apple-ADSID") ?: snapAdsid;
	if (adsid.length == 0u && acct != nil && [acct respondsToSelector:sel_registerName("ams_altDSID")]) {
		id ad = ((id (*)(id, SEL))objc_msgSend)(acct, sel_registerName("ams_altDSID"));
		if ([ad isKindOfClass:[NSString class]] && rw_dd_header_value_safe([(NSString *)ad UTF8String], 128u)) {
			adsid = (NSString *)ad;
		}
	}

	NSMutableDictionary<NSString *, NSString *> *buyCkMap = [NSMutableDictionary dictionaryWithCapacity:24];
	size_t ckCnt = 0u;
	bool hasMzAt = false;
	NSString *reqCookie = rw_auth_req_header_ci(reqHdrs, @"Cookie");
	NSString *builtCookie = rw_dd_build_cookie_header_for_host(
	    acct, buyHost, snapGenCookies, snapBuyCookies, buyCkMap, &ckCnt, &hasMzAt);
	NSString *effCookie = (reqCookie.length > 0u && rw_dd_header_value_safe(reqCookie.UTF8String, 65536u))
	    ? reqCookie : ((snapWinCkRaw.length > 0u && rw_dd_header_value_safe(snapWinCkRaw.UTF8String, 65536u))
	        ? snapWinCkRaw : builtCookie);

	NSString *dsidStr = [NSString stringWithFormat:@"%llu", (unsigned long long)dsid];
	NSString *lang = rw_auth_req_header_ci(reqHdrs, @"Accept-Language") ?: @"en-US";
	NSString *tz = rw_auth_req_header_ci(reqHdrs, @"X-Apple-Tz") ?: @"0";

	NSMutableDictionary<NSString *, NSString *> *hCfg = [NSMutableDictionary dictionaryWithCapacity:24];
	if (reqHdrs != nil) {
		for (id rk in reqHdrs) {
			if (![rk isKindOfClass:[NSString class]]) {
				continue;
			}
			const char *rkC = [(NSString *)rk UTF8String];
			if (rkC == NULL) {
				continue;
			}
			if (strncasecmp(rkC, "X-Apple-AMD", 11) == 0 ||
			    strncasecmp(rkC, "X-Apple-MD", 10) == 0 ||
			    strncasecmp(rkC, "X-Apple-I-MD", 12) == 0) {
				id rv = reqHdrs[rk];
				if ([rv isKindOfClass:[NSString class]] &&
				    rw_dd_header_value_safe([(NSString *)rv UTF8String], 4096u)) {
					rw_dd_set_header_ci(hCfg, (NSString *)rk, (NSString *)rv);
				}
			}
		}
	}
	rw_dd_set_header_ci(hCfg, @"User-Agent", @RW_DD_CONFIGURATOR_UA);
	rw_dd_set_header_ci(hCfg, @"Accept", @"*/*");
	rw_dd_set_header_ci(hCfg, @"Accept-Language", lang);
	rw_dd_set_header_ci(hCfg, @"Content-Type", @"application/x-apple-plist");
	rw_dd_set_header_ci(hCfg, @"X-Dsid", dsidStr);
	rw_dd_set_header_ci(hCfg, @"iCloud-DSID", dsidStr);
	rw_dd_set_header_ci(hCfg, @"X-Apple-Store-Front", storefront);
	rw_dd_set_header_ci(hCfg, @"X-Apple-Tz", tz);
	rw_dd_set_header_ci(hCfg, @"X-Guid", effGuid);
	if (tok0.length > 0u) {
		rw_dd_set_header_ci(hCfg, @"X-Token", tok0);
	}
	if (adsid.length > 0u) {
		rw_dd_set_header_ci(hCfg, @"X-Apple-ADSID", adsid);
	}
	if (effCookie.length > 0u) {
		rw_dd_set_header_ci(hCfg, @"Cookie", effCookie);
	}
	NSDictionary *imdHdrs = rw_fetch_anisette_headers();
	NSDictionary *amdHdrs = rw_fetch_store_amd_headers();
	NSDictionary *mdHdrs = (acct != nil) ? rw_ams_anisette_headers_for_type(1L, acct) : nil;
	if (imdHdrs != nil) {
		for (id k in imdHdrs) {
			id v = imdHdrs[k];
			if ([k isKindOfClass:[NSString class]] && [v isKindOfClass:[NSString class]] &&
			    rw_dd_header_value_safe([(NSString *)v UTF8String], 4096u)) {
				rw_dd_set_header_ci(hCfg, (NSString *)k, (NSString *)v);
			}
		}
	}
	if (amdHdrs != nil) {
		for (id k in amdHdrs) {
			id v = amdHdrs[k];
			if ([k isKindOfClass:[NSString class]] && [v isKindOfClass:[NSString class]] &&
			    rw_dd_header_value_safe([(NSString *)v UTF8String], 4096u)) {
				rw_dd_set_header_ci(hCfg, (NSString *)k, (NSString *)v);
			}
		}
	}
	if (mdHdrs != nil) {
		for (id k in mdHdrs) {
			id v = mdHdrs[k];
			if ([k isKindOfClass:[NSString class]] && [v isKindOfClass:[NSString class]] &&
			    rw_dd_header_value_safe([(NSString *)v UTF8String], 4096u)) {
				rw_dd_set_header_ci(hCfg, (NSString *)k, (NSString *)v);
			}
		}
	}
	int hasAmd = (rw_auth_req_header_ci(hCfg, @"X-Apple-AMD").length > 0u &&
	              rw_auth_req_header_ci(hCfg, @"X-Apple-AMD-M").length > 0u) ? 1 : 0;
	int hasMd = (rw_auth_req_header_ci(hCfg, @"X-Apple-MD").length > 0u &&
	             rw_auth_req_header_ci(hCfg, @"X-Apple-MD-M").length > 0u) ? 1 : 0;
	int hasImd = (rw_auth_req_header_ci(hCfg, @"X-Apple-I-MD").length > 0u &&
	              rw_auth_req_header_ci(hCfg, @"X-Apple-I-MD-M").length > 0u) ? 1 : 0;

	NSData *winResp = nil;
	NSString *finURL = [NSString stringWithFormat:@"https://%@%s?guid=%@",
	    buyHost, RW_DD_FINANCE_BUY_PRODUCT_PATH, effGuid];
	NSString *finURLNoGuid = [NSString stringWithFormat:@"https://%@%s",
	    buyHost, RW_DD_FINANCE_BUY_PRODUCT_PATH];
	const char *ppList[2] = {
		(ppOrig.UTF8String != NULL && ppOrig.UTF8String[0] != '\0') ? ppOrig.UTF8String : "STDQ",
		"STDRDL",
	};
	int ppCount = (strcmp(ppList[0], "STDRDL") == 0) ? 1 : 2;
	NSString *origPageStr = [NSString stringWithFormat:@"Software-%llu", (unsigned long long)itemId];
	NSMutableDictionary * (^buildFinBody)(const char *) = ^NSMutableDictionary *(const char *ppC) {
		NSString *ppStr = [NSString stringWithUTF8String:ppC];
		NSMutableDictionary *b = [NSMutableDictionary dictionaryWithDictionary:@{
			@"buyWithoutAuthorization": @"true",
			@"creditDisplay": @"",
			@"guid": effGuid,
			@"hasAskedToFulfillPreorder": @"true",
			@"hasBeenAuthedForBuy": @"true",
			@"hasDoneAgeCheck": @"true",
			@"kbsync": kbsyncB64,
			@"needDiv": @"0",
			@"origPage": origPageStr,
			@"origPageLocation": @"Buy",
			@"price": @"0",
			@"pricingParameters": ppStr,
			@"productType": @"C",
			@"salableAdamId": @(itemId),
			@"serialNumber": serialB64,
		}];
		if (evidStr != nil) {
			b[@"appExtVrsId"] = evidStr;
		}
		return b;
	};

	NSMutableDictionary * (^buildCleanFinBody)(NSString *, NSString *, NSString *, const char *) =
	    ^NSMutableDictionary *(NSString *gStr, NSString *kbStr, NSString *srlStr, const char *ppC) {
		NSString *ppStr = [NSString stringWithUTF8String:ppC];
		const char *extVrsC = rw_dd_clean_buy_app_ext_vrs_id(ppC, evidStr.UTF8String);
		return [NSMutableDictionary dictionaryWithDictionary:@{
			@"appExtVrsId": [NSString stringWithUTF8String:extVrsC],
			@"hasAskedToFulfillPreorder": @"true",
			@"buyWithoutAuthorization": @"true",
			@"hasDoneAgeCheck": @"true",
			@"guid": gStr ?: effGuid,
			@"needDiv": @"0",
			@"origPage": origPageStr,
			@"origPageLocation": @"Buy",
			@"price": @"0",
			@"pricingParameters": ppStr,
			@"productType": @"C",
			@"salableAdamId": [NSString stringWithFormat:@"%llu", (unsigned long long)itemId],
			@"kbsync": kbStr ?: kbsyncB64,
			@"serialNumber": srlStr ?: serialB64,
		}];
	};

	NSMutableDictionary<NSString *, NSString *> * (^buildCleanFinHeaders)(bool, NSString *, NSString *, NSString *) =
	    ^NSMutableDictionary<NSString *, NSString *> *(bool isMac, NSString *tok, NSString *ck, NSString *sf) {
		NSMutableDictionary<NSString *, NSString *> *h = [NSMutableDictionary dictionaryWithCapacity:12];
		rw_dd_set_header_ci(h, @"User-Agent",
		    isMac ? @RW_AUTH_NATIVE_MAC_PET_UA_STR : @RW_AUTH_NATIVE_CONFIGURATOR_UA_STR);
		rw_dd_set_header_ci(h, @"X-Apple-Client-Application",
		    isMac ? @RW_AUTH_NATIVE_MAC_PET_APP_STR : @RW_AUTH_NATIVE_CONFIGURATOR_APP_STR);
		rw_dd_set_header_ci(h, @"Accept", @"*/*");
		rw_dd_set_header_ci(h, @"Accept-Language", isMac ? @"en-US" : @"en");
		rw_dd_set_header_ci(h, @"Content-Type", @"application/x-www-form-urlencoded; charset=utf-8");
		rw_dd_set_header_ci(h, @"X-Dsid", dsidStr);
		rw_dd_set_header_ci(h, @"iCloud-DSID", dsidStr);
		rw_dd_set_header_ci(h, @"X-Apple-Store-Front", (sf.length > 0u) ? sf : storefront);
		rw_dd_set_header_ci(h, @"X-Apple-Tz", @"0");
		if (tok.length > 0u) {
			rw_dd_set_header_ci(h, @"X-Token", tok);
		}
		if (ck.length > 0u) {
			rw_dd_set_header_ci(h, @"Cookie", ck);
		}
		for (NSString *k in [h allKeys]) {
			if (k.UTF8String != NULL && rw_dd_is_forbidden_clean_header(k.UTF8String)) {
				[h removeObjectForKey:k];
			}
		}
		return h;
	};

	NSMutableDictionary<NSString *, NSString *> * (^buildCleanDdHeaders)(NSString *, NSString *) =
	    ^NSMutableDictionary<NSString *, NSString *> *(NSString *ck, NSString *sf) {
		NSMutableDictionary<NSString *, NSString *> *h = [NSMutableDictionary dictionaryWithCapacity:10];
		rw_dd_set_header_ci(h, @"User-Agent", @RW_AUTH_NATIVE_CONFIGURATOR_UA_STR);
		rw_dd_set_header_ci(h, @"Accept", @"*/*");
		rw_dd_set_header_ci(h, @"Accept-Language", @"en-US");
		rw_dd_set_header_ci(h, @"Content-Type", @"application/x-www-form-urlencoded; charset=utf-8");
		rw_dd_set_header_ci(h, @"X-Dsid", dsidStr);
		rw_dd_set_header_ci(h, @"iCloud-DSID", dsidStr);
		rw_dd_set_header_ci(h, @"X-Apple-Store-Front", (sf.length > 0u) ? sf : storefront);
		if (ck.length > 0u) {
			rw_dd_set_header_ci(h, @"Cookie", ck);
		}
		for (NSString *k in [h allKeys]) {
			if (k.UTF8String != NULL && rw_dd_is_forbidden_ent_download_header(k.UTF8String)) {
				[h removeObjectForKey:k];
			}
		}
		return h;
	};

	NSData * (^fetchSongsAfterLicense)(NSDictionary<NSString *, NSString *> *, NSString *, NSString *, NSString *, NSString *, NSString *, const char *) =
	    ^NSData *(NSDictionary<NSString *, NSString *> *cleanHdrs, NSString *ddCk, NSString *ddSf, NSString *gUse, NSString *kbUse, NSString *srlUse, const char *tag) {
		rw_log("redwood_store[appstored]: NativeBuyFallback license_acquired (%s) item=%llu -> fetching songList\n",
		    tag, (unsigned long long)itemId);
		NSString *ddGuid = gUse ?: effGuid;
		NSMutableDictionary *bDd = [NSMutableDictionary dictionaryWithDictionary:@{
			@"creditDisplay": @"",
			@"guid": ddGuid,
			@"salableAdamId": [NSString stringWithFormat:@"%llu", (unsigned long long)itemId],
			@"serialNumber": srlUse ?: serialB64,
			@"kbsync": kbUse ?: kbsyncB64,
		}];
		if (evidStr != nil) {
			bDd[@"externalVersionId"] = evidStr;
		}
		char ddUrlBuf[256] = "";
		NSString *ddURL = rw_dd_build_ent_download_url(ddGuid.UTF8String, ddUrlBuf, sizeof(ddUrlBuf))
		    ? [NSString stringWithUTF8String:ddUrlBuf]
		    : @RW_DD_DOWNLOAD_DISPATCH_URL;
		NSMutableDictionary<NSString *, NSString *> *ddHdrs = buildCleanDdHeaders(ddCk, ddSf);
		long stDd = 0L;
		NSData *rDd = rw_dd_post_plist_signed(ddURL, ddHdrs, bDd, false,
		    RW_DD_SIGN_NONE, nil, NULL, &stDd);
		rw_dd_diag_t dDd;
		(void)rw_dd_parse_asset_plist(rDd, "NativeBuyFallback_DD",
		    NULL, NULL, NULL, NULL, NULL, NULL, &dDd);
		rw_log("redwood_store[appstored]: NativeBuyFallback post_lic ep=DownloadDispatch item=%llu http=%ld st=%ld fail=%.20s songs=%zu dp=%zu msg=\"%.96s\"\n",
		    (unsigned long long)itemId, stDd, dDd.plist_status, dDd.fail, dDd.songs_count, dDd.dp_len, dDd.msg);
		if (rw_dd_fallback_buy_succeeded(stDd, dDd.songs_count, dDd.plist_status)) {
			return rDd;
		}

		NSMutableDictionary *bRdlClean = buildCleanFinBody(gUse, kbUse, srlUse, "STDRDL");
		long stRdlC = 0L;
		NSData *rRdlC = rw_dd_post_plist_signed(finURLNoGuid, cleanHdrs, bRdlClean, false,
		    RW_DD_SIGN_NONE, nil, NULL, &stRdlC);
		rw_dd_diag_t dRdlC;
		(void)rw_dd_parse_asset_plist(rRdlC, "NativeBuyFallback_RDL",
		    NULL, NULL, NULL, NULL, NULL, NULL, &dRdlC);
		rw_log("redwood_store[appstored]: NativeBuyFallback post_lic ep=MZFinance_STDRDL item=%llu http=%ld st=%ld fail=%.20s songs=%zu dp=%zu msg=\"%.96s\"\n",
		    (unsigned long long)itemId, stRdlC, dRdlC.plist_status, dRdlC.fail, dRdlC.songs_count, dRdlC.dp_len, dRdlC.msg);
		if (rw_dd_fallback_buy_succeeded(stRdlC, dRdlC.songs_count, dRdlC.plist_status)) {
			return rRdlC;
		}

		NSMutableDictionary *bVol = [NSMutableDictionary dictionaryWithDictionary:@{
			@"creditDisplay": @"",
			@"guid": gUse ?: effGuid,
			@"salableAdamId": @(itemId),
			@"serialNumber": @"0",
		}];
		if (evidStr != nil) {
			bVol[@"externalVersionId"] = evidStr;
		}
		NSString *volURL = [NSString stringWithFormat:@"https://%@%s", buyHost, RW_DD_VOLUME_STORE_PATH];
		long stVol = 0L;
		NSData *rVol = rw_dd_post_plist_signed(volURL, cleanHdrs, bVol, true,
		    RW_DD_SIGN_NONE, nil, NULL, &stVol);
		rw_dd_diag_t dVol;
		(void)rw_dd_parse_asset_plist(rVol, "NativeBuyFallback_Vol",
		    NULL, NULL, NULL, NULL, NULL, NULL, &dVol);
		rw_log("redwood_store[appstored]: NativeBuyFallback post_lic ep=VolumeStore item=%llu http=%ld st=%ld fail=%.20s songs=%zu dp=%zu msg=\"%.96s\"\n",
		    (unsigned long long)itemId, stVol, dVol.plist_status, dVol.fail, dVol.songs_count, dVol.dp_len, dVol.msg);
		if (rw_dd_fallback_buy_succeeded(stVol, dVol.songs_count, dVol.plist_status)) {
			return rVol;
		}
		return nil;
	};

	/* Try 0: DownloadDispatch direct (if already licensed), else clean apple-auth acquire_free with Configurator cs=0 session */
	if (winResp == nil && cfgCs0Tok.length > 0u) {
		NSString *cs0Guid = (cfgCs0Guid.length == 12u) ? cfgCs0Guid : effGuid;
		NSString *cs0Kb = kbsyncB64;
		NSString *cs0Serial = serialB64;
		size_t cs0GuidLen = effGuidLen;
		uint32_t cs0GuidH = effGuidH;
		uint32_t cs0KbH = kbH;
		if (![cs0Guid isEqualToString:effGuid]) {
			char rawCg[48] = "";
			NSData *cgKb = rw_fetch_local_kbsync_for_hw(dsid, cs0Guid, true, rawCg, sizeof(rawCg));
			uint8_t cgTail[4] = { 0u, 0u, 0u, 0u };
			char cgClean[41] = "";
			size_t cgLen = 0u;
			if (cgKb.length >= 64u && rw_dd_parse_hw_tail4_hex(rawCg, cgTail, cgClean, &cgLen)) {
				uint8_t cgSrl[9];
				rw_dd_build_serial_bytes_tail4(cgTail, cgSrl);
				cs0Serial = [[NSData dataWithBytes:cgSrl length:sizeof(cgSrl)] base64EncodedStringWithOptions:0];
				cs0Kb = [cgKb base64EncodedStringWithOptions:0];
				cs0Guid = [NSString stringWithUTF8String:cgClean];
				cs0GuidLen = cgLen;
				cs0GuidH = rw_diag_fnv24(cs0Guid.UTF8String, cs0GuidLen);
				cs0KbH = rw_diag_fnv24(cs0Kb.UTF8String, strlen(cs0Kb.UTF8String));
			}
		}
		NSString *cs0Ck = (cfgCs0Cookie.length > 0u) ? cfgCs0Cookie : effCookie;
		NSString *cs0URL = (cfgCs0BuyURL.length > 0u) ? cfgCs0BuyURL : finURLNoGuid;
		NSString *cs0SfUse = (cfgCs0Sf.length > 0u) ? cfgCs0Sf : storefront;

		NSMutableDictionary<NSString *, NSString *> *hDd0 = buildCleanDdHeaders(cs0Ck, cs0SfUse);
		char ddUrlBuf0[256] = "";
		NSString *ddURL0 = rw_dd_build_ent_download_url(cs0Guid.UTF8String, ddUrlBuf0, sizeof(ddUrlBuf0))
		    ? [NSString stringWithUTF8String:ddUrlBuf0]
		    : @RW_DD_DOWNLOAD_DISPATCH_URL;
		NSMutableDictionary *bDd0 = [NSMutableDictionary dictionaryWithDictionary:@{
			@"creditDisplay": @"",
			@"guid": cs0Guid,
			@"salableAdamId": [NSString stringWithFormat:@"%llu", (unsigned long long)itemId],
			@"serialNumber": cs0Serial,
			@"kbsync": cs0Kb,
		}];
		if (evidStr != nil) {
			bDd0[@"externalVersionId"] = evidStr;
		}
		long stDd0 = 0L;
		NSData *rDd0 = rw_dd_post_plist_signed(ddURL0, hDd0, bDd0, false,
		    RW_DD_SIGN_NONE, nil, NULL, &stDd0);
		rw_dd_diag_t diagDd0;
		(void)rw_dd_parse_asset_plist(rDd0, "NativeBuyFallback_DD_direct",
		    NULL, NULL, NULL, NULL, NULL, NULL, &diagDd0);
		rw_log("redwood_store[appstored]: NativeBuyFallback try=0.dd ep=DownloadDispatch_direct pod=%s item=%llu http=%ld st=%ld fail=%.20s songs=%zu dp=%zu guid=%zu(%06x) kb=%06x evid=%llu ck=%d keys=%.80s msg=\"%.96s\"\n",
		    podTag, (unsigned long long)itemId,
		    stDd0, diagDd0.plist_status, diagDd0.fail, diagDd0.songs_count, diagDd0.dp_len,
		    cs0GuidLen, (unsigned)cs0GuidH, (unsigned)cs0KbH, (unsigned long long)evidU64,
		    cs0Ck.length > 0u ? 1 : 0, diagDd0.keys, diagDd0.msg);
		if (rw_dd_fallback_buy_succeeded(stDd0, diagDd0.songs_count, diagDd0.plist_status)) {
			winResp = rDd0;
		}

		if (winResp == nil) {
			NSMutableDictionary<NSString *, NSString *> *hCs0 = buildCleanFinHeaders(
			    false, cfgCs0Tok, cs0Ck, cs0SfUse);
			NSMutableDictionary *bCs0 = buildCleanFinBody(cs0Guid, cs0Kb, cs0Serial, ppList[0]);
			long stCs0 = 0L;
			NSData *rCs0 = rw_dd_post_plist_signed(cs0URL, hCs0, bCs0, false,
			    RW_DD_SIGN_NONE, nil, NULL, &stCs0);
			rw_dd_diag_t diagCs0;
			(void)rw_dd_parse_asset_plist(rCs0, "NativeBuyFallback",
			    NULL, NULL, NULL, NULL, NULL, NULL, &diagCs0);
			uint32_t cs0TokH = rw_diag_fnv24(cfgCs0Tok.UTF8String, strlen(cfgCs0Tok.UTF8String));
			rw_log("redwood_store[appstored]: NativeBuyFallback try=0 ep=MZFinance_cfgCs0 pp=%s pod=%s item=%llu http=%ld st=%ld fail=%.20s jdt=%.24s songs=%zu dp=%zu xtok=cfg_cs0(%06x) guid=%zu(%06x) kb=%06x evid=%llu amd=0 md=0 imd=0 ck=%d keys=%.80s msg=\"%.96s\"\n",
			    ppList[0], podTag, (unsigned long long)itemId,
			    stCs0, diagCs0.plist_status, diagCs0.fail, diagCs0.jingle_doc_type,
			    diagCs0.songs_count, diagCs0.dp_len, (unsigned)cs0TokH,
			    cs0GuidLen, (unsigned)cs0GuidH, (unsigned)cs0KbH, (unsigned long long)evidU64,
			    cs0Ck.length > 0u ? 1 : 0, diagCs0.keys, diagCs0.msg);
			if (rw_dd_fallback_buy_succeeded(stCs0, diagCs0.songs_count, diagCs0.plist_status)) {
				winResp = rCs0;
			} else if (rw_dd_fallback_license_acquired(stCs0, diagCs0.plist_status, diagCs0.jingle_doc_type)) {
				winResp = fetchSongsAfterLicense(hCs0, cs0Ck, cs0SfUse, cs0Guid, cs0Kb, cs0Serial, "cfg_cs0");
			} else if (rw_dd_cfg_session_is_stale(stCs0, diagCs0.plist_status, diagCs0.fail, diagCs0.keys)) {
				long stErase = 0L;
				NSString *erasePath = [NSString stringWithFormat:@"/store/cfg_erase?dsid=%llu",
				    (unsigned long long)dsid];
				(void)rw_anisette_loopback_req(@"POST", erasePath, nil, nil, &stErase);
				rw_log("redwood_store[appstored]: NativeBuyFallback cfg_session erased stale session dsid=%llu req_http=%ld st=%ld fail=%.20s erase_http=%ld\n",
				    (unsigned long long)dsid, stCs0, diagCs0.plist_status, diagCs0.fail, stErase);
			}
		}
	}

	/* Try 0b: clean apple-auth acquire_free (MZFinance_cfgClean) across candidate tokens */
	NSMutableDictionary *bClean = buildCleanFinBody(effGuid, kbsyncB64, serialB64, ppList[0]);
	size_t maxCleanTries = (tokCount > 4u) ? 4u : tokCount;
	for (size_t ti = 0u; ti < maxCleanTries && winResp == nil; ti++) {
		const char *tc = tokCands[ti];
		const char *ts = (srcCands[ti] != NULL) ? srcCands[ti] : "none";
		if (tc == NULL || tc[0] == '\0' || strcmp(ts, "cfg_cs0") == 0) {
			continue;
		}
		uint32_t th = rw_diag_fnv24(tc, strlen(tc));
		NSString *tStr = [NSString stringWithUTF8String:tc];
		NSMutableDictionary<NSString *, NSString *> *hClean = buildCleanFinHeaders(
		    false, tStr, effCookie, storefront);
		long stC = 0L;
		NSData *rC = rw_dd_post_plist_signed(finURLNoGuid, hClean, bClean, false,
		    RW_DD_SIGN_NONE, nil, NULL, &stC);
		rw_dd_diag_t diagC;
		(void)rw_dd_parse_asset_plist(rC, "NativeBuyFallback",
		    NULL, NULL, NULL, NULL, NULL, NULL, &diagC);
		rw_log("redwood_store[appstored]: NativeBuyFallback try=0b.%zu ep=MZFinance_cfgClean pp=%s pod=%s item=%llu http=%ld st=%ld fail=%.20s jdt=%.24s songs=%zu dp=%zu xtok=%s(%06x) guid=%zu(%06x) kb=%06x evid=%llu amd=0 md=0 imd=0 ck=%d keys=%.80s msg=\"%.96s\"\n",
		    ti + 1u, ppList[0], podTag, (unsigned long long)itemId,
		    stC, diagC.plist_status, diagC.fail, diagC.jingle_doc_type,
		    diagC.songs_count, diagC.dp_len, ts, (unsigned)th,
		    effGuidLen, (unsigned)effGuidH, (unsigned)kbH, (unsigned long long)evidU64,
		    effCookie.length > 0u ? 1 : 0, diagC.keys, diagC.msg);
		if (rw_dd_fallback_buy_succeeded(stC, diagC.songs_count, diagC.plist_status)) {
			winResp = rC;
		} else if (rw_dd_fallback_license_acquired(stC, diagC.plist_status, diagC.jingle_doc_type)) {
			winResp = fetchSongsAfterLicense(hClean, effCookie, storefront, effGuid, kbsyncB64, serialB64, ts);
		}
	}

	/* Try 0c: clean MZFinance_mac (MacAppStore/3.0 + com.apple.TestFlight) with rotated mac-pet token */
	if (winResp == nil && tok0.length > 0u) {
		NSString *macTok = (preOrig.length > 0u) ? preOrig : ((origXtok.length > 0u) ? origXtok : tok0);
		const char *macSrc = (preOrig.length > 0u) ? "pre_orig" : ((origXtok.length > 0u) ? "req_xtok" : src0);
		uint32_t macTokH = rw_diag_fnv24(macTok.UTF8String, strlen(macTok.UTF8String));
		NSMutableDictionary<NSString *, NSString *> *hMac = buildCleanFinHeaders(
		    true, macTok, effCookie, storefront);
		long stM = 0L;
		NSData *rM = rw_dd_post_plist_signed(finURLNoGuid, hMac, bClean, false,
		    RW_DD_SIGN_NONE, nil, NULL, &stM);
		rw_dd_diag_t diagM;
		(void)rw_dd_parse_asset_plist(rM, "NativeBuyFallback",
		    NULL, NULL, NULL, NULL, NULL, NULL, &diagM);
		rw_log("redwood_store[appstored]: NativeBuyFallback try=0c ep=MZFinance_mac pp=%s pod=%s item=%llu http=%ld st=%ld fail=%.20s jdt=%.24s songs=%zu dp=%zu xtok=%s(%06x) guid=%zu(%06x) kb=%06x evid=%llu amd=0 md=0 imd=0 ck=%d keys=%.80s msg=\"%.96s\"\n",
		    ppList[0], podTag, (unsigned long long)itemId,
		    stM, diagM.plist_status, diagM.fail, diagM.jingle_doc_type,
		    diagM.songs_count, diagM.dp_len, macSrc, (unsigned)macTokH,
		    effGuidLen, (unsigned)effGuidH, (unsigned)kbH, (unsigned long long)evidU64,
		    effCookie.length > 0u ? 1 : 0, diagM.keys, diagM.msg);
		if (rw_dd_fallback_buy_succeeded(stM, diagM.songs_count, diagM.plist_status)) {
			winResp = rM;
		} else if (rw_dd_fallback_license_acquired(stM, diagM.plist_status, diagM.jingle_doc_type)) {
			winResp = fetchSongsAfterLicense(hMac, effCookie, storefront, effGuid, kbsyncB64, serialB64, "mac");
		}
	}

	size_t maxTokTries = (tokCount > 3u) ? 3u : tokCount;
	if (maxTokTries == 0u) {
		maxTokTries = 1u;
	}
	NSMutableDictionary *bCfg0 = buildFinBody(ppList[0]);
	for (size_t ti = 0u; ti < maxTokTries && winResp == nil; ti++) {
		const char *tc = (ti < tokCount) ? tokCands[ti] : NULL;
		const char *ts = (ti < tokCount && srcCands[ti] != NULL) ? srcCands[ti] : "none";
		uint32_t th = (tc != NULL) ? rw_diag_fnv24(tc, strlen(tc)) : 0u;
		NSMutableDictionary<NSString *, NSString *> *hTry = [hCfg mutableCopy];
		if (tc != NULL && tc[0] != '\0') {
			rw_dd_set_header_ci(hTry, @"X-Token", [NSString stringWithUTF8String:tc]);
		} else {
			[hTry removeObjectForKey:@"X-Token"];
		}
		long st = 0L;
		NSData *r = rw_dd_post_plist_with_bag(finURL, hTry, bCfg0, false, snapWinBag, &st);
		rw_dd_diag_t diag;
		(void)rw_dd_parse_asset_plist(r, "NativeBuyFallback",
		    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
		rw_log("redwood_store[appstored]: NativeBuyFallback try=1.%zu ep=MZFinance pp=%s pod=%s item=%llu http=%ld st=%ld fail=%.20s songs=%zu dp=%zu xtok=%s(%06x) guid=%zu(%06x) kb=%06x evid=%llu amd=%d md=%d imd=%d ck=%d keys=%.80s msg=\"%.96s\"\n",
		    ti + 1u, ppList[0], podTag, (unsigned long long)itemId,
		    st, diag.plist_status, diag.fail, diag.songs_count, diag.dp_len,
		    ts, (unsigned)th, effGuidLen, (unsigned)effGuidH, (unsigned)kbH, (unsigned long long)evidU64,
		    hasAmd, hasMd, hasImd,
		    effCookie.length > 0u ? 1 : 0, diag.keys, diag.msg);
		if (rw_dd_fallback_buy_succeeded(st, diag.songs_count, diag.plist_status)) {
			winResp = r;
		}
	}

	if (winResp == nil) {
		long stNoSig = 0L;
		NSData *rNoSig = rw_dd_post_plist_signed(finURLNoGuid, hCfg, bCfg0, false,
		    RW_DD_SIGN_NONE, nil, NULL, &stNoSig);
		rw_dd_diag_t diagNoSig;
		(void)rw_dd_parse_asset_plist(rNoSig, "NativeBuyFallback",
		    NULL, NULL, NULL, NULL, NULL, NULL, &diagNoSig);
		rw_log("redwood_store[appstored]: NativeBuyFallback try=2 ep=MZFinance_noSig pp=%s pod=%s item=%llu http=%ld st=%ld fail=%.20s songs=%zu dp=%zu xtok=%s(%06x) guid=%zu(%06x) kb=%06x evid=%llu amd=%d md=%d imd=%d ck=%d keys=%.80s msg=\"%.96s\"\n",
		    ppList[0], podTag, (unsigned long long)itemId,
		    stNoSig, diagNoSig.plist_status, diagNoSig.fail, diagNoSig.songs_count, diagNoSig.dp_len,
		    src0, (unsigned)h0, effGuidLen, (unsigned)effGuidH, (unsigned)kbH, (unsigned long long)evidU64,
		    hasAmd, hasMd, hasImd,
		    effCookie.length > 0u ? 1 : 0, diagNoSig.keys, diagNoSig.msg);
		if (rw_dd_fallback_buy_succeeded(stNoSig, diagNoSig.songs_count, diagNoSig.plist_status)) {
			winResp = rNoSig;
		}
	}

	if (winResp == nil && ppCount > 1) {
		NSMutableDictionary *bRdl = buildFinBody(ppList[1]);
		long stRdl = 0L;
		NSData *rRdl = rw_dd_post_plist_with_bag(finURL, hCfg, bRdl, false, snapWinBag, &stRdl);
		rw_dd_diag_t diagRdl;
		(void)rw_dd_parse_asset_plist(rRdl, "NativeBuyFallback",
		    NULL, NULL, NULL, NULL, NULL, NULL, &diagRdl);
		rw_log("redwood_store[appstored]: NativeBuyFallback try=3 ep=MZFinance pp=%s pod=%s item=%llu http=%ld st=%ld fail=%.20s songs=%zu dp=%zu xtok=%s(%06x) guid=%zu(%06x) kb=%06x evid=%llu amd=%d md=%d imd=%d ck=%d keys=%.80s msg=\"%.96s\"\n",
		    ppList[1], podTag, (unsigned long long)itemId,
		    stRdl, diagRdl.plist_status, diagRdl.fail, diagRdl.songs_count, diagRdl.dp_len,
		    src0, (unsigned)h0, effGuidLen, (unsigned)effGuidH, (unsigned)kbH, (unsigned long long)evidU64,
		    hasAmd, hasMd, hasImd,
		    effCookie.length > 0u ? 1 : 0, diagRdl.keys, diagRdl.msg);
		if (rw_dd_fallback_buy_succeeded(stRdl, diagRdl.songs_count, diagRdl.plist_status)) {
			winResp = rRdl;
		}
	}

	if (winResp == nil) {
		NSMutableDictionary *bBuy = [bd mutableCopy];
		[bBuy removeObjectForKey:@"buySignatureTypes"];
		[bBuy removeObjectForKey:@"publicInputComponents"];
		[bBuy removeObjectForKey:@"buyTokens"];
		[bBuy removeObjectForKey:@"hasConfirmedPaymentSheet"];
		[bBuy removeObjectForKey:@"confirmedPaymentUUID"];
		[bBuy removeObjectForKey:@"isApplePayWalletRefreshed"];
		bBuy[@"buyWithoutAuthorization"] = @"true";
		bBuy[@"hasBeenAuthedForBuy"] = @"true";
		bBuy[@"hasDoneAgeCheck"] = @"true";
		bBuy[@"hasAskedToFulfillPreorder"] = @"true";
		bBuy[@"needDiv"] = @"0";
		bBuy[@"guid"] = effGuid;
		bBuy[@"kbsync"] = kbsyncB64;
		bBuy[@"serialNumber"] = serialB64;
		NSMutableDictionary<NSString *, NSString *> *hBuy = [hCfg mutableCopy];
		NSString *origUA = rw_auth_req_header_ci(reqHdrs, @"User-Agent");
		if (origUA.length > 0u && rw_dd_header_value_safe(origUA.UTF8String, 512u)) {
			rw_dd_set_header_ci(hBuy, @"User-Agent", origUA);
		}
		NSString *buyURL = [NSString stringWithFormat:@"https://%@%s?guid=%@",
		    buyHost, RW_DD_BUY_PRODUCT_PATH, effGuid];
		long st3 = 0L;
		NSData *r3 = rw_dd_post_plist_with_bag(buyURL, hBuy, bBuy, false, snapWinBag, &st3);
		rw_dd_diag_t diag3;
		(void)rw_dd_parse_asset_plist(r3, "NativeBuyFallback",
		    NULL, NULL, NULL, NULL, NULL, NULL, &diag3);
		rw_log("redwood_store[appstored]: NativeBuyFallback try=4 ep=MZBuy_noSig pp=%s pod=%s item=%llu http=%ld st=%ld fail=%.20s songs=%zu dp=%zu xtok=%s(%06x) guid=%zu(%06x) kb=%06x evid=%llu amd=%d md=%d imd=%d ck=%d keys=%.80s msg=\"%.96s\"\n",
		    ppList[0], podTag, (unsigned long long)itemId,
		    st3, diag3.plist_status, diag3.fail, diag3.songs_count, diag3.dp_len,
		    src0, (unsigned)h0, effGuidLen, (unsigned)effGuidH, (unsigned)kbH, (unsigned long long)evidU64,
		    hasAmd, hasMd, hasImd,
		    effCookie.length > 0u ? 1 : 0, diag3.keys, diag3.msg);
		if (rw_dd_fallback_buy_succeeded(st3, diag3.songs_count, diag3.plist_status)) {
			winResp = r3;
		}
	}

	if (winResp != nil) {
		if (task != nil) objc_setAssociatedObject(task, &kRwTaskNativeBuyFallbackKey, winResp, OBJC_ASSOCIATION_RETAIN);
		rw_log("redwood_store[appstored]: NativeBuyFallback HIT item=%llu len=%lu -> replacing authorization dialog\n",
		    (unsigned long long)itemId, (unsigned long)winResp.length);
		return want_mutable ? (id)[winResp mutableCopy] : (id)winResp;
	}

	if (task != nil) objc_setAssociatedObject(task, &kRwTaskNativeBuyFallbackKey, [NSNull null], OBJC_ASSOCIATION_RETAIN);
	return data;
}

static pthread_mutex_t g_dd_sinf_cache_mu = PTHREAD_MUTEX_INITIALIZER;
static NSMutableDictionary<NSNumber *, NSData *> *g_dd_sinf_by_item = nil;
static NSMutableArray<NSNumber *> *g_dd_sinf_item_lru = nil;
static NSMutableDictionary<NSString *, NSData *> *g_dd_sinf_by_bundle = nil;
static NSMutableArray<NSString *> *g_dd_sinf_bundle_lru = nil;
static volatile uint32_t g_dd_sinf_tmp_seq = 0u;

static bool
rw_dd_write_all_checked(int fd, const uint8_t *buf, size_t len)
{
	size_t off = 0u;
	while (off < len) {
		ssize_t nw = write(fd, buf + off, len - off);
		if (nw < 0 && errno == EINTR) {
			continue;
		}
		if (nw <= 0) {
			return false;
		}
		off += (size_t)nw;
	}
	return true;
}

static bool
rw_dd_sinf_persist_file(uint64_t itemId, NSData *sinfData)
{
	if (!g_is_appstored || itemId == 0ULL || sinfData == nil || !rw_dd_sinf_size_valid(sinfData.length)) {
		return false;
	}
	static const char *const k_dirs[2] = {
		RW_DD_SINF_DIR_PRIMARY,
		RW_DD_SINF_DIR_FALLBACK,
	};
	const uint8_t *bytes = (const uint8_t *)sinfData.bytes;
	size_t len = (size_t)sinfData.length;
	uint32_t seq = __atomic_fetch_add(&g_dd_sinf_tmp_seq, 1u, __ATOMIC_RELAXED);
	for (size_t i = 0u; i < 2u; i++) {
		char path[256];
		char tmp_path[300];
		if (!rw_dd_sinf_format_path(k_dirs[i], itemId, path, sizeof(path))) {
			continue;
		}
		int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld.%u",
		    path, (long)getpid(), (unsigned)seq);
		if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) {
			continue;
		}
		int fd = rw_open_retry(tmp_path,
		    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
		if (fd < 0) {
			continue;
		}
		struct stat st;
		bool ok = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
		    rw_dd_write_all_checked(fd, bytes, len));
		if (close(fd) != 0) {
			ok = false;
		}
		if (ok && rename(tmp_path, path) == 0) {
			return true;
		}
		(void)unlink(tmp_path);
	}
	return false;
}

static void
rw_dd_sinf_cache_store(uint64_t itemId, NSString *bundleId, NSData *sinfData)
{
	if (!g_is_appstored || sinfData == nil || !rw_dd_sinf_size_valid(sinfData.length)) {
		return;
	}
	NSData *copyData = [sinfData copy];
	if (copyData == nil) {
		return;
	}
	pthread_mutex_lock(&g_dd_sinf_cache_mu);
	if (itemId > 0ULL) {
		if (g_dd_sinf_by_item == nil) {
			g_dd_sinf_by_item = [[NSMutableDictionary alloc] initWithCapacity:8];
			g_dd_sinf_item_lru = [[NSMutableArray alloc] initWithCapacity:8];
		}
		NSNumber *k = @(itemId);
		g_dd_sinf_by_item[k] = copyData;
		[g_dd_sinf_item_lru removeObject:k];
		[g_dd_sinf_item_lru addObject:k];
		while (g_dd_sinf_item_lru.count > RW_DD_SINF_CACHE_MAX_ENTRIES) {
			NSNumber *evict = g_dd_sinf_item_lru.firstObject;
			[g_dd_sinf_item_lru removeObjectAtIndex:0];
			if (evict != nil) {
				[g_dd_sinf_by_item removeObjectForKey:evict];
			}
		}
	}
	if (bundleId != nil && bundleId.length > 0 && bundleId.length <= 256) {
		if (g_dd_sinf_by_bundle == nil) {
			g_dd_sinf_by_bundle = [[NSMutableDictionary alloc] initWithCapacity:8];
			g_dd_sinf_bundle_lru = [[NSMutableArray alloc] initWithCapacity:8];
		}
		NSString *bk = [bundleId copy];
		if (bk != nil) {
			g_dd_sinf_by_bundle[bk] = copyData;
			[g_dd_sinf_bundle_lru removeObject:bk];
			[g_dd_sinf_bundle_lru addObject:bk];
			while (g_dd_sinf_bundle_lru.count > RW_DD_SINF_CACHE_MAX_ENTRIES) {
				NSString *evict = g_dd_sinf_bundle_lru.firstObject;
				[g_dd_sinf_bundle_lru removeObjectAtIndex:0];
				if (evict != nil) {
					[g_dd_sinf_by_bundle removeObjectForKey:evict];
				}
			}
		}
	}
	pthread_mutex_unlock(&g_dd_sinf_cache_mu);
	(void)rw_dd_sinf_persist_file(itemId, copyData);
}

static NSData *
rw_dd_sinf_cache_load(uint64_t itemId, NSString *bundleId, const char **srcOut)
{
	if (srcOut != NULL) {
		*srcOut = "none";
	}
	if (!g_is_appstored) {
		return nil;
	}
	NSData *found = nil;
	pthread_mutex_lock(&g_dd_sinf_cache_mu);
	if (itemId > 0ULL && g_dd_sinf_by_item != nil) {
		found = g_dd_sinf_by_item[@(itemId)];
		if (found != nil && rw_dd_sinf_size_valid(found.length)) {
			if (srcOut != NULL) *srcOut = "mem_item";
			pthread_mutex_unlock(&g_dd_sinf_cache_mu);
			return found;
		}
		found = nil;
	}
	pthread_mutex_unlock(&g_dd_sinf_cache_mu);

	if (itemId > 0ULL) {
		static const char *const k_dirs[2] = {
			RW_DD_SINF_DIR_PRIMARY,
			RW_DD_SINF_DIR_FALLBACK,
		};
		int64_t now_sec = (int64_t)time(NULL);
		for (size_t i = 0u; i < 2u; i++) {
			char path[256];
			if (!rw_dd_sinf_format_path(k_dirs[i], itemId, path, sizeof(path))) {
				continue;
			}
			int fd = rw_open_retry(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
			if (fd < 0) {
				continue;
			}
			struct stat st;
			if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 &&
			    rw_dd_sinf_size_valid((size_t)st.st_size) &&
			    rw_dd_sinf_file_fresh((int64_t)st.st_mtime, now_sec, RW_DD_SINF_FILE_MAX_AGE_SEC)) {
				size_t need = (size_t)st.st_size;
				uint8_t *buf = (uint8_t *)malloc(need);
				if (buf != NULL) {
					size_t got = 0u;
					while (got < need) {
						ssize_t nr = read(fd, buf + got, need - got);
						if (nr < 0 && errno == EINTR) continue;
						if (nr <= 0) break;
						got += (size_t)nr;
					}
					if (got == need) {
						found = [NSData dataWithBytes:buf length:got];
					}
					free(buf);
				}
			}
			close(fd);
			if (found != nil && rw_dd_sinf_size_valid(found.length)) {
				if (srcOut != NULL) *srcOut = (i == 0u) ? "disk_tmp" : "disk_cache";
				pthread_mutex_lock(&g_dd_sinf_cache_mu);
				if (g_dd_sinf_by_item == nil) {
					g_dd_sinf_by_item = [[NSMutableDictionary alloc] initWithCapacity:8];
					g_dd_sinf_item_lru = [[NSMutableArray alloc] initWithCapacity:8];
				}
				NSNumber *k = @(itemId);
				g_dd_sinf_by_item[k] = found;
				[g_dd_sinf_item_lru removeObject:k];
				[g_dd_sinf_item_lru addObject:k];
				while (g_dd_sinf_item_lru.count > RW_DD_SINF_CACHE_MAX_ENTRIES) {
					NSNumber *evict = g_dd_sinf_item_lru.firstObject;
					[g_dd_sinf_item_lru removeObjectAtIndex:0];
					if (evict != nil) {
						[g_dd_sinf_by_item removeObjectForKey:evict];
					}
				}
				pthread_mutex_unlock(&g_dd_sinf_cache_mu);
				return found;
			}
		}
	}

	if (bundleId != nil && bundleId.length > 0 && bundleId.length <= 256) {
		pthread_mutex_lock(&g_dd_sinf_cache_mu);
		if (g_dd_sinf_by_bundle != nil) {
			found = g_dd_sinf_by_bundle[bundleId];
			if (found != nil && rw_dd_sinf_size_valid(found.length)) {
				if (srcOut != NULL) *srcOut = "mem_bid";
				pthread_mutex_unlock(&g_dd_sinf_cache_mu);
				return found;
			}
		}
		pthread_mutex_unlock(&g_dd_sinf_cache_mu);
	}
	return nil;
}

static void (*orig_app_install_dl_main)(id, SEL, id);
static _Thread_local int t_in_app_dl_hook = 0;
static void (*orig_app_install_inst_main)(id, SEL);
static _Thread_local int t_in_app_inst_hook = 0;

static void
hook_app_install_dl_main(id self, SEL _cmd, id handler)
{
	if (!g_is_appstored || t_in_app_dl_hook > 0 || self == nil) {
		if (orig_app_install_dl_main != NULL) {
			orig_app_install_dl_main(self, _cmd, handler);
		}
		return;
	}
	t_in_app_dl_hook++;
	@autoreleasepool {
		id pkg = rw_get_ivar_obj(self, "_package");
		id install = rw_get_ivar_obj(self, "_install");
		id pkgPropsObj = rw_get_ivar_obj(pkg, "_propertyValues");
		id instPropsObj = rw_get_ivar_obj(install, "_propertyValues");

		if ([pkgPropsObj isKindOfClass:[NSDictionary class]] &&
		    [instPropsObj isKindOfClass:[NSDictionary class]]) {
			NSDictionary *pkgProps = (NSDictionary *)pkgPropsObj;
			NSDictionary *instProps = (NSDictionary *)instPropsObj;
			id dpObj = pkgProps[@"dp_info"];
			size_t dpLen = [dpObj isKindOfClass:[NSData class]] ? (size_t)[(NSData *)dpObj length] : 0u;
			uint64_t itemId = rw_obj_to_u64(instProps[@"item_id"]);
			if (itemId == 0ULL) {
				itemId = rw_obj_to_u64(instProps[@"adam_id"]);
			}
			NSString *baseStr = rw_anisette_configured_url();
			bool loopback = (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String));

			if (rw_dd_should_rewrite_package(g_is_appstored, loopback, dpLen, itemId)) {
				uint64_t evid = rw_obj_to_u64(instProps[@"evid"]);
				if (evid == 0ULL) evid = rw_obj_to_u64(pkgProps[@"evid"]);
				if (evid == 0ULL) evid = rw_obj_to_u64(instProps[@"store_software_version_id"]);
				if (evid == 0ULL) evid = rw_obj_to_u64(instProps[@"external_version_id"]);
				if (evid == 0ULL && install != nil && [install respondsToSelector:sel_registerName("evid")]) {
					evid = rw_obj_to_u64(((id (*)(id, SEL))objc_msgSend)(install, sel_registerName("evid")));
				}
				uint64_t dsid = rw_obj_to_u64(instProps[@"account_id"]);
				if (dsid == 0ULL) {
					dsid = rw_obj_to_u64(instProps[@"dsid"]);
				}
				NSString *sf = [instProps[@"storefront"] isKindOfClass:[NSString class]]
				    ? (NSString *)instProps[@"storefront"] : nil;
				NSString *assetURL = nil;
				uint64_t fileSize = 0ULL;
				uint64_t uncompressedSize = 0ULL;
				NSArray<NSString *> *chunkHashes = nil;
				uint32_t chunkSize = 0u;
				NSData *sinfData = nil;
				const char *sourceTag = NULL;
				if (rw_dd_fetch_plaintext_asset(itemId, evid, dsid, sf,
				        &assetURL, &fileSize, &uncompressedSize, &chunkHashes, &chunkSize, &sinfData, &sourceTag)) {
					NSURL *newURL = [NSURL URLWithString:assetURL];
					if (newURL != nil) {
						NSMutableDictionary *mut = [pkgPropsObj isKindOfClass:[NSMutableDictionary class]]
						    ? (NSMutableDictionary *)pkgPropsObj
						    : [pkgProps mutableCopy];
						uint64_t oldDisk = rw_obj_to_u64(mut[@"disk_usage"]);
						uint64_t newDisk = (fileSize > 0ULL || uncompressedSize > 0ULL)
						    ? rw_dd_compute_disk_usage_ex(oldDisk, fileSize, uncompressedSize)
						    : oldDisk;

						mut[@"package_url"] = newURL;
						[mut removeObjectForKey:@"dp_info"];
						[mut removeObjectForKey:@"clear_hash_array"];
						[mut removeObjectForKey:@"data_promise_id"];
						[mut removeObjectForKey:@"variant_id"];
						[mut removeObjectForKey:@"bytes_offset"];
						[mut removeObjectForKey:@"bytes_remaining"];
						[mut removeObjectForKey:@"delta_algorithm"];
						mut[@"compression"] = @0;
						mut[@"streaming_zip"] = @0;
						if (fileSize > 0ULL) {
							mut[@"bytes_total"] = @(fileSize);
						} else {
							[mut removeObjectForKey:@"bytes_total"];
						}
						if (newDisk > 0ULL) {
							mut[@"disk_usage"] = @(newDisk);
						}
						if (chunkHashes.count > 0 && chunkSize > 0u) {
							mut[@"hash_array"] = chunkHashes;
							mut[@"hash_size"] = @(chunkSize);
							mut[@"hash_type"] = @1;
						} else {
							[mut removeObjectForKey:@"hash_array"];
							[mut removeObjectForKey:@"hash_size"];
							[mut removeObjectForKey:@"hash_type"];
						}
						if (sinfData.length > 0) {
							mut[@"sinf"] = sinfData;
							NSString *bundleId = [instProps[@"bundle_id"] isKindOfClass:[NSString class]]
							    ? (NSString *)instProps[@"bundle_id"] : nil;
							rw_dd_sinf_cache_store(itemId, bundleId, sinfData);
						}
						if (mut != pkgPropsObj) {
							Class pkgCls = object_getClass(pkg);
							Ivar pvIv = (pkgCls != Nil)
							    ? class_getInstanceVariable(pkgCls, "_propertyValues") : NULL;
							if (pvIv != NULL) {
								object_setIvar(pkg, pvIv, mut);
							}
						}
						rw_log("redwood_store[appstored]: plaintext IPA rewrite OK (src=%s item=%llu bytes=%llu disk=%llu chunks=%lu sinf=%lu) old_disk=%llu uncomp=%llu\n",
						    sourceTag != NULL ? sourceTag : "unknown",
						    (unsigned long long)itemId,
						    (unsigned long long)fileSize,
						    (unsigned long long)newDisk,
						    (unsigned long)chunkHashes.count,
						    (unsigned long)sinfData.length,
						    (unsigned long long)oldDisk,
						    (unsigned long long)uncompressedSize);
					}
				}
			}
		}
	}
	t_in_app_dl_hook--;
	void (*dl_main_orig)(id, SEL, id) = __atomic_load_n(&orig_app_install_dl_main, __ATOMIC_ACQUIRE);
	if (dl_main_orig != NULL) {
		dl_main_orig(self, _cmd, handler);
	}
}

static void
hook_app_install_inst_main(id self, SEL _cmd)
{
	if (!g_is_appstored || t_in_app_inst_hook > 0 || self == nil) {
		void (*inst_main_orig)(id, SEL) = __atomic_load_n(&orig_app_install_inst_main, __ATOMIC_ACQUIRE);
		if (inst_main_orig != NULL) {
			inst_main_orig(self, _cmd);
		}
		return;
	}
	t_in_app_inst_hook++;
	@autoreleasepool {
		id pkg = rw_get_ivar_obj(self, "_package");
		id install = rw_get_ivar_obj(self, "_install");
		id pkgPropsObj = rw_get_ivar_obj(pkg, "_propertyValues");
		id instPropsObj = rw_get_ivar_obj(install, "_propertyValues");
		if ([pkgPropsObj isKindOfClass:[NSDictionary class]] &&
		    [instPropsObj isKindOfClass:[NSDictionary class]]) {
			NSDictionary *pkgProps = (NSDictionary *)pkgPropsObj;
			NSDictionary *instProps = (NSDictionary *)instPropsObj;
			uint64_t itemId = rw_obj_to_u64(instProps[@"item_id"]);
			if (itemId == 0ULL) {
				itemId = rw_obj_to_u64(instProps[@"adam_id"]);
			}
			NSString *bundleId = [instProps[@"bundle_id"] isKindOfClass:[NSString class]]
			    ? (NSString *)instProps[@"bundle_id"] : nil;
			const char *cacheSrc = "none";
			NSData *cachedSinf = rw_dd_sinf_cache_load(itemId, bundleId, &cacheSrc);
			if (cachedSinf != nil && rw_dd_sinf_size_valid(cachedSinf.length)) {
				id oldSinfObj = pkgProps[@"sinf"];
				size_t oldSinfLen = [oldSinfObj isKindOfClass:[NSData class]]
				    ? (size_t)[(NSData *)oldSinfObj length] : 0u;
				bool sameBytes = ([oldSinfObj isKindOfClass:[NSData class]] &&
				    [(NSData *)oldSinfObj isEqualToData:cachedSinf]);
				NSMutableDictionary *mut = [pkgPropsObj isKindOfClass:[NSMutableDictionary class]]
				    ? (NSMutableDictionary *)pkgPropsObj
				    : [pkgProps mutableCopy];
				if (mut != nil) {
					mut[@"sinf"] = cachedSinf;
					[mut removeObjectForKey:@"dp_info"];
					if (mut != pkgPropsObj) {
						Class pkgCls = object_getClass(pkg);
						Ivar pvIv = (pkgCls != Nil)
						    ? class_getInstanceVariable(pkgCls, "_propertyValues") : NULL;
						if (pvIv != NULL) {
							object_setIvar(pkg, pvIv, mut);
						}
					}
					rw_log("redwood_store[appstored]: AppInstallInstallTask injected rewritten SINF (item=%llu sinf=%lu old=%lu same=%d src=%s)\n",
					    (unsigned long long)itemId,
					    (unsigned long)cachedSinf.length,
					    (unsigned long)oldSinfLen,
					    sameBytes ? 1 : 0,
					    cacheSrc != NULL ? cacheSrc : "none");
				}
			}
		}
	}
	t_in_app_inst_hook--;
	void (*inst_main_orig)(id, SEL) = __atomic_load_n(&orig_app_install_inst_main, __ATOMIC_ACQUIRE);
	if (inst_main_orig != NULL) {
		inst_main_orig(self, _cmd);
	}
}

static void
install_appstored_download_hooks(void)
{
	static bool done_app_dl = false;
	static bool done_app_inst = false;
	if (!g_is_appstored) {
		return;
	}
	if (!done_app_dl && objc_getClass("AppInstallDownloadTask") != Nil) {
		if (rw_hook_method("AppInstallDownloadTask", "mainWithCompletionHandler:", false,
		        (IMP)hook_app_install_dl_main, (IMP *)&orig_app_install_dl_main)) {
			done_app_dl = true;
			rw_record_boot_hooks(RW_GRP_IPA, 1);
			rw_log("redwood_store[appstored]: AppInstallDownloadTask plaintext IPA fallback armed\n");
		}
	}
	if (!done_app_inst && objc_getClass("AppInstallInstallTask") != Nil) {
		if (rw_hook_method("AppInstallInstallTask", "main", false,
		        (IMP)hook_app_install_inst_main, (IMP *)&orig_app_install_inst_main)) {
			done_app_inst = true;
			rw_record_boot_hooks(RW_GRP_IPA, 1);
			rw_log("redwood_store[appstored]: AppInstallInstallTask SINF propagation armed\n");
		}
	}
}

/* ============================================================================
 * PART 5: passd FinanceKit SIGTRAP & CloudStore 4097 guard (strictly g_is_passd)
 * ============================================================================ */

static id
hook_passd_fk_make_tx_proc(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return nil;
}

/* ARC-safe init ABI: consumes +1 self from alloc and returns nil (+1 retained). */
__attribute__((ns_returns_retained))
static id
hook_passd_fk_tx_proc_init(__attribute__((ns_consumed)) id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return nil;
}

static void
hook_passd_void_noop(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
}

static void
hook_passd_void_noop1(id self, SEL _cmd, id a1)
{
	(void)self;
	(void)_cmd;
	(void)a1;
}

static void
hook_passd_void_noop2(id self, SEL _cmd, id a1, id a2)
{
	(void)self;
	(void)_cmd;
	(void)a1;
	(void)a2;
}

static id
hook_passd_nil2(id self, SEL _cmd, id a1, id a2)
{
	(void)self;
	(void)_cmd;
	(void)a1;
	(void)a2;
	return nil;
}

/* 23G90 FinanceDaemon 0x22c3ff314: processMessagesWithCompletionHandler: takes 0-arg void (^)(void). */
static void
hook_passd_fd_process_msgs(id self, SEL _cmd, id handler)
{
	(void)self;
	(void)_cmd;
	if (handler != nil) {
		void (^cb)(void) = (void (^)(void))handler;
		cb();
	}
}

static BOOL
hook_passd_bool_yes_err(id self, SEL _cmd, NSError *__autoreleasing *error)
{
	(void)self;
	(void)_cmd;
	if (error != NULL) {
		*error = nil;
	}
	return YES;
}

static BOOL
hook_passd_bool_yes_arg_err(id self, SEL _cmd, id arg, NSError *__autoreleasing *error)
{
	(void)self;
	(void)_cmd;
	(void)arg;
	if (error != NULL) {
		*error = nil;
	}
	return YES;
}

static BOOL
hook_passd_bool_no(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return NO;
}

/*
 * Universal CoreData safety net inside passd (eliminates ALL FinanceKit/CoreDataProvider.swift:29
 * shared & :34 background try! SIGTRAP(5) crashes against disabled com.apple.financed without
 * linking CoreData.framework):
 * Redirects any NSXPCStore targeting com.apple.financed.* to Apple CoreData's in-memory SQLite
 * store (type="SQLite", URL="file:///dev/null") with XPC/remote-change/CloudKit options cleared.
 */
static void (*orig_passd_psc_add_desc)(id, SEL, id, id);
static void
hook_passd_psc_add_desc(id self, SEL _cmd, id desc, id completionHandler)
{
	if (g_is_passd && desc != nil) {
		SEL typeSel = sel_registerName("type");
		SEL optsSel = sel_registerName("options");
		id typeObj = [desc respondsToSelector:typeSel]
		    ? ((id (*)(id, SEL))objc_msgSend)(desc, typeSel) : nil;
		id optsObj = [desc respondsToSelector:optsSel]
		    ? ((id (*)(id, SEL))objc_msgSend)(desc, optsSel) : nil;
		NSString *typeStr = [typeObj isKindOfClass:[NSString class]] ? (NSString *)typeObj : nil;
		NSString *svcStr = nil;
		if ([optsObj isKindOfClass:[NSDictionary class]]) {
			id v = [(NSDictionary *)optsObj objectForKey:@"NSXPCStoreServiceName"];
			if ([v isKindOfClass:[NSString class]]) {
				svcStr = (NSString *)v;
			}
		}
		if (rw_passd_should_redirect_xpc_store(g_is_passd,
		        typeStr != nil ? typeStr.UTF8String : NULL,
		        svcStr != nil ? svcStr.UTF8String : NULL)) {
			id copyDesc = [desc copy];
			if (copyDesc != nil) {
				SEL setTypeSel = sel_registerName("setType:");
				SEL setURLSel = sel_registerName("setURL:");
				SEL setOptSel = sel_registerName("setOption:forKey:");
				SEL setCKSel = sel_registerName("setCloudKitContainerOptions:");
				if ([copyDesc respondsToSelector:setTypeSel]) {
					((void (*)(id, SEL, id))objc_msgSend)(copyDesc, setTypeSel, @"SQLite");
				}
				if ([copyDesc respondsToSelector:setURLSel]) {
					((void (*)(id, SEL, id))objc_msgSend)(copyDesc, setURLSel,
					    [NSURL fileURLWithPath:@"/dev/null"]);
				}
				if ([copyDesc respondsToSelector:setOptSel]) {
					((void (*)(id, SEL, id, id))objc_msgSend)(
					    copyDesc, setOptSel, nil, @"NSXPCStoreServiceName");
					((void (*)(id, SEL, id, id))objc_msgSend)(
					    copyDesc, setOptSel, nil, @"NSXPCStoreDaemonize");
					((void (*)(id, SEL, id, id))objc_msgSend)(
					    copyDesc, setOptSel, nil,
					    @"NSPersistentStoreRemoteChangeNotificationOptionKey");
				}
				if ([copyDesc respondsToSelector:setCKSel]) {
					((void (*)(id, SEL, id))objc_msgSend)(copyDesc, setCKSel, nil);
				}
				static int redirect_logged = 0;
				if (__atomic_fetch_add(&redirect_logged, 1, __ATOMIC_RELAXED) < 4) {
					rw_log("redwood_store[passd]: redirected CoreData NSXPCStore(%s) -> SQLite(/dev/null)\n",
					    svcStr.UTF8String);
				}
				void (*psc_desc_orig)(id, SEL, id, id) =
				    __atomic_load_n(&orig_passd_psc_add_desc, __ATOMIC_ACQUIRE);
				if (psc_desc_orig != NULL) {
					psc_desc_orig(self, _cmd, copyDesc, completionHandler);
				}
				return;
			}
		}
	}
	void (*psc_desc_orig)(id, SEL, id, id) =
	    __atomic_load_n(&orig_passd_psc_add_desc, __ATOMIC_ACQUIRE);
	if (psc_desc_orig != NULL) {
		psc_desc_orig(self, _cmd, desc, completionHandler);
	}
}

static id (*orig_passd_psc_add_type)(id, SEL, id, id, id, id, NSError *__autoreleasing *);
static id
hook_passd_psc_add_type(id self, SEL _cmd, id storeType, id configuration, id storeURL,
    id options, NSError *__autoreleasing *error)
{
	if (g_is_passd) {
		NSString *typeStr = [storeType isKindOfClass:[NSString class]] ? (NSString *)storeType : nil;
		NSString *svcStr = nil;
		if ([options isKindOfClass:[NSDictionary class]]) {
			id v = [(NSDictionary *)options objectForKey:@"NSXPCStoreServiceName"];
			if ([v isKindOfClass:[NSString class]]) {
				svcStr = (NSString *)v;
			}
		}
		if (rw_passd_should_redirect_xpc_store(g_is_passd,
		        typeStr != nil ? typeStr.UTF8String : NULL,
		        svcStr != nil ? svcStr.UTF8String : NULL)) {
			NSMutableDictionary *cleanOpts = [options isKindOfClass:[NSDictionary class]]
			    ? [(NSDictionary *)options mutableCopy]
			    : [NSMutableDictionary dictionary];
			[cleanOpts removeObjectForKey:@"NSXPCStoreServiceName"];
			[cleanOpts removeObjectForKey:@"NSXPCStoreDaemonize"];
			[cleanOpts removeObjectForKey:@"NSPersistentStoreRemoteChangeNotificationOptionKey"];
			static int type_redirect_logged = 0;
			if (__atomic_fetch_add(&type_redirect_logged, 1, __ATOMIC_RELAXED) < 4) {
				rw_log("redwood_store[passd]: redirected CoreData sync NSXPCStore(%s) -> SQLite(/dev/null)\n",
				    svcStr.UTF8String);
			}
			id (*psc_type_orig)(id, SEL, id, id, id, id, NSError *__autoreleasing *) =
			    __atomic_load_n(&orig_passd_psc_add_type, __ATOMIC_ACQUIRE);
			if (psc_type_orig != NULL) {
				return psc_type_orig(self, _cmd, @"SQLite", configuration,
				    [NSURL fileURLWithPath:@"/dev/null"], cleanOpts, error);
			}
			return nil;
		}
	}
	id (*psc_type_orig)(id, SEL, id, id, id, id, NSError *__autoreleasing *) =
	    __atomic_load_n(&orig_passd_psc_add_type, __ATOMIC_ACQUIRE);
	if (psc_type_orig != NULL) {
		return psc_type_orig(self, _cmd, storeType, configuration, storeURL, options, error);
	}
	return nil;
}

static void
install_passd_hooks(void)
{
	if (!g_is_passd) {
		return;
	}
	static bool done_cd = false;
	static bool done_fk = false;
	static bool done_mt = false;
	static bool done_pt = false;
	static bool done_fd = false;
	static bool done_fs = false;
	static bool done_cs = false;

	/* 0. Universal CoreData safety net: redirect any NSXPCStore(com.apple.financed.*) to in-memory
	 *    SQLite(/dev/null) so CoreDataProvider.swift:29 (shared) & :34 (background) NEVER try!-trap. */
	if (!done_cd && objc_getClass("NSPersistentStoreCoordinator") != Nil) {
		done_cd = true;
		int cnt = 0;
		cnt += rw_hook_method("NSPersistentStoreCoordinator",
		    "addPersistentStoreWithDescription:completionHandler:",
		    false, (IMP)hook_passd_psc_add_desc, (IMP *)&orig_passd_psc_add_desc) ? 1 : 0;
		cnt += rw_hook_method("NSPersistentStoreCoordinator",
		    "addPersistentStoreWithType:configuration:URL:options:error:",
		    false, (IMP)hook_passd_psc_add_type, (IMP *)&orig_passd_psc_add_type) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_PASSD, cnt);
		if (g_store_verbose) {
			rw_log("redwood_store[passd]: CoreData financed NSXPCStore guard armed (%d)\n", cnt);
		}
	}
	/* 1. Primary boot SIGTRAP(5) fix: PDServer -> +[FKPaymentTransactionProcessor makeTransactionProcessor]
	 *    -> FinanceKit/CoreDataProvider.swift:34 try! against disabled com.apple.financed. */
	if (!done_fk && objc_getClass("FKPaymentTransactionProcessor") != Nil) {
		done_fk = true;
		int cnt = 0;
		cnt += rw_hook_method("FKPaymentTransactionProcessor", "makeTransactionProcessor",
		    true, (IMP)hook_passd_fk_make_tx_proc, NULL) ? 1 : 0;
		cnt += rw_hook_method("FKPaymentTransactionProcessor", "init",
		    false, (IMP)hook_passd_fk_tx_proc_init, NULL) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_PASSD, cnt);
		if (g_store_verbose) {
			rw_log("redwood_store[passd]: FKPaymentTransactionProcessor guard armed (%d)\n", cnt);
		}
	}
	/* 2. Secondary CoreDataProvider.background traps: all 5 direct callers in passd live in
	 *    PDMerchantTokenMetadataCache (setup/refresh/delete/update/upcoming-payment notifications). */
	if (!done_mt && objc_getClass("PDMerchantTokenMetadataCache") != Nil) {
		done_mt = true;
		int cnt = 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache", "startRefreshingMetadata",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache", "enqueueResetRequestIfNecessary",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache",
		    "performScheduledActivityWithIdentifier:activityCriteria:",
		    false, (IMP)hook_passd_void_noop2, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache",
		    "updateMetadataInFinanceWithMerchantTokens:error:",
		    false, (IMP)hook_passd_bool_yes_arg_err, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache",
		    "deleteMetadataInFinanceForMerchantTokenWithIdentifier:error:",
		    false, (IMP)hook_passd_bool_yes_arg_err, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache",
		    "deleteAllMetadataInFinanceWithError:",
		    false, (IMP)hook_passd_bool_yes_err, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache",
		    "deleteUsageMetadataInFinanceWithError:",
		    false, (IMP)hook_passd_bool_yes_err, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache",
		    "scheduleUpcomingPaymentNotificationsAtDate:error:",
		    false, (IMP)hook_passd_bool_yes_arg_err, NULL) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_PASSD, cnt);
		if (g_store_verbose) {
			rw_log("redwood_store[passd]: PDMerchantTokenMetadataCache guard armed (%d)\n", cnt);
		}
	}
	/* 2b. Suppress PDPredictedTransactionNotificationCoordinator background FinanceStore queries. */
	if (!done_pt && objc_getClass("PDPredictedTransactionNotificationCoordinator") != Nil) {
		done_pt = true;
		int cnt = 0;
		cnt += rw_hook_method("PDPredictedTransactionNotificationCoordinator", "scheduleActivity",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDPredictedTransactionNotificationCoordinator",
		    "performScheduledActivityWithIdentifier:activityCriteria:",
		    false, (IMP)hook_passd_void_noop2, NULL) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_PASSD, cnt);
		if (g_store_verbose) {
			rw_log("redwood_store[passd]: PDPredictedTransactionNotificationCoordinator guard armed (%d)\n", cnt);
		}
	}
	/* 2c. Suppress FinanceDaemon WalletMessagingProvider & AccountNotificationHandler entry points. */
	if (!done_fd &&
	    (objc_getClass("FDWalletMessagingProvider") != Nil ||
	     objc_getClass("FDAccountNotificationHandler") != Nil)) {
		done_fd = true;
		int cnt = 0;
		cnt += rw_hook_method("FDWalletMessagingProvider", "processMessagesWithCompletionHandler:",
		    false, (IMP)hook_passd_fd_process_msgs, NULL) ? 1 : 0;
		cnt += rw_hook_method("FDWalletMessagingProvider", "connectApplicationMessageSink:",
		    false, (IMP)hook_passd_void_noop1, NULL) ? 1 : 0;
		cnt += rw_hook_method("FDWalletMessagingProvider",
		    "applicationMessageSink:createContentForMessageWithRegistration:",
		    false, (IMP)hook_passd_nil2, NULL) ? 1 : 0;
		cnt += rw_hook_method("FDWalletMessagingProvider",
		    "applicationMessageSink:removedMessageWithRegistration:",
		    false, (IMP)hook_passd_void_noop2, NULL) ? 1 : 0;
		cnt += rw_hook_method("FDWalletMessagingProvider",
		    "applicationMessageSink:tappedMessageWithRegistration:",
		    false, (IMP)hook_passd_void_noop2, NULL) ? 1 : 0;
		cnt += rw_hook_method("FDAccountNotificationHandler", "primaryAppleAccountWasAdded",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		cnt += rw_hook_method("FDAccountNotificationHandler", "primaryAppleAccountWasDeleted",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_PASSD, cnt);
		if (g_store_verbose) {
			rw_log("redwood_store[passd]: FinanceDaemon guard armed (%d)\n", cnt);
		}
	}
	/* 3. Suppress PDFinanceSyncManager 8x XPC retry & retryTimer spin against disabled financed. */
	if (!done_fs && objc_getClass("PDFinanceSyncManager") != Nil) {
		done_fs = true;
		int cnt = 0;
		cnt += rw_hook_method("PDFinanceSyncManager", "setNeedsSync",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDFinanceSyncManager", "syncIfNeeded",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDFinanceSyncManager", "sync",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_PASSD, cnt);
		if (g_store_verbose) {
			rw_log("redwood_store[passd]: PDFinanceSyncManager guard armed (%d)\n", cnt);
		}
	}
	/* 4. Suppress CKError 4097 CloudKit init storms across all 4 PDCloudStoreContainer classes
	 *    (including PDPassSyncCloudStoreContainer / SyncSecure override at 0x1000a6ee4). */
	if (!done_cs && objc_getClass("PDCloudStoreContainer") != Nil) {
		done_cs = true;
		int cnt = 0;
		cnt += rw_hook_method("PDCloudStoreContainer", "_queue_canInitializeContainer",
		    false, (IMP)hook_passd_bool_no, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDPassCloudStoreContainer", "_queue_canInitializeContainer",
		    false, (IMP)hook_passd_bool_no, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDPassSyncCloudStoreContainer", "_queue_canInitializeContainer",
		    false, (IMP)hook_passd_bool_no, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDApplePayCloudStoreContainer", "_queue_canInitializeContainer",
		    false, (IMP)hook_passd_bool_no, NULL) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_PASSD, cnt);
		if (g_store_verbose) {
			rw_log("redwood_store[passd]: PDCloudStoreContainer guard armed (%d)\n", cnt);
		}
	}
	if (done_cd && done_fk && done_mt && done_pt && done_fd && done_fs && done_cs) {
		__atomic_store_n(&g_passd_all_done, 1, __ATOMIC_RELEASE);
	}
}

/* ============================================================================
 * PART 4D: cdpd non-SEP interactive CDP/Octagon guard (strictly g_is_cdpd only)
 *
 * Verified against 23G90 live CoreCDP/CoreCDPInternal CDPDaemonProtocol:
 *   - Short-circuits interactive UI prompts during iCloud sign-in/repair so
 *     Settings never deadlocks on "enter other device passcode / approve iPhone".
 *   - Preserves ALL non-interactive queries (uiProvider == nil), sign-out,
 *     local cleanup, and clearFollowUpWithContext:completion: 100% untouched.
 *   - Default ON; write "0" to /private/var/hakios_sapd/cdpd_guard.txt for
 *     instant 100% native passthrough without reboot.
 * ============================================================================ */

static pthread_mutex_t g_cdpd_guard_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_cdpd_guard_cached_at_ms = 0LL;
static bool g_cdpd_guard_cached_val = true;
static uint32_t g_cdpd_log_cnt = 0;

static bool
rw_cdpd_guard_is_enabled(void)
{
	int64_t now_ms = rw_monotonic_ms();
	pthread_mutex_lock(&g_cdpd_guard_mu);
	if (rw_cache_is_fresh(g_cdpd_guard_cached_at_ms, now_ms, RW_CDPD_GUARD_CACHE_TTL_MS)) {
		bool val = g_cdpd_guard_cached_val;
		pthread_mutex_unlock(&g_cdpd_guard_mu);
		return val;
	}
	pthread_mutex_unlock(&g_cdpd_guard_mu);

	bool enabled = true;
	int fd = rw_open_retry(RW_CDPD_GUARD_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd >= 0) {
		struct stat st;
		if (fstat(fd, &st) == 0 &&
		    rw_cdpd_guard_validate_stat((uint32_t)st.st_mode, (int64_t)st.st_size)) {
			char raw[RW_CDPD_GUARD_MAX_BYTES + 1];
			ssize_t n;
			do {
				n = read(fd, raw, (size_t)RW_CDPD_GUARD_MAX_BYTES);
			} while (n < 0 && errno == EINTR);
			if (n > 0) {
				raw[n] = '\0';
				enabled = rw_cdpd_guard_parse_flag(raw, (size_t)n);
			}
		}
		close(fd);
	}

	pthread_mutex_lock(&g_cdpd_guard_mu);
	g_cdpd_guard_cached_at_ms = now_ms;
	g_cdpd_guard_cached_val = enabled;
	pthread_mutex_unlock(&g_cdpd_guard_mu);
	return enabled;
}

/* CDPDClientHandler: v40@0:8@"CDPContext"16@"<CDPStateUIProviderInternal>"24@?<v@?BB@"NSError">32 */
static void (*orig_cdpd_handle_state)(id, SEL, id, id, void (^)(BOOL, BOOL, NSError *));
static void
hook_cdpd_handle_state(id self, SEL _cmd, id ctx, id uiProvider,
    void (^completion)(BOOL, BOOL, NSError *))
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_HANDLE_STATE, uiProvider != nil)) {
		if (__atomic_fetch_add(&g_cdpd_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
			rw_log("redwood_store[cdpd]: handleCloudDataProtectionState interactive -> short-circuit (complete=1, cdp=0)\n");
		}
		if (completion != nil) {
			void (^cb)(BOOL, BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(YES, NO, nil);
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, id, void (^)(BOOL, BOOL, NSError *)) =
	    __atomic_load_n(&orig_cdpd_handle_state, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, ctx, uiProvider, completion);
	}
}

/* CDPDClientHandler: v40@0:8@"CDPContext"16@"<CDPStateUIProviderInternal>"24@?<v@?B@"NSError">32 */
static void (*orig_cdpd_repair_cdp)(id, SEL, id, id, void (^)(BOOL, NSError *));
static void
hook_cdpd_repair_cdp(id self, SEL _cmd, id ctx, id uiProvider,
    void (^completion)(BOOL, NSError *))
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_REPAIR_CDP, uiProvider != nil)) {
		if (__atomic_fetch_add(&g_cdpd_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
			rw_log("redwood_store[cdpd]: repairCloudDataProtectionState interactive -> short-circuit (ok=1)\n");
		}
		if (completion != nil) {
			void (^cb)(BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(YES, nil);
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, id, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_cdpd_repair_cdp, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, ctx, uiProvider, completion);
	}
}

/* CDPDClientHandler: v40@0:8@"CDPContext"16@"<CDPStateUIProviderInternal>"24@?<v@?B@"NSError">32 */
static void (*orig_cdpd_repair_pdp)(id, SEL, id, id, void (^)(BOOL, NSError *));
static void
hook_cdpd_repair_pdp(id self, SEL _cmd, id ctx, id uiProvider,
    void (^completion)(BOOL, NSError *))
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_REPAIR_PDP, uiProvider != nil)) {
		if (__atomic_fetch_add(&g_cdpd_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
			rw_log("redwood_store[cdpd]: repairPDPState interactive -> short-circuit (ok=1)\n");
		}
		if (completion != nil) {
			void (^cb)(BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(YES, nil);
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, id, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_cdpd_repair_pdp, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, ctx, uiProvider, completion);
	}
}

/* CDPDClientHandler: v36@0:8@"CDPContext"16B24@?<v@?B@"NSError">28 */
static void (*orig_cdpd_should_repair)(id, SEL, id, BOOL, void (^)(BOOL, NSError *));
static void
hook_cdpd_should_repair(id self, SEL _cmd, id ctx, BOOL forceFetch,
    void (^completion)(BOOL, NSError *))
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_SHOULD_REPAIR, false)) {
		if (completion != nil) {
			void (^cb)(BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(NO, nil);
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, BOOL, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_cdpd_should_repair, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, ctx, forceFetch, completion);
	}
}

/* CDPDClientHandler: v36@0:8@"CDPContext"16B24@?<v@?B@"NSError">28 */
static void (*orig_cdpd_should_auth_repair)(id, SEL, id, BOOL, void (^)(BOOL, NSError *));
static void
hook_cdpd_should_auth_repair(id self, SEL _cmd, id ctx, BOOL forceFetch,
    void (^completion)(BOOL, NSError *))
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_SHOULD_AUTH_REPAIR, false)) {
		if (completion != nil) {
			void (^cb)(BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(NO, nil);
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, BOOL, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_cdpd_should_auth_repair, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, ctx, forceFetch, completion);
	}
}

/* CDPDClientHandler: Vv36@0:8@"CDPContext"16B24@?<v@?B@"NSError">28 */
static void (*orig_cdpd_should_silent_escrow)(id, SEL, id, BOOL, void (^)(BOOL, NSError *));
static void
hook_cdpd_should_silent_escrow(id self, SEL _cmd, id ctx, BOOL usingCache,
    void (^completion)(BOOL, NSError *))
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_SHOULD_SILENT_ESCROW, false)) {
		if (completion != nil) {
			void (^cb)(BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(NO, nil);
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, BOOL, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_cdpd_should_silent_escrow, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, ctx, usingCache, completion);
	}
}

/* CDPDClientHandler: v32@0:8@"CDPFollowUpContext"16@?<v@?B@"NSError">24 */
static void (*orig_cdpd_post_followup)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_cdpd_post_followup(id self, SEL _cmd, id fctx, void (^completion)(BOOL, NSError *))
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_POST_FOLLOWUP, false)) {
		if (__atomic_fetch_add(&g_cdpd_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
			rw_log("redwood_store[cdpd]: postFollowUpWithContext suppressed (clearFollowUp untouched)\n");
		}
		if (completion != nil) {
			void (^cb)(BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(YES, nil);
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_cdpd_post_followup, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, fctx, completion);
	}
}

/* CDPDStateMachine: B16@0:8 */
static BOOL (*orig_cdpd_allow_enroll)(id, SEL);
static BOOL
hook_cdpd_allow_enroll(id self, SEL _cmd)
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_ALLOW_ENROLLMENT, false)) {
		return NO;
	}
	BOOL (*orig_fn)(id, SEL) = __atomic_load_n(&orig_cdpd_allow_enroll, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd) : NO;
}

static void
install_cdpd_hooks(void)
{
	if (!g_is_cdpd) {
		return;
	}
	int cnt = 0;
	if (objc_getClass("CDPDClientHandler") != Nil) {
		cnt += rw_hook_method("CDPDClientHandler",
		    "handleCloudDataProtectionStateWithContext:uiProvider:completion:",
		    false, (IMP)hook_cdpd_handle_state, (IMP *)&orig_cdpd_handle_state) ? 1 : 0;
		cnt += rw_hook_method("CDPDClientHandler",
		    "repairCloudDataProtectionStateWithContext:uiProvider:completion:",
		    false, (IMP)hook_cdpd_repair_cdp, (IMP *)&orig_cdpd_repair_cdp) ? 1 : 0;
		cnt += rw_hook_method("CDPDClientHandler",
		    "repairPDPStateWithContext:uiProvider:completion:",
		    false, (IMP)hook_cdpd_repair_pdp, (IMP *)&orig_cdpd_repair_pdp) ? 1 : 0;
		cnt += rw_hook_method("CDPDClientHandler",
		    "shouldPerformRepairForContext:forceFetch:completion:",
		    false, (IMP)hook_cdpd_should_repair, (IMP *)&orig_cdpd_should_repair) ? 1 : 0;
		cnt += rw_hook_method("CDPDClientHandler",
		    "shouldPerformAuthenticatedRepairForContext:forceFetch:completion:",
		    false, (IMP)hook_cdpd_should_auth_repair, (IMP *)&orig_cdpd_should_auth_repair) ? 1 : 0;
		cnt += rw_hook_method("CDPDClientHandler",
		    "shouldPerformSilentEscrowRecordRepairWithContext:usingCache:completion:",
		    false, (IMP)hook_cdpd_should_silent_escrow, (IMP *)&orig_cdpd_should_silent_escrow) ? 1 : 0;
		cnt += rw_hook_method("CDPDClientHandler",
		    "postFollowUpWithContext:completion:",
		    false, (IMP)hook_cdpd_post_followup, (IMP *)&orig_cdpd_post_followup) ? 1 : 0;
	}
	if (objc_getClass("CDPDStateMachine") != Nil) {
		cnt += rw_hook_method("CDPDStateMachine",
		    "shouldAllowCDPEnrollment",
		    false, (IMP)hook_cdpd_allow_enroll, (IMP *)&orig_cdpd_allow_enroll) ? 1 : 0;
	}
	rw_record_boot_hooks(RW_GRP_AA, cnt);
}

/* ============================================================================
 * Stage 2D: cloudd-only Dual-Persona Normalization & C2 HTTP/3 Opt-Out
 *   - Strictly scoped to g_is_cloudd (zero impact on other daemons/apps).
 *   - Fix 1: Normalize libredwood26 legacy synthetic persona UUID
 *     ("11111111-1111-4111-8111-000000000501") -> real kernel Personal Persona
 *     (dynamically queried, fallback "FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5")
 *     at CKPersona / UMUserPersonaAttributes / CKDAccountStore entry points.
 *   - Fix 2: Disable HTTP/3 + QUIC on C2RequestOptions sessions/requests/tasks
 *     targeting *.icloud-content.com (set_allowsHTTP3:NO writes _allowsHTTP3Internal=2
 *     which NSURLSessionConfiguration encodeWithCoder: serializes over XPC to
 *     nsurlsessiond, bypassing the IPv6 PPPoE 1492 B UDP PMTU black hole).
 * ============================================================================ */

static pthread_mutex_t g_cloudd_compat_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_cloudd_real_persona_buf[64] = "";
static NSUInteger g_cloudd_real_persona_type = 0u;
static bool g_cloudd_real_persona_resolved = false;
static volatile int g_cloudd_persona_log_cnt = 0;
static volatile int g_cloudd_http3_log_cnt = 0;
static volatile int g_cloudd_in_add_image_reg = 0;
static volatile int g_cloudd_all_hooks_done = 0;
static _Thread_local int t_in_cloudd_persona_resolve = 0;

static NSString *
rw_cloudd_resolve_real_personal_persona(NSUInteger *type_out)
{
	char cached[64];
	NSUInteger cached_type = 0u;
	bool ready = false;

	pthread_mutex_lock(&g_cloudd_compat_mu);
	if (g_cloudd_real_persona_resolved && g_cloudd_real_persona_buf[0] != '\0') {
		strlcpy(cached, g_cloudd_real_persona_buf, sizeof(cached));
		cached_type = g_cloudd_real_persona_type;
		ready = true;
	}
	pthread_mutex_unlock(&g_cloudd_compat_mu);

	if (ready) {
		if (type_out != NULL) {
			*type_out = cached_type;
		}
		return [NSString stringWithUTF8String:cached];
	}

	if (t_in_cloudd_persona_resolve > 0) {
		if (type_out != NULL) {
			*type_out = 1u;
		}
		return @RW_REAL_PERSONAL_PERSONA_FALLBACK;
	}

	t_in_cloudd_persona_resolve++;
	NSString *found = nil;
	NSUInteger found_type = 0u;

	/* 1. Prefer CKPersona launchPersona / currentPersona (zero extra XPC in cloudd). */
	Class ckpCls = objc_getClass("CKPersona");
	if (ckpCls != Nil) {
		SEL sels[2] = { sel_registerName("launchPersona"), sel_registerName("currentPersona") };
		SEL idSel = sel_registerName("identifier");
		SEL typeSel = sel_registerName("type");
		SEL dsSel = sel_registerName("isDataSeparated");
		for (size_t i = 0u; i < 2u && found == nil; i++) {
			if (![ckpCls respondsToSelector:sels[i]]) {
				continue;
			}
			id p = ((id (*)(id, SEL))objc_msgSend)(ckpCls, sels[i]);
			if (p == nil || ![p respondsToSelector:idSel]) {
				continue;
			}
			if ([p respondsToSelector:dsSel]) {
				NSInteger ds = ((NSInteger (*)(id, SEL))objc_msgSend)(p, dsSel);
				if (ds == 1) {
					continue;
				}
			}
			id pid = ((id (*)(id, SEL))objc_msgSend)(p, idSel);
			if (pid != nil && [pid isKindOfClass:[NSString class]]) {
				const char *u = ((NSString *)pid).UTF8String;
				if (u != NULL && u[0] != '\0' && !rw_cloudd_is_legacy_synth_persona(u)) {
					found = (NSString *)pid;
					if ([p respondsToSelector:typeSel]) {
						found_type = ((NSUInteger (*)(id, SEL))objc_msgSend)(p, typeSel);
					}
				}
			}
		}
	}

	/* 2. Secondary lookup via UMUserPersonaAttributes personal persona (type 0). */
	if (found == nil) {
		Class umAttrCls = objc_getClass("UMUserPersonaAttributes");
		SEL attrSel = sel_registerName("personaAttributesForPersonaType:");
		SEL uniqSel = sel_registerName("userPersonaUniqueString");
		if (umAttrCls != Nil && [umAttrCls respondsToSelector:attrSel]) {
			id attrs = ((id (*)(id, SEL, NSUInteger))objc_msgSend)(umAttrCls, attrSel, 0u);
			if (attrs != nil && [attrs respondsToSelector:uniqSel]) {
				id pid = ((id (*)(id, SEL))objc_msgSend)(attrs, uniqSel);
				if (pid != nil && [pid isKindOfClass:[NSString class]]) {
					const char *u = ((NSString *)pid).UTF8String;
					if (u != NULL && u[0] != '\0' && !rw_cloudd_is_legacy_synth_persona(u)) {
						found = (NSString *)pid;
					}
				}
			}
		}
	}
	t_in_cloudd_persona_resolve--;

	const char *final_utf8 = RW_REAL_PERSONAL_PERSONA_FALLBACK;
	if (found != nil && found.UTF8String != NULL && found.UTF8String[0] != '\0' &&
	    !rw_cloudd_is_legacy_synth_persona(found.UTF8String)) {
		final_utf8 = found.UTF8String;
	}
	if (found_type == 0u) {
		found_type = 1u;
	}

	pthread_mutex_lock(&g_cloudd_compat_mu);
	if (!g_cloudd_real_persona_resolved) {
		strlcpy(g_cloudd_real_persona_buf, final_utf8, sizeof(g_cloudd_real_persona_buf));
		g_cloudd_real_persona_type = found_type;
		g_cloudd_real_persona_resolved = true;
	}
	strlcpy(cached, g_cloudd_real_persona_buf, sizeof(cached));
	cached_type = g_cloudd_real_persona_type;
	pthread_mutex_unlock(&g_cloudd_compat_mu);

	if (type_out != NULL) {
		*type_out = cached_type;
	}
	return [NSString stringWithUTF8String:cached];
}

static NSString *
rw_cloudd_maybe_normalize_persona_ns(id maybe_str, NSUInteger *type_out, const char *site)
{
	if (!g_is_cloudd || maybe_str == nil || ![maybe_str isKindOfClass:[NSString class]]) {
		return maybe_str;
	}
	NSString *s = (NSString *)maybe_str;
	const char *u = s.UTF8String;
	if (!rw_cloudd_is_legacy_synth_persona(u)) {
		return s;
	}
	NSUInteger real_type = 0u;
	NSString *real_ns = rw_cloudd_resolve_real_personal_persona(&real_type);
	char norm_buf[64];
	if (!rw_cloudd_normalize_persona_str(u, real_ns != nil ? real_ns.UTF8String : NULL,
	        norm_buf, sizeof(norm_buf))) {
		return s;
	}
	if (type_out != NULL) {
		*type_out = real_type;
	}
	int nlog = __atomic_fetch_add(&g_cloudd_persona_log_cnt, 1, __ATOMIC_RELAXED);
	if (nlog < 8 || g_store_verbose) {
		rw_log("redwood_store[cloudd]: normalized legacy persona -> real personal via %s (n=%d)\n",
		    site != NULL ? site : "unknown", nlog + 1);
	}
	return [NSString stringWithUTF8String:norm_buf];
}

/* Hook 1: +[CKPersona personaWithIdentifier:error:] (23G90 CloudKit 0x188b5440c) */
static id (*orig_ckp_with_id_err)(id, SEL, NSString *, NSError *__autoreleasing *);
static id
hook_ckp_with_id_err(id self, SEL _cmd, NSString *identifier, NSError *__autoreleasing *error)
{
	NSString *eff_id = rw_cloudd_maybe_normalize_persona_ns(identifier, NULL, "CKPersona.withIdErr");
	id (*orig_fn)(id, SEL, NSString *, NSError *__autoreleasing *) =
	    __atomic_load_n(&orig_ckp_with_id_err, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd, eff_id, error) : nil;
}

/* Hook 2: -[CKPersona initWithIdentifier:type:] (23G90 CloudKit 0x188ad56d8, ARC init ABI) */
typedef id (*rw_ckp_init_id_type_fn_t)(__attribute__((ns_consumed)) id, SEL, NSString *,
    NSUInteger) __attribute__((ns_returns_retained));
static rw_ckp_init_id_type_fn_t orig_ckp_init_id_type;
__attribute__((ns_returns_retained))
static id
hook_ckp_init_id_type(__attribute__((ns_consumed)) id self, SEL _cmd, NSString *identifier, NSUInteger type)
{
	NSUInteger eff_type = type;
	NSUInteger resolved_type = 0u;
	NSString *eff_id = rw_cloudd_maybe_normalize_persona_ns(identifier, &resolved_type, "CKPersona.initIdType");
	if (eff_id != identifier && eff_type == 0u && resolved_type != 0u) {
		eff_type = resolved_type;
	}
	rw_ckp_init_id_type_fn_t orig_fn = __atomic_load_n(&orig_ckp_init_id_type, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd, eff_id, eff_type) : nil;
}

/* Hook 3: +[UMUserPersonaAttributes personaAttributesForPersonaUniqueString:] */
static id (*orig_um_attr_for_str)(id, SEL, NSString *);
static id
hook_um_attr_for_str(id self, SEL _cmd, NSString *uniqueStr)
{
	NSString *eff = rw_cloudd_maybe_normalize_persona_ns(uniqueStr, NULL, "UMAttr.str");
	id (*orig_fn)(id, SEL, NSString *) = __atomic_load_n(&orig_um_attr_for_str, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd, eff) : nil;
}

/* Hook 4: +[UMUserPersonaAttributes personaAttributesForPersonaUniqueString:withError:] */
static id (*orig_um_attr_for_str_err)(id, SEL, NSString *, NSError *__autoreleasing *);
static id
hook_um_attr_for_str_err(id self, SEL _cmd, NSString *uniqueStr, NSError *__autoreleasing *error)
{
	NSString *eff = rw_cloudd_maybe_normalize_persona_ns(uniqueStr, NULL, "UMAttr.strErr");
	id (*orig_fn)(id, SEL, NSString *, NSError *__autoreleasing *) =
	    __atomic_load_n(&orig_um_attr_for_str_err, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd, eff, error) : nil;
}

/* Hook 5: -[CKDAccountStore primaryAccountWithPersonaIdentifier:] */
static id (*orig_ckd_acct_primary_for_persona)(id, SEL, NSString *);
static id
hook_ckd_acct_primary_for_persona(id self, SEL _cmd, NSString *personaID)
{
	NSString *eff = rw_cloudd_maybe_normalize_persona_ns(personaID, NULL, "CKDAccountStore.primary");
	id (*orig_fn)(id, SEL, NSString *) =
	    __atomic_load_n(&orig_ckd_acct_primary_for_persona, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd, eff) : nil;
}

/* Fix 2 helpers: check C2RequestOptions / URL / NSURLRequest / NSURLSessionTask for icloud-content.com */
static bool
rw_cloudd_url_should_disable_http3(id maybe_url)
{
	if (maybe_url == nil || ![maybe_url isKindOfClass:[NSURL class]]) {
		return false;
	}
	NSString *host = ((NSURL *)maybe_url).host;
	return host != nil && rw_cloudd_host_should_disable_http3(host.UTF8String);
}

static bool
rw_cloudd_c2_opts_should_disable_http3(id c2_opts, NSString *cfg_name)
{
	if (cfg_name != nil && [cfg_name isKindOfClass:[NSString class]] &&
	    rw_cloudd_c2_cfg_name_should_disable_http3(cfg_name.UTF8String)) {
		return true;
	}
	if (c2_opts == nil) {
		return false;
	}
	SEL origHostSel = sel_registerName("originalHost");
	if ([c2_opts respondsToSelector:origHostSel]) {
		id h = ((id (*)(id, SEL))objc_msgSend)(c2_opts, origHostSel);
		if (h != nil && [h isKindOfClass:[NSString class]] &&
		    rw_cloudd_host_should_disable_http3(((NSString *)h).UTF8String)) {
			return true;
		}
	}
	SEL invUrlSel = sel_registerName("invokedURL");
	if ([c2_opts respondsToSelector:invUrlSel]) {
		id u = ((id (*)(id, SEL))objc_msgSend)(c2_opts, invUrlSel);
		if (rw_cloudd_url_should_disable_http3(u)) {
			return true;
		}
	}
	return false;
}

static void
rw_cloudd_log_http3_optout(const char *site)
{
	int nlog = __atomic_fetch_add(&g_cloudd_http3_log_cnt, 1, __ATOMIC_RELAXED);
	if (nlog < 8 || g_store_verbose) {
		rw_log("redwood_store[cloudd]: disabled HTTP/3+QUIC for icloud-content.com via %s (n=%d)\n",
		    site != NULL ? site : "unknown", nlog + 1);
	}
}

static void
rw_cloudd_apply_task_http3_optout(id task)
{
	if (task == nil) {
		return;
	}
	SEL setH3 = sel_registerName("set_assumesHTTP3Capable:");
	if ([task respondsToSelector:setH3]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(task, setH3, NO);
	}
	SEL setQuic = sel_registerName("set_allowsQUIC:");
	if ([task respondsToSelector:setQuic]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(task, setQuic, NO);
	}
}

/* Hook 6: -[C2RequestOptions sessionConfigurationWithName:] (23G90 C2 0x2490d572c) */
static id (*orig_c2_session_cfg_name)(id, SEL, NSString *);
static id
hook_c2_session_cfg_name(id self, SEL _cmd, NSString *name)
{
	id (*orig_fn)(id, SEL, NSString *) = __atomic_load_n(&orig_c2_session_cfg_name, __ATOMIC_ACQUIRE);
	id cfg = orig_fn != NULL ? orig_fn(self, _cmd, name) : nil;
	if (g_is_cloudd && cfg != nil && rw_cloudd_c2_opts_should_disable_http3(self, name)) {
		/*
		 * 23G90 CFNetwork -[NSURLSessionConfiguration set_allowsHTTP3:NO] (0x198bed6d8)
		 * stores _allowsHTTP3Internal=2 (explicit disable), which encodeWithCoder:
		 * (0x198a20f7c) serializes across XPC to nsurlsessiond.
		 */
		SEL setAllowsH3 = sel_registerName("set_allowsHTTP3:");
		if ([cfg respondsToSelector:setAllowsH3]) {
			((void (*)(id, SEL, BOOL))objc_msgSend)(cfg, setAllowsH3, NO);
			rw_cloudd_log_http3_optout("C2.sessionConfig");
		}
	}
	return cfg;
}

/* Hook 7: -[C2RequestOptions copyAndDecorateRequest:] (23G90 C2 0x2490d42e8) */
static uint64_t g_ck_out_tok_last = UINT64_MAX;
static id (*orig_c2_copy_decorate_req)(id, SEL, id);
static id
hook_c2_copy_decorate_req(id self, SEL _cmd, id req)
{
	id (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_c2_copy_decorate_req, __ATOMIC_ACQUIRE);
	id decorated = orig_fn != NULL ? orig_fn(self, _cmd, req) : nil;
	if (g_is_cloudd && decorated != nil) {
		if ([decorated isKindOfClass:[NSURLRequest class]]) {
			NSURLRequest *ureq = (NSURLRequest *)decorated;
			NSString *uStr = ureq.URL.absoluteString;
			int alignedCk = 0;
			int hadCkDid = ([ureq valueForHTTPHeaderField:@"X-CloudKit-DeviceID"] != nil) ? 1 : 0;
			if (uStr != nil && rw_url_is_icloud_host(uStr.UTF8String) &&
			    rw_anisette_configured_url() != nil &&
			    [decorated isKindOfClass:[NSMutableURLRequest class]]) {
				NSString *gsaCi = nil;
				NSString *gsaDevId = nil;
				if (rw_get_cached_gsa_identity(&gsaCi, &gsaDevId, NULL) &&
				    gsaCi.length > 0 && gsaDevId.length > 0) {
					NSMutableURLRequest *mreq = (NSMutableURLRequest *)decorated;
					[mreq setValue:gsaCi forHTTPHeaderField:@"X-MMe-Client-Info"];
					if (hadCkDid) {
						[mreq setValue:gsaDevId forHTTPHeaderField:@"X-CloudKit-DeviceID"];
					}
					if ([mreq valueForHTTPHeaderField:@"X-Mme-Device-Id"] != nil) {
						[mreq setValue:gsaDevId forHTTPHeaderField:@"X-Mme-Device-Id"];
					}
					if ([mreq valueForHTTPHeaderField:@"X-Apple-Device-Id"] != nil) {
						[mreq setValue:gsaDevId forHTTPHeaderField:@"X-Apple-Device-Id"];
					}
					alignedCk = 1;
				}
			}
			NSString *ckTok = [ureq valueForHTTPHeaderField:@"X-CloudKit-AuthToken"];
			if ([ckTok isKindOfClass:[NSString class]] && ckTok.UTF8String != NULL && ckTok.length > 0) {
				const char *ts = ckTok.UTF8String;
				size_t tn = strlen(ts);
				uint32_t th6 = rw_diag_fnv24(ts, tn);
				int hasMd = ([ureq valueForHTTPHeaderField:@"X-Apple-I-MD"] != nil) ? 1 : 0;
				uint64_t sig = (((uint64_t)tn) << 27) | (((uint64_t)alignedCk) << 26) |
				    (((uint64_t)hadCkDid) << 25) | (((uint64_t)hasMd) << 24) | (uint64_t)th6;
				if (__atomic_exchange_n(&g_ck_out_tok_last, sig, __ATOMIC_RELAXED) != sig &&
				    __atomic_fetch_add(&g_gsa_diag_lines, 1, __ATOMIC_RELAXED) < RW_AKD_GSA_DIAG_MAX_LINES) {
					char hbuf[64] = "none";
					NSString *h = ureq.URL.host;
					if ([h isKindOfClass:[NSString class]] && h.UTF8String != NULL) {
						rw_aa_sanitize_diag_text(h.UTF8String, strlen(h.UTF8String), hbuf, sizeof(hbuf));
					}
					char line[256];
					int ln = snprintf(line, sizeof(line),
					    "[cloudd] CKOutToken len=%zu h6=%06x md=%d aligned=%d ckd_did=%d host=%s\n",
					    tn, th6, hasMd, alignedCk, hadCkDid, hbuf);
					if (ln > 0) {
						size_t wlen = (size_t)ln >= sizeof(line) ? (sizeof(line) - 1u) : (size_t)ln;
						rw_gsa_diag_write_line(line, wlen);
					}
				}
			}
		}
		bool match = rw_cloudd_c2_opts_should_disable_http3(self, nil);
		if (!match && [decorated isKindOfClass:[NSURLRequest class]]) {
			match = rw_cloudd_url_should_disable_http3(((NSURLRequest *)decorated).URL);
		}
		if (match) {
			SEL setAssumesH3 = sel_registerName("setAssumesHTTP3Capable:");
			if ([decorated respondsToSelector:setAssumesH3]) {
				((void (*)(id, SEL, BOOL))objc_msgSend)(decorated, setAssumesH3, NO);
				rw_cloudd_log_http3_optout("C2.decorateReq");
			}
		}
	}
	return decorated;
}

/* Hook 8: -[C2RequestOptions decorateTask:] (23G90 C2 0x2490d7454) */
static id (*orig_c2_decorate_task)(id, SEL, id);
static id
hook_c2_decorate_task(id self, SEL _cmd, id task)
{
	id (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_c2_decorate_task, __ATOMIC_ACQUIRE);
	id ret = orig_fn != NULL ? orig_fn(self, _cmd, task) : nil;
	if (g_is_cloudd && (task != nil || ret != nil)) {
		bool match = rw_cloudd_c2_opts_should_disable_http3(self, nil);
		id probe = task != nil ? task : ret;
		if (!match && probe != nil && [probe isKindOfClass:[NSURLSessionTask class]]) {
			NSURLSessionTask *st = (NSURLSessionTask *)probe;
			match = rw_cloudd_url_should_disable_http3(st.originalRequest.URL) ||
			        rw_cloudd_url_should_disable_http3(st.currentRequest.URL);
		}
		if (match) {
			rw_cloudd_apply_task_http3_optout(task);
			if (ret != nil && ret != task) {
				rw_cloudd_apply_task_http3_optout(ret);
			}
			rw_cloudd_log_http3_optout("C2.decorateTask");
		}
	}
	return ret;
}

static bool
rw_cloudd_hooks_complete(void)
{
	return __atomic_load_n(&orig_ckp_with_id_err, __ATOMIC_ACQUIRE) != NULL &&
	       __atomic_load_n(&orig_ckp_init_id_type, __ATOMIC_ACQUIRE) != NULL &&
	       __atomic_load_n(&orig_um_attr_for_str, __ATOMIC_ACQUIRE) != NULL &&
	       __atomic_load_n(&orig_um_attr_for_str_err, __ATOMIC_ACQUIRE) != NULL &&
	       __atomic_load_n(&orig_ckd_acct_primary_for_persona, __ATOMIC_ACQUIRE) != NULL &&
	       __atomic_load_n(&orig_c2_session_cfg_name, __ATOMIC_ACQUIRE) != NULL &&
	       __atomic_load_n(&orig_c2_copy_decorate_req, __ATOMIC_ACQUIRE) != NULL &&
	       __atomic_load_n(&orig_c2_decorate_task, __ATOMIC_ACQUIRE) != NULL;
}

static void
install_cloudd_compat_hooks(void)
{
	if (!g_is_cloudd) {
		return;
	}
	pthread_mutex_lock(&g_cloudd_compat_mu);
	int cnt = 0;
	if (objc_getClass("CKPersona") != Nil) {
		cnt += rw_hook_method("CKPersona", "personaWithIdentifier:error:", true,
		    (IMP)hook_ckp_with_id_err, (IMP *)&orig_ckp_with_id_err) ? 1 : 0;
		cnt += rw_hook_method("CKPersona", "initWithIdentifier:type:", false,
		    (IMP)hook_ckp_init_id_type, (IMP *)&orig_ckp_init_id_type) ? 1 : 0;
	}
	if (objc_getClass("UMUserPersonaAttributes") != Nil) {
		cnt += rw_hook_method("UMUserPersonaAttributes",
		    "personaAttributesForPersonaUniqueString:", true,
		    (IMP)hook_um_attr_for_str, (IMP *)&orig_um_attr_for_str) ? 1 : 0;
		cnt += rw_hook_method("UMUserPersonaAttributes",
		    "personaAttributesForPersonaUniqueString:withError:", true,
		    (IMP)hook_um_attr_for_str_err, (IMP *)&orig_um_attr_for_str_err) ? 1 : 0;
	}
	if (objc_getClass("CKDAccountStore") != Nil) {
		cnt += rw_hook_method("CKDAccountStore",
		    "primaryAccountWithPersonaIdentifier:", false,
		    (IMP)hook_ckd_acct_primary_for_persona,
		    (IMP *)&orig_ckd_acct_primary_for_persona) ? 1 : 0;
	}
	if (objc_getClass("C2RequestOptions") != Nil) {
		cnt += rw_hook_method("C2RequestOptions",
		    "sessionConfigurationWithName:", false,
		    (IMP)hook_c2_session_cfg_name, (IMP *)&orig_c2_session_cfg_name) ? 1 : 0;
		cnt += rw_hook_method("C2RequestOptions",
		    "copyAndDecorateRequest:", false,
		    (IMP)hook_c2_copy_decorate_req, (IMP *)&orig_c2_copy_decorate_req) ? 1 : 0;
		cnt += rw_hook_method("C2RequestOptions",
		    "decorateTask:", false,
		    (IMP)hook_c2_decorate_task, (IMP *)&orig_c2_decorate_task) ? 1 : 0;
	}
	if (rw_cloudd_hooks_complete()) {
		__atomic_store_n(&g_cloudd_all_hooks_done, 1, __ATOMIC_RELEASE);
	}
	pthread_mutex_unlock(&g_cloudd_compat_mu);
	rw_record_boot_hooks(RW_GRP_AA, cnt);
}

static void
rw_cloudd_image_added(const struct mach_header *hdr, intptr_t slide)
{
	(void)slide;
	if (!g_is_cloudd ||
	    __atomic_load_n(&g_cloudd_in_add_image_reg, __ATOMIC_ACQUIRE) != 0 ||
	    __atomic_load_n(&g_cloudd_all_hooks_done, __ATOMIC_ACQUIRE) != 0) {
		return;
	}
	if (hdr == NULL || hdr->magic != MH_MAGIC_64) {
		return;
	}
	const struct mach_header_64 *hdr64 = (const struct mach_header_64 *)hdr;
	if (!rw_store_macho_header_valid(hdr64->magic, hdr64->ncmds, hdr64->sizeofcmds)) {
		return;
	}
	const uint8_t *cmds_base = (const uint8_t *)(hdr64 + 1);
	uint32_t cmds_size = hdr64->sizeofcmds;
	uint32_t off = 0u;
	const char *name = NULL;
	for (uint32_t i = 0; i < hdr64->ncmds && off <= cmds_size; i++) {
		if (cmds_size - off < sizeof(struct load_command)) {
			break;
		}
		const struct load_command *cmd = (const struct load_command *)(cmds_base + off);
		if (cmd->cmdsize < sizeof(struct load_command) || cmd->cmdsize > cmds_size - off) {
			break;
		}
		if (cmd->cmd == LC_ID_DYLIB && cmd->cmdsize >= sizeof(struct dylib_command)) {
			uint32_t noff = ((const struct dylib_command *)cmd)->dylib.name.offset;
			if (rw_store_dylib_name_offset_valid(noff, cmd->cmdsize)) {
				const char *cand = (const char *)cmd + noff;
				size_t avail = (size_t)(cmd->cmdsize - noff);
				if (memchr(cand, '\0', avail) != NULL) {
					name = cand;
				}
			}
			break;
		}
		off += cmd->cmdsize;
	}
	if (name == NULL) {
		return;
	}
	const char *base = strrchr(name, '/');
	base = base != NULL ? base + 1 : name;
	if (rw_cloudd_image_wants_rehook(base)) {
		install_cloudd_compat_hooks();
	}
}

static void
rw_cloudd_register_add_image_if_needed(void)
{
	if (!g_is_cloudd || __atomic_load_n(&g_cloudd_all_hooks_done, __ATOMIC_ACQUIRE) != 0) {
		return;
	}
	__atomic_store_n(&g_cloudd_in_add_image_reg, 1, __ATOMIC_RELEASE);
	_dyld_register_func_for_add_image(rw_cloudd_image_added);
	__atomic_store_n(&g_cloudd_in_add_image_reg, 0, __ATOMIC_RELEASE);
	if (__atomic_load_n(&g_cloudd_all_hooks_done, __ATOMIC_ACQUIRE) == 0) {
		install_cloudd_compat_hooks();
	}
}

/* ============================================================================
 * PART 4F: apsd standalone P12 client identity & BAA opt-out (strictly g_is_apsd)
 *   - Loads /private/var/hakios_sapd/apns_identity.p12 (fallback
 *     /private/var/mobile/Library/ApplePushService/apns_identity.p12) in-memory
 *     via SecPKCS12Import and serves it from APSKeychainClientIdentityProvider.
 *   - Disables BAA/MultiIdentityProvider probes in APSIdentityUtilities and
 *     short-circuits hasUnderlyingIdentityChanged when the P12 identity is active.
 *   - Zero impact when P12 file is absent (100% native passthrough).
 * ============================================================================ */

static pthread_mutex_t g_apsd_id_mu = PTHREAD_MUTEX_INITIALIZER;
static SecIdentityRef g_apsd_identity = NULL;
static int64_t g_apsd_last_attempt_ms = 0LL;
static bool g_apsd_logged_miss = false;

static BOOL (*orig_aps_util_baa_enabled)(id, SEL);
static BOOL (*orig_aps_util_use_multi)(id, SEL);
static BOOL (*orig_aps_util_dev_id_supported)(id, SEL);
static BOOL (*orig_aps_util_albert_supported)(id, SEL);
static void (*orig_aps_kc_copy_identity)(id, SEL, SecIdentityRef *);
static BOOL (*orig_aps_kc_has_underlying_changed)(id, SEL);

static void
rw_apsd_secure_zero(void *buf, size_t len)
{
	volatile unsigned char *p = (volatile unsigned char *)buf;
	for (size_t i = 0u; i < len; i++) {
		p[i] = 0u;
	}
}

static bool
rw_apsd_read_file_checked(
    const char *path,
    bool is_p12,
    uint8_t *buf,
    size_t cap,
    size_t *out_len,
    int *out_errno)
{
	if (out_len != NULL) {
		*out_len = 0u;
	}
	if (out_errno != NULL) {
		*out_errno = 0;
	}
	if (path == NULL || buf == NULL || cap == 0u) {
		return false;
	}
	int fd = rw_open_retry(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0);
	if (fd < 0) {
		if (out_errno != NULL) {
			*out_errno = errno;
		}
		return false;
	}
	struct stat st;
	if (fstat(fd, &st) != 0) {
		if (out_errno != NULL) {
			*out_errno = errno;
		}
		close(fd);
		return false;
	}
	bool stat_ok = is_p12
	    ? rw_apsd_p12_validate_stat((uint32_t)st.st_mode, (int64_t)st.st_size)
	    : rw_apsd_pass_validate_stat((uint32_t)st.st_mode, (int64_t)st.st_size);
	if (!stat_ok || (size_t)st.st_size > cap) {
		if (out_errno != NULL) {
			*out_errno = EACCES;
		}
		close(fd);
		return false;
	}
	size_t target = (size_t)st.st_size;
	size_t off = 0u;
	while (off < target) {
		ssize_t r = read(fd, buf + off, target - off);
		if (r < 0 && errno == EINTR) {
			continue;
		}
		if (r <= 0) {
			if (out_errno != NULL) {
				*out_errno = (r < 0) ? errno : EIO;
			}
			close(fd);
			return false;
		}
		off += (size_t)r;
	}
	close(fd);
	if (out_len != NULL) {
		*out_len = off;
	}
	return true;
}

static void
rw_apsd_load_p12_locked(void)
{
	static const char *const k_p12_paths[2] = {
		RW_APSD_IDENTITY_P12_PRIMARY,
		RW_APSD_IDENTITY_P12_FALLBACK,
	};
	static const char *const k_pass_paths[2] = {
		RW_APSD_IDENTITY_PASS_PRIMARY,
		RW_APSD_IDENTITY_PASS_FALLBACK,
	};
	uint8_t *p12_buf = (uint8_t *)malloc((size_t)RW_APSD_P12_MAX_BYTES);
	if (p12_buf == NULL) {
		return;
	}
	size_t p12_len = 0u;
	int chosen_idx = -1;
	int last_err = ENOENT;
	for (int i = 0; i < 2; i++) {
		int err = 0;
		if (rw_apsd_read_file_checked(k_p12_paths[i], true, p12_buf,
		    (size_t)RW_APSD_P12_MAX_BYTES, &p12_len, &err)) {
			chosen_idx = i;
			break;
		}
		if (err != 0) {
			last_err = err;
		}
	}
	if (chosen_idx < 0) {
		rw_apsd_secure_zero(p12_buf, (size_t)RW_APSD_P12_MAX_BYTES);
		free(p12_buf);
		if (!g_apsd_logged_miss && last_err != ENOENT) {
			g_apsd_logged_miss = true;
			rw_log("redwood_store[apsd]: standalone P12 unreadable (errno=%d)\n", last_err);
		}
		return;
	}

	char pass_raw[(size_t)RW_APSD_PASS_MAX_BYTES];
	char pass_clean[(size_t)RW_APSD_PASS_MAX_BYTES + 1u];
	pass_clean[0] = '\0';
	size_t pass_raw_len = 0u;
	int pass_err = 0;
	if (rw_apsd_read_file_checked(k_pass_paths[chosen_idx], false,
	    (uint8_t *)pass_raw, sizeof(pass_raw), &pass_raw_len, &pass_err)) {
		if (!rw_apsd_parse_passphrase(pass_raw, pass_raw_len, pass_clean, sizeof(pass_clean))) {
			pass_clean[0] = '\0';
		}
	}

	@autoreleasepool {
		NSData *p12Data = [NSData dataWithBytes:p12_buf length:p12_len];
		NSString *p12Pass = [NSString stringWithUTF8String:pass_clean];
		NSDictionary *opts = @{
			(__bridge id)kSecImportExportPassphrase : (p12Pass != nil ? p12Pass : @""),
		};
		CFArrayRef items = NULL;
		OSStatus st = SecPKCS12Import((__bridge CFDataRef)p12Data,
		    (__bridge CFDictionaryRef)opts, &items);
		if (st == errSecSuccess && items != NULL) {
			CFIndex cnt = CFArrayGetCount(items);
			for (CFIndex idx = 0; idx < cnt; idx++) {
				CFTypeRef elem = CFArrayGetValueAtIndex(items, idx);
				if (elem == NULL || CFGetTypeID(elem) != CFDictionaryGetTypeID()) {
					continue;
				}
				CFTypeRef val = CFDictionaryGetValue((CFDictionaryRef)elem, kSecImportItemIdentity);
				if (val == NULL || CFGetTypeID(val) != SecIdentityGetTypeID()) {
					continue;
				}
				SecIdentityRef ident = (SecIdentityRef)val;
				SecCertificateRef cert = NULL;
				SecKeyRef pkey = NULL;
				OSStatus c_st = SecIdentityCopyCertificate(ident, &cert);
				OSStatus k_st = SecIdentityCopyPrivateKey(ident, &pkey);
				size_t cert_len = 0u;
				if (c_st == errSecSuccess && cert != NULL) {
					CFDataRef cdata = SecCertificateCopyData(cert);
					if (cdata != NULL) {
						cert_len = (size_t)CFDataGetLength(cdata);
						CFRelease(cdata);
					}
				}
				if (c_st == errSecSuccess && cert != NULL && k_st == errSecSuccess && pkey != NULL) {
					g_apsd_identity = (SecIdentityRef)CFRetain(ident);
					rw_log("redwood_store[apsd]: loaded standalone P12 identity (path=%s p12_bytes=%zu cert_bytes=%zu)\n",
					    k_p12_paths[chosen_idx], p12_len, cert_len);
				} else {
					rw_log("redwood_store[apsd]: P12 identity validation failed (cert_st=%d key_st=%d)\n",
					    (int)c_st, (int)k_st);
				}
				if (cert != NULL) {
					CFRelease(cert);
				}
				if (pkey != NULL) {
					CFRelease(pkey);
				}
				if (g_apsd_identity != NULL) {
					break;
				}
			}
			CFRelease(items);
		} else {
			rw_log("redwood_store[apsd]: SecPKCS12Import failed (path=%s status=%d p12_bytes=%zu)\n",
			    k_p12_paths[chosen_idx], (int)st, p12_len);
		}
	}

	rw_apsd_secure_zero(pass_raw, sizeof(pass_raw));
	rw_apsd_secure_zero(pass_clean, sizeof(pass_clean));
	rw_apsd_secure_zero(p12_buf, (size_t)RW_APSD_P12_MAX_BYTES);
	free(p12_buf);
}

static SecIdentityRef
rw_apsd_copy_cached_identity(void)
{
	if (!g_is_apsd) {
		return NULL;
	}
	pthread_mutex_lock(&g_apsd_id_mu);
	if (g_apsd_identity != NULL) {
		SecIdentityRef out = (SecIdentityRef)CFRetain(g_apsd_identity);
		pthread_mutex_unlock(&g_apsd_id_mu);
		return out;
	}
	int64_t now_ms = rw_monotonic_ms();
	if (g_apsd_last_attempt_ms == 0LL ||
	    !rw_cache_is_fresh(g_apsd_last_attempt_ms, now_ms, RW_APSD_RETRY_TTL_MS)) {
		g_apsd_last_attempt_ms = now_ms;
		rw_apsd_load_p12_locked();
	}
	SecIdentityRef out = (g_apsd_identity != NULL) ? (SecIdentityRef)CFRetain(g_apsd_identity) : NULL;
	pthread_mutex_unlock(&g_apsd_id_mu);
	return out;
}

static bool
rw_apsd_has_identity(void)
{
	SecIdentityRef ident = rw_apsd_copy_cached_identity();
	if (ident != NULL) {
		CFRelease(ident);
		return true;
	}
	return false;
}

static BOOL
hook_aps_util_baa_enabled(id self, SEL _cmd)
{
	if (rw_apsd_should_override_identity(g_is_apsd, rw_apsd_has_identity())) {
		return NO;
	}
	BOOL (*fn)(id, SEL) = __atomic_load_n(&orig_aps_util_baa_enabled, __ATOMIC_ACQUIRE);
	return fn != NULL ? fn(self, _cmd) : NO;
}

static BOOL
hook_aps_util_use_multi(id self, SEL _cmd)
{
	if (rw_apsd_should_override_identity(g_is_apsd, rw_apsd_has_identity())) {
		return NO;
	}
	BOOL (*fn)(id, SEL) = __atomic_load_n(&orig_aps_util_use_multi, __ATOMIC_ACQUIRE);
	return fn != NULL ? fn(self, _cmd) : NO;
}

static BOOL
hook_aps_util_dev_id_supported(id self, SEL _cmd)
{
	if (rw_apsd_should_override_identity(g_is_apsd, rw_apsd_has_identity())) {
		return NO;
	}
	BOOL (*fn)(id, SEL) = __atomic_load_n(&orig_aps_util_dev_id_supported, __ATOMIC_ACQUIRE);
	return fn != NULL ? fn(self, _cmd) : NO;
}

static BOOL
hook_aps_util_albert_supported(id self, SEL _cmd)
{
	if (rw_apsd_should_override_identity(g_is_apsd, rw_apsd_has_identity())) {
		return YES;
	}
	BOOL (*fn)(id, SEL) = __atomic_load_n(&orig_aps_util_albert_supported, __ATOMIC_ACQUIRE);
	return fn != NULL ? fn(self, _cmd) : NO;
}

static void
hook_aps_kc_copy_identity(id self, SEL _cmd, SecIdentityRef *outIdentity)
{
	if (g_is_apsd) {
		SecIdentityRef ident = rw_apsd_copy_cached_identity();
		if (ident != NULL) {
			if (outIdentity != NULL) {
				*outIdentity = ident;
			} else {
				CFRelease(ident);
			}
			return;
		}
	}
	void (*fn)(id, SEL, SecIdentityRef *) =
	    __atomic_load_n(&orig_aps_kc_copy_identity, __ATOMIC_ACQUIRE);
	if (fn != NULL) {
		fn(self, _cmd, outIdentity);
	}
}

static BOOL
hook_aps_kc_has_underlying_changed(id self, SEL _cmd)
{
	if (rw_apsd_should_override_identity(g_is_apsd, rw_apsd_has_identity())) {
		return NO;
	}
	BOOL (*fn)(id, SEL) =
	    __atomic_load_n(&orig_aps_kc_has_underlying_changed, __ATOMIC_ACQUIRE);
	return fn != NULL ? fn(self, _cmd) : NO;
}

static void
install_apsd_hooks(void)
{
	if (!g_is_apsd) {
		return;
	}
	int cnt = 0;
	if (objc_getClass("APSIdentityUtilities") != Nil) {
		cnt += rw_hook_method("APSIdentityUtilities", "baaPushIdentityEnabled", false,
		    (IMP)hook_aps_util_baa_enabled, (IMP *)&orig_aps_util_baa_enabled) ? 1 : 0;
		cnt += rw_hook_method("APSIdentityUtilities", "useMultiIdentityProvider", false,
		    (IMP)hook_aps_util_use_multi, (IMP *)&orig_aps_util_use_multi) ? 1 : 0;
		cnt += rw_hook_method("APSIdentityUtilities", "deviceIdentitySupported", false,
		    (IMP)hook_aps_util_dev_id_supported, (IMP *)&orig_aps_util_dev_id_supported) ? 1 : 0;
		cnt += rw_hook_method("APSIdentityUtilities", "albertIdentitySupported", false,
		    (IMP)hook_aps_util_albert_supported, (IMP *)&orig_aps_util_albert_supported) ? 1 : 0;
	}
	if (objc_getClass("APSKeychainClientIdentityProvider") != Nil) {
		cnt += rw_hook_method("APSKeychainClientIdentityProvider", "_copyClientIdentityFromKeychain:", false,
		    (IMP)hook_aps_kc_copy_identity, (IMP *)&orig_aps_kc_copy_identity) ? 1 : 0;
		cnt += rw_hook_method("APSKeychainClientIdentityProvider", "hasUnderlyingIdentityChanged", false,
		    (IMP)hook_aps_kc_has_underlying_changed, (IMP *)&orig_aps_kc_has_underlying_changed) ? 1 : 0;
	}
	rw_record_boot_hooks(RW_GRP_AA, cnt);
}

/* ============================================================================
 * PART 5: installd FairPlay SINF compat & auto-decrypt trigger (from inject_fp26 Role 5)
 *   - -[MIExecutableBundle validateSinfWithError:]: ignores MIInstallerErrorDomain
 *     Code=120 (-42056) / Code=174 (-42057) when no hardware FairPlay silicon exists.
 *   - -[MIInstallableBundle finalizeInstallationWithError:]: notifies loopback
 *     redwood_anisetted (POST 127.0.0.1:6969/v1/fairplay/decrypt, fallback atomic
 *     .rw_fpdec_req_ file) before LaunchServices finishes the install progress ring.
 * ============================================================================ */

#define RW_FP_APPS_ROOT_PRIV        "/private/var/containers/Bundle/Application"
#define RW_FP_APPS_ROOT_VAR         "/var/containers/Bundle/Application"
#define RW_FP_ARMED_MARKER_PATH     "/private/var/containers/Bundle/Application/.rw_fpdec_armed"
#define RW_FP_MI_ERR_SINF_NOT_VALID 120L
#define RW_FP_MI_ERR_SINF_MISSING   174L

static BOOL (*orig_mi_validate_sinf)(id, SEL, NSError *__autoreleasing *);
static BOOL (*orig_mi_finalize_install)(id, SEL, NSError *__autoreleasing *);
static int g_mi_validate_sinf_hooked = 0;
static int g_mi_finalize_hooked = 0;
static int g_installd_in_reg = 0;
static uint32_t g_mi_fpdec_req_seq = 0u;

static bool
rw_fp_mi_has_app_suffix(const char *s, size_t len)
{
	if (s == NULL || len < 5u) return false;
	const char *suf = s + len - 4u;
	return suf[0] == '.' &&
	    (suf[1] == 'a' || suf[1] == 'A') &&
	    (suf[2] == 'p' || suf[2] == 'P') &&
	    (suf[3] == 'p' || suf[3] == 'P');
}

static bool
rw_fp_mi_normalize_app_bundle_path(const char *raw, char *out, size_t cap)
{
	static const char k_priv[] = RW_FP_APPS_ROOT_PRIV "/";
	static const char k_var[]  = RW_FP_APPS_ROOT_VAR "/";
	const char *rel = NULL;
	size_t rlen, rel_len;

	if (out != NULL && cap > 0u) out[0] = '\0';
	if (raw == NULL || out == NULL || cap < 64u) return false;
	rlen = strlen(raw);
	while (rlen > 1u && raw[rlen - 1u] == '/') rlen--;
	if (rlen >= 1024u) return false;
	for (size_t i = 0u; i < rlen; i++) {
		unsigned char c = (unsigned char)raw[i];
		if (c < 0x20u || c == 0x7fu || c == '\\') return false;
	}
	if (rlen > sizeof(k_priv) - 1u && memcmp(raw, k_priv, sizeof(k_priv) - 1u) == 0) {
		rel = raw + (sizeof(k_priv) - 1u);
		rel_len = rlen - (sizeof(k_priv) - 1u);
	} else if (rlen > sizeof(k_var) - 1u && memcmp(raw, k_var, sizeof(k_var) - 1u) == 0) {
		rel = raw + (sizeof(k_var) - 1u);
		rel_len = rlen - (sizeof(k_var) - 1u);
	} else {
		return false;
	}
	if (rel_len < 5u || !rw_fp_mi_has_app_suffix(rel, rel_len)) return false;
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
	if ((sizeof(k_priv) - 1u) + rel_len + 1u > cap) return false;
	memcpy(out, k_priv, sizeof(k_priv) - 1u);
	memcpy(out + (sizeof(k_priv) - 1u), rel, rel_len);
	out[(sizeof(k_priv) - 1u) + rel_len] = '\0';
	return true;
}

static bool
rw_fp_mi_find_app_in_container_dir(const char *container_path, char *out, size_t cap)
{
	if (container_path == NULL || container_path[0] != '/') return false;
	int dfd = open(container_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (dfd < 0) return false;
	DIR *d = fdopendir(dfd);
	if (d == NULL) {
		close(dfd);
		return false;
	}
	struct dirent *de;
	bool found = false;
	while ((de = readdir(d)) != NULL) {
		size_t nl = strlen(de->d_name);
		if (de->d_name[0] == '.' || !rw_fp_mi_has_app_suffix(de->d_name, nl)) {
			continue;
		}
		char cand[1024];
		int n = snprintf(cand, sizeof(cand), "%s/%s", container_path, de->d_name);
		if (n > 0 && (size_t)n < sizeof(cand) &&
		    rw_fp_mi_normalize_app_bundle_path(cand, out, cap)) {
			found = true;
			break;
		}
	}
	closedir(d);
	return found;
}

static const char *
rw_fp_mi_url_fsrep(id url)
{
	if (url == nil) return NULL;
	if ([url isKindOfClass:[NSURL class]]) {
		return [(NSURL *)url fileSystemRepresentation];
	}
	if ([url respondsToSelector:@selector(fileSystemRepresentation)]) {
		return ((const char *(*)(id, SEL))objc_msgSend)(url, @selector(fileSystemRepresentation));
	}
	return NULL;
}

static bool
rw_fp_mi_resolve_live_bundle_path(id installable, char *out, size_t cap)
{
	SEL sel_bc = sel_registerName("bundleContainer");
	SEL sel_bun = sel_registerName("bundle");
	SEL sel_burl = sel_registerName("bundleURL");
	SEL sel_curl = sel_registerName("containerURL");
	SEL sel_je = sel_registerName("journalEntry");

	id bc = [installable respondsToSelector:sel_bc]
	    ? ((id (*)(id, SEL))objc_msgSend)(installable, sel_bc) : nil;
	if (bc != nil && [bc respondsToSelector:sel_bun]) {
		id b = ((id (*)(id, SEL))objc_msgSend)(bc, sel_bun);
		if (b != nil && [b respondsToSelector:sel_burl]) {
			const char *p = rw_fp_mi_url_fsrep(((id (*)(id, SEL))objc_msgSend)(b, sel_burl));
			if (p != NULL && rw_fp_mi_normalize_app_bundle_path(p, out, cap)) {
				return true;
			}
		}
	}
	if ([installable respondsToSelector:sel_bun]) {
		id b = ((id (*)(id, SEL))objc_msgSend)(installable, sel_bun);
		if (b != nil && [b respondsToSelector:sel_burl]) {
			const char *p = rw_fp_mi_url_fsrep(((id (*)(id, SEL))objc_msgSend)(b, sel_burl));
			if (p != NULL && rw_fp_mi_normalize_app_bundle_path(p, out, cap)) {
				return true;
			}
		}
	}
	if (bc != nil && [bc respondsToSelector:sel_curl]) {
		const char *cp = rw_fp_mi_url_fsrep(((id (*)(id, SEL))objc_msgSend)(bc, sel_curl));
		if (rw_fp_mi_find_app_in_container_dir(cp, out, cap)) {
			return true;
		}
	}
	if ([installable respondsToSelector:sel_je]) {
		id je = ((id (*)(id, SEL))objc_msgSend)(installable, sel_je);
		if (je != nil && [je respondsToSelector:sel_bc]) {
			id jbc = ((id (*)(id, SEL))objc_msgSend)(je, sel_bc);
			if (jbc != nil && [jbc respondsToSelector:sel_curl]) {
				const char *cp = rw_fp_mi_url_fsrep(((id (*)(id, SEL))objc_msgSend)(jbc, sel_curl));
				if (rw_fp_mi_find_app_in_container_dir(cp, out, cap)) {
					return true;
				}
			}
		}
	}
	return false;
}

static bool
rw_fp_mi_try_http_decrypt(const char *bundle_path)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) return false;
	(void)fcntl(fd, F_SETFD, FD_CLOEXEC);
	int fl = fcntl(fd, F_GETFL, 0);
	if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);

	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(6969);
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	int rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
	if (rc < 0 && errno != EINPROGRESS) {
		close(fd);
		return false;
	}
	if (rc < 0) {
		struct pollfd pfd;
		pfd.fd = fd;
		pfd.events = POLLOUT;
		pfd.revents = 0;
		int pr = poll(&pfd, 1, 1500);
		int soerr = 0;
		socklen_t slen = sizeof(soerr);
		if (pr <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0 || soerr != 0) {
			close(fd);
			return false;
		}
	}
	if (fl >= 0) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
	struct timeval stv = { 5, 0 };
	struct timeval rtv = { 45, 0 };
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));

	size_t blen = strlen(bundle_path);
	char req[1408];
	int rlen = snprintf(req, sizeof(req),
	    "POST /v1/fairplay/decrypt HTTP/1.1\r\n"
	    "Host: 127.0.0.1:6969\r\n"
	    "Content-Type: text/plain\r\n"
	    "Content-Length: %zu\r\n"
	    "Connection: close\r\n\r\n%s",
	    blen, bundle_path);
	if (rlen <= 0 || (size_t)rlen >= sizeof(req)) {
		close(fd);
		return false;
	}
	size_t off = 0u;
	while (off < (size_t)rlen) {
		ssize_t nw = send(fd, req + off, (size_t)rlen - off, 0);
		if (nw < 0 && errno == EINTR) continue;
		if (nw <= 0) {
			close(fd);
			return false;
		}
		off += (size_t)nw;
	}
	char resp[512];
	size_t got = 0u;
	for (;;) {
		ssize_t nr = recv(fd, resp + got, sizeof(resp) - 1u - got, 0);
		if (nr < 0 && errno == EINTR) continue;
		if (nr <= 0) break;
		got += (size_t)nr;
		if (got >= sizeof(resp) - 1u) {
			char drain[256];
			while (recv(fd, drain, sizeof(drain), 0) > 0) {}
			break;
		}
	}
	close(fd);
	resp[got] = '\0';
	return got >= 12u && strncmp(resp, "HTTP/1.", 7u) == 0 && strstr(resp, " 200 ") != NULL;
}

static void
rw_fp_mi_sync_decrypt_bundle(const char *bundle_path)
{
	if (bundle_path == NULL || bundle_path[0] == '\0') return;
	if (rw_fp_mi_try_http_decrypt(bundle_path)) {
		return;
	}
	char tmp_path[192], req_path[192];
	uint32_t seq = __atomic_fetch_add(&g_mi_fpdec_req_seq, 1u, __ATOMIC_RELAXED) + 1u;
	int tn = snprintf(tmp_path, sizeof(tmp_path), "%s/.rw_fpdec_tmp_%d_%u",
	    RW_FP_APPS_ROOT_PRIV, (int)getpid(), (unsigned)(seq & 0x7fffffffu));
	int rn = snprintf(req_path, sizeof(req_path), "%s/.rw_fpdec_req_%d_%u",
	    RW_FP_APPS_ROOT_PRIV, (int)getpid(), (unsigned)(seq & 0x7fffffffu));
	if (tn <= 0 || (size_t)tn >= sizeof(tmp_path) || rn <= 0 || (size_t)rn >= sizeof(req_path)) {
		return;
	}
	int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd < 0) return;
	size_t blen = strlen(bundle_path);
	bool wr_ok = true;
	size_t off = 0u;
	while (off < blen) {
		ssize_t nw = write(fd, bundle_path + off, blen - off);
		if (nw < 0 && errno == EINTR) continue;
		if (nw <= 0) { wr_ok = false; break; }
		off += (size_t)nw;
	}
	if (wr_ok) {
		const char nl = '\n';
		ssize_t nw = write(fd, &nl, 1u);
		if (nw != 1) wr_ok = false;
	}
	(void)fchmod(fd, 0644);
	if (close(fd) != 0) wr_ok = false;
	if (!wr_ok || rename(tmp_path, req_path) != 0) {
		(void)unlink(tmp_path);
		return;
	}
	for (unsigned step = 0u; step < 900u; step++) {
		if (access(req_path, F_OK) != 0) {
			return;
		}
		(void)usleep(50000u);
	}
	(void)unlink(req_path);
}

static BOOL
hook_mi_validate_sinf(id self, SEL _cmd, NSError *__autoreleasing *error)
{
	BOOL (*orig_fn)(id, SEL, NSError *__autoreleasing *) =
	    __atomic_load_n(&orig_mi_validate_sinf, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		return NO;
	}
	NSError *local_err = nil;
	BOOL ok = orig_fn(self, _cmd, &local_err);
	if (ok != NO) {
		if (error != NULL) *error = local_err;
		return ok;
	}
	if (strcmp(g_proc, "installd") == 0 && local_err != nil &&
	    [local_err.domain isEqualToString:@"MIInstallerErrorDomain"] &&
	    (local_err.code == RW_FP_MI_ERR_SINF_NOT_VALID ||
	     local_err.code == RW_FP_MI_ERR_SINF_MISSING)) {
		if (error != NULL) *error = nil;
		return YES;
	}
	if (error != NULL) *error = local_err;
	return NO;
}

static BOOL
hook_mi_finalize_install(id self, SEL _cmd, NSError *__autoreleasing *error)
{
	BOOL (*orig_fn)(id, SEL, NSError *__autoreleasing *) =
	    __atomic_load_n(&orig_mi_finalize_install, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		return NO;
	}
	BOOL ok = orig_fn(self, _cmd, error);
	if (ok == NO || self == nil || strcmp(g_proc, "installd") != 0) {
		return ok;
	}
	SEL sel_ph = sel_registerName("isPlaceholderInstall");
	if ([self respondsToSelector:sel_ph] && ((BOOL (*)(id, SEL))objc_msgSend)(self, sel_ph) != NO) {
		return YES;
	}
	if (access(RW_FP_ARMED_MARKER_PATH, F_OK) != 0) {
		return YES;
	}
	char bundle_path[1024];
	if (!rw_fp_mi_resolve_live_bundle_path(self, bundle_path, sizeof(bundle_path))) {
		return YES;
	}
	char sc_dir[1056];
	int sn = snprintf(sc_dir, sizeof(sc_dir), "%s/SC_Info", bundle_path);
	struct stat scst;
	if (sn <= 0 || (size_t)sn >= sizeof(sc_dir) || stat(sc_dir, &scst) != 0 || !S_ISDIR(scst.st_mode)) {
		return YES;
	}
	rw_fp_mi_sync_decrypt_bundle(bundle_path);
	return YES;
}

static bool
rw_installd_try_install_fp_hooks(void)
{
	if (__atomic_load_n(&g_mi_caps_objc_hooked, __ATOMIC_ACQUIRE) == 0 &&
	    objc_getClass("MICapabilitiesManager") != Nil) {
		int expect = 0;
		if (__atomic_compare_exchange_n(&g_mi_caps_objc_hooked, &expect, 1, false,
		    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
			(void)rw_hook_method("MICapabilitiesManager", "checkCapabilities:withOptions:error:",
			    false, (IMP)hook_mi_check_caps, (IMP *)&orig_mi_check_caps);
		}
	}
	if (strcmp(g_proc, "installd") != 0) {
		return true;
	}
	if (__atomic_load_n(&g_mi_validate_sinf_hooked, __ATOMIC_ACQUIRE) == 0 &&
	    objc_getClass("MIExecutableBundle") != Nil) {
		int expect = 0;
		if (__atomic_compare_exchange_n(&g_mi_validate_sinf_hooked, &expect, 1, false,
		    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
			(void)rw_hook_method("MIExecutableBundle", "validateSinfWithError:",
			    false, (IMP)hook_mi_validate_sinf, (IMP *)&orig_mi_validate_sinf);
		}
	}
	if (__atomic_load_n(&g_mi_finalize_hooked, __ATOMIC_ACQUIRE) == 0 &&
	    objc_getClass("MIInstallableBundle") != Nil) {
		int expect = 0;
		if (__atomic_compare_exchange_n(&g_mi_finalize_hooked, &expect, 1, false,
		    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
			(void)rw_hook_method("MIInstallableBundle", "finalizeInstallationWithError:",
			    false, (IMP)hook_mi_finalize_install, (IMP *)&orig_mi_finalize_install);
		}
	}
	return __atomic_load_n(&g_mi_validate_sinf_hooked, __ATOMIC_ACQUIRE) != 0 &&
	    __atomic_load_n(&g_mi_finalize_hooked, __ATOMIC_ACQUIRE) != 0;
}

static void
rw_installd_image_added(const struct mach_header *hdr, intptr_t slide)
{
	(void)hdr;
	(void)slide;
	if (__atomic_load_n(&g_installd_in_reg, __ATOMIC_ACQUIRE) != 0) {
		return;
	}
	(void)rw_installd_try_install_fp_hooks();
}

static void
install_installd_fp_hooks(void)
{
	if (rw_installd_try_install_fp_hooks()) {
		return;
	}
	__atomic_store_n(&g_installd_in_reg, 1, __ATOMIC_RELEASE);
	_dyld_register_func_for_add_image(rw_installd_image_added);
	__atomic_store_n(&g_installd_in_reg, 0, __ATOMIC_RELEASE);
	(void)rw_installd_try_install_fp_hooks();
}

/* ============================================================================
 * dyld image callback & constructor
 * ============================================================================ */

static pthread_mutex_t g_store_hook_lock = PTHREAD_MUTEX_INITIALIZER;
static volatile int g_late_retry_armed = 0;
static _Thread_local int t_in_bundle_rehook = 0;

static void rw_install_preferences_reach_diag(void);

static void
rw_install_all_objc_hooks(void)
{
	pthread_mutex_lock(&g_store_hook_lock);
	if (g_is_fp_diag_only) {
		rw_install_fpd_hooks();
		pthread_mutex_unlock(&g_store_hook_lock);
		return;
	}
	if (g_is_passd) {
		install_passd_hooks();
		install_fp_guard_hooks();
		pthread_mutex_unlock(&g_store_hook_lock);
		return;
	}
	if (g_is_fp_guard_only) {
		install_fp_guard_hooks();
		pthread_mutex_unlock(&g_store_hook_lock);
		return;
	}
	if (g_is_preferences) {
		rw_install_preferences_reach_diag();
		install_anisette_hooks();
		pthread_mutex_unlock(&g_store_hook_lock);
		return;
	}
	try_hook_pat();
	install_mescal_hooks();
	install_store_hooks();
	rw_install_auth_diag_hooks();
	install_anisette_hooks();
	install_appstored_download_hooks();
	pthread_mutex_unlock(&g_store_hook_lock);
}

static BOOL (*orig_bundle_load)(id, SEL);
static BOOL
hook_bundle_load(id self, SEL _cmd)
{
	BOOL (*orig_fn)(id, SEL) = __atomic_load_n(&orig_bundle_load, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		return NO;
	}
	uint32_t before = __atomic_load_n(&g_late_image_epoch, __ATOMIC_ACQUIRE);
	BOOL ok = orig_fn(self, _cmd);
	uint32_t after = __atomic_load_n(&g_late_image_epoch, __ATOMIC_ACQUIRE);
	if (rw_bundle_load_needs_rehook(ok, before, after) && t_in_bundle_rehook == 0) {
		t_in_bundle_rehook++;
		rw_install_all_objc_hooks();
		t_in_bundle_rehook--;
	}
	return ok;
}

static BOOL (*orig_bundle_load_err)(id, SEL, NSError *__autoreleasing *);
static BOOL
hook_bundle_load_err(id self, SEL _cmd, NSError *__autoreleasing *error)
{
	BOOL (*orig_fn)(id, SEL, NSError *__autoreleasing *) =
	    __atomic_load_n(&orig_bundle_load_err, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		return NO;
	}
	uint32_t before = __atomic_load_n(&g_late_image_epoch, __ATOMIC_ACQUIRE);
	BOOL ok = orig_fn(self, _cmd, error);
	uint32_t after = __atomic_load_n(&g_late_image_epoch, __ATOMIC_ACQUIRE);
	if (rw_bundle_load_needs_rehook(ok, before, after) && t_in_bundle_rehook == 0) {
		t_in_bundle_rehook++;
		rw_install_all_objc_hooks();
		t_in_bundle_rehook--;
	}
	return ok;
}

static Class (*orig_bundle_principal_class)(id, SEL);
static Class
hook_bundle_principal_class(id self, SEL _cmd)
{
	Class (*orig_fn)(id, SEL) = __atomic_load_n(&orig_bundle_principal_class, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		return Nil;
	}
	uint32_t before = __atomic_load_n(&g_late_image_epoch, __ATOMIC_ACQUIRE);
	Class cls = orig_fn(self, _cmd);
	uint32_t after = __atomic_load_n(&g_late_image_epoch, __ATOMIC_ACQUIRE);
	if (rw_bundle_load_needs_rehook(cls != Nil, before, after) && t_in_bundle_rehook == 0) {
		t_in_bundle_rehook++;
		rw_install_all_objc_hooks();
		t_in_bundle_rehook--;
	}
	return cls;
}

static void
install_bundle_rehook(void)
{
	static bool done_bundle = false;
	if (done_bundle || objc_getClass("NSBundle") == Nil) {
		return;
	}
	int cnt = 0;
	cnt += rw_hook_method("NSBundle", "load", false,
	    (IMP)hook_bundle_load, (IMP *)&orig_bundle_load) ? 1 : 0;
	cnt += rw_hook_method("NSBundle", "loadAndReturnError:", false,
	    (IMP)hook_bundle_load_err, (IMP *)&orig_bundle_load_err) ? 1 : 0;
	cnt += rw_hook_method("NSBundle", "principalClass", false,
	    (IMP)hook_bundle_principal_class, (IMP *)&orig_bundle_principal_class) ? 1 : 0;
	if (cnt > 0) {
		done_bundle = true;
	}
}

_Static_assert(RW_STORE_MH_MAGIC_64 == MH_MAGIC_64 &&
    RW_STORE_MIN_DYLIB_NAME_OFF == sizeof(struct dylib_command),
    "Mach-O 64/dylib_command constants mismatch");

static volatile int g_pref_ui_diag_done = 0;

static bool
rw_store_hooks_complete_for_proc(void)
{
	if (g_is_fp_diag_only) {
		return __atomic_load_n(&g_fpd_all_done, __ATOMIC_ACQUIRE) != 0;
	}
	bool pref_done = __atomic_load_n(&g_pref_all_done, __ATOMIC_ACQUIRE) != 0 &&
	    __atomic_load_n(&g_pref_ui_diag_done, __ATOMIC_ACQUIRE) != 0;
	return !rw_store_should_register_late_hooks_w22(
	    g_is_passd, g_is_preferences, g_is_akd, g_is_fp_guard_only,
	    __atomic_load_n(&g_passd_all_done, __ATOMIC_ACQUIRE) != 0,
	    pref_done,
	    __atomic_load_n(&g_akd_all_done, __ATOMIC_ACQUIRE) != 0,
	    __atomic_load_n(&g_fp_guard_only_all_done, __ATOMIC_ACQUIRE) != 0);
}

static volatile int g_in_add_image_register = 0;

static void
rw_image_added(const struct mach_header *hdr, intptr_t slide)
{
	(void)slide;
	if (__atomic_load_n(&g_in_add_image_register, __ATOMIC_ACQUIRE) != 0) {
		return;
	}
	if (hdr == NULL || hdr->magic != MH_MAGIC_64) {
		return;
	}
	const struct mach_header_64 *hdr64 = (const struct mach_header_64 *)hdr;
	if (!rw_store_macho_header_valid(hdr64->magic, hdr64->ncmds, hdr64->sizeofcmds)) {
		return;
	}
	const uint8_t *cmds_base = (const uint8_t *)(hdr64 + 1);
	uint32_t cmds_size = hdr64->sizeofcmds;
	uint32_t off = 0u;
	const char *name = NULL;
	for (uint32_t i = 0; i < hdr64->ncmds && off <= cmds_size; i++) {
		if (cmds_size - off < sizeof(struct load_command)) {
			break;
		}
		const struct load_command *cmd = (const struct load_command *)(cmds_base + off);
		if (cmd->cmdsize < sizeof(struct load_command) || cmd->cmdsize > cmds_size - off) {
			break;
		}
		if (cmd->cmd == LC_ID_DYLIB && cmd->cmdsize >= sizeof(struct dylib_command)) {
			uint32_t noff = ((const struct dylib_command *)cmd)->dylib.name.offset;
			if (rw_store_dylib_name_offset_valid(noff, cmd->cmdsize)) {
				const char *cand = (const char *)cmd + noff;
				size_t avail = (size_t)(cmd->cmdsize - noff);
				if (memchr(cand, '\0', avail) != NULL) {
					name = cand;
				}
			}
			break;
		}
		off += cmd->cmdsize;
	}
	const char *base = NULL;
	if (name != NULL) {
		base = strrchr(name, '/');
		base = base != NULL ? base + 1 : name;
	}
	bool complete = rw_store_hooks_complete_for_proc();
	uint32_t act = rw_store_add_image_decide_v20(
	    false, g_is_passd, g_is_preferences, g_wants_vfx,
	    __atomic_load_n(&g_metal_vfx_hooked, __ATOMIC_ACQUIRE) != 0,
	    complete, hdr64->filetype, base != NULL, base);
	if (!complete && (act & RW_STORE_IMG_ACT_REHOOK) == 0u && base != NULL &&
	    rw_store_image_wants_rehook_w22(g_is_passd, g_is_preferences, g_is_fp_guard_only, base)) {
		act |= RW_STORE_IMG_ACT_REHOOK;
	}
	if ((act & RW_STORE_IMG_ACT_PROBE_VFX) != 0u) {
		/* RedwoodMetal.bundle is MH_BUNDLE (no LC_ID_DYLIB); only UI/VFX processes probe it */
		try_hook_metal_vfx();
	}
	if ((act & RW_STORE_IMG_ACT_REHOOK) != 0u) {
		__atomic_fetch_add(&g_late_image_epoch, 1u, __ATOMIC_ACQ_REL);
		rw_install_all_objc_hooks();
		/* Coalesced delayed fallback for raw dlopen() callers that bypass NSBundle:
		 * dyld4 invokes add_image before libobjc map_images registers newly mapped classes.
		 * Skip scheduling any GCD timer if this daemon's hooks are already 100% complete. */
		if (!rw_store_hooks_complete_for_proc() &&
		    __atomic_exchange_n(&g_late_retry_armed, 1, __ATOMIC_ACQ_REL) == 0) {
			dispatch_queue_t q = dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0);
			dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 30LL * NSEC_PER_MSEC), q, ^{
				if (!rw_store_hooks_complete_for_proc()) {
					rw_install_all_objc_hooks();
				}
			});
			dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 150LL * NSEC_PER_MSEC), q, ^{
				__atomic_store_n(&g_late_retry_armed, 0, __ATOMIC_RELEASE);
				if (!rw_store_hooks_complete_for_proc()) {
					rw_install_all_objc_hooks();
				}
			});
		}
	}
}

static void
rw_register_add_image_cb(void)
{
	/*
	 * _dyld_register_func_for_add_image replays every already-loaded image synchronously
	 * before returning. Suppress that 400-600x replay storm since redwood_store26_init()
	 * just completed the full initial hook pass (eliminating redundant mutex/ObjC lookups
	 * and spurious +30ms/+150ms boot GCD worker wakeups across all 16 daemons).
	 */
	__atomic_store_n(&g_in_add_image_register, 1, __ATOMIC_RELEASE);
	_dyld_register_func_for_add_image(rw_image_added);
	__atomic_store_n(&g_in_add_image_register, 0, __ATOMIC_RELEASE);
	if (!rw_store_hooks_complete_for_proc()) {
		rw_install_all_objc_hooks();
	}
}

static bool
rw_read_storefront_file(const char *path, char *out, size_t cap)
{
	if (path == NULL || out == NULL || cap == 0u) {
		return false;
	}
	out[0] = '\0';
	int fd = rw_open_retry(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd < 0) {
		return false;
	}
	struct stat st;
	if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
		ssize_t n;
		do {
			n = read(fd, out, cap - 1u);
		} while (n < 0 && errno == EINTR);
		if (n > 0) {
			out[n] = '\0';
			out[strcspn(out, "\r\n \t")] = '\0';
		}
	}
	close(fd);
	return rw_storefront_is_valid(out);
}

static void
rw_load_storefront(void)
{
	char buf[64] = "";
	bool synced = false;
	if (rw_read_storefront_file(RW_RUNTIME_STOREFRONT_PATH, buf, sizeof(buf))) {
		synced = true;
	} else {
		(void)rw_read_storefront_file("/private/var/hakios_sapd/storefront.txt", buf, sizeof(buf));
	}
	NSString *parsed = buf[0] != '\0' ? [NSString stringWithUTF8String:buf] : nil;
	pthread_mutex_lock(&g_storefront_mu);
	g_storefront = (parsed != nil && parsed.length > 0) ? parsed : @DEFAULT_STOREFRONT;
	g_storefront_synced = synced;
	pthread_mutex_unlock(&g_storefront_mu);
}

typedef Boolean (*rw_sc_reach_flags_fn_t)(void *target, uint32_t *flags);
typedef int (*rw_nw_path_status_fn_t)(void *path);
static rw_sc_reach_flags_fn_t orig_pref_sc_reach_flags = NULL;
static rw_nw_path_status_fn_t orig_pref_nw_path_status = NULL;
static uint32_t g_pref_reach_log_cnt = 0u;
static uint32_t g_pref_spec_log_cnt = 0u;

static NSInteger (*orig_pref_nwpath_status)(id, SEL);
static BOOL (*orig_pref_ak_net_reach)(id, SEL);
static BOOL (*orig_pref_mc_acct_mod)(id, SEL);
static int (*orig_pref_mc_eff_bool)(id, SEL, id);
static BOOL (*orig_pref_fmd_lost)(id, SEL);
static BOOL (*orig_pref_fmd_exit_auth)(id, SEL);
static void (*orig_pref_fmd_state)(id, SEL, id);
static void (*orig_pref_spec_set_prop)(id, SEL, id, id);
static void (*orig_pref_signout_vdl)(id, SEL);
static void (*orig_pref_signout_fmd)(id, SEL, id, id, id);
static void (*orig_pref_signout_acct)(id, SEL, id, id, id);

static Boolean
hook_pref_sc_reach_flags(void *target, uint32_t *flags)
{
	rw_sc_reach_flags_fn_t orig = __atomic_load_n(&orig_pref_sc_reach_flags, __ATOMIC_ACQUIRE);
	Boolean ok = orig != NULL ? orig(target, flags) : 0;
	uint32_t f = (ok && flags != NULL) ? *flags : 0u;
	if (__atomic_fetch_add(&g_pref_reach_log_cnt, 1u, __ATOMIC_RELAXED) < 24u) {
		char caller[128] = "unknown";
		rw_format_caller_frame(__builtin_return_address(0), caller, sizeof(caller));
		rw_log("redwood_store[Preferences]: SCNetworkReachabilityGetFlags ok=%u flags=%#x caller=%s\n",
		    (unsigned)ok, (unsigned)f, caller);
	}
	return ok;
}

static int
hook_pref_nw_path_status(void *path)
{
	rw_nw_path_status_fn_t orig = __atomic_load_n(&orig_pref_nw_path_status, __ATOMIC_ACQUIRE);
	int st = orig != NULL ? orig(path) : 0;
	if (__atomic_fetch_add(&g_pref_reach_log_cnt, 1u, __ATOMIC_RELAXED) < 24u) {
		char caller[128] = "unknown";
		rw_format_caller_frame(__builtin_return_address(0), caller, sizeof(caller));
		rw_log("redwood_store[Preferences]: nw_path_get_status st=%d caller=%s\n",
		    st, caller);
	}
	return st;
}

static NSInteger
hook_pref_nwpath_status(id self, SEL _cmd)
{
	NSInteger st = orig_pref_nwpath_status != NULL ? orig_pref_nwpath_status(self, _cmd) : 0;
	if (__atomic_fetch_add(&g_pref_reach_log_cnt, 1u, __ATOMIC_RELAXED) < 32u) {
		char caller[128] = "unknown";
		rw_format_caller_frame(__builtin_return_address(0), caller, sizeof(caller));
		rw_log("redwood_store[Preferences]: NWPath.status=%ld caller=%s\n", (long)st, caller);
	}
	return st;
}

static BOOL
rw_pref_probe_os_reachable(uint32_t *sc_flags_out, unsigned *sc_ok_out, int *nw_st_out)
{
	typedef void *(*sc_create_fn_t)(CFAllocatorRef, const struct sockaddr *);
	typedef Boolean (*sc_flags_fn_t)(void *, uint32_t *);
	typedef void *(*nw_eval_fn_t)(void *, void *);
	typedef void *(*nw_copy_path_fn_t)(void *);
	typedef int (*nw_status_fn_t)(void *);
	typedef void (*nw_release_fn_t)(void *);

	uint32_t flags = 0u;
	Boolean sc_ok = 0;
	sc_create_fn_t sc_create = (sc_create_fn_t)dlsym(RTLD_DEFAULT, "SCNetworkReachabilityCreateWithAddress");
	sc_flags_fn_t sc_flags = __atomic_load_n(&orig_pref_sc_reach_flags, __ATOMIC_ACQUIRE);
	if (sc_flags == NULL) {
		sc_flags = (sc_flags_fn_t)dlsym(RTLD_DEFAULT, "SCNetworkReachabilityGetFlags");
	}
	if (sc_create != NULL && sc_flags != NULL) {
		struct sockaddr_in sin;
		memset(&sin, 0, sizeof(sin));
		sin.sin_len = (uint8_t)sizeof(sin);
		sin.sin_family = AF_INET;
		void *ref = sc_create(NULL, (const struct sockaddr *)&sin);
		if (ref != NULL) {
			sc_ok = sc_flags(ref, &flags);
			CFRelease((CFTypeRef)ref);
		}
	}

	int nw_st = -1;
	nw_eval_fn_t nw_eval = (nw_eval_fn_t)dlsym(RTLD_DEFAULT, "nw_path_evaluator_create_for_endpoint");
	nw_copy_path_fn_t nw_copy = (nw_copy_path_fn_t)dlsym(RTLD_DEFAULT, "nw_path_evaluator_copy_path");
	nw_status_fn_t nw_status = __atomic_load_n(&orig_pref_nw_path_status, __ATOMIC_ACQUIRE);
	if (nw_status == NULL) {
		nw_status = (nw_status_fn_t)dlsym(RTLD_DEFAULT, "nw_path_get_status");
	}
	nw_release_fn_t nw_rel = (nw_release_fn_t)dlsym(RTLD_DEFAULT, "nw_release");
	if (nw_eval != NULL && nw_copy != NULL && nw_status != NULL && nw_rel != NULL) {
		void *eval = nw_eval(NULL, NULL);
		if (eval != NULL) {
			void *path = nw_copy(eval);
			if (path != NULL) {
				nw_st = nw_status(path);
				nw_rel(path);
			}
			nw_rel(eval);
		}
	}

	if (sc_flags_out != NULL) *sc_flags_out = flags;
	if (sc_ok_out != NULL) *sc_ok_out = (unsigned)sc_ok;
	if (nw_st_out != NULL) *nw_st_out = nw_st;
	BOOL sc_up = (sc_ok && (flags & 2u) != 0u && (flags & 4u) == 0u);
	return sc_up || nw_st == 1;
}

static BOOL
hook_pref_ak_net_reach(id self, SEL _cmd)
{
	BOOL r = orig_pref_ak_net_reach != NULL ? orig_pref_ak_net_reach(self, _cmd) : NO;
	BOOL eff = r;
	uint32_t sc_flags = 0u;
	unsigned sc_ok = 0u;
	int nw_st = -1;
	if (!r) {
		eff = rw_pref_probe_os_reachable(&sc_flags, &sc_ok, &nw_st);
	}
	if (__atomic_fetch_add(&g_pref_reach_log_cnt, 1u, __ATOMIC_RELAXED) < 32u) {
		char caller[128] = "unknown";
		rw_format_caller_frame(__builtin_return_address(0), caller, sizeof(caller));
		rw_log("redwood_store[Preferences]: AKNetworkObserver.isNetworkReachable=%d->%d sc=%u/%#x nw=%d caller=%s\n",
		    r ? 1 : 0, eff ? 1 : 0, sc_ok, (unsigned)sc_flags, nw_st, caller);
	}
	return eff;
}

static BOOL
hook_pref_mc_acct_mod(id self, SEL _cmd)
{
	BOOL r = orig_pref_mc_acct_mod != NULL ? orig_pref_mc_acct_mod(self, _cmd) : YES;
	if (__atomic_fetch_add(&g_pref_reach_log_cnt, 1u, __ATOMIC_RELAXED) < 32u) {
		char caller[128] = "unknown";
		rw_format_caller_frame(__builtin_return_address(0), caller, sizeof(caller));
		rw_log("redwood_store[Preferences]: MCProfileConnection.isAccountModificationAllowed=%d caller=%s\n",
		    r ? 1 : 0, caller);
	}
	return r;
}

static int
hook_pref_mc_eff_bool(id self, SEL _cmd, id setting)
{
	int r = orig_pref_mc_eff_bool != NULL ? orig_pref_mc_eff_bool(self, _cmd, setting) : 0;
	const char *s = [setting isKindOfClass:[NSString class]] ? [(NSString *)setting UTF8String] : NULL;
	if (s != NULL && (strstr(s, "Account") != NULL || strstr(s, "account") != NULL ||
	    strstr(s, "FindMy") != NULL || strstr(s, "Cloud") != NULL) &&
	    __atomic_fetch_add(&g_pref_reach_log_cnt, 1u, __ATOMIC_RELAXED) < 40u) {
		rw_log("redwood_store[Preferences]: MC effectiveBool(%s)=%d\n", s, r);
	}
	return r;
}

static BOOL
hook_pref_fmd_lost(id self, SEL _cmd)
{
	BOOL r = orig_pref_fmd_lost != NULL ? orig_pref_fmd_lost(self, _cmd) : NO;
	if (__atomic_fetch_add(&g_pref_reach_log_cnt, 1u, __ATOMIC_RELAXED) < 40u) {
		rw_log("redwood_store[Preferences]: FMDFMIPManager.isLostModeActive=%d\n", r ? 1 : 0);
	}
	return r;
}

static BOOL
hook_pref_fmd_exit_auth(id self, SEL _cmd)
{
	BOOL r = orig_pref_fmd_exit_auth != NULL ? orig_pref_fmd_exit_auth(self, _cmd) : NO;
	if (__atomic_fetch_add(&g_pref_reach_log_cnt, 1u, __ATOMIC_RELAXED) < 40u) {
		rw_log("redwood_store[Preferences]: FMDFMIPManager.needsLostModeExitAuth=%d\n", r ? 1 : 0);
	}
	return r;
}

static NSUInteger g_pref_last_fmip_state = 0;

static void
hook_pref_fmd_state(id self, SEL _cmd, id completion)
{
	if (orig_pref_fmd_state == NULL) {
		return;
	}
	if (completion == nil) {
		orig_pref_fmd_state(self, _cmd, completion);
		return;
	}
	void (^origCb)(NSUInteger, id) = [(void (^)(NSUInteger, id))completion copy];
	void (^wrapped)(NSUInteger, id) = ^(NSUInteger state, id error) {
		NSError *errObj = [error isKindOfClass:[NSError class]] ? (NSError *)error : nil;
		if (errObj == nil) {
			__atomic_store_n(&g_pref_last_fmip_state, state, __ATOMIC_RELEASE);
		}
		rw_log("redwood_store[Preferences]: FMDFMIPManager.fmipState=%lu err=%s:%ld\n",
		    (unsigned long)state,
		    errObj != nil && errObj.domain.UTF8String != NULL ? errObj.domain.UTF8String : "none",
		    errObj != nil ? (long)errObj.code : 0L);
		origCb(state, error);
	};
	orig_pref_fmd_state(self, _cmd, wrapped);
}

static void
hook_pref_spec_set_prop(id self, SEL _cmd, id val, id key)
{
	if (orig_pref_spec_set_prop != NULL) {
		orig_pref_spec_set_prop(self, _cmd, val, key);
	}
	if ([key isKindOfClass:[NSString class]] && [(NSString *)key isEqualToString:@"enabled"] &&
	    [val isKindOfClass:[NSNumber class]] && ![(NSNumber *)val boolValue]) {
		if (__atomic_fetch_add(&g_pref_spec_log_cnt, 1u, __ATOMIC_RELAXED) < 48u) {
			id ident = [self valueForKey:@"identifier"];
			id name = [self valueForKey:@"name"];
			char caller[128] = "unknown";
			rw_format_caller_frame(__builtin_return_address(0), caller, sizeof(caller));
			rw_log("redwood_store[Preferences]: PSSpecifier enabled=NO id=%.64s name=%.64s caller=%s\n",
			    [ident description].UTF8String != NULL ? [ident description].UTF8String : "?",
			    [name description].UTF8String != NULL ? [name description].UTF8String : "?",
			    caller);
		}
	}
}

static void
hook_pref_signout_vdl(id self, SEL _cmd)
{
	rw_log("redwood_store[Preferences]: AAUISignOutController viewDidLoad\n");
	if (orig_pref_signout_vdl != NULL) {
		orig_pref_signout_vdl(self, _cmd);
	}
}

static void
hook_pref_signout_fmd(id self, SEL _cmd, id fc, id acct, id completion)
{
	if (orig_pref_signout_fmd == NULL) {
		return;
	}
	rw_log("redwood_store[Preferences]: AAUISignOutFlow disableFMD start\n");
	if (completion == nil) {
		orig_pref_signout_fmd(self, _cmd, fc, acct, completion);
		return;
	}
	void (^origCb)(BOOL, id) = [(void (^)(BOOL, id))completion copy];
	void (^wrapped)(BOOL, id) = ^(BOOL ok, id error) {
		NSError *errObj = [error isKindOfClass:[NSError class]] ? (NSError *)error : nil;
		rw_log("redwood_store[Preferences]: AAUISignOutFlow disableFMD ok=%d err=%s:%ld %.120s\n",
		    ok ? 1 : 0,
		    errObj != nil && errObj.domain.UTF8String != NULL ? errObj.domain.UTF8String : "none",
		    errObj != nil ? (long)errObj.code : 0L,
		    errObj != nil && errObj.localizedDescription.UTF8String != NULL
		        ? errObj.localizedDescription.UTF8String : "");
		NSUInteger fmipSt = __atomic_load_n(&g_pref_last_fmip_state, __ATOMIC_ACQUIRE);
		if (!ok && (fmipSt == 3u || fmipSt == 4u) && errObj != nil &&
		    [errObj.domain isEqualToString:@"com.apple.AppleAccount.Error"] && errObj.code == -12) {
			rw_log("redwood_store[Preferences]: AAUISignOutFlow disableFMD fmipState=%lu err=-12 -> bypass OK\n",
			    (unsigned long)fmipSt);
			origCb(YES, nil);
			return;
		}
		origCb(ok, error);
	};
	orig_pref_signout_fmd(self, _cmd, fc, acct, wrapped);
}

static void
hook_pref_signout_acct(id self, SEL _cmd, id fc, id acct, id completion)
{
	if (orig_pref_signout_acct == NULL) {
		return;
	}
	rw_log("redwood_store[Preferences]: AAUISignOutFlow signOutAccount start\n");
	if (completion == nil) {
		orig_pref_signout_acct(self, _cmd, fc, acct, completion);
		return;
	}
	void (^origCb)(BOOL, id) = [(void (^)(BOOL, id))completion copy];
	void (^wrapped)(BOOL, id) = ^(BOOL ok, id error) {
		NSError *errObj = [error isKindOfClass:[NSError class]] ? (NSError *)error : nil;
		rw_log("redwood_store[Preferences]: AAUISignOutFlow signOutAccount ok=%d err=%s:%ld %.120s\n",
		    ok ? 1 : 0,
		    errObj != nil && errObj.domain.UTF8String != NULL ? errObj.domain.UTF8String : "none",
		    errObj != nil ? (long)errObj.code : 0L,
		    errObj != nil && errObj.localizedDescription.UTF8String != NULL
		        ? errObj.localizedDescription.UTF8String : "");
		origCb(ok, error);
	};
	orig_pref_signout_acct(self, _cmd, fc, acct, wrapped);
}

static void
rw_install_preferences_reach_diag(void)
{
	static bool logged = false;
	static bool done_nwpath = false;
	static bool done_aknet = false;
	static bool done_mc = false;
	static bool done_fmd = false;
	static bool done_spec = false;
	static bool done_signout = false;
	if (!g_is_preferences) {
		return;
	}
	if (__atomic_load_n(&orig_pref_sc_reach_flags, __ATOMIC_ACQUIRE) == NULL) {
		rw_sc_reach_flags_fn_t sc_fn = (rw_sc_reach_flags_fn_t)dlsym(RTLD_DEFAULT, "SCNetworkReachabilityGetFlags");
		if (sc_fn != NULL && sc_fn != hook_pref_sc_reach_flags) {
			__atomic_store_n(&orig_pref_sc_reach_flags, sc_fn, __ATOMIC_RELEASE);
		}
	}
	if (__atomic_load_n(&orig_pref_nw_path_status, __ATOMIC_ACQUIRE) == NULL) {
		rw_nw_path_status_fn_t nw_fn = (rw_nw_path_status_fn_t)dlsym(RTLD_DEFAULT, "nw_path_get_status");
		if (nw_fn != NULL && nw_fn != hook_pref_nw_path_status) {
			__atomic_store_n(&orig_pref_nw_path_status, nw_fn, __ATOMIC_RELEASE);
		}
	}
	struct rebinding rebs[2];
	size_t n = 0u;
	if (__atomic_load_n(&orig_pref_sc_reach_flags, __ATOMIC_ACQUIRE) != NULL) {
		rebs[n++] = (struct rebinding){ "SCNetworkReachabilityGetFlags", (void *)hook_pref_sc_reach_flags, NULL };
	}
	if (__atomic_load_n(&orig_pref_nw_path_status, __ATOMIC_ACQUIRE) != NULL) {
		rebs[n++] = (struct rebinding){ "nw_path_get_status", (void *)hook_pref_nw_path_status, NULL };
	}
	int rc = n > 0u ? rebind_symbols(rebs, n) : -1;
	if (!logged) {
		logged = true;
		rw_log("redwood_store[Preferences]: reach_diag sc=%d nw=%d rebind=%d\n",
		    orig_pref_sc_reach_flags != NULL ? 1 : 0,
		    orig_pref_nw_path_status != NULL ? 1 : 0, rc);
	}
	if (!done_nwpath && objc_getClass("NWPath") != Nil) {
		if (rw_hook_method("NWPath", "status", false,
		        (IMP)hook_pref_nwpath_status, (IMP *)&orig_pref_nwpath_status)) {
			done_nwpath = true;
			rw_log("redwood_store[Preferences]: NWPath.status hook armed\n");
		}
	}
	if (!done_aknet && objc_getClass("AKNetworkObserver") != Nil) {
		if (rw_hook_method("AKNetworkObserver", "isNetworkReachable", false,
		        (IMP)hook_pref_ak_net_reach, (IMP *)&orig_pref_ak_net_reach)) {
			done_aknet = true;
			rw_log("redwood_store[Preferences]: AKNetworkObserver hook armed\n");
		}
	}
	if (!done_mc && objc_getClass("MCProfileConnection") != Nil) {
		int cnt = 0;
		cnt += rw_hook_method("MCProfileConnection", "isAccountModificationAllowed", false,
		    (IMP)hook_pref_mc_acct_mod, (IMP *)&orig_pref_mc_acct_mod) ? 1 : 0;
		cnt += rw_hook_method("MCProfileConnection", "effectiveBoolValueForSetting:", false,
		    (IMP)hook_pref_mc_eff_bool, (IMP *)&orig_pref_mc_eff_bool) ? 1 : 0;
		if (cnt > 0) {
			done_mc = true;
			rw_log("redwood_store[Preferences]: MCProfileConnection hooks armed (%d)\n", cnt);
		}
	}
	if (!done_fmd && objc_getClass("FMDFMIPManager") != Nil) {
		int cnt = 0;
		cnt += rw_hook_method("FMDFMIPManager", "isLostModeActive", false,
		    (IMP)hook_pref_fmd_lost, (IMP *)&orig_pref_fmd_lost) ? 1 : 0;
		cnt += rw_hook_method("FMDFMIPManager", "needsLostModeExitAuth", false,
		    (IMP)hook_pref_fmd_exit_auth, (IMP *)&orig_pref_fmd_exit_auth) ? 1 : 0;
		cnt += rw_hook_method("FMDFMIPManager", "fmipStateWithCompletion:", false,
		    (IMP)hook_pref_fmd_state, (IMP *)&orig_pref_fmd_state) ? 1 : 0;
		if (cnt > 0) {
			done_fmd = true;
			rw_log("redwood_store[Preferences]: FMDFMIPManager hooks armed (%d)\n", cnt);
		}
	}
	if (!done_spec && objc_getClass("PSSpecifier") != Nil) {
		if (rw_hook_method("PSSpecifier", "setProperty:forKey:", false,
		        (IMP)hook_pref_spec_set_prop, (IMP *)&orig_pref_spec_set_prop)) {
			done_spec = true;
			rw_log("redwood_store[Preferences]: PSSpecifier.setProperty hook armed\n");
		}
	}
	if (!done_signout && (objc_getClass("AAUISignOutController") != Nil ||
	    objc_getClass("AAUISignOutFlowControllerDelegate") != Nil)) {
		int cnt = 0;
		cnt += rw_hook_method("AAUISignOutController", "viewDidLoad", false,
		    (IMP)hook_pref_signout_vdl, (IMP *)&orig_pref_signout_vdl) ? 1 : 0;
		cnt += rw_hook_method("AAUISignOutFlowControllerDelegate",
		    "signOutFlowController:disableFindMyDeviceForAccount:completion:", false,
		    (IMP)hook_pref_signout_fmd, (IMP *)&orig_pref_signout_fmd) ? 1 : 0;
		cnt += rw_hook_method("AAUISignOutFlowControllerDelegate",
		    "signOutFlowController:signOutAccount:completion:", false,
		    (IMP)hook_pref_signout_acct, (IMP *)&orig_pref_signout_acct) ? 1 : 0;
		if (cnt > 0) {
			done_signout = true;
			rw_log("redwood_store[Preferences]: AAUISignOut hooks armed (%d)\n", cnt);
		}
	}
	if (done_aknet && done_mc && done_fmd && done_spec && done_signout) {
		__atomic_store_n(&g_pref_ui_diag_done, 1, __ATOMIC_RELEASE);
	}
}

__attribute__((constructor))
static void
redwood_store26_init(void)
{
	char hooks_buf[256];
	const char *pn = getprogname();
	if (pn != NULL && *pn != '\0') {
		strlcpy(g_proc, pn, sizeof(g_proc));
	}
	g_store_verbose = rw_store_verbose_enabled(getenv("RW_STORE_VERBOSE"));
	g_fp_force_probe = rw_store_force_fp_probe_enabled(getenv("RW_FAIRPLAYD_FORCE_PROBE"));
	rw_store_boot_summary_init(&g_boot_summary);
	g_storefront = @DEFAULT_STOREFRONT;

	g_is_appstore = (strcmp(g_proc, "AppStore") == 0);
	g_is_appstored = (strcmp(g_proc, "appstored") == 0);
	g_is_fileproviderd = (strcmp(g_proc, "fileproviderd") == 0);
	g_is_ams_ui_proc = (strcmp(g_proc, "AMSUIAuthenticationViewService") == 0 ||
	    strcmp(g_proc, "AMSEngagementViewService") == 0 ||
	    strcmp(g_proc, "StoreKitUIService") == 0 ||
	    strcmp(g_proc, "StoreKitUISceneService") == 0);
	g_is_authkit_ui = (strcmp(g_proc, "AuthKitUIService") == 0);
	if (g_is_appstored) {
		rw_store_log_reset_on_boot();
	}
	g_is_accountsd = (strcmp(g_proc, "accountsd") == 0);
	g_is_appleaccountd = (strcmp(g_proc, "appleaccountd") == 0);
	g_is_preferences = rw_proc_is_preferences_only(g_proc);
	g_is_passd = rw_proc_is_passd_only(g_proc);
	g_is_itunescloudd = rw_proc_is_itunescloudd_only(g_proc);
	g_is_fp_guard_only = rw_proc_is_fp_guard_only(g_proc);
	g_is_akd = (strcmp(g_proc, "akd") == 0);
	g_is_mad = (strcmp(g_proc, "mobileactivationd") == 0);
	g_is_installd = (strcmp(g_proc, "installd") == 0 || strcmp(g_proc, "installcoordinationd") == 0);
	g_is_cdpd = (strcmp(g_proc, "cdpd") == 0);
	g_is_cloudd = rw_proc_is_cloudd_only(g_proc);
	g_is_icloud_kc_only = rw_proc_is_icloud_kc_only(g_proc);
	g_is_apsd = rw_proc_is_apsd_only(g_proc);
	g_is_fp_diag_only = rw_fp_diag_proc_match(g_proc);
	g_wants_vfx = rw_store_proc_wants_vfx(g_proc);
	if (g_is_fp_diag_only) {
		if (g_is_icloud_kc_only) {
			g_needs_kc_compat = true;
			install_akd_kc_hooks();
			install_http3_session_hooks();
		}
		rw_install_store_crash_diag();
		rw_install_all_objc_hooks();
		typedef int (*rw_sb_check_fn)(pid_t, const char *, int, ...);
		rw_sb_check_fn sb_fn = (rw_sb_check_fn)dlsym(RTLD_DEFAULT, "sandbox_check");
		int sb_res = sb_fn != NULL ? sb_fn(getpid(), NULL, 0) : -1;
		rw_log("redwood_store[%s]: loaded (fp_diag_and_stack=1 stack=24M kc=%d sb=%d)\n",
		    g_proc, g_needs_kc_compat ? 1 : 0, sb_res);
		if (!rw_store_hooks_complete_for_proc()) {
			install_bundle_rehook();
			rw_register_add_image_cb();
		}
		return;
	}
	if (g_is_mad) {
		install_mad_hooks();
		return;
	}
	if (g_is_installd) {
		install_store_compat_mg_hooks();
		install_installd_fp_hooks();
		return;
	}
	if (g_is_cdpd) {
		rw_install_nserror_diag_hooks();
		install_cdpd_hooks();
		rw_format_boot_hooks(hooks_buf, sizeof(hooks_buf));
		rw_log("redwood_store[cdpd]: loaded (cdpd_guard=1 hooks=%s)\n", hooks_buf);
		return;
	}
	if (g_is_icloud_kc_only) {
		g_needs_kc_compat = true;
		install_akd_kc_hooks();
		install_http3_session_hooks();
		if (strcmp(g_proc, "bird") == 0) {
			rw_install_store_crash_diag();
			rw_install_nserror_diag_hooks();
			typedef int (*rw_sb_check_fn)(pid_t, const char *, int, ...);
			rw_sb_check_fn sb_fn = (rw_sb_check_fn)dlsym(RTLD_DEFAULT, "sandbox_check");
			int sb_res = sb_fn != NULL ? sb_fn(getpid(), NULL, 0) : -1;
			rw_log("redwood_store[bird]: loaded (kc=1 crash+nserror diag armed stack=24M sb=%d)\n", sb_res);
		}
		bool is_pcs_sync = (strcmp(g_proc, "ProtectedCloudKeySyncing") == 0 ||
		    strcmp(g_proc, "com.apple.sbd") == 0);
		if (g_is_cloudd) {
			rw_install_nserror_diag_hooks();
			install_cloudd_compat_hooks();
			rw_cloudd_register_add_image_if_needed();
		} else if (is_pcs_sync) {
			rw_install_nserror_diag_hooks();
		}
		if (g_is_cloudd || is_pcs_sync ||
		    rw_store_should_log_boot_banner(false, false, g_store_verbose)) {
			rw_format_boot_hooks(hooks_buf, sizeof(hooks_buf));
			rw_log("redwood_store[%s]: loaded (icloud_kc_only=1 kc=1 cloudd_compat=%d hooks=%s)\n",
			    g_proc, g_is_cloudd ? 1 : 0, hooks_buf);
		}
		return;
	}
	if (g_is_apsd) {
		g_needs_kc_compat = true;
		install_akd_kc_hooks();
		install_apsd_hooks();
		if (rw_store_should_log_boot_banner(false, false, g_store_verbose)) {
			rw_format_boot_hooks(hooks_buf, sizeof(hooks_buf));
			rw_log("redwood_store[apsd]: loaded (apsd_standalone=1 kc=1 hooks=%s)\n", hooks_buf);
		}
		return;
	}
	if (g_is_passd) {
		rw_install_all_objc_hooks();
		install_fp_ipc_hooks();
		if (rw_store_should_log_boot_banner(false, false, g_store_verbose)) {
			rw_format_boot_hooks(hooks_buf, sizeof(hooks_buf));
			rw_log("redwood_store[passd]: loaded (passd_finance_cloud_guard=1 hooks=%s)\n", hooks_buf);
		}
		if (!rw_store_hooks_complete_for_proc()) {
			install_bundle_rehook();
			rw_register_add_image_cb();
		}
		return;
	}
	if (g_is_fp_guard_only) {
		rw_install_all_objc_hooks();
		install_fp_ipc_hooks();
		if (rw_store_should_log_boot_banner(false, false, g_store_verbose)) {
			rw_format_boot_hooks(hooks_buf, sizeof(hooks_buf));
			rw_log("redwood_store[%s]: loaded (fp_guard_only=1 hooks=%s)\n", g_proc, hooks_buf);
		}
		if (!rw_store_hooks_complete_for_proc()) {
			install_bundle_rehook();
			rw_register_add_image_cb();
		}
		return;
	}
	if (g_is_preferences) {
		rw_install_nserror_diag_hooks();
		rw_install_preferences_reach_diag();
		rw_install_all_objc_hooks();
		rw_format_boot_hooks(hooks_buf, sizeof(hooks_buf));
		rw_log("redwood_store[Preferences]: loaded (aa_anisette_only=1 hooks=%s)\n", hooks_buf);
		if (!rw_store_hooks_complete_for_proc()) {
			install_bundle_rehook();
			rw_register_add_image_cb();
		}
		return;
	}
	if (g_is_appleaccountd) {
		rw_install_nserror_diag_hooks();
	}
	g_is_store_proc = g_is_appstore || g_is_accountsd || g_is_ams_ui_proc ||
	    strcmp(g_proc, "appstored") == 0 ||
	    strcmp(g_proc, "amsaccountsd") == 0 ||
	    strcmp(g_proc, "amsengagementd") == 0 ||
	    strcmp(g_proc, "storekitd") == 0 ||
	    strcmp(g_proc, "jetpackassetd") == 0 ||
	    strcmp(g_proc, "itunesstored") == 0;
	if (rw_store_proc_needs_storefront(g_is_store_proc) || g_is_akd || g_is_appleaccountd) {
		rw_load_storefront();
	}
	g_needs_kc_compat = g_is_akd || g_is_accountsd || g_is_appleaccountd ||
	    g_is_appstore || g_is_ams_ui_proc || g_is_authkit_ui ||
	    strcmp(g_proc, "itunesstored") == 0 ||
	    strcmp(g_proc, "appstored") == 0 ||
	    strcmp(g_proc, "amsaccountsd") == 0 ||
	    strcmp(g_proc, "amsengagementd") == 0 ||
	    strcmp(g_proc, "storekitd") == 0;

	rw_install_store_crash_diag();
	rw_install_all_objc_hooks();
	if (g_is_authkit_ui || strcmp(g_proc, "familycircled") == 0) {
		install_http3_session_hooks();
	}
	if (g_wants_vfx) {
		try_hook_metal_vfx();
	}
	install_akd_kc_hooks();
	install_fp_ipc_hooks();
	install_store_compat_mg_hooks();
	if (rw_store_should_log_boot_banner(g_is_appstored, g_is_appstore, g_store_verbose) ||
	    rw_store_should_tee_appstore_diag()) {
		rw_format_boot_hooks(hooks_buf, sizeof(hooks_buf));
		NSString *bootSf = rw_get_storefront();
		rw_log("redwood_store[%s]: loaded (store=%d appstore=%d akd=%d kc=%d sf=%s hooks=%s)\n",
		    g_proc, g_is_store_proc ? 1 : 0, g_is_appstore ? 1 : 0, g_is_akd ? 1 : 0,
		    g_needs_kc_compat ? 1 : 0, bootSf.UTF8String != NULL ? bootSf.UTF8String : DEFAULT_STOREFRONT,
		    hooks_buf);
	}
	if (!rw_store_hooks_complete_for_proc() || g_wants_vfx) {
		install_bundle_rehook();
		rw_register_add_image_cb();
	}
}
