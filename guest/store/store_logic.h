// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * store_logic.h -- Pure-C helpers for inject_store26.m (shared with host unit tests).
 *
 * Kept strictly C99/C++20-compatible with zero Objective-C or UIKit dependencies so
 * host tests can compile and sanitize every decision helper with ASan/UBSan.
 */
#ifndef RW_STORE_LOGIC_H
#define RW_STORE_LOGIC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

static inline bool
rw_ams_reg_should_arm_cooldown(bool is_amsacct_reg, long http_st, long ams_http_st)
{
	return is_amsacct_reg && (http_st >= 500L || ams_http_st >= 500L);
}

static inline bool
rw_storefront_is_valid(const char *sf)
{
	if (sf == NULL || sf[0] == '\0') {
		return false;
	}
	size_t digits = 0u;
	size_t len = 0u;
	bool in_prefix = true;
	for (; sf[len] != '\0'; len++) {
		unsigned char c = (unsigned char)sf[len];
		if (len >= 63u || c <= 0x20u || c >= 0x7fu) {
			return false;
		}
		if (in_prefix) {
			if (c >= '0' && c <= '9') {
				digits++;
			} else if (c == '-' || c == ',') {
				in_prefix = false;
			} else {
				return false;
			}
		}
	}
	return digits >= 5u && digits <= 10u;
}

static inline uint64_t
rw_storefront_extract_country_id(const char *sf)
{
	if (!rw_storefront_is_valid(sf)) {
		return 0ULL;
	}
	uint64_t val = 0ULL;
	for (size_t i = 0u; sf[i] != '\0'; i++) {
		unsigned char c = (unsigned char)sf[i];
		if (c >= '0' && c <= '9') {
			val = val * 10ULL + (uint64_t)(c - '0');
		} else {
			break;
		}
	}
	return val;
}

static inline bool
rw_storefront_country_differs(const char *a, const char *b)
{
	uint64_t ca = rw_storefront_extract_country_id(a);
	uint64_t cb = rw_storefront_extract_country_id(b);
	return ca != 0ULL && cb != 0ULL && ca != cb;
}

static inline bool
rw_storefront_should_override(const char *candidate, const char *synced, bool has_synced)
{
	if (!rw_storefront_is_valid(candidate)) {
		return rw_storefront_is_valid(synced);
	}
	if (has_synced && rw_storefront_is_valid(synced) &&
	    rw_storefront_country_differs(candidate, synced)) {
		return true;
	}
	return false;
}

static inline bool
rw_is_account_change_notif_name(const char *name)
{
	if (name == NULL || name[0] == '\0') {
		return false;
	}
	if (strcmp(name, "ACAccountStoreDidChangeNotification") == 0 ||
	    strcmp(name, "ACDAccountStoreDidChangeNotification") == 0 ||
	    strcmp(name, "AMSAccountStoreDidChangeNotification") == 0 ||
	    strcmp(name, "AMSActiveiTunesAccountDidChangeNotification") == 0) {
		return true;
	}
	return strncmp(name, "ACAccountStoreDidChange", 23u) == 0 ||
	       (strstr(name, "Account") != NULL && strstr(name, "DidChange") != NULL &&
	        (strncmp(name, "AC", 2u) == 0 || strncmp(name, "AMS", 3u) == 0));
}

#define RW_ACCT_NOTIF_DEDUP_SLOTS 16u

typedef struct {
	char name[96];
	char type_id[64];
	char acct_id[64];
	char storefront[64];
	uint64_t dsid;
	uint64_t seq;
	int64_t last_ms;
	bool used;
} rw_acct_notif_dedup_entry_t;

typedef struct {
	rw_acct_notif_dedup_entry_t entries[RW_ACCT_NOTIF_DEDUP_SLOTS];
	uint64_t clock;
} rw_acct_notif_dedup_state_t;

static inline void
rw_store_copy_cstr(char *dst, size_t cap, const char *src)
{
	if (dst == NULL || cap == 0u) {
		return;
	}
	if (src == NULL) {
		dst[0] = '\0';
		return;
	}
	size_t i = 0u;
	for (; i + 1u < cap && src[i] != '\0'; i++) {
		dst[i] = src[i];
	}
	dst[i] = '\0';
}

static inline bool
rw_acct_notif_should_drop(
    rw_acct_notif_dedup_state_t *st,
    bool is_appstore,
    const char *name,
    const char *type_id,
    const char *acct_id,
    uint64_t dsid,
    const char *storefront,
    int64_t now_ms,
    int64_t window_ms)
{
	if (st == NULL || !is_appstore || !rw_is_account_change_notif_name(name)) {
		return false;
	}
	const char *eff_type = (type_id != NULL && type_id[0] != '\0') ? type_id : "*";
	const char *eff_acct = (dsid == 0ULL && acct_id != NULL && acct_id[0] != '\0') ? acct_id : "*";
	const char *eff_sf = (storefront != NULL && storefront[0] != '\0') ? storefront : "*";

	char k_name[96];
	char k_type[64];
	char k_acct[64];
	char k_sf[64];
	rw_store_copy_cstr(k_name, sizeof(k_name), name);
	rw_store_copy_cstr(k_type, sizeof(k_type), eff_type);
	rw_store_copy_cstr(k_acct, sizeof(k_acct), eff_acct);
	uint64_t sf_country = rw_storefront_extract_country_id(eff_sf);
	if (sf_country > 0ULL) {
		snprintf(k_sf, sizeof(k_sf), "%llu", (unsigned long long)sf_country);
	} else {
		rw_store_copy_cstr(k_sf, sizeof(k_sf), eff_sf);
	}

	size_t free_idx = RW_ACCT_NOTIF_DEDUP_SLOTS;
	size_t lru_idx = RW_ACCT_NOTIF_DEDUP_SLOTS;
	for (size_t i = 0u; i < RW_ACCT_NOTIF_DEDUP_SLOTS; i++) {
		rw_acct_notif_dedup_entry_t *e = &st->entries[i];
		if (!e->used) {
			if (free_idx == RW_ACCT_NOTIF_DEDUP_SLOTS) {
				free_idx = i;
			}
			continue;
		}
		if (e->dsid == dsid &&
		    strcmp(e->name, k_name) == 0 &&
		    strcmp(e->type_id, k_type) == 0 &&
		    strcmp(e->acct_id, k_acct) == 0 &&
		    strcmp(e->storefront, k_sf) == 0) {
			st->clock++;
			e->seq = st->clock;
			if (window_ms > 0LL && now_ms >= e->last_ms &&
			    (now_ms - e->last_ms) < window_ms) {
				return true;
			}
			e->last_ms = now_ms;
			return false;
		}
		if (lru_idx == RW_ACCT_NOTIF_DEDUP_SLOTS ||
		    e->seq < st->entries[lru_idx].seq ||
		    (e->seq == st->entries[lru_idx].seq && e->last_ms < st->entries[lru_idx].last_ms)) {
			lru_idx = i;
		}
	}

	size_t target_idx = (free_idx < RW_ACCT_NOTIF_DEDUP_SLOTS) ? free_idx : lru_idx;
	rw_acct_notif_dedup_entry_t *dst = &st->entries[target_idx];
	rw_store_copy_cstr(dst->name, sizeof(dst->name), k_name);
	rw_store_copy_cstr(dst->type_id, sizeof(dst->type_id), k_type);
	rw_store_copy_cstr(dst->acct_id, sizeof(dst->acct_id), k_acct);
	rw_store_copy_cstr(dst->storefront, sizeof(dst->storefront), k_sf);
	dst->dsid = dsid;
	dst->last_ms = now_ms;
	st->clock++;
	dst->seq = st->clock;
	dst->used = true;
	return false;
}

static inline bool
rw_class_name_is_commerce_dialog_handler(const char *cls_name)
{
	return cls_name != NULL && strstr(cls_name, "CommerceDialogHandler") != NULL;
}

static inline bool
rw_is_vc_not_in_window_err(const char *domain, long code)
{
	if (domain == NULL || code != 1L) {
		return false;
	}
	return strstr(domain, "ViewControllerNotInWindowHierarchyError") != NULL;
}

static inline bool
rw_proc_wants_store_image_rehook(const char *base)
{
	if (base == NULL || base[0] == '\0') {
		return false;
	}
	return strcmp(base, "AppStoreKit") == 0 ||
	       strcmp(base, "AppStoreKitInternal") == 0 ||
	       strcmp(base, "AppStoreComponents") == 0 ||
	       strcmp(base, "StoreKit") == 0 ||
	       strcmp(base, "FamilyCircle") == 0 ||
	       strcmp(base, "JetEngine") == 0;
}

static inline bool
rw_storefront_should_sync(const char *prev, const char *next, bool already_synced)
{
	if (!rw_storefront_is_valid(next)) {
		return false;
	}
	if (!already_synced) {
		return true;
	}
	return rw_storefront_country_differs(prev, next);
}

static inline bool
rw_auth_native_should_arm_429_cooldown(
    bool is_accountsd,
    bool is_auth_native,
    long http_st,
    long ams_http_st)
{
	return is_accountsd && is_auth_native && (http_st == 429L || ams_http_st == 429L);
}

static inline bool
rw_auth_native_should_skip_silent(
    bool is_accountsd,
    bool is_auth_native,
    bool is_silent,
    int64_t now_ms,
    int64_t cooldown_until_ms)
{
	if (!is_accountsd || !is_auth_native || !is_silent) {
		return false;
	}
	return cooldown_until_ms > 0LL && now_ms < cooldown_until_ms;
}

#define RW_ERR_WALK_MAX_DEPTH 4

static inline bool
rw_err_walk_depth_allowed(int depth)
{
	return depth >= 0 && depth <= RW_ERR_WALK_MAX_DEPTH;
}

static inline int
rw_store_ascii_tolower(int c)
{
	return (c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c;
}

static inline bool
rw_store_str_eq_ci(const char *a, const char *b)
{
	if (a == NULL || b == NULL) {
		return false;
	}
	while (*a != '\0' && *b != '\0') {
		if (rw_store_ascii_tolower((unsigned char)*a) !=
		    rw_store_ascii_tolower((unsigned char)*b)) {
			return false;
		}
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

static inline bool
rw_store_has_prefix_ci(const char *s, const char *pfx)
{
	if (s == NULL || pfx == NULL) {
		return false;
	}
	while (*pfx != '\0') {
		if (*s == '\0' ||
		    rw_store_ascii_tolower((unsigned char)*s) !=
		    rw_store_ascii_tolower((unsigned char)*pfx)) {
			return false;
		}
		s++;
		pfx++;
	}
	return true;
}

static inline bool
rw_diag_is_tok_char(uint8_t c)
{
	return (c >= '0' && c <= '9') ||
	       (c >= 'a' && c <= 'z') ||
	       (c >= 'A' && c <= 'Z') ||
	       c == '.' || c == '_' || c == '+' || c == '-' || c == '@';
}

/*
 * Sanitize raw HTTP response bytes into a bounded, zero-PII ASCII head snippet.
 * Strips control/non-ASCII bytes, collapses spaces, and redacts emails, >=10-digit
 * numbers, and long (>=24 char) mixed/token strings with "<R>".
 */
static inline void
rw_diag_sanitize_ascii_head(
    const uint8_t *src,
    size_t src_len,
    char *out,
    size_t cap,
    size_t max_chars)
{
	if (out == NULL || cap == 0u) {
		return;
	}
	out[0] = '\0';
	if (src == NULL || src_len == 0u || cap < 2u || max_chars == 0u) {
		return;
	}
	size_t limit = cap - 1u;
	if (max_chars < limit) {
		limit = max_chars;
	}
	size_t opos = 0u;
	size_t i = 0u;
	bool last_space = true;

	while (i < src_len && opos < limit) {
		uint8_t c = src[i];
		if (c <= 0x20u || c >= 0x7fu) {
			if (!last_space && opos < limit) {
				out[opos++] = ' ';
				last_space = true;
			}
			i++;
			continue;
		}
		if (!rw_diag_is_tok_char(c)) {
			out[opos++] = (char)c;
			last_space = false;
			i++;
			continue;
		}
		size_t t0 = i;
		size_t digits = 0u;
		size_t letters = 0u;
		bool has_at = false;
		while (i < src_len && rw_diag_is_tok_char(src[i])) {
			uint8_t tc = src[i];
			if (tc >= '0' && tc <= '9') {
				digits++;
			} else if ((tc >= 'a' && tc <= 'z') || (tc >= 'A' && tc <= 'Z')) {
				letters++;
			} else if (tc == '@') {
				has_at = true;
			}
			i++;
		}
		size_t tlen = i - t0;
		bool email_like = has_at && tlen >= 3u && src[t0] != '@' && src[i - 1u] != '@';
		bool long_digits = digits >= 10u;
		bool long_token = (tlen >= 24u && digits > 0u && letters > 0u) || tlen >= 32u;
		if (email_like || long_digits || long_token) {
			if (opos + 3u > limit) {
				break;
			}
			out[opos++] = '<';
			out[opos++] = 'R';
			out[opos++] = '>';
			last_space = false;
		} else {
			for (size_t j = 0u; j < tlen && opos < limit; j++) {
				out[opos++] = (char)src[t0 + j];
			}
			last_space = false;
		}
	}
	while (opos > 0u && out[opos - 1u] == ' ') {
		opos--;
	}
	out[opos] = '\0';
}

static inline bool
rw_path_is_purchase_or_history_c(const char *path)
{
	if (path == NULL || path[0] == '\0') {
		return false;
	}
	return strcmp(path, "/WebObjects/MZBuy.woa/wa/buyProduct") == 0 ||
	       strcmp(path, "/WebObjects/MZFinance.woa/wa/buyProduct") == 0 ||
	       strstr(path, "purchaseHistory") != NULL ||
	       strstr(path, "viewPurchased") != NULL ||
	       strstr(path, "library") != NULL ||
	       strstr(path, "entitlement") != NULL ||
	       strstr(path, "MZPurchaseDaap") != NULL;
}

static inline const char *
rw_auth_native_mode_label(int mode)
{
	switch (mode) {
	case 0: return "off";
	case 1: return "fast";
	case 2: return "itunes-ua";
	case 3: return "mac-pet";
	case 4: return "configurator";
	default: return "unknown";
	}
}

static inline bool
rw_auth_native_is_imd_header(const char *name)
{
	if (name == NULL || name[0] == '\0') {
		return false;
	}
	return rw_store_has_prefix_ci(name, "X-Apple-I-MD") ||
	       rw_store_str_eq_ci(name, "X-Apple-I-SRL-NO") ||
	       rw_store_str_eq_ci(name, "X-Apple-I-Client-Time") ||
	       rw_store_str_eq_ci(name, "X-Apple-I-TimeZone") ||
	       rw_store_str_eq_ci(name, "X-Apple-Locale");
}

static inline bool
rw_auth_native_is_amd_header(const char *name)
{
	if (name == NULL || name[0] == '\0') {
		return false;
	}
	return rw_store_has_prefix_ci(name, "X-Apple-AMD") ||
	       rw_store_str_eq_ci(name, "X-Apple-MD") ||
	       rw_store_str_eq_ci(name, "X-Apple-MD-M");
}

static inline bool
rw_auth_native_is_adi_header(const char *name)
{
	return rw_auth_native_is_imd_header(name) || rw_auth_native_is_amd_header(name);
}

static inline int
rw_store_hex_nibble(unsigned char c)
{
	if (c >= '0' && c <= '9') return (int)(c - '0');
	if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
	if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
	return -1;
}

static inline size_t
rw_store_extract_hex(const char *raw, char out[41])
{
	if (out != NULL) {
		out[0] = '\0';
	}
	if (raw == NULL || out == NULL) {
		return 0u;
	}
	size_t n = 0u;
	for (size_t i = 0u; raw[i] != '\0'; i++) {
		if (i >= 64u) {
			out[0] = '\0';
			return 0u;
		}
		unsigned char c = (unsigned char)raw[i];
		if (c == '-' || c == ':') {
			continue;
		}
		int v = rw_store_hex_nibble(c);
		if (v < 0 || n >= 40u) {
			out[0] = '\0';
			return 0u;
		}
		out[n++] = (char)(v < 10 ? ('0' + v) : ('a' + (v - 10)));
	}
	out[n] = '\0';
	return n;
}

static inline bool
rw_dd_guids_hex_equal(const char *a, const char *b)
{
	char ha[41];
	char hb[41];
	size_t na = rw_store_extract_hex(a, ha);
	size_t nb = rw_store_extract_hex(b, hb);
	return na > 0u && na == nb && memcmp(ha, hb, na) == 0;
}

/*
 * Choose the GUID sent on DownloadDispatch requests so it ALWAYS matches the
 * hardware GUID used to generate kbsync (avoiding 24-hex UDID vs 12-hex store_guid mismatch).
 */
static inline const char *
rw_dd_select_eff_guid(const char *guid_src, const char *win_buy_guid_raw, const char *kbsync_guid)
{
	if (guid_src != NULL && strcmp(guid_src, "store_guid") != 0 &&
	    win_buy_guid_raw != NULL && win_buy_guid_raw[0] != '\0' &&
	    kbsync_guid != NULL && rw_dd_guids_hex_equal(win_buy_guid_raw, kbsync_guid)) {
		return win_buy_guid_raw;
	}
	return (kbsync_guid != NULL && kbsync_guid[0] != '\0') ? kbsync_guid : "";
}

static inline bool
rw_fp_diag_proc_match(const char *proc)
{
	if (proc == NULL || proc[0] == '\0') {
		return false;
	}
	return strcmp(proc, "fileproviderd") == 0 ||
	       strcmp(proc, "LocalStorageFileProvider") == 0 ||
	       strcmp(proc, "com.apple.DocumentManager.Service") == 0 ||
	       strcmp(proc, "Files") == 0 ||
	       strcmp(proc, "iCloudDriveFileProvider") == 0 ||
	       strcmp(proc, "com.apple.CloudDocs.iCloudDriveFileProvider") == 0;
}

typedef enum {
	RW_DSID_SRC_NONE = -1,
	RW_DSID_SRC_TOP_LEVEL = 0,
	RW_DSID_SRC_ACCT_INFO_DS_PERSON_ID = 1,
	RW_DSID_SRC_ACCT_INFO_PERSON_ID = 2,
	RW_DSID_SRC_REQ_X_DSID = 3,
} rw_dsid_source_t;

static inline bool
rw_dsid_is_valid(uint64_t dsid)
{
	return dsid > 0ULL && dsid != UINT64_MAX && dsid != (UINT64_MAX - 1ULL);
}

static inline bool
rw_dsid_parse_strict(const char *s, uint64_t *out)
{
	if (out != NULL) {
		*out = 0ULL;
	}
	if (s == NULL || s[0] < '0' || s[0] > '9') {
		return false;
	}
	uint64_t val = 0ULL;
	for (size_t i = 0u; s[i] != '\0'; i++) {
		unsigned char c = (unsigned char)s[i];
		if (i >= 20u || c < '0' || c > '9') {
			return false;
		}
		uint64_t d = (uint64_t)(c - '0');
		if (val > (UINT64_MAX - d) / 10ULL) {
			return false;
		}
		val = val * 10ULL + d;
	}
	if (!rw_dsid_is_valid(val)) {
		return false;
	}
	if (out != NULL) {
		*out = val;
	}
	return true;
}

static inline uint64_t
rw_dsid_resolve_candidates(
    uint64_t top_dsid,
    uint64_t acct_info_ds_person_id,
    uint64_t acct_info_person_id,
    uint64_t req_x_dsid,
    bool *needs_backfill_out,
    int *source_out)
{
	if (needs_backfill_out != NULL) {
		*needs_backfill_out = false;
	}
	if (source_out != NULL) {
		*source_out = (int)RW_DSID_SRC_NONE;
	}
	if (rw_dsid_is_valid(top_dsid)) {
		if (source_out != NULL) {
			*source_out = (int)RW_DSID_SRC_TOP_LEVEL;
		}
		return top_dsid;
	}
	if (rw_dsid_is_valid(acct_info_ds_person_id)) {
		if (needs_backfill_out != NULL) {
			*needs_backfill_out = true;
		}
		if (source_out != NULL) {
			*source_out = (int)RW_DSID_SRC_ACCT_INFO_DS_PERSON_ID;
		}
		return acct_info_ds_person_id;
	}
	if (rw_dsid_is_valid(acct_info_person_id)) {
		if (needs_backfill_out != NULL) {
			*needs_backfill_out = true;
		}
		if (source_out != NULL) {
			*source_out = (int)RW_DSID_SRC_ACCT_INFO_PERSON_ID;
		}
		return acct_info_person_id;
	}
	if (rw_dsid_is_valid(req_x_dsid)) {
		if (needs_backfill_out != NULL) {
			*needs_backfill_out = true;
		}
		if (source_out != NULL) {
			*source_out = (int)RW_DSID_SRC_REQ_X_DSID;
		}
		return req_x_dsid;
	}
	return 0ULL;
}

static inline bool
rw_auth_native_configurator_allowed(bool has_password, bool is_silent, long cred_source)
{
	return has_password && !is_silent && cred_source == 0L;
}

/*
 * Mode values match rw_auth_native_mode_t (3=mac-pet, 4=configurator).
 * Configurator MZFinance.woa/wa/authenticate/ only accepts credentialSource=0
 * non-silent password requests; PET (credentialSource=5) or silent auth falls
 * back to mac-pet so ADI headers and PET payloads are not stripped.
 */
static inline int
rw_auth_native_resolve_effective_mode(
    int mode,
    bool has_password,
    bool is_silent,
    long cred_source,
    bool *downgraded_out)
{
	if (downgraded_out != NULL) {
		*downgraded_out = false;
	}
	if (mode == 4 && !rw_auth_native_configurator_allowed(has_password, is_silent, cred_source)) {
		if (downgraded_out != NULL) {
			*downgraded_out = true;
		}
		return 3;
	}
	return mode;
}

static inline int
rw_auth_native_select_mode(
    int raw_mode,
    bool has_password,
    bool is_silent,
    long cred_source,
    bool *promoted_out,
    bool *downgraded_out)
{
	if (promoted_out != NULL) {
		*promoted_out = false;
	}
	return rw_auth_native_resolve_effective_mode(
	    raw_mode, has_password, is_silent, cred_source, downgraded_out);
}

static inline bool
rw_auth_is_buy_host_ci(const char *host)
{
	if (host == NULL || host[0] == '\0') {
		return false;
	}
	if (rw_store_str_eq_ci(host, "buy.itunes.apple.com")) {
		return true;
	}
	if (rw_store_ascii_tolower((unsigned char)host[0]) != 'p') {
		return false;
	}
	size_t i = 1u;
	size_t digits = 0u;
	while (host[i] >= '0' && host[i] <= '9') {
		digits++;
		if (digits > 4u) {
			return false;
		}
		i++;
	}
	return digits >= 1u && rw_store_str_eq_ci(host + i, "-buy.itunes.apple.com");
}

static inline bool
rw_auth_is_configurator_auth_path(const char *path)
{
	if (path == NULL) {
		return false;
	}
	return strcmp(path, "/WebObjects/MZFinance.woa/wa/authenticate/") == 0 ||
	       strcmp(path, "/WebObjects/MZFinance.woa/wa/authenticate") == 0;
}

static inline bool
rw_auth_is_native_auth_path(const char *path)
{
	if (path == NULL) {
		return false;
	}
	return strcmp(path, "/auth/v1/native") == 0 ||
	       strcmp(path, "/auth/v1/native/fast") == 0;
}

static inline bool
rw_auth_configurator_redirect_allowed(const char *url)
{
	if (url == NULL || !rw_store_has_prefix_ci(url, "https://")) {
		return false;
	}
	size_t len = strlen(url);
	if (len <= 12u || len > 2048u) {
		return false;
	}
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)url[i];
		if (c <= 0x20u || c >= 0x7fu || c == '\\' || c == '#') {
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
	if (hlen == 0u || hlen >= 128u || *h1 != '/') {
		return false;
	}
	char host[128];
	memcpy(host, h0, hlen);
	host[hlen] = '\0';
	if (!rw_auth_is_buy_host_ci(host)) {
		return false;
	}
	const char *p0 = h1;
	const char *p1 = p0;
	while (*p1 != '\0' && *p1 != '?') {
		if (*p1 == '%') {
			return false;
		}
		p1++;
	}
	size_t plen = (size_t)(p1 - p0);
	if (plen == 0u || plen >= 128u) {
		return false;
	}
	char path[128];
	memcpy(path, p0, plen);
	path[plen] = '\0';
	return rw_auth_is_configurator_auth_path(path);
}

static inline bool
rw_auth_redirect_should_preserve_post(
    long http_status,
    const char *orig_method,
    bool has_body,
    const char *new_url)
{
	if (http_status != 301L && http_status != 302L && http_status != 303L &&
	    http_status != 307L && http_status != 308L) {
		return false;
	}
	if (!has_body || !rw_store_str_eq_ci(orig_method, "POST")) {
		return false;
	}
	return rw_auth_configurator_redirect_allowed(new_url);
}

static inline bool
rw_auth_configurator_is_shield_decoy(
    long http_st,
    bool has_responding_instance,
    bool has_location)
{
	if (has_responding_instance) {
		return false;
	}
	return http_st == 204L || http_st == 301L ||
	       (http_st == 302L && !has_location) ||
	       http_st == 403L || http_st == 404L || http_st == 503L;
}

static inline bool
rw_auth_configurator_normalize_redirect_url(const char *url, char *out, size_t cap)
{
	if (!rw_auth_configurator_redirect_allowed(url) || out == NULL || cap == 0u) {
		return false;
	}
	const char *scheme = strstr(url, "://");
	if (scheme == NULL) {
		return false;
	}
	const char *path_start = strchr(scheme + 3u, '/');
	if (path_start == NULL) {
		return false;
	}
	const char *path_end = path_start;
	while (*path_end != '\0' && *path_end != '?' && *path_end != '#') {
		path_end++;
	}
	static const char kAuthNoSlash[] = "/WebObjects/MZFinance.woa/wa/authenticate";
	size_t target_len = sizeof(kAuthNoSlash) - 1u;
	if ((size_t)(path_end - path_start) != target_len ||
	    strncmp(path_start, kAuthNoSlash, target_len) != 0) {
		return false;
	}
	size_t prefix_len = (size_t)(path_end - url);
	size_t tail_len = strlen(path_end);
	if (prefix_len + 1u + tail_len + 1u > cap) {
		return false;
	}
	memcpy(out, url, prefix_len);
	out[prefix_len] = '/';
	memcpy(out + prefix_len + 1u, path_end, tail_len + 1u);
	return true;
}

static inline bool
rw_is_mzpurchase_daap_url(const char *host, const char *path)
{
	if (host == NULL || host[0] == '\0' || path == NULL) {
		return false;
	}
	static const char kSuffix[] = ".itunes.apple.com";
	size_t hlen = strlen(host);
	size_t slen = sizeof(kSuffix) - 1u;
	if (hlen <= slen || !rw_store_str_eq_ci(host + (hlen - slen), kSuffix)) {
		return false;
	}
	static const char kDaap[] = "/WebObjects/MZPurchaseDaap.woa";
	size_t dlen = sizeof(kDaap) - 1u;
	return strncmp(path, kDaap, dlen) == 0 && (path[dlen] == '\0' || path[dlen] == '/');
}

static inline bool
rw_fp_sanitize_path_tail(const char *path, char *out, size_t cap)
{
	if (out == NULL || cap == 0u) {
		return false;
	}
	out[0] = '\0';
	if (path == NULL || path[0] == '\0') {
		snprintf(out, cap, "nil");
		return false;
	}
	size_t len = strlen(path);
	while (len > 0u && path[len - 1u] == '/') {
		len--;
	}
	if (len == 0u) {
		snprintf(out, cap, "/");
		return true;
	}
	size_t slash_count = 0u;
	size_t start = len;
	while (start > 0u) {
		if (path[start - 1u] == '/') {
			slash_count++;
			if (slash_count >= 2u) {
				break;
			}
		}
		start--;
	}
	size_t pos = 0u;
	for (size_t i = start; i < len && pos + 1u < cap; i++) {
		unsigned char c = (unsigned char)path[i];
		out[pos++] = (c >= 0x20u && c < 0x7fu && c != '"' && c != '\\') ? (char)c : '_';
	}
	out[pos] = '\0';
	return pos > 0u;
}

static inline bool
rw_fp_is_interesting_xattr_err(int err_no)
{
	return err_no == 93 || err_no == 61 || err_no == 45 || err_no == 95;
}

static inline bool
rw_fp_is_bplist_magic(const uint8_t *buf, size_t len)
{
	return buf != NULL && len >= 8u && memcmp(buf, "bplist00", 8u) == 0;
}

static inline bool
rw_dd_dialog_kind_eligible(const char *kind, bool has_ok_buy_action)
{
	if (kind != NULL &&
	    (strcmp(kind, "authorization") == 0 || strcmp(kind, "paymentSheet") == 0)) {
		return true;
	}
	return has_ok_buy_action;
}

static inline bool
rw_dd_should_fallback_native_buy_dialog_ex(
    bool is_appstored,
    bool in_dd_fetch,
    bool has_songs,
    bool has_auth_dialog,
    bool req_has_authed,
    bool dlg_is_free,
    bool has_cached_cfg_session,
    bool already_tried)
{
	if (!is_appstored || in_dd_fetch || has_songs || !has_auth_dialog || already_tried) {
		return false;
	}
	if (req_has_authed) {
		return true;
	}
	return dlg_is_free && has_cached_cfg_session;
}

static inline bool
rw_dd_should_fallback_native_buy_dialog(
    bool is_appstored,
    bool in_dd_fetch,
    bool has_songs,
    bool has_auth_dialog,
    bool req_has_authed,
    bool already_tried)
{
	return rw_dd_should_fallback_native_buy_dialog_ex(
	    is_appstored, in_dd_fetch, has_songs, has_auth_dialog,
	    req_has_authed, false, false, already_tried);
}

static inline bool
rw_dd_fallback_buy_succeeded(long http_status, size_t songs_count, long plist_status)
{
	return http_status == 200L && songs_count > 0u &&
	       (plist_status == 0L || plist_status == -1L);
}

static inline bool
rw_dd_should_inject_recent_pet(
    bool is_appstored_buy,
    bool has_authed,
    const char *recent_pet,
    const char *orig_xtok,
    const char *preauth_xtok)
{
	if (!is_appstored_buy || !has_authed || recent_pet == NULL || recent_pet[0] == '\0') {
		return false;
	}
	if (orig_xtok == NULL || orig_xtok[0] == '\0') {
		return true;
	}
	if (preauth_xtok != NULL && preauth_xtok[0] != '\0' &&
	    strcmp(orig_xtok, preauth_xtok) == 0 && strcmp(orig_xtok, recent_pet) != 0) {
		return true;
	}
	return false;
}

static inline bool
rw_dd_should_prefer_recent_pet_fallback(const char *recent_pet, const char *orig_xtok)
{
	if (recent_pet == NULL || recent_pet[0] == '\0') {
		return false;
	}
	return orig_xtok == NULL || orig_xtok[0] == '\0' || strcmp(orig_xtok, recent_pet) != 0;
}

static inline size_t
rw_dd_collect_fallback_tokens(
    const char *pre_orig,
    const char *req_xtok,
    const char *recent_pet,
    const char *sec_tok,
    const char *out_tok[4],
    const char *out_src[4])
{
	const char *cands[4] = { pre_orig, req_xtok, recent_pet, sec_tok };
	const char *srcs[4]  = { "pre_orig", "req_xtok", "ps_pet", "sec_tok" };
	size_t n = 0u;
	for (size_t i = 0u; i < 4u; i++) {
		if (cands[i] == NULL || cands[i][0] == '\0') {
			continue;
		}
		bool dup = false;
		for (size_t j = 0u; j < n; j++) {
			if (strcmp(out_tok[j], cands[i]) == 0) {
				dup = true;
				break;
			}
		}
		if (!dup) {
			out_tok[n] = cands[i];
			out_src[n] = srcs[i];
			n++;
		}
	}
	return n;
}

static inline size_t
rw_dd_collect_fallback_tokens_ex(
    const char *cfg_cs0,
    const char *pre_orig,
    const char *req_xtok,
    const char *recent_pet,
    const char *sec_tok,
    const char *out_tok[5],
    const char *out_src[5])
{
	const char *cands[5] = { cfg_cs0, pre_orig, req_xtok, recent_pet, sec_tok };
	const char *srcs[5]  = { "cfg_cs0", "pre_orig", "req_xtok", "ps_pet", "sec_tok" };
	size_t n = 0u;
	for (size_t i = 0u; i < 5u; i++) {
		if (cands[i] == NULL || cands[i][0] == '\0') {
			continue;
		}
		bool dup = false;
		for (size_t j = 0u; j < n; j++) {
			if (strcmp(out_tok[j], cands[i]) == 0) {
				dup = true;
				break;
			}
		}
		if (!dup) {
			out_tok[n] = cands[i];
			out_src[n] = srcs[i];
			n++;
		}
	}
	return n;
}

static inline size_t
rw_dd_utf8_char_len(const uint8_t *p)
{
	if (p == NULL) {
		return 0u;
	}
	uint8_t b0 = p[0];
	if (b0 >= 0xC2u && b0 <= 0xDFu) {
		return ((p[1] & 0xC0u) == 0x80u) ? 2u : 0u;
	}
	if (b0 == 0xE0u) {
		return (p[1] >= 0xA0u && p[1] <= 0xBFu && (p[2] & 0xC0u) == 0x80u) ? 3u : 0u;
	}
	if ((b0 >= 0xE1u && b0 <= 0xECu) || (b0 >= 0xEEu && b0 <= 0xEFu)) {
		return ((p[1] & 0xC0u) == 0x80u && (p[2] & 0xC0u) == 0x80u) ? 3u : 0u;
	}
	if (b0 == 0xEDu) {
		return (p[1] >= 0x80u && p[1] <= 0x9Fu && (p[2] & 0xC0u) == 0x80u) ? 3u : 0u;
	}
	if (b0 == 0xF0u) {
		return (p[1] >= 0x90u && p[1] <= 0xBFu && (p[2] & 0xC0u) == 0x80u &&
		        (p[3] & 0xC0u) == 0x80u) ? 4u : 0u;
	}
	if (b0 >= 0xF1u && b0 <= 0xF3u) {
		return ((p[1] & 0xC0u) == 0x80u && (p[2] & 0xC0u) == 0x80u &&
		        (p[3] & 0xC0u) == 0x80u) ? 4u : 0u;
	}
	if (b0 == 0xF4u) {
		return (p[1] >= 0x80u && p[1] <= 0x8Fu && (p[2] & 0xC0u) == 0x80u &&
		        (p[3] & 0xC0u) == 0x80u) ? 4u : 0u;
	}
	return 0u;
}

/*
 * Sanitize customerMessage / dialog text while preserving valid UTF-8 characters
 * (e.g. zh-Hans / ja / ko), collapsing control/whitespace bytes to single spaces,
 * redacting emails, URLs, >=8-digit numbers, and long tokens with "<R>", and
 * never splitting a multi-byte UTF-8 sequence at max_bytes / cap.
 */
static inline void
rw_dd_sanitize_utf8_msg(const char *raw, char *out, size_t cap, size_t max_bytes)
{
	if (out == NULL || cap == 0u) {
		return;
	}
	out[0] = '\0';
	if (raw == NULL || raw[0] == '\0') {
		if (cap >= 5u) {
			memcpy(out, "none", 5u);
		}
		return;
	}
	size_t limit = cap - 1u;
	if (max_bytes > 0u && max_bytes < limit) {
		limit = max_bytes;
	}
	size_t opos = 0u;
	bool pending_space = false;
	const uint8_t *p = (const uint8_t *)raw;

	while (*p != 0u && opos < limit) {
		if (*p <= 0x20u || *p == 0x7fu) {
			if (opos > 0u) {
				pending_space = true;
			}
			p++;
			continue;
		}
		if (*p >= 0x80u) {
			size_t clen = rw_dd_utf8_char_len(p);
			if (clen == 0u) {
				if (opos > 0u) {
					pending_space = true;
				}
				p++;
				continue;
			}
			size_t need = (pending_space && opos > 0u) ? (1u + clen) : clen;
			if (opos + need > limit) {
				break;
			}
			if (pending_space && opos > 0u) {
				out[opos++] = ' ';
			}
			pending_space = false;
			memcpy(out + opos, p, clen);
			opos += clen;
			p += clen;
			continue;
		}
		const uint8_t *t0 = p;
		size_t digits = 0u;
		size_t letters = 0u;
		size_t tok_chars = 0u;
		bool redact = false;
		while (*p >= 0x21u && *p <= 0x7eu) {
			uint8_t c = *p;
			if (c == '@' || c == '=' || c == ';' || c == '"' || c == '\'' || c == '\\') {
				redact = true;
			}
			if (c >= '0' && c <= '9') {
				digits++;
			} else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
				letters++;
			}
			tok_chars++;
			p++;
		}
		size_t tlen = (size_t)(p - t0);
		if (tlen >= 3u) {
			for (size_t j = 0u; j + 2u < tlen; j++) {
				if (t0[j] == ':' && t0[j + 1u] == '/' && t0[j + 2u] == '/') {
					redact = true;
					break;
				}
			}
		}
		bool is_mzfin_key = (tlen > 10u && strncmp((const char *)t0, "MZFinance.", 10u) == 0);
		if (!is_mzfin_key &&
		    (digits >= 8u || (tok_chars >= 20u && ((digits > 0u && letters > 0u) || tok_chars >= 24u)))) {
			redact = true;
		}
		if (pending_space && opos > 0u) {
			if (opos + 1u >= limit) {
				break;
			}
			out[opos++] = ' ';
		}
		pending_space = false;
		if (redact) {
			if (opos + 3u > limit) {
				break;
			}
			out[opos++] = '<';
			out[opos++] = 'R';
			out[opos++] = '>';
		} else {
			for (size_t j = 0u; j < tlen && opos < limit; j++) {
				out[opos++] = (char)t0[j];
			}
		}
	}
	if (opos == 0u) {
		if (cap >= 5u) {
			memcpy(out, "none", 5u);
		}
		return;
	}
	out[opos] = '\0';
}

static inline bool
rw_dd_is_forbidden_clean_header(const char *name)
{
	if (name == NULL || name[0] == '\0') {
		return false;
	}
	return rw_auth_native_is_adi_header(name) ||
	       rw_store_str_eq_ci(name, "X-Guid") ||
	       rw_store_str_eq_ci(name, "X-Apple-ActionSignature") ||
	       rw_store_str_eq_ci(name, "X-Apple-ADSID") ||
	       rw_store_str_eq_ci(name, "X-Apple-GS-Token") ||
	       rw_store_str_eq_ci(name, "X-Apple-GS-Token-Identifier");
}

static inline bool
rw_dd_fallback_license_acquired(long http_status, long plist_status, const char *jingle_doc_type)
{
	return http_status == 200L && plist_status == 0L &&
	       jingle_doc_type != NULL && strcmp(jingle_doc_type, "purchaseSuccess") == 0;
}

static inline bool
rw_cfg_auth_should_submit_cred(
    const char *apple_id,
    const char *password,
    long cred_source,
    bool is_silent)
{
	if (is_silent || apple_id == NULL || apple_id[0] == '\0' ||
	    password == NULL || password[0] == '\0') {
		return false;
	}
	if (cred_source != 0L && cred_source != -1L) {
		return false;
	}
	size_t alen = strlen(apple_id);
	size_t plen = strlen(password);
	if (alen > 256u || plen > 512u) {
		return false;
	}
	if (strncmp(password, "PET-", 4u) == 0) {
		return false;
	}
	for (size_t i = 0u; i < alen; i++) {
		unsigned char c = (unsigned char)apple_id[i];
		if (c < 0x20u || c == 0x7fu) {
			return false;
		}
	}
	for (size_t i = 0u; i < plen; i++) {
		unsigned char c = (unsigned char)password[i];
		if (c < 0x20u || c == 0x7fu) {
			return false;
		}
	}
	return true;
}

static inline bool
rw_cfg_auth_is_success(long plist_status, bool has_dsid, bool has_password_token)
{
	return plist_status == 0L && has_dsid && has_password_token;
}

static inline bool
rw_cfg_auth_is_2fa_required(long error_code, const char *failure_type, const char *customer_msg)
{
	if (error_code == -22947L) {
		return true;
	}
	return (failure_type == NULL || failure_type[0] == '\0') &&
	       customer_msg != NULL &&
	       strcmp(customer_msg, "MZFinance.BadLogin.Configurator_message") == 0;
}

static inline bool
rw_store_is_json_payload(const uint8_t *data, size_t len)
{
	if (data == NULL || len == 0u) {
		return false;
	}
	size_t i = 0u;
	while (i < len && (data[i] == ' ' || data[i] == '\t' || data[i] == '\r' || data[i] == '\n')) {
		i++;
	}
	return i < len && (data[i] == '{' || data[i] == '[');
}

static inline bool
rw_store_extract_plist_slice(
    const uint8_t *data,
    size_t len,
    size_t *off_out,
    size_t *len_out)
{
	if (off_out != NULL) {
		*off_out = 0u;
	}
	if (len_out != NULL) {
		*len_out = 0u;
	}
	if (data == NULL || len == 0u) {
		return false;
	}
	size_t i = 0u;
	while (i < len && (data[i] == ' ' || data[i] == '\t' || data[i] == '\r' || data[i] == '\n')) {
		i++;
	}
	if (i >= len) {
		return false;
	}
	if (data[i] == '<') {
		static const char k_open[] = "<plist";
		static const char k_close[] = "</plist>";
		size_t start = SIZE_MAX;
		for (size_t pos = i; pos + 6u <= len; pos++) {
			if (memcmp(data + pos, k_open, 6u) == 0 &&
			    (pos + 6u == len || data[pos + 6u] == '>' || data[pos + 6u] == ' ' ||
			     data[pos + 6u] == '\t' || data[pos + 6u] == '\r' || data[pos + 6u] == '\n')) {
				start = pos;
				break;
			}
		}
		if (start != SIZE_MAX) {
			size_t end_tag = SIZE_MAX;
			for (size_t pos = start + 6u; pos + 8u <= len; pos++) {
				if (memcmp(data + pos, k_close, 8u) == 0) {
					end_tag = pos;
				}
			}
			if (end_tag != SIZE_MAX) {
				if (off_out != NULL) {
					*off_out = start;
				}
				if (len_out != NULL) {
					*len_out = (end_tag + 8u) - start;
				}
				return true;
			}
		}
	}
	if (off_out != NULL) {
		*off_out = 0u;
	}
	if (len_out != NULL) {
		*len_out = len;
	}
	return true;
}

static inline bool
rw_store_url_is_apple_https(const char *url)
{
	if (url == NULL || !rw_store_has_prefix_ci(url, "https://")) {
		return false;
	}
	size_t len = strlen(url);
	if (len <= 10u || len > 2048u) {
		return false;
	}
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)url[i];
		if (c <= 0x20u || c >= 0x7fu || c == '\\' || c == '#') {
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
	if (hlen < 11u || hlen >= 128u) {
		return false;
	}
	char host[128];
	memcpy(host, h0, hlen);
	host[hlen] = '\0';
	static const char k_suf[] = ".apple.com";
	size_t slen = sizeof(k_suf) - 1u;
	return rw_store_str_eq_ci(host + (hlen - slen), k_suf);
}

static inline bool
rw_cfg_auth_normalize_2fa_code(const char *raw, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (raw == NULL || out == NULL || cap < 7u) {
		return false;
	}
	size_t n = 0u;
	for (const char *p = raw; *p != '\0'; p++) {
		unsigned char c = (unsigned char)*p;
		if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '-') {
			continue;
		}
		if (c < '0' || c > '9') {
			out[0] = '\0';
			return false;
		}
		if (n >= 6u) {
			out[0] = '\0';
			return false;
		}
		out[n++] = (char)c;
	}
	if (n != 6u) {
		out[0] = '\0';
		return false;
	}
	out[6] = '\0';
	return true;
}

static inline bool
rw_cfg_cookie_domain_matches(const char *host, const char *domain, bool host_only)
{
	if (host == NULL || host[0] == '\0' || domain == NULL || domain[0] == '\0') {
		return false;
	}
	if (domain[0] == '.') {
		domain++;
	}
	if (domain[0] == '\0') {
		return false;
	}
	if (rw_store_str_eq_ci(host, domain)) {
		return true;
	}
	if (host_only) {
		return false;
	}
	size_t hlen = strlen(host);
	size_t dlen = strlen(domain);
	if (hlen <= dlen + 1u) {
		return false;
	}
	return host[hlen - dlen - 1u] == '.' &&
	       rw_store_str_eq_ci(host + (hlen - dlen), domain);
}

static inline bool
rw_cfg_cookie_path_matches(const char *req_path, const char *cookie_path)
{
	if (cookie_path == NULL || cookie_path[0] == '\0') {
		return true;
	}
	if (req_path == NULL || req_path[0] == '\0') {
		return strcmp(cookie_path, "/") == 0;
	}
	size_t rlen = strlen(req_path);
	size_t clen = strlen(cookie_path);
	if (rlen < clen || strncmp(req_path, cookie_path, clen) != 0) {
		return false;
	}
	return rlen == clen || cookie_path[clen - 1u] == '/' || req_path[clen] == '/';
}

static inline bool
rw_cfg_session_restore_created_ms(
    int64_t saved_epoch_sec,
    int64_t now_epoch_sec,
    int64_t now_mono_ms,
    int64_t ttl_ms,
    int64_t *out_created_ms)
{
	if (out_created_ms != NULL) {
		*out_created_ms = 0LL;
	}
	if (saved_epoch_sec <= 0LL || now_epoch_sec <= 0LL || ttl_ms < 0LL) {
		return false;
	}
	if (ttl_ms == 0LL) {
		int64_t age_sec = (now_epoch_sec >= saved_epoch_sec) ? (now_epoch_sec - saved_epoch_sec) : 0LL;
		if (age_sec > 100000000000LL) {
			age_sec = 100000000000LL;
		}
		if (out_created_ms != NULL) {
			*out_created_ms = now_mono_ms - (age_sec * 1000LL);
		}
		return true;
	}
	int64_t age_sec = 0LL;
	if (now_epoch_sec >= saved_epoch_sec) {
		age_sec = now_epoch_sec - saved_epoch_sec;
	} else {
		/* Allow up to 1h minor backward clock adjustment without rejecting session. */
		int64_t skew = saved_epoch_sec - now_epoch_sec;
		if (skew > 3600LL) {
			return false;
		}
		age_sec = 0LL;
	}
	int64_t max_age_sec = ttl_ms / 1000LL;
	if (age_sec > max_age_sec) {
		return false;
	}
	int64_t age_ms = age_sec * 1000LL;
	if (age_ms >= ttl_ms) {
		return false;
	}
	if (out_created_ms != NULL) {
		*out_created_ms = now_mono_ms - age_ms;
	}
	return true;
}

static inline bool
rw_cfg_session_is_expired(
    int64_t now_mono_ms,
    int64_t created_ms,
    int64_t ttl_ms)
{
	if (ttl_ms <= 0LL) {
		return false;
	}
	return (now_mono_ms - created_ms) >= ttl_ms;
}

static inline bool
rw_gsa_trusted_device_already_sent(
    const char *au,
    long session_status,
    long hsc)
{
	if (au != NULL && au[0] != '\0') {
		return false;
	}
	return session_status == 409L ||
	    ((session_status == 0L || session_status == 200L) && hsc == 409L);
}

static inline const char *
rw_cfg_auth_select_hop_storefront(
    const char *req_sf,
    unsigned decoy_count)
{
	if (decoy_count >= 4u || req_sf == NULL || req_sf[0] == '\0') {
		return "143478-2,13";
	}
	return req_sf;
}

static inline bool
rw_dd_build_ent_download_url(
    const char *guid,
    char *out,
    size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (guid == NULL || out == NULL || cap == 0u) {
		return false;
	}
	size_t len = strlen(guid);
	if (len < 12u || len > 40u) {
		return false;
	}
	for (size_t i = 0u; i < len; i++) {
		unsigned char ch = (unsigned char)guid[i];
		bool is_hex = (ch >= '0' && ch <= '9') ||
		              (ch >= 'a' && ch <= 'f') ||
		              (ch >= 'A' && ch <= 'F');
		if (!is_hex) {
			return false;
		}
	}
	int n = snprintf(out, cap,
	    "https://downloaddispatch.itunes.apple.com/WebObjects/DownloadDispatch.woa/wa/ent/download?guid=%s",
	    guid);
	if (n <= 0 || (size_t)n >= cap) {
		out[0] = '\0';
		return false;
	}
	return true;
}

static inline bool
rw_dd_is_forbidden_ent_download_header(
    const char *name)
{
	if (rw_dd_is_forbidden_clean_header(name)) {
		return true;
	}
	return rw_store_str_eq_ci(name, "X-Token") ||
	       rw_store_str_eq_ci(name, "X-Apple-Client-Application") ||
	       rw_store_str_eq_ci(name, "X-Apple-Tz");
}

static inline const char *
rw_dd_clean_buy_app_ext_vrs_id(
    const char *pricing_params,
    const char *evid)
{
	if (pricing_params != NULL && strcmp(pricing_params, "STDQ") == 0) {
		return "0";
	}
	return (evid != NULL && evid[0] != '\0') ? evid : "0";
}

static inline bool
rw_dd_cfg_session_is_stale(
    long http_status,
    long plist_status,
    const char *fail_str,
    const char *keys_str)
{
	if (http_status == 401L || http_status == 403L) {
		return true;
	}
	if (plist_status == 9610L ||
	    (fail_str != NULL && strcmp(fail_str, "9610") == 0)) {
		return false;
	}
	if (plist_status == 2002L || plist_status == 2034L ||
	    plist_status == 2042L || plist_status == -5000L) {
		return true;
	}
	if (fail_str != NULL &&
	    (strcmp(fail_str, "2002") == 0 || strcmp(fail_str, "2034") == 0 ||
	     strcmp(fail_str, "2042") == 0 || strcmp(fail_str, "-5000") == 0)) {
		return true;
	}
	if (http_status == 200L && keys_str != NULL &&
	    strstr(keys_str, "dialog") != NULL &&
	    strstr(keys_str, "cancel-purchase-batch") != NULL) {
		return true;
	}
	return false;
}

#ifdef __cplusplus
}
#endif

#endif /* RW_STORE_LOGIC_H */

