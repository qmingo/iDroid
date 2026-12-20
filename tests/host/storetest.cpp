// SPDX-License-Identifier: GPL-3.0-or-later

// Host unit test of guest/store/store_logic.h and guest/store/redwood_anisette_util.h helpers:
// verifies registerSuccess cooldown arming, storefront parsing and CN/HK conflict resolution,
// AppStore account notification deduplication, CommerceDialogHandler error matching,
// depth-4 error walk bounds, zero-PII ASCII head sanitization, MZPurchaseDaap matching,
// auth_native modes/stat/read_mode_ex/ADI header classification, and DownloadDispatch GUID alignment.
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../guest/store/redwood_anisette_util.h"
#include "../../guest/store/store_logic.h"

static int failures;

static void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  } else {
    printf("ok %s\n", what);
  }
}

static void test_register_success_cooldown() {
  check(rw_ams_reg_should_arm_cooldown(true, 500L, 0L),
        "registerSuccess arms cooldown on http=500");
  check(rw_ams_reg_should_arm_cooldown(true, 503L, 503L),
        "registerSuccess arms cooldown on http=503");
  check(rw_ams_reg_should_arm_cooldown(true, 0L, 500L),
        "registerSuccess arms cooldown on http=0 + ams_http=500");
  check(rw_ams_reg_should_arm_cooldown(true, 0L, 502L),
        "registerSuccess arms cooldown on http=0 + ams_http=502");
  check(!rw_ams_reg_should_arm_cooldown(true, 200L, 0L),
        "registerSuccess does not arm cooldown on http=200");
  check(!rw_ams_reg_should_arm_cooldown(true, 401L, 401L),
        "registerSuccess does not arm cooldown on 401");
  check(!rw_ams_reg_should_arm_cooldown(false, 0L, 500L),
        "non-registerSuccess endpoint does not arm cooldown");
}

static void test_storefront_sync() {
  check(rw_storefront_is_valid("143465-19,29"), "CN storefront valid");
  check(rw_storefront_is_valid("143463-19,29"), "HK storefront valid");
  check(rw_storefront_is_valid("143441-1,29"), "US storefront valid");
  check(!rw_storefront_is_valid(nullptr), "null storefront invalid");
  check(!rw_storefront_is_valid(""), "empty storefront invalid");
  check(!rw_storefront_is_valid("143465\r\nEvil: 1"), "CRLF storefront invalid");
  check(!rw_storefront_is_valid("abc-19,29"), "non-numeric storefront invalid");

  check(rw_storefront_extract_country_id("143465-19,29") == 143465ULL, "extract CN 143465");
  check(rw_storefront_extract_country_id("143463-2,29") == 143463ULL, "extract HK 143463");
  check(rw_storefront_country_differs("143465-19,29", "143463-19,29"),
        "CN 143465 vs HK 143463 country differs");
  check(!rw_storefront_country_differs("143463-19,29", "143463-2,29"),
        "HK sub-params do not differ in country");

  check(rw_storefront_should_override("143465-19,29", "143463-19,29", true),
        "stale CN 143465 overridden by synced HK 143463");
  check(!rw_storefront_should_override("143463-2,29", "143463-19,29", true),
        "matching HK country not overridden");
  check(!rw_storefront_should_override("143463-19,29", "143465-19,29", false),
        "real HK storefront not overridden when not synced");
  check(rw_storefront_should_override(nullptr, "143465-19,29", false),
        "nil storefront falls back to default");

  check(rw_storefront_should_sync("143465-19,29", "143463-45,29", false),
        "initial sync accepts valid HK storefront");
  check(!rw_storefront_should_sync("143463-45,29", "143463-45,32", true),
        "same-country suffix change (,29 vs ,32) does not ping-pong");
  check(rw_storefront_should_sync("143463-45,29", "143465-19,29", true),
        "cross-country change triggers re-sync");
  check(!rw_storefront_should_sync("143463-45,29", "bad", true),
        "invalid storefront never triggers sync");
}

static void test_account_notif_dedup() {
  rw_acct_notif_dedup_state_t st;
  memset(&st, 0, sizeof(st));

  check(rw_is_account_change_notif_name("ACAccountStoreDidChangeNotification"),
        "matches ACAccountStoreDidChangeNotification");
  check(rw_is_account_change_notif_name("ACDAccountStoreDidChangeNotification"),
        "matches ACDAccountStoreDidChangeNotification");
  check(!rw_is_account_change_notif_name("AMSBagChangedNotification"),
        "does not match AMSBagChangedNotification");

  check(!rw_acct_notif_should_drop(&st, true, "ACAccountStoreDidChangeNotification",
                                   "com.apple.itunesstore", "acct-1", 123456ULL,
                                   "143463-19,29", 1000LL, 5000LL),
        "first account notification passes");
  check(rw_acct_notif_should_drop(&st, true, "ACAccountStoreDidChangeNotification",
                                  "com.apple.itunesstore", "acct-1", 123456ULL,
                                  "143463-19,29", 1200LL, 5000LL),
        "identical notification within window dropped");
  check(!rw_acct_notif_should_drop(&st, true, "ACAccountStoreDidChangeNotification",
                                   "com.apple.itunesstore", "acct-1", 123456ULL,
                                   "143465-19,29", 1300LL, 5000LL),
        "storefront change passes immediately");
  check(!rw_acct_notif_should_drop(&st, true, "ACAccountStoreDidChangeNotification",
                                   "com.apple.itunesstore", "acct-2", 789012ULL,
                                   "143465-19,29", 1400LL, 5000LL),
        "account DSID change passes immediately");
  check(!rw_acct_notif_should_drop(&st, true, "ACAccountStoreDidChangeNotification",
                                   "com.apple.itunesstore", "acct-2", 789012ULL,
                                   "143465-19,29", 7000LL, 5000LL),
        "same notification after cooldown window passes");
  check(!rw_acct_notif_should_drop(&st, false, "ACAccountStoreDidChangeNotification",
                                   "com.apple.itunesstore", "acct-2", 789012ULL,
                                   "143465-19,29", 7100LL, 5000LL),
        "non-AppStore process never dropped");

  rw_acct_notif_dedup_state_t multi{};
  check(!rw_acct_notif_should_drop(&multi, true, "ACAccountStoreDidChangeNotification",
                                   "com.apple.itunesstore", "acct-1", 123456ULL,
                                   "143478-2,13", 1000LL, 15000LL),
        "multi-slot: ACAccountStoreDidChangeNotification initial passes");
  check(!rw_acct_notif_should_drop(&multi, true, "ACDAccountStoreDidChangeNotification",
                                   "com.apple.itunesstore", "acct-1", 123456ULL,
                                   "143478-2,13", 1050LL, 15000LL),
        "multi-slot: ACDAccountStoreDidChangeNotification initial passes");
  check(!rw_acct_notif_should_drop(&multi, true, "AMSAccountStoreDidChangeNotification",
                                   "com.apple.itunesstore", "acct-1", 123456ULL,
                                   "143478-2,13", 1100LL, 15000LL),
        "multi-slot: AMSAccountStoreDidChangeNotification initial passes");
  check(!rw_acct_notif_should_drop(&multi, true, "AMSActiveiTunesAccountDidChangeNotification",
                                   "com.apple.itunesstore", "acct-1", 123456ULL,
                                   "143478-2,13", 1150LL, 15000LL),
        "multi-slot: AMSActiveiTunesAccountDidChangeNotification initial passes");
  check(rw_acct_notif_should_drop(&multi, true, "ACAccountStoreDidChangeNotification",
                                  "com.apple.itunesstore", "acct-1", 123456ULL,
                                  "143478-2,13", 2000LL, 15000LL),
        "multi-slot: alternating names do not evict AC within 15s window");
  check(rw_acct_notif_should_drop(&multi, true, "ACDAccountStoreDidChangeNotification",
                                  "com.apple.itunesstore", "acct-1", 123456ULL,
                                  "143478-2,13", 2050LL, 15000LL),
        "multi-slot: alternating names do not evict ACD within 15s window");
  check(rw_acct_notif_should_drop(&multi, true, "AMSAccountStoreDidChangeNotification",
                                  "com.apple.itunesstore", "acct-1", 123456ULL,
                                  "143478-2,13", 2100LL, 15000LL),
        "multi-slot: alternating names do not evict AMS within 15s window");
  check(rw_acct_notif_should_drop(&multi, true, "AMSActiveiTunesAccountDidChangeNotification",
                                  "com.apple.itunesstore", "acct-1", 123456ULL,
                                  "143478-2,13", 2150LL, 15000LL),
        "multi-slot: alternating names do not evict AMSActiveiTunes within 15s window");
  check(!rw_acct_notif_should_drop(&multi, true, "ACAccountStoreDidChangeNotification",
                                   "com.apple.itunesstore", "acct-1", 123456ULL,
                                   "143478-2,13", 16000LL, 15000LL),
        "multi-slot: passes once 15s window expires");

  rw_acct_notif_dedup_state_t lru{};
  for (uint64_t i = 0ULL; i < RW_ACCT_NOTIF_DEDUP_SLOTS; i++) {
    check(!rw_acct_notif_should_drop(&lru, true, "ACAccountStoreDidChangeNotification",
                                     "com.apple.itunesstore", "acct", 1000ULL + i,
                                     "143478-2,13", (int64_t)(1000ULL + i), 15000LL),
          "lru fill passes");
  }
  check(rw_acct_notif_should_drop(&lru, true, "ACAccountStoreDidChangeNotification",
                                  "com.apple.itunesstore", "acct", 1000ULL,
                                  "143478-2,13", 2000LL, 15000LL),
        "lru hit refreshes slot 0 (dsid 1000) before eviction");
  check(!rw_acct_notif_should_drop(&lru, true, "ACAccountStoreDidChangeNotification",
                                   "com.apple.itunesstore", "acct", 9999ULL,
                                   "143478-2,13", 2100LL, 15000LL),
        "lru 17th distinct key passes and evicts least-recently-used slot (dsid 1001)");
  check(rw_acct_notif_should_drop(&lru, true, "ACAccountStoreDidChangeNotification",
                                  "com.apple.itunesstore", "acct", 1000ULL,
                                  "143478-2,13", 2200LL, 15000LL),
        "lru refreshed dsid 1000 remains deduplicated");
  check(!rw_acct_notif_should_drop(&lru, true, "ACAccountStoreDidChangeNotification",
                                   "com.apple.itunesstore", "acct", 1001ULL,
                                   "143478-2,13", 2300LL, 15000LL),
        "lru evicted dsid 1001 passes again");

  rw_acct_notif_dedup_state_t sf_norm{};
  check(!rw_acct_notif_should_drop(&sf_norm, true, "ACAccountStoreDidChangeNotification",
                                   "com.apple.itunesstore", "acct-sf", 10000000001ULL,
                                   "143463-45,29", 5000LL, 15000LL),
        "sf_norm: initial 143463-45,29 passes");
  check(rw_acct_notif_should_drop(&sf_norm, true, "ACAccountStoreDidChangeNotification",
                                  "com.apple.itunesstore", "acct-sf", 10000000001ULL,
                                  "143463-45,13", 5500LL, 15000LL),
        "sf_norm: minor suffix change 143463-45,13 drops within 15s window");
  check(rw_acct_notif_should_drop(&sf_norm, true, "ACAccountStoreDidChangeNotification",
                                  "com.apple.itunesstore", "acct-sf", 10000000001ULL,
                                  "143463-45,29", 6000LL, 15000LL),
        "sf_norm: alternating back to 143463-45,29 drops within 15s window");
  check(!rw_acct_notif_should_drop(&sf_norm, true, "ACAccountStoreDidChangeNotification",
                                   "com.apple.itunesstore", "acct-sf", 10000000001ULL,
                                   "143465-19,29", 6200LL, 15000LL),
        "sf_norm: actual country change 143463 -> 143465 passes immediately");
  check(rw_acct_notif_should_drop(&sf_norm, true, "ACAccountStoreDidChangeNotification",
                                  "com.apple.itunesstore", "acct-uuid-other", 10000000001ULL,
                                  "143465-19,13", 7000LL, 15000LL),
        "sf_norm: differing acct_id UUID for same dsid/country drops within window");
}

static void test_commerce_dialog_helpers() {
  check(rw_class_name_is_commerce_dialog_handler("CommerceDialogHandler"),
        "matches plain CommerceDialogHandler");
  check(rw_class_name_is_commerce_dialog_handler("_TtC8AppStore21CommerceDialogHandler"),
        "matches Swift mangled CommerceDialogHandler");
  check(!rw_class_name_is_commerce_dialog_handler("AMSDialogRequest"),
        "does not match unrelated dialog class");

  check(rw_is_vc_not_in_window_err("AppStoreKit.ViewControllerNotInWindowHierarchyError", 1L),
        "matches ViewControllerNotInWindowHierarchyError:1");
  check(rw_is_vc_not_in_window_err("ViewControllerNotInWindowHierarchyError", 1L),
        "matches bare ViewControllerNotInWindowHierarchyError:1");
  check(!rw_is_vc_not_in_window_err("AppStoreKit.ViewControllerNotInWindowHierarchyError", 2L),
        "requires code 1");
  check(!rw_is_vc_not_in_window_err("AMSErrorDomain", 1L),
        "does not match AMSErrorDomain:1");

  check(rw_proc_wants_store_image_rehook("AppStoreKit"), "rehooks AppStoreKit");
  check(rw_proc_wants_store_image_rehook("FamilyCircle"), "rehooks FamilyCircle");
  check(!rw_proc_wants_store_image_rehook("UIKitCore"), "skips UIKitCore");
}

static void test_auth_native_429_cooldown() {
  check(rw_auth_native_should_arm_429_cooldown(true, true, 429L, 0L),
        "arms 429 cooldown on http=429");
  check(rw_auth_native_should_arm_429_cooldown(true, true, 0L, 429L),
        "arms 429 cooldown on http=0 + ams_http=429");
  check(!rw_auth_native_should_arm_429_cooldown(true, true, 200L, 0L),
        "does not arm 429 cooldown on 200");
  check(!rw_auth_native_should_arm_429_cooldown(false, true, 0L, 429L),
        "non-accountsd does not arm auth_native cooldown");

  check(rw_auth_native_should_skip_silent(true, true, true, 1000LL, 61000LL),
        "skips silent auth/v1/native during 429 cooldown");
  check(!rw_auth_native_should_skip_silent(true, true, false, 1000LL, 61000LL),
        "interactive auth/v1/native NEVER skipped during 429 cooldown");
  check(!rw_auth_native_should_skip_silent(true, true, true, 61000LL, 61000LL),
        "silent auth allowed once cooldown expires");
}

static void test_diag_helpers() {
  check(rw_err_walk_depth_allowed(0), "depth 0 allowed");
  check(rw_err_walk_depth_allowed(4), "depth 4 allowed");
  check(!rw_err_walk_depth_allowed(-1), "depth -1 rejected");
  check(!rw_err_walk_depth_allowed(5), "depth 5 rejected");

  check(rw_path_is_purchase_or_history_c("/WebObjects/MZBuy.woa/wa/buyProduct"),
        "matches MZBuy buyProduct");
  check(rw_path_is_purchase_or_history_c("/WebObjects/MZFinance.woa/wa/buyProduct"),
        "matches MZFinance buyProduct");
  check(rw_path_is_purchase_or_history_c("/WebObjects/MZPurchaseDaap.woa/wa/items"),
        "matches MZPurchaseDaap");
  check(rw_path_is_purchase_or_history_c("/v1/purchaseHistory"),
        "matches purchaseHistory");
  check(!rw_path_is_purchase_or_history_c("/bag.xml"),
        "does not match bag.xml");
  check(!rw_path_is_purchase_or_history_c(nullptr),
        "null path returns false");

  char out[128];
  const char* sample =
      "{\"status\":400,\"failureType\":\"2002\",\"appleId\":\"alice@example.com\","
      "\"dsid\":12345678901,\"tok\":\"AbCdEfGhIjKlMnOpQrStUvWxYz012345\"}";
  rw_diag_sanitize_ascii_head(reinterpret_cast<const uint8_t*>(sample), strlen(sample),
                              out, sizeof(out), 120u);
  check(strstr(out, "\"status\":400") != nullptr, "ascii head keeps status:400");
  check(strstr(out, "\"failureType\":\"2002\"") != nullptr, "ascii head keeps failureType:2002");
  check(strstr(out, "alice@example.com") == nullptr, "ascii head redacts email");
  check(strstr(out, "12345678901") == nullptr, "ascii head redacts 11-digit DSID");
  check(strstr(out, "AbCdEfGhIjKlMnOpQrStUvWxYz012345") == nullptr,
        "ascii head redacts long token");
  check(strstr(out, "<R>") != nullptr, "ascii head emits <R> marker");

  const uint8_t bin_in[] = { '\n', 'O', 'K', '\t', 0x80, 0x01, 'E', 'N', 'D' };
  rw_diag_sanitize_ascii_head(bin_in, sizeof(bin_in), out, sizeof(out), 32u);
  check(strcmp(out, "OK END") == 0, "ascii head normalizes control/non-ASCII bytes to single space");
}

static void test_auth_native_modes_and_headers() {
  check(rw_auth_native_parse_mode("mac-pet\n", 8u) == RW_AUTH_NATIVE_MAC_PET,
        "parses mac-pet mode");
  check(rw_auth_native_parse_mode("  CONFIGURATOR \r\n", 17u) == RW_AUTH_NATIVE_CONFIGURATOR,
        "parses configurator mode case-insensitively");
  check(rw_auth_native_parse_mode("itunes-ua", 9u) == RW_AUTH_NATIVE_ITUNES_UA,
        "parses itunes-ua mode");
  check(rw_auth_native_parse_mode("fast", 4u) == RW_AUTH_NATIVE_FAST,
        "parses fast mode");
  check(rw_auth_native_parse_mode("# mac-pet\n", 10u) == RW_AUTH_NATIVE_OFF,
        "comment line fails closed to OFF");
  check(rw_auth_native_parse_mode("bogus", 5u) == RW_AUTH_NATIVE_OFF,
        "unknown mode fails closed to OFF");

  check(rw_auth_native_should_rewrite(true, true, RW_AUTH_NATIVE_MAC_PET,
                                      "POST", "auth.itunes.apple.com", "/auth/v1/native") == RW_AUTH_NATIVE_MAC_PET,
        "allows rewrite in mac-pet");
  check(rw_auth_native_should_rewrite(true, true, RW_AUTH_NATIVE_CONFIGURATOR,
                                      "POST", "auth.itunes.apple.com", "/auth/v1/native") == RW_AUTH_NATIVE_CONFIGURATOR,
        "allows rewrite in configurator");
  check(rw_auth_native_should_rewrite(false, true, RW_AUTH_NATIVE_MAC_PET,
                                      "POST", "auth.itunes.apple.com", "/auth/v1/native") == RW_AUTH_NATIVE_OFF,
        "blocks rewrite outside accountsd");
  check(rw_auth_native_should_rewrite(true, true, RW_AUTH_NATIVE_MAC_PET,
                                      "GET", "auth.itunes.apple.com", "/auth/v1/native") == RW_AUTH_NATIVE_OFF,
        "blocks non-POST rewrite");
  check(rw_auth_native_should_rewrite(true, true, RW_AUTH_NATIVE_MAC_PET,
                                      "POST", "buy.itunes.apple.com", "/auth/v1/native") == RW_AUTH_NATIVE_OFF,
        "blocks non-auth host rewrite");

  check(strcmp(rw_auth_native_mode_label(RW_AUTH_NATIVE_OFF), "off") == 0, "label off");
  check(strcmp(rw_auth_native_mode_label(RW_AUTH_NATIVE_FAST), "fast") == 0, "label fast");
  check(strcmp(rw_auth_native_mode_label(RW_AUTH_NATIVE_ITUNES_UA), "itunes-ua") == 0, "label itunes-ua");
  check(strcmp(rw_auth_native_mode_label(RW_AUTH_NATIVE_MAC_PET), "mac-pet") == 0, "label mac-pet");
  check(strcmp(rw_auth_native_mode_label(RW_AUTH_NATIVE_CONFIGURATOR), "configurator") == 0, "label configurator");
  check(strcmp(rw_auth_native_mode_label(99), "unknown") == 0, "label unknown");

  check(rw_auth_native_is_imd_header("X-Apple-I-MD"), "imd X-Apple-I-MD");
  check(rw_auth_native_is_imd_header("x-apple-i-md-m"), "imd case-insensitive X-Apple-I-MD-M");
  check(rw_auth_native_is_imd_header("X-Apple-I-Client-Time"), "imd X-Apple-I-Client-Time");
  check(!rw_auth_native_is_imd_header("X-Apple-AMD"), "amd not classified as imd");
  check(rw_auth_native_is_amd_header("X-Apple-AMD"), "amd X-Apple-AMD");
  check(rw_auth_native_is_amd_header("x-apple-amd-m"), "amd case-insensitive X-Apple-AMD-M");
  check(rw_auth_native_is_adi_header("X-Apple-I-MD-RINFO"), "adi includes imd");
  check(rw_auth_native_is_adi_header("X-Apple-AMD-M"), "adi includes amd");
  check(!rw_auth_native_is_adi_header("X-Apple-ActionSignature"), "ActionSignature not stripped as ADI");
  check(!rw_auth_native_is_adi_header("User-Agent"), "User-Agent not classified as ADI");
}

static void test_auth_native_stat_and_read_ex() {
  uid_t me = geteuid();
  check(rw_auth_native_validate_stat(S_IFREG | 0644, 0, 8, 0),
        "validate_stat accepts root 0644");
  check(rw_auth_native_validate_stat(S_IFREG | 0600, me, 8, 0),
        "validate_stat accepts geteuid() 0600");
  check(!rw_auth_native_validate_stat(S_IFREG | 0644, me + 999, 8, 0),
        "validate_stat rejects foreign uid");
  check(!rw_auth_native_validate_stat(S_IFREG | 0664, me, 8, 0),
        "validate_stat rejects group-writable 0664");
  check(!rw_auth_native_validate_stat(S_IFDIR | 0755, me, 8, 0),
        "validate_stat rejects directory");
  check(!rw_auth_native_validate_stat(S_IFREG | 0644, me, 0, 0),
        "validate_stat rejects empty file");
  check(!rw_auth_native_validate_stat(S_IFREG | 0644, me, RW_AUTH_NATIVE_MODE_MAX_BYTES + 1, 0),
        "validate_stat rejects oversized file");

  char tmpdir[] = "/tmp/storetest_XXXXXX";
  char* dir = mkdtemp(tmpdir);
  check(dir != nullptr, "mkdtemp succeeds");
  if (dir == nullptr) return;

  char p_missing[256], p_valid[256], p_gw[256], p_empty[256], p_big[256], p_sym[256];
  snprintf(p_missing, sizeof(p_missing), "%s/missing.txt", dir);
  snprintf(p_valid, sizeof(p_valid), "%s/valid.txt", dir);
  snprintf(p_gw, sizeof(p_gw), "%s/gw.txt", dir);
  snprintf(p_empty, sizeof(p_empty), "%s/empty.txt", dir);
  snprintf(p_big, sizeof(p_big), "%s/big.txt", dir);
  snprintf(p_sym, sizeof(p_sym), "%s/sym.txt", dir);

  int err = 0;
  uid_t u = 12345;
  mode_t m = 0;
  check(rw_auth_native_read_mode_ex(p_missing, 0, &err, &u, &m) == RW_AUTH_NATIVE_MAC_PET &&
        err == ENOENT,
        "ENOENT defaults to RW_AUTH_NATIVE_MAC_PET with err=ENOENT");

  int fd = open(p_valid, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd >= 0) {
    check(write(fd, "configurator\n", 13) == 13, "write valid.txt");
    close(fd);
    (void)chmod(p_valid, 0644);
  }
  err = -1; u = 99999; m = 0;
  check(rw_auth_native_read_mode_ex(p_valid, 0, &err, &u, &m) == RW_AUTH_NATIVE_CONFIGURATOR &&
        err == 0 && u == me,
        "read_mode_ex reads valid configurator file owned by geteuid()");

  fd = open(p_gw, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd >= 0) {
    check(write(fd, "fast\n", 5) == 5, "write gw.txt");
    close(fd);
    (void)chmod(p_gw, 0664);
  }
  err = 0;
  check(rw_auth_native_read_mode_ex(p_gw, 0, &err, &u, &m) == RW_AUTH_NATIVE_OFF &&
        err == EACCES,
        "read_mode_ex rejects group-writable file with EACCES");

  fd = open(p_empty, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd >= 0) close(fd);
  (void)chmod(p_empty, 0644);
  err = 0;
  check(rw_auth_native_read_mode_ex(p_empty, 0, &err, &u, &m) == RW_AUTH_NATIVE_OFF &&
        err == EFBIG,
        "read_mode_ex rejects empty file with EFBIG");

  fd = open(p_big, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd >= 0) {
    char bigbuf[80];
    memset(bigbuf, 'a', sizeof(bigbuf));
    check(write(fd, bigbuf, sizeof(bigbuf)) == (ssize_t)sizeof(bigbuf), "write big.txt");
    close(fd);
    (void)chmod(p_big, 0644);
  }
  err = 0;
  check(rw_auth_native_read_mode_ex(p_big, 0, &err, &u, &m) == RW_AUTH_NATIVE_OFF &&
        err == EFBIG,
        "read_mode_ex rejects >64B file with EFBIG");

  if (symlink(p_valid, p_sym) == 0) {
    err = 0;
    check(rw_auth_native_read_mode_ex(p_sym, 0, &err, &u, &m) == RW_AUTH_NATIVE_OFF &&
          err == ELOOP,
          "read_mode_ex rejects symlink with ELOOP");
    unlink(p_sym);
  }

  unlink(p_valid);
  unlink(p_gw);
  unlink(p_empty);
  unlink(p_big);
  rmdir(dir);

  const char* store_json =
      "{\"X-Apple-AMD\":\"otpval\",\"X-Apple-AMD-M\":\"midval\",\"store_guid\":\"A1B2C3D4E5F6\"}";
  bool has_amd_m = false, has_amd = false;
  char sg[32] = "";
  check(rw_anisette_check_store_json_body(store_json, strlen(store_json), &has_amd_m, &has_amd) &&
        has_amd_m && has_amd,
        "check_store_json_body validates AMD headers");
  check(rw_anisette_find_json_value(store_json, strlen(store_json), "store_guid", sg, sizeof(sg)) &&
        strcmp(sg, "A1B2C3D4E5F6") == 0,
        "parses store_guid from /store JSON");
}

static void test_download_dispatch_guid_alignment() {
  check(rw_dd_guids_hex_equal("a1b2c3d4-e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
                              "A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5F6A1B2"),
        "guids_hex_equal handles dashes and case (32-hex)");
  check(!rw_dd_guids_hex_equal("00008110-001234567890ABCD", "A1B2C3D4E5F6"),
        "24-hex UDID does not equal 12-hex store_guid");

  const char* udid24 = "00008110-001234567890ABCD";
  const char* sg12 = "A1B2C3D4E5F6";
  check(strcmp(rw_dd_select_eff_guid("store_guid", udid24, sg12), sg12) == 0,
        "store_guid source uses 12-hex store_guid instead of 24-hex UDID");
  check(strcmp(rw_dd_select_eff_guid("win_buy", udid24, sg12), sg12) == 0,
        "mismatched win_buy source falls back to kbsync 12-hex store_guid");

  const char* udid40_raw = "00112233-445566778899AABBCCDDEEFF00112233";
  const char* udid40_clean = "00112233445566778899AABBCCDDEEFF00112233";
  check(strcmp(rw_dd_select_eff_guid("win_buy", udid40_raw, udid40_clean), udid40_raw) == 0,
        "matching 40-hex win_buy preserves raw formatting");
  check(strcmp(rw_dd_select_eff_guid("dev_guid", nullptr, udid40_clean), udid40_clean) == 0,
        "dev_guid without win_buy uses kbsync guid");
}

static void test_fp_diag_proc_match() {
  check(rw_fp_diag_proc_match("fileproviderd"), "matches fileproviderd");
  check(rw_fp_diag_proc_match("LocalStorageFileProvider"), "matches LocalStorageFileProvider");
  check(rw_fp_diag_proc_match("com.apple.DocumentManager.Service"),
        "matches com.apple.DocumentManager.Service");
  check(rw_fp_diag_proc_match("Files"), "matches Files");
  check(rw_fp_diag_proc_match("iCloudDriveFileProvider"), "matches iCloudDriveFileProvider");
  check(rw_fp_diag_proc_match("com.apple.CloudDocs.iCloudDriveFileProvider"),
        "matches com.apple.CloudDocs.iCloudDriveFileProvider");
  check(!rw_fp_diag_proc_match("bird"), "does not match bird as fp_diag_only");
  check(!rw_fp_diag_proc_match("iCloudDriveFileProvider2"), "requires exact proc name");
  check(!rw_fp_diag_proc_match(""), "rejects empty proc name");
  check(!rw_fp_diag_proc_match(nullptr), "rejects null proc name");
}

static void test_dsid_validation_and_backfill() {
  check(!rw_dsid_is_valid(0ULL), "dsid 0 invalid");
  check(!rw_dsid_is_valid(UINT64_MAX), "dsid UINT64_MAX invalid");
  check(!rw_dsid_is_valid(UINT64_MAX - 1ULL), "dsid UINT64_MAX-1 invalid");
  check(rw_dsid_is_valid(12345678901ULL), "11-digit dsid valid");

  uint64_t val = 0ULL;
  check(rw_dsid_parse_strict("12345678901", &val) && val == 12345678901ULL,
        "parses strict numeric dsid");
  check(!rw_dsid_parse_strict("0", &val), "rejects zero dsid");
  check(!rw_dsid_parse_strict("", &val), "rejects empty dsid");
  check(!rw_dsid_parse_strict(nullptr, &val), "rejects null dsid");
  check(!rw_dsid_parse_strict(" 12345", &val), "rejects leading space");
  check(!rw_dsid_parse_strict("12345abc", &val), "rejects trailing alpha");
  check(!rw_dsid_parse_strict("18446744073709551615", &val), "rejects UINT64_MAX sentinel");
  check(!rw_dsid_parse_strict("999999999999999999999", &val), "rejects >20 digit overflow");

  bool backfill = false;
  int src = RW_DSID_SRC_NONE;
  check(rw_dsid_resolve_candidates(111ULL, 222ULL, 333ULL, 444ULL, &backfill, &src) == 111ULL &&
        !backfill && src == RW_DSID_SRC_TOP_LEVEL,
        "existing top-level dsPersonId needs no backfill");
  check(rw_dsid_resolve_candidates(0ULL, 222ULL, 333ULL, 444ULL, &backfill, &src) == 222ULL &&
        backfill && src == RW_DSID_SRC_ACCT_INFO_DS_PERSON_ID,
        "backfills from accountInfo.dsPersonId first");
  check(rw_dsid_resolve_candidates(0ULL, 0ULL, 333ULL, 444ULL, &backfill, &src) == 333ULL &&
        backfill && src == RW_DSID_SRC_ACCT_INFO_PERSON_ID,
        "falls back to accountInfo.personId");
  check(rw_dsid_resolve_candidates(0ULL, 0ULL, 0ULL, 444ULL, &backfill, &src) == 444ULL &&
        backfill && src == RW_DSID_SRC_REQ_X_DSID,
        "falls back to cached request X-DSID");
  check(rw_dsid_resolve_candidates(0ULL, 0ULL, 0ULL, 0ULL, &backfill, &src) == 0ULL &&
        !backfill && src == RW_DSID_SRC_NONE,
        "returns 0 and no backfill when all candidates invalid");
}

static void test_configurator_gate_and_redirect() {
  check(rw_auth_native_configurator_allowed(true, false, 0L),
        "configurator allowed for non-silent password credentialSource=0");
  check(!rw_auth_native_configurator_allowed(false, false, 0L),
        "configurator blocked without password");
  check(!rw_auth_native_configurator_allowed(true, true, 0L),
        "configurator blocked for silent auth");
  check(!rw_auth_native_configurator_allowed(true, false, 5L),
        "configurator blocked for PET credentialSource=5");
  check(!rw_auth_native_configurator_allowed(true, false, -1L),
        "configurator blocked when credentialSource missing");

  bool downgraded = false;
  check(rw_auth_native_resolve_effective_mode(RW_AUTH_NATIVE_CONFIGURATOR, true, false, 0L, &downgraded) ==
        RW_AUTH_NATIVE_CONFIGURATOR && !downgraded,
        "resolve_effective_mode keeps configurator when eligible");
  check(rw_auth_native_resolve_effective_mode(RW_AUTH_NATIVE_CONFIGURATOR, false, false, 5L, &downgraded) ==
        RW_AUTH_NATIVE_MAC_PET && downgraded,
        "resolve_effective_mode downgrades PET to mac-pet");
  check(rw_auth_native_resolve_effective_mode(RW_AUTH_NATIVE_CONFIGURATOR, true, true, 0L, &downgraded) ==
        RW_AUTH_NATIVE_MAC_PET && downgraded,
        "resolve_effective_mode downgrades silent auth to mac-pet");
  check(rw_auth_native_resolve_effective_mode(RW_AUTH_NATIVE_MAC_PET, false, true, 5L, &downgraded) ==
        RW_AUTH_NATIVE_MAC_PET && !downgraded,
        "resolve_effective_mode leaves mac-pet untouched");

  check(rw_auth_is_buy_host_ci("buy.itunes.apple.com"), "buy.itunes.apple.com allowed");
  check(rw_auth_is_buy_host_ci("P25-Buy.iTunes.Apple.Com"), "pod buy host allowed case-insensitively");
  check(!rw_auth_is_buy_host_ci("p-buy.itunes.apple.com"), "requires pod digits");
  check(!rw_auth_is_buy_host_ci("evil-buy.itunes.apple.com"), "rejects non-pod prefix");

  check(rw_auth_is_configurator_auth_path("/WebObjects/MZFinance.woa/wa/authenticate/"),
        "matches authenticate/ path");
  check(rw_auth_is_configurator_auth_path("/WebObjects/MZFinance.woa/wa/authenticate"),
        "matches authenticate path without trailing slash");
  check(!rw_auth_is_configurator_auth_path("/WebObjects/MZFinance.woa/wa/buyProduct"),
        "rejects buyProduct path");

  check(rw_auth_is_native_auth_path("/auth/v1/native"), "matches /auth/v1/native");
  check(rw_auth_is_native_auth_path("/auth/v1/native/fast"), "matches /auth/v1/native/fast");
  check(!rw_auth_is_native_auth_path("/auth/v1/other"), "rejects other auth path");

  check(rw_auth_configurator_redirect_allowed("https://p42-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate/"),
        "allows pod redirect to authenticate/");
  check(!rw_auth_configurator_redirect_allowed("http://p42-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate/"),
        "rejects non-HTTPS redirect");
  check(!rw_auth_configurator_redirect_allowed("https://evil.example.com/WebObjects/MZFinance.woa/wa/authenticate/"),
        "rejects non-Apple redirect host");
  check(!rw_auth_configurator_redirect_allowed("https://p42-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/buyProduct"),
        "rejects unexpected redirect path");

  check(rw_auth_redirect_should_preserve_post(302L, "POST", true,
            "https://p25-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate/"),
        "302 POST with body preserves POST to pod authenticate/");
  check(rw_auth_redirect_should_preserve_post(307L, "POST", true,
            "https://buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate/"),
        "307 POST with body preserves POST");
  check(!rw_auth_redirect_should_preserve_post(200L, "POST", true,
            "https://p25-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate/"),
        "non-redirect status does not preserve");
  check(!rw_auth_redirect_should_preserve_post(302L, "GET", true,
            "https://p25-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate/"),
        "GET does not preserve POST");
  check(!rw_auth_redirect_should_preserve_post(302L, "POST", false,
            "https://p25-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate/"),
        "empty body does not preserve POST");

  bool promoted = false;
  downgraded = false;
  check(rw_auth_native_select_mode(RW_AUTH_NATIVE_MAC_PET, true, false, 0L, &promoted, &downgraded) ==
        RW_AUTH_NATIVE_MAC_PET && !promoted && !downgraded,
        "select_mode keeps mac-pet for interactive cs=0 password login");
  check(rw_auth_native_select_mode(RW_AUTH_NATIVE_MAC_PET, false, false, 5L, &promoted, &downgraded) ==
        RW_AUTH_NATIVE_MAC_PET && !promoted && !downgraded,
        "select_mode keeps mac-pet for PET login");
  check(rw_auth_native_select_mode(RW_AUTH_NATIVE_MAC_PET, true, true, 0L, &promoted, &downgraded) ==
        RW_AUTH_NATIVE_MAC_PET && !promoted && !downgraded,
        "select_mode keeps mac-pet for silent login");
  check(rw_auth_native_select_mode(RW_AUTH_NATIVE_CONFIGURATOR, true, false, 0L, &promoted, &downgraded) ==
        RW_AUTH_NATIVE_CONFIGURATOR && !promoted && !downgraded,
        "select_mode keeps configurator when eligible");
  check(rw_auth_native_select_mode(RW_AUTH_NATIVE_CONFIGURATOR, false, false, 5L, &promoted, &downgraded) ==
        RW_AUTH_NATIVE_MAC_PET && !promoted && downgraded,
        "select_mode downgrades configurator to mac-pet for PET");
  check(rw_auth_native_select_mode(RW_AUTH_NATIVE_FAST, true, false, 0L, &promoted, &downgraded) ==
        RW_AUTH_NATIVE_FAST && !promoted && !downgraded,
        "select_mode leaves fast untouched");

  check(rw_auth_configurator_is_shield_decoy(204L, false, false), "204 without responding-instance is decoy");
  check(rw_auth_configurator_is_shield_decoy(301L, false, true), "301 without responding-instance is decoy");
  check(rw_auth_configurator_is_shield_decoy(302L, false, false), "302 without Location and responding-instance is decoy");
  check(!rw_auth_configurator_is_shield_decoy(302L, false, true), "302 with valid Location is not decoy");
  check(rw_auth_configurator_is_shield_decoy(403L, false, false), "403 without responding-instance is decoy");
  check(rw_auth_configurator_is_shield_decoy(404L, false, false), "404 without responding-instance is decoy");
  check(rw_auth_configurator_is_shield_decoy(503L, false, false), "503 without responding-instance is decoy");
  check(!rw_auth_configurator_is_shield_decoy(204L, true, false), "204 with responding-instance is not decoy");
  check(!rw_auth_configurator_is_shield_decoy(503L, true, false), "503 with responding-instance is not decoy");
  check(!rw_auth_configurator_is_shield_decoy(200L, false, false), "200 without responding-instance is not decoy");
  check(!rw_auth_configurator_is_shield_decoy(0L, false, false), "0 network error is not decoy");

  char norm[256] = "";
  check(rw_auth_configurator_normalize_redirect_url(
            "https://p42-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate",
            norm, sizeof(norm)) &&
            strcmp(norm, "https://p42-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate/") == 0,
        "normalize_redirect_url appends trailing slash on authenticate");
  check(rw_auth_configurator_normalize_redirect_url(
            "https://p42-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate?guid=abc",
            norm, sizeof(norm)) &&
            strcmp(norm, "https://p42-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate/?guid=abc") == 0,
        "normalize_redirect_url preserves query after trailing slash");
  check(!rw_auth_configurator_normalize_redirect_url(
            "https://p42-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate/",
            norm, sizeof(norm)),
        "normalize_redirect_url leaves trailing slash unchanged");
  check(!rw_auth_configurator_normalize_redirect_url(
            "https://evil.example.com/WebObjects/MZFinance.woa/wa/authenticate",
            norm, sizeof(norm)),
        "normalize_redirect_url rejects disallowed host");

  check(rw_is_mzpurchase_daap_url("pd.itunes.apple.com",
                                  "/WebObjects/MZPurchaseDaap.woa/purchase/databases/101/items"),
        "mzpurchase_daap matches pd.itunes.apple.com items");
  check(rw_is_mzpurchase_daap_url("P42-PD.ITUNES.APPLE.COM",
                                  "/WebObjects/MZPurchaseDaap.woa/purchase/databases/201/update"),
        "mzpurchase_daap matches uppercase host");
  check(!rw_is_mzpurchase_daap_url("p42-buy.itunes.apple.com",
                                   "/WebObjects/MZBuy.woa/wa/buyProduct"),
        "mzpurchase_daap rejects buyProduct");
  check(!rw_is_mzpurchase_daap_url("evil.com",
                                   "/WebObjects/MZPurchaseDaap.woa/purchase/databases/101/items"),
        "mzpurchase_daap rejects non-apple host");
}

static void test_fp_xattr_and_native_buy_fallback() {
  char tail[64] = "";
  check(rw_fp_sanitize_path_tail(
            "/private/var/mobile/Library/Mobile Documents/com~apple~CloudDocs/domain.json",
            tail, sizeof(tail)) &&
            strcmp(tail, "com~apple~CloudDocs/domain.json") == 0,
        "sanitize_path_tail keeps last 2 components only");
  check(!rw_fp_sanitize_path_tail(NULL, tail, sizeof(tail)) && strcmp(tail, "nil") == 0,
        "sanitize_path_tail formats NULL safely");
  check(rw_fp_sanitize_path_tail("/foo/bar/", tail, sizeof(tail)) &&
            strcmp(tail, "foo/bar") == 0,
        "sanitize_path_tail strips trailing slashes");

  check(rw_fp_is_interesting_xattr_err(93), "ENOATTR 93 is interesting");
  check(rw_fp_is_interesting_xattr_err(61), "ENODATA 61 is interesting");
  check(rw_fp_is_interesting_xattr_err(45), "ENOTSUP 45 is interesting");
  check(!rw_fp_is_interesting_xattr_err(2), "ENOENT 2 is ignored");

  const uint8_t bpl[8] = {'b', 'p', 'l', 'i', 's', 't', '0', '0'};
  const uint8_t js[8] = {'{', '"', 'a', '"', ':', '1', '}', '\n'};
  check(rw_fp_is_bplist_magic(bpl, sizeof(bpl)), "detects bplist00 magic");
  check(!rw_fp_is_bplist_magic(js, sizeof(js)), "rejects json magic");
  check(!rw_fp_is_bplist_magic(bpl, 4u), "rejects short buffer");

  check(rw_dd_should_fallback_native_buy_dialog(true, false, false, true, true, false),
        "fallback arms on Round-2 authed buy authorization dialog");
  check(!rw_dd_should_fallback_native_buy_dialog(true, false, false, true, false, false),
        "fallback skips Round-1 unauthenticated buy dialog");
  check(!rw_dd_should_fallback_native_buy_dialog(true, false, true, true, true, false),
        "fallback skips when songs already present");
  check(!rw_dd_should_fallback_native_buy_dialog(true, true, false, true, true, false),
        "fallback skips recursive dd fetch");
  check(!rw_dd_should_fallback_native_buy_dialog(true, false, false, true, true, true),
        "fallback skips duplicate retry on same task");
  check(!rw_dd_should_fallback_native_buy_dialog(false, false, false, true, true, false),
        "fallback runs only in appstored");

  check(rw_dd_dialog_kind_eligible("authorization", false),
        "dialog kind authorization is eligible");
  check(rw_dd_dialog_kind_eligible("paymentSheet", false),
        "dialog kind paymentSheet is eligible");
  check(rw_dd_dialog_kind_eligible("okCancel", true),
        "dialog with Buy/Authenticate okButtonAction is eligible");
  check(!rw_dd_dialog_kind_eligible("okCancel", false),
        "generic non-auth okCancel dialog without Buy action is skipped");

  check(rw_dd_fallback_buy_succeeded(200L, 1u, 0L), "fallback accepts status=0 with songs");
  check(rw_dd_fallback_buy_succeeded(200L, 1u, -1L), "fallback accepts omitted status with songs");
  check(!rw_dd_fallback_buy_succeeded(200L, 0u, 0L), "fallback rejects empty songList");
  check(!rw_dd_fallback_buy_succeeded(200L, 1u, 2002L), "fallback rejects non-zero plist status");
  check(!rw_dd_fallback_buy_succeeded(401L, 1u, 0L), "fallback rejects non-200 HTTP");

  check(rw_dd_should_inject_recent_pet(true, true, "fresh-pet", nullptr, "stale-pre"),
        "injects fresh PET when X-Token missing");
  check(rw_dd_should_inject_recent_pet(true, true, "fresh-pet", "stale-pre", "stale-pre"),
        "injects fresh PET when X-Token unchanged from preauth token");
  check(!rw_dd_should_inject_recent_pet(true, true, "fresh-pet", "rotated-round2", "stale-pre"),
        "preserves rotated Round-2 X-Token when it differs from preauth token");
  check(!rw_dd_should_inject_recent_pet(true, true, "fresh-pet", "stale-tok", nullptr),
        "preserves Round-2 X-Token when preauth token unknown");
  check(!rw_dd_should_inject_recent_pet(true, true, "fresh-pet", "fresh-pet", "stale-pre"),
        "skips injection when X-Token already matches fresh PET");
  check(!rw_dd_should_inject_recent_pet(true, false, "fresh-pet", "stale-pre", "stale-pre"),
        "skips PET injection before user authenticates (authed=false)");
  check(!rw_dd_should_inject_recent_pet(false, true, "fresh-pet", "stale-pre", "stale-pre"),
        "skips PET injection outside appstored buyProduct");

  check(rw_dd_should_prefer_recent_pet_fallback("fresh-pet", "stale-acct-tok"),
        "fallback prefers fresh PET when buyProduct used a different X-Token");
  check(rw_dd_should_prefer_recent_pet_fallback("fresh-pet", nullptr),
        "fallback prefers fresh PET when buyProduct had no X-Token");
  check(!rw_dd_should_prefer_recent_pet_fallback("fresh-pet", "fresh-pet"),
        "fallback avoids repeating already-rejected PET");
  check(!rw_dd_should_prefer_recent_pet_fallback(nullptr, "stale-acct-tok"),
        "fallback ignores null PET");

  const char *toks[4] = { nullptr, nullptr, nullptr, nullptr };
  const char *srcs[4] = { nullptr, nullptr, nullptr, nullptr };
  size_t cnt = rw_dd_collect_fallback_tokens(
      "rot-orig", "fresh-pet", "fresh-pet", "stale-sec", toks, srcs);
  check(cnt == 3u, "dedups repeated candidate tokens");
  check(strcmp(toks[0], "rot-orig") == 0 && strcmp(srcs[0], "pre_orig") == 0,
        "orders pre_orig first");
  check(strcmp(toks[1], "fresh-pet") == 0 && strcmp(srcs[1], "req_xtok") == 0,
        "orders req_xtok second");
  check(strcmp(toks[2], "stale-sec") == 0 && strcmp(srcs[2], "sec_tok") == 0,
        "orders sec_tok last");
}

static void test_utf8_sanitizer_clean_headers_and_cfg_cs0() {
  char out[128];

  rw_dd_sanitize_utf8_msg(nullptr, out, sizeof(out), 120u);
  check(strcmp(out, "none") == 0, "null msg -> none");

  rw_dd_sanitize_utf8_msg("", out, sizeof(out), 120u);
  check(strcmp(out, "none") == 0, "empty msg -> none");

  const char *zh = "请输入您的 Apple 账户密码";
  rw_dd_sanitize_utf8_msg(zh, out, sizeof(out), 120u);
  check(strcmp(out, zh) == 0, "Chinese UTF-8 message preserved without non_ascii");
  check(strcmp(out, "non_ascii") != 0, "must not redact UTF-8 into non_ascii");

  rw_dd_sanitize_utf8_msg("请登录 user@icloud.com 或访问 https://buy.itunes.apple.com/foo 编号 12345678",
                          out, sizeof(out), 120u);
  check(strstr(out, "user@icloud.com") == nullptr &&
        strstr(out, "https://") == nullptr &&
        strstr(out, "12345678") == nullptr &&
        strstr(out, "<R>") != nullptr &&
        strstr(out, "请登录") != nullptr,
        "UTF-8 text preserved while email, URL, and 8+ digit number redacted");

  /* Truncation must stop on whole 3-byte UTF-8 boundary without partial bytes */
  char small[12];
  rw_dd_sanitize_utf8_msg("一二三四五", small, sizeof(small), 10u);
  check(strcmp(small, "一二三") == 0, "UTF-8 truncation stops cleanly at 9 bytes");

  /* Invalid UTF-8 bytes do not emit garbage or crash */
  const char bad_utf8[] = { '\xe4', '\x20', 'A', 'p', 'p', '\0' };
  rw_dd_sanitize_utf8_msg(bad_utf8, out, sizeof(out), 120u);
  check(strcmp(out, "App") == 0, "invalid UTF-8 lead byte skipped safely");

  check(rw_dd_is_forbidden_clean_header("X-Apple-AMD"), "X-Apple-AMD forbidden in clean MZFinance");
  check(rw_dd_is_forbidden_clean_header("X-Apple-AMD-M"), "X-Apple-AMD-M forbidden in clean MZFinance");
  check(rw_dd_is_forbidden_clean_header("X-Apple-I-MD"), "X-Apple-I-MD forbidden in clean MZFinance");
  check(rw_dd_is_forbidden_clean_header("X-Apple-MD-M"), "X-Apple-MD-M forbidden in clean MZFinance");
  check(rw_dd_is_forbidden_clean_header("x-guid"), "X-Guid forbidden in clean MZFinance");
  check(rw_dd_is_forbidden_clean_header("X-Apple-ActionSignature"), "ActionSignature forbidden in clean MZFinance");
  check(rw_dd_is_forbidden_clean_header("X-Apple-ADSID"), "ADSID forbidden in clean MZFinance");
  check(rw_dd_is_forbidden_clean_header("X-Apple-GS-Token"), "GS-Token forbidden in clean MZFinance");
  check(!rw_dd_is_forbidden_clean_header("X-Token"), "X-Token allowed in clean MZFinance");
  check(!rw_dd_is_forbidden_clean_header("Cookie"), "Cookie allowed in clean MZFinance");
  check(!rw_dd_is_forbidden_clean_header("X-Dsid"), "X-Dsid allowed in clean MZFinance");
  check(!rw_dd_is_forbidden_clean_header("iCloud-DSID"), "iCloud-DSID allowed in clean MZFinance");
  check(!rw_dd_is_forbidden_clean_header("X-Apple-Client-Application"), "Client-Application allowed");

  check(rw_dd_fallback_license_acquired(200L, 0L, "purchaseSuccess"),
        "purchaseSuccess with HTTP 200 and status 0 marks license acquired");
  check(!rw_dd_fallback_license_acquired(200L, 2002L, "purchaseSuccess"),
        "non-zero status rejects license acquired");
  check(!rw_dd_fallback_license_acquired(200L, 0L, "otherDoc"),
        "non-purchaseSuccess doc rejects license acquired");

  const char *toks5[5] = { nullptr, nullptr, nullptr, nullptr, nullptr };
  const char *srcs5[5] = { nullptr, nullptr, nullptr, nullptr, nullptr };
  size_t c5 = rw_dd_collect_fallback_tokens_ex(
      "cfg-cs0-tok", "rot-orig", "rot-orig", "ps-pet", "sec-tok", toks5, srcs5);
  check(c5 == 4u, "collect_fallback_tokens_ex deduplicates 5->4");
  check(strcmp(toks5[0], "cfg-cs0-tok") == 0 && strcmp(srcs5[0], "cfg_cs0") == 0,
        "cfg_cs0 prioritized first");
  check(strcmp(toks5[1], "rot-orig") == 0 && strcmp(srcs5[1], "pre_orig") == 0,
        "pre_orig second");

  check(rw_cfg_auth_should_submit_cred("user@example.com", "mySecretPw", 0L, false),
        "cs=0 interactive password accepted");
  check(rw_cfg_auth_should_submit_cred("user@example.com", "mySecretPw", -1L, false),
        "cs=-1 interactive AuthKit password accepted");
  check(!rw_cfg_auth_should_submit_cred("user@example.com", "mySecretPw", 2L, false),
        "cs=2 PET flow rejected for cs=0 submit");
  check(!rw_cfg_auth_should_submit_cred("user@example.com", "mySecretPw", 5L, false),
        "cs=5 PET flow rejected for cs=0 submit");
  check(!rw_cfg_auth_should_submit_cred("user@example.com", "mySecretPw", 0L, true),
        "silent auth rejected");
  check(!rw_cfg_auth_should_submit_cred("user@example.com", "PET-abc123", 0L, false),
        "PET-prefixed token rejected");
  check(!rw_cfg_auth_should_submit_cred("user@example.com", "bad\npw", 0L, false),
        "control character rejected");

  check(rw_cfg_auth_is_success(0L, true, true), "cfg auth success requires status=0 + dsid + token");
  check(!rw_cfg_auth_is_success(0L, true, false), "cfg auth missing token is failure");
  check(rw_cfg_auth_is_2fa_required(-22947L, "", ""), "-22947 indicates 2FA required");
  check(rw_cfg_auth_is_2fa_required(0L, nullptr, "MZFinance.BadLogin.Configurator_message"),
        "BadLogin.Configurator_message without failureType indicates 2FA required");
  check(rw_cfg_auth_is_2fa_required(-5000L, "-5000", "Bad password") == false,
        "-5000 is not Configurator 2FA");
  char mzmsg[128] = "";
  rw_dd_sanitize_utf8_msg("MZFinance.BadLogin.Configurator_message", mzmsg, sizeof(mzmsg), 96u);
  check(strcmp(mzmsg, "MZFinance.BadLogin.Configurator_message") == 0,
        "MZFinance.* error keys are not redacted to <R>");
}

static void test_bag_payload_extraction_and_urls() {
  const char *wrapped =
      "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"no\"?>\n"
      "<Document xmlns=\"http://www.apple.com/itms/\">\n<Protocol>\n"
      "<plist version=\"1.0\"><dict><key>a</key><string>b</string></dict></plist>\n"
      "</Protocol>\n</Document>\n";
  size_t off = 0u, plen = 0u;
  check(!rw_store_is_json_payload((const uint8_t *)wrapped, strlen(wrapped)),
        "XML Document bag is not JSON");
  check(rw_store_extract_plist_slice((const uint8_t *)wrapped, strlen(wrapped), &off, &plen),
        "extract plist slice from Document/Protocol wrapper succeeds");
  check(plen == strlen("<plist version=\"1.0\"><dict><key>a</key><string>b</string></dict></plist>"),
        "extracted plist slice matches exact <plist>...</plist> bounds");
  check(memcmp(wrapped + off, "<plist version=\"1.0\">", 21u) == 0 &&
        memcmp(wrapped + off + plen - 8u, "</plist>", 8u) == 0,
        "extracted slice starts at <plist and ends at </plist>");

  const char *raw_plist = "  \n<plist version=\"1.0\"><dict/></plist>";
  check(rw_store_extract_plist_slice((const uint8_t *)raw_plist, strlen(raw_plist), &off, &plen),
        "extract raw plist succeeds");
  check(off == 3u && plen == strlen("<plist version=\"1.0\"><dict/></plist>"),
        "raw plist skips leading whitespace");

  const char *json_bag = " \t\n{\"urlBag\":{}}";
  check(rw_store_is_json_payload((const uint8_t *)json_bag, strlen(json_bag)),
        "JSON payload detected after whitespace");

  check(rw_store_url_is_apple_https("https://init.itunes.apple.com/bag.xml?guid=00"),
        "apple.com HTTPS URL allowed for bag redirect");
  check(!rw_store_url_is_apple_https("https://evil.com/bag.xml"),
        "non-apple URL rejected for bag redirect");
  check(!rw_store_url_is_apple_https("http://init.itunes.apple.com/bag.xml"),
        "plaintext HTTP URL rejected");

  char c2fa[8] = "";
  check(rw_cfg_auth_normalize_2fa_code("123 456", c2fa, sizeof(c2fa)) && strcmp(c2fa, "123456") == 0,
        "2FA normalizer strips spaces");
  check(rw_cfg_auth_normalize_2fa_code("123-456\n", c2fa, sizeof(c2fa)) && strcmp(c2fa, "123456") == 0,
        "2FA normalizer strips hyphens and newlines");
  check(!rw_cfg_auth_normalize_2fa_code("12345", c2fa, sizeof(c2fa)),
        "2FA normalizer rejects 5 digits");
  check(!rw_cfg_auth_normalize_2fa_code("1234567", c2fa, sizeof(c2fa)),
        "2FA normalizer rejects 7 digits");
  check(!rw_cfg_auth_normalize_2fa_code("12ab56", c2fa, sizeof(c2fa)),
        "2FA normalizer rejects non-digits");

  check(rw_cfg_cookie_domain_matches("p42-buy.itunes.apple.com", ".itunes.apple.com", false),
        "subdomain matches leading-dot cookie domain");
  check(rw_cfg_cookie_domain_matches("p42-buy.itunes.apple.com", "p42-buy.itunes.apple.com", true),
        "host-only cookie matches exact host");
  check(!rw_cfg_cookie_domain_matches("p42-buy.itunes.apple.com", "buy.itunes.apple.com", true),
        "host-only cookie rejects sibling subdomain");
  check(!rw_cfg_cookie_domain_matches("evilapple.com", "apple.com", false),
        "cookie domain match requires dot boundary");
  check(rw_cfg_cookie_path_matches("/WebObjects/MZFinance.woa/wa/authenticate/", "/WebObjects/MZFinance.woa/wa/"),
        "cookie path matches prefix ending with slash");
  check(!rw_cfg_cookie_path_matches("/WebObjects/MZFinance.woa/wa2", "/WebObjects/MZFinance.woa/wa"),
        "cookie path requires segment boundary");
}

static void test_cfg_session_restore_ttl() {
  const int64_t kTtlMs = 7LL * 24LL * 3600LL * 1000LL;
  int64_t created_ms = 0LL;
  check(rw_cfg_session_restore_created_ms(1700000000LL, 1700086400LL, 500000LL, kTtlMs, &created_ms) &&
        created_ms == (500000LL - 86400LL * 1000LL),
        "cfg session 1-day old restores monotonic age within 7-day TTL");
  check(!rw_cfg_session_restore_created_ms(1700000000LL, 1700000000LL + 7LL * 86400LL, 500000LL, kTtlMs, &created_ms),
        "cfg session at exact 7-day TTL boundary is expired");
  check(!rw_cfg_session_restore_created_ms(0LL, 1700000000LL, 500000LL, kTtlMs, &created_ms),
        "cfg session with missing epoch is rejected");
  check(rw_cfg_session_restore_created_ms(1700001000LL, 1700000000LL, 500000LL, kTtlMs, &created_ms) &&
        created_ms == 500000LL,
        "cfg session tolerates small backward clock adjustment");
  check(!rw_cfg_session_restore_created_ms(1700010000LL, 1700000000LL, 500000LL, kTtlMs, &created_ms),
        "cfg session rejects large future clock skew");

  check(rw_cfg_session_restore_created_ms(1700000000LL, 1700000000LL + 30LL * 86400LL, 500000LL, 0LL, &created_ms) &&
        created_ms == (500000LL - 30LL * 86400LL * 1000LL),
        "cfg session with ttl_ms=0 keeps 30-day old session");
  check(rw_cfg_session_restore_created_ms(1700000000LL, 1700000000LL + 365LL * 86400LL, 500000LL, 0LL, &created_ms) &&
        created_ms == (500000LL - 365LL * 86400LL * 1000LL),
        "cfg session with ttl_ms=0 keeps 365-day old session");
  check(rw_cfg_session_restore_created_ms(1700010000LL, 1700000000LL, 500000LL, 0LL, &created_ms) &&
        created_ms == 500000LL,
        "cfg session with ttl_ms=0 tolerates backward clock skew");
  check(!rw_cfg_session_restore_created_ms(0LL, 1700000000LL, 500000LL, 0LL, &created_ms),
        "cfg session with ttl_ms=0 still rejects missing epoch");
  check(!rw_cfg_session_restore_created_ms(1700000000LL, 1700086400LL, 500000LL, -1LL, &created_ms),
        "cfg session rejects negative ttl_ms");

  check(!rw_cfg_session_is_expired(500000LL + 365LL * 86400LL * 1000LL, 500000LL, 0LL),
        "rw_cfg_session_is_expired returns false after 365 days when ttl_ms=0");
  check(!rw_cfg_session_is_expired(500000LL + kTtlMs - 1LL, 500000LL, kTtlMs),
        "rw_cfg_session_is_expired returns false before finite TTL boundary");
  check(rw_cfg_session_is_expired(500000LL + kTtlMs, 500000LL, kTtlMs),
        "rw_cfg_session_is_expired returns true at finite TTL boundary");
  check(rw_cfg_session_is_expired(500000LL + kTtlMs + 1000LL, 500000LL, kTtlMs),
        "rw_cfg_session_is_expired returns true past finite TTL boundary");

  check(rw_gsa_trusted_device_already_sent("", 409L, 0L),
        "trusted-device push already sent when au empty and session status 409");
  check(rw_gsa_trusted_device_already_sent(nullptr, 409L, 0L),
        "trusted-device push already sent when au NULL and session status 409");
  check(rw_gsa_trusted_device_already_sent("", 200L, 409L),
        "trusted-device push already sent when session 200 and hsc 409");
  check(rw_gsa_trusted_device_already_sent("", 0L, 409L),
        "trusted-device push already sent when session 0 and hsc 409");
  check(!rw_gsa_trusted_device_already_sent("trustedDeviceSecondaryAuth", 409L, 409L),
        "trusted-device push not already sent when au is non-empty");
  check(!rw_gsa_trusted_device_already_sent("", 200L, 200L),
        "trusted-device push not already sent when neither session nor hsc is 409");
  check(!rw_gsa_trusted_device_already_sent("", 401L, 409L),
        "trusted-device push not already sent when session status is 401");

  check(strcmp(rw_cfg_auth_select_hop_storefront("143463-45,13", 0u), "143463-45,13") == 0,
        "hop storefront preserves caller storefront on initial attempts");
  check(strcmp(rw_cfg_auth_select_hop_storefront("143463-45,13", 3u), "143463-45,13") == 0,
        "hop storefront preserves caller storefront up to 3 decoys");
  check(strcmp(rw_cfg_auth_select_hop_storefront("143463-45,13", 4u), "143478-2,13") == 0,
        "hop storefront falls back to Configurator default at 4 decoys");
  check(strcmp(rw_cfg_auth_select_hop_storefront("143463-45,13", 8u), "143478-2,13") == 0,
        "hop storefront keeps Configurator default on later decoys");
  check(strcmp(rw_cfg_auth_select_hop_storefront(nullptr, 0u), "143478-2,13") == 0,
        "hop storefront defaults to Configurator storefront when NULL");
  check(strcmp(rw_cfg_auth_select_hop_storefront("", 0u), "143478-2,13") == 0,
        "hop storefront defaults to Configurator storefront when empty");

  char dd_url[256] = "";
  check(rw_dd_build_ent_download_url("001122aabbcc", dd_url, sizeof(dd_url)) &&
            strcmp(dd_url, "https://downloaddispatch.itunes.apple.com/WebObjects/DownloadDispatch.woa/wa/ent/download?guid=001122aabbcc") == 0,
        "ent/download URL appends 12-hex guid query param");
  check(rw_dd_build_ent_download_url("001122AABBCC", dd_url, sizeof(dd_url)) &&
            strcmp(dd_url, "https://downloaddispatch.itunes.apple.com/WebObjects/DownloadDispatch.woa/wa/ent/download?guid=001122AABBCC") == 0,
        "ent/download URL accepts uppercase hex guid");
  check(!rw_dd_build_ent_download_url(nullptr, dd_url, sizeof(dd_url)) && dd_url[0] == '\0',
        "ent/download URL rejects NULL guid");
  check(!rw_dd_build_ent_download_url("001122", dd_url, sizeof(dd_url)) && dd_url[0] == '\0',
        "ent/download URL rejects short guid");
  check(!rw_dd_build_ent_download_url("001122ggbbcc", dd_url, sizeof(dd_url)) && dd_url[0] == '\0',
        "ent/download URL rejects non-hex guid");
  char tiny_dd_url[32] = "dirty";
  check(!rw_dd_build_ent_download_url("001122aabbcc", tiny_dd_url, sizeof(tiny_dd_url)) && tiny_dd_url[0] == '\0',
        "ent/download URL rejects truncated buffer");

  check(rw_dd_is_forbidden_ent_download_header("X-Token"),
        "ent/download forbids X-Token");
  check(rw_dd_is_forbidden_ent_download_header("x-apple-client-application"),
        "ent/download forbids X-Apple-Client-Application");
  check(rw_dd_is_forbidden_ent_download_header("X-Apple-Tz"),
        "ent/download forbids X-Apple-Tz");
  check(rw_dd_is_forbidden_ent_download_header("X-Apple-AMD"),
        "ent/download forbids X-Apple-AMD");
  check(rw_dd_is_forbidden_ent_download_header("X-Apple-I-MD"),
        "ent/download forbids X-Apple-I-MD");
  check(rw_dd_is_forbidden_ent_download_header("X-Guid"),
        "ent/download forbids X-Guid");
  check(rw_dd_is_forbidden_ent_download_header("X-Apple-ActionSignature"),
        "ent/download forbids ActionSignature");
  check(!rw_dd_is_forbidden_ent_download_header("Cookie"),
        "ent/download allows Cookie");
  check(!rw_dd_is_forbidden_ent_download_header("X-Dsid"),
        "ent/download allows X-Dsid");
  check(!rw_dd_is_forbidden_ent_download_header("iCloud-DSID"),
        "ent/download allows iCloud-DSID");
  check(!rw_dd_is_forbidden_ent_download_header("X-Apple-Store-Front"),
        "ent/download allows X-Apple-Store-Front");
  check(!rw_dd_is_forbidden_ent_download_header("User-Agent"),
        "ent/download allows User-Agent");
  check(!rw_dd_is_forbidden_ent_download_header("Accept-Language"),
        "ent/download allows Accept-Language");

  check(strcmp(rw_dd_clean_buy_app_ext_vrs_id("STDQ", "897817051"), "0") == 0,
        "STDQ clean buy forces appExtVrsId=0");
  check(strcmp(rw_dd_clean_buy_app_ext_vrs_id("STDRDL", "897817051"), "897817051") == 0,
        "STDRDL clean buy preserves evid when provided");
  check(strcmp(rw_dd_clean_buy_app_ext_vrs_id("STDRDL", nullptr), "0") == 0,
        "STDRDL clean buy defaults appExtVrsId to 0 when NULL");

  check(rw_dd_cfg_session_is_stale(401L, 0L, nullptr, nullptr),
        "cfg session stale on HTTP 401");
  check(rw_dd_cfg_session_is_stale(403L, 0L, nullptr, nullptr),
        "cfg session stale on HTTP 403");
  check(rw_dd_cfg_session_is_stale(200L, 2002L, nullptr, nullptr),
        "cfg session stale on plist status 2002");
  check(rw_dd_cfg_session_is_stale(200L, 2034L, nullptr, nullptr),
        "cfg session stale on plist status 2034");
  check(rw_dd_cfg_session_is_stale(200L, 2042L, nullptr, nullptr),
        "cfg session stale on plist status 2042");
  check(rw_dd_cfg_session_is_stale(200L, -5000L, nullptr, nullptr),
        "cfg session stale on plist status -5000");
  check(rw_dd_cfg_session_is_stale(200L, -1L, "2002", nullptr),
        "cfg session stale on fail 2002");
  check(rw_dd_cfg_session_is_stale(200L, -1L, "2034", nullptr),
        "cfg session stale on fail 2034");
  check(rw_dd_cfg_session_is_stale(200L, -1L, "2042", nullptr),
        "cfg session stale on fail 2042");
  check(rw_dd_cfg_session_is_stale(200L, -1L, "-5000", nullptr),
        "cfg session stale on fail -5000");
  check(rw_dd_cfg_session_is_stale(200L, -1L, "", "cancel-purchase-batch,dialog,failureType"),
        "cfg session stale on re-auth dialog with cancel-purchase-batch");
  check(!rw_dd_cfg_session_is_stale(0L, 0L, nullptr, nullptr),
        "cfg session not stale on transient network error http=0");
  check(!rw_dd_cfg_session_is_stale(503L, 0L, nullptr, nullptr),
        "cfg session not stale on transient HTTP 503");
  check(!rw_dd_cfg_session_is_stale(200L, 5002L, nullptr, nullptr),
        "cfg session not stale on unrelated status 5002");
  check(!rw_dd_cfg_session_is_stale(200L, 9610L, "9610", nullptr),
        "cfg session not stale on license required 9610");
  check(!rw_dd_cfg_session_is_stale(200L, 9610L, "9610", "cancel-purchase-batch,dialog"),
        "cfg session not stale on 9610 even with dialog keys");
  check(!rw_dd_cfg_session_is_stale(200L, -1L, "", "dialog,customerMessage"),
        "cfg session not stale on dialog without cancel-purchase-batch");

  check(rw_dd_should_fallback_native_buy_dialog_ex(true, false, false, true, false, true, true, false),
        "Round-1 free app with cached cfg session takes over without password");
  check(!rw_dd_should_fallback_native_buy_dialog_ex(true, false, false, true, false, true, false, false),
        "Round-1 free app without cached cfg session waits for password");
  check(!rw_dd_should_fallback_native_buy_dialog_ex(true, false, false, true, false, false, true, false),
        "Round-1 paid app with cached cfg session still prompts");
  check(rw_dd_should_fallback_native_buy_dialog_ex(true, false, false, true, true, false, false, false),
        "Round-2 authed app always enters fallback");
}

int main() {
  test_register_success_cooldown();
  test_storefront_sync();
  test_account_notif_dedup();
  test_commerce_dialog_helpers();
  test_auth_native_429_cooldown();
  test_diag_helpers();
  test_auth_native_modes_and_headers();
  test_auth_native_stat_and_read_ex();
  test_download_dispatch_guid_alignment();
  test_fp_diag_proc_match();
  test_dsid_validation_and_backfill();
  test_configurator_gate_and_redirect();
  test_fp_xattr_and_native_buy_fallback();
  test_utf8_sanitizer_clean_headers_and_cfg_cs0();
  test_bag_payload_extraction_and_urls();
  test_cfg_session_restore_ttl();
  if (failures) {
    fprintf(stderr, "storetest: %d failed\n", failures);
    return 1;
  }
  printf("storetest: all ok\n");
  return 0;
}

