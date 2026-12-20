// SPDX-License-Identifier: GPL-3.0-or-later

// Host unit test of per-process DYLD_INSERT_LIBRARIES injection helpers (kernel/proc.h):
// verifies idroid-inject.conf parsing, basename matching with dylib existence checks,
// and DYLD_INSERT_LIBRARIES merging/deduplication into caller environments.
//   c++ -std=gnu++20 tests/host/injecttest.cpp -o build/host/injecttest
//   scripts/test-host.sh
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#define IDROID_PROC_INJECT_ONLY
#include "../../kernel/proc.h"

using namespace idroid::proc;

static int failures;

static void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  } else {
    printf("ok %s\n", what);
  }
}

static void free_env(char** env) {
  if (!env) return;
  for (size_t i = 0; env[i]; ++i) free(env[i]);
  free(env);
}

static std::vector<std::string> to_vec(char** env) {
  std::vector<std::string> out;
  for (size_t i = 0; env && env[i]; ++i) out.emplace_back(env[i]);
  return out;
}

static void test_config_parsing() {
  const char* conf =
      "\n"
      "   # full line comment\n"
      "# leading comment\r\n"
      "   \t  \n"
      "akd, accountsd , cloudd = /usr/libexec/libidroid_store.dylib\r\n"
      "malformed_no_equals\n"
      "= /usr/libexec/missing_lhs.dylib\n"
      "missing_rhs =\n"
      "appstored, = /usr/libexec/libidroid_store.dylib : /usr/libexec/libextra.dylib \n"
      "Preferences=/usr/libexec/libui.dylib\n";

  auto rules = parse_inject_conf(conf);
  check(rules.size() == 3, "parse_inject_conf ignores blanks, comments, malformed lines");
  if (rules.size() != 3) return;

  check(rules[0].procs.size() == 3 && rules[0].procs[0] == "akd" &&
            rules[0].procs[1] == "accountsd" && rules[0].procs[2] == "cloudd",
        "parse_inject_conf parses comma-separated procs with whitespace");
  check(rules[0].dylibs.size() == 1 &&
            rules[0].dylibs[0] == "/usr/libexec/libidroid_store.dylib",
        "parse_inject_conf parses single dylib path");

  check(rules[1].procs.size() == 1 && rules[1].procs[0] == "appstored",
        "parse_inject_conf skips empty trailing comma proc");
  check(rules[1].dylibs.size() == 2 &&
            rules[1].dylibs[0] == "/usr/libexec/libidroid_store.dylib" &&
            rules[1].dylibs[1] == "/usr/libexec/libextra.dylib",
        "parse_inject_conf parses colon-separated dylibs");

  check(rules[2].procs.size() == 1 && rules[2].procs[0] == "Preferences" &&
            rules[2].dylibs[0] == "/usr/libexec/libui.dylib",
        "parse_inject_conf parses single proc without spaces");
}

static void test_basename_matching() {
  check(basename_of("/usr/libexec/akd") == "akd", "basename_of full path");
  check(basename_of("/Applications/Preferences.app/Preferences") == "Preferences",
        "basename_of app bundle path");
  check(basename_of("cloudd") == "cloudd", "basename_of bare name");
  check(basename_of("/") == "", "basename_of root slash");

  const char* conf =
      "akd,cloudd=/usr/libexec/libidroid_store.dylib\n"
      "akd=/usr/libexec/libidroid_store.dylib:/usr/libexec/libsecond.dylib\n"
      "apsd=/usr/libexec/libmissing.dylib\n";
  auto rules = parse_inject_conf(conf);

  auto exists_mock = [](const char* p) {
    return strcmp(p, "/usr/libexec/libidroid_store.dylib") == 0 ||
           strcmp(p, "/usr/libexec/libsecond.dylib") == 0;
  };

  check(match_inject_dylibs(rules, "/System/Library/PrivateFrameworks/AuthKit.framework/Support/akd",
                            exists_mock) ==
            "/usr/libexec/libidroid_store.dylib:/usr/libexec/libsecond.dylib",
        "match_inject_dylibs combines rules and deduplicates");

  check(match_inject_dylibs(rules, "/System/Library/PrivateFrameworks/CloudKitDaemon.framework/Support/cloudd",
                            exists_mock) == "/usr/libexec/libidroid_store.dylib",
        "match_inject_dylibs matches cloudd");

  check(match_inject_dylibs(rules, "/usr/libexec/akd_helper", exists_mock).empty(),
        "match_inject_dylibs requires exact basename match (not prefix)");
  check(match_inject_dylibs(rules, "/usr/libexec/myakd", exists_mock).empty(),
        "match_inject_dylibs requires exact basename match (not suffix)");

  check(match_inject_dylibs(rules, "/System/Library/PrivateFrameworks/ApplePushService.framework/apsd",
                            exists_mock)
            .empty(),
        "match_inject_dylibs skips dylib when missing");

  // Also test against a real temporary root directory using access(R_OK).
  const char* tmp = getenv("TMPDIR");
  if (!tmp || !*tmp) tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
  char root[512];
  snprintf(root, sizeof root, "%s/injecttest.XXXXXX", tmp);
  if (mkdtemp(root)) {
    std::string libexec = std::string(root) + "/usr/libexec";
    mkdir((std::string(root) + "/usr").c_str(), 0755);
    mkdir(libexec.c_str(), 0755);
    std::string real_dylib = libexec + "/libidroid_store.dylib";
    int fd = open(real_dylib.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd >= 0) close(fd);

    auto exists_fs = [&](const char* p) {
      std::string hp = std::string(root) + p;
      return access(hp.c_str(), R_OK) == 0;
    };
    check(match_inject_dylibs(rules, "/usr/libexec/akd", exists_fs) ==
              "/usr/libexec/libidroid_store.dylib",
          "match_inject_dylibs verifies dylib readability in guest root");

    unlink(real_dylib.c_str());
    rmdir(libexec.c_str());
    rmdir((std::string(root) + "/usr").c_str());
    rmdir(root);
  }
}

static void test_env_merging() {
  check(merge_dyld_insert("", "/usr/libexec/libidroid_store.dylib") ==
            "/usr/libexec/libidroid_store.dylib",
        "merge_dyld_insert empty existing");
  check(merge_dyld_insert("/tmp/a.dylib", "/usr/libexec/libidroid_store.dylib") ==
            "/tmp/a.dylib:/usr/libexec/libidroid_store.dylib",
        "merge_dyld_insert appends extra");
  check(merge_dyld_insert("/tmp/a.dylib:/usr/libexec/libidroid_store.dylib",
                          "/usr/libexec/libidroid_store.dylib:/tmp/b.dylib") ==
            "/tmp/a.dylib:/usr/libexec/libidroid_store.dylib:/tmp/b.dylib",
        "merge_dyld_insert deduplicates preserving order");
  check(merge_dyld_insert(":/tmp/a.dylib::", ":/tmp/a.dylib:/tmp/b.dylib:") ==
            "/tmp/a.dylib:/tmp/b.dylib",
        "merge_dyld_insert drops empty segments");
  check(merge_dyld_insert("/usr/lib/foo.dylib2", "/usr/lib/foo.dylib") ==
            "/usr/lib/foo.dylib2:/usr/lib/foo.dylib",
        "merge_dyld_insert avoids substring false-positive dedup");

  // 1. Caller env without DYLD_INSERT_LIBRARIES + injected dylib
  {
    const char* caller[] = {"PATH=/usr/bin", "HOME=/var/root", nullptr};
    const char* extra[] = {"CA_HEARTBEAT_RATE=60",
                           "DYLD_INSERT_LIBRARIES=/usr/libexec/libidroid_store.dylib"};
    bool injected = false;
    char** env = build_merged_env(caller, extra, 2, &injected);
    auto v = to_vec(env);
    check(injected && v.size() == 4 &&
              v[0] == "PATH=/usr/bin" &&
              v[1] == "HOME=/var/root" &&
              v[2] == "CA_HEARTBEAT_RATE=60" &&
              v[3] == "DYLD_INSERT_LIBRARIES=/usr/libexec/libidroid_store.dylib",
          "build_merged_env appends DYLD_INSERT_LIBRARIES when absent");
    free_env(env);
  }

  // 2. Caller env already has DYLD_INSERT_LIBRARIES -> merged in-place, no duplicate key
  {
    const char* caller[] = {"PATH=/usr/bin", "DYLD_INSERT_LIBRARIES=/tmp/user.dylib",
                            "HOME=/var/root", nullptr};
    const char* extra[] = {"DYLD_INSERT_LIBRARIES=/usr/libexec/libidroid_store.dylib"};
    bool injected = false;
    char** env = build_merged_env(caller, extra, 1, &injected);
    auto v = to_vec(env);
    check(injected && v.size() == 3 &&
              v[0] == "PATH=/usr/bin" &&
              v[1] == "DYLD_INSERT_LIBRARIES=/tmp/user.dylib:/usr/libexec/libidroid_store.dylib" &&
              v[2] == "HOME=/var/root",
          "build_merged_env merges into existing DYLD_INSERT_LIBRARIES without duplicating");
    free_env(env);
  }

  // 3. Caller env has empty DYLD_INSERT_LIBRARIES= + injected dylib
  {
    const char* caller[] = {"DYLD_INSERT_LIBRARIES=", "PATH=/usr/bin", nullptr};
    const char* extra[] = {"DYLD_INSERT_LIBRARIES=/usr/libexec/libidroid_store.dylib"};
    bool injected = false;
    char** env = build_merged_env(caller, extra, 1, &injected);
    auto v = to_vec(env);
    check(injected && v.size() == 2 &&
              v[0] == "DYLD_INSERT_LIBRARIES=/usr/libexec/libidroid_store.dylib" &&
              v[1] == "PATH=/usr/bin",
          "build_merged_env handles empty caller DYLD_INSERT_LIBRARIES=");
    free_env(env);
  }

  // 4. Caller env has empty DYLD_INSERT_LIBRARIES= and no injected dylib -> not injected
  {
    const char* caller[] = {"DYLD_INSERT_LIBRARIES=", "PATH=/usr/bin", nullptr};
    bool injected = true;
    char** env = build_merged_env(caller, nullptr, 0, &injected);
    auto v = to_vec(env);
    check(!injected && v.size() == 1 && v[0] == "PATH=/usr/bin",
          "build_merged_env marks empty DYLD_INSERT_LIBRARIES= as not injected");
    free_env(env);
  }

  // 5. Caller env has user DYLD_INSERT_LIBRARIES= and no conf match -> still marked injected
  {
    const char* caller[] = {"DYLD_INSERT_LIBRARIES=/tmp/custom.dylib", nullptr};
    bool injected = false;
    char** env = build_merged_env(caller, nullptr, 0, &injected);
    auto v = to_vec(env);
    check(injected && v.size() == 1 && v[0] == "DYLD_INSERT_LIBRARIES=/tmp/custom.dylib",
          "build_merged_env preserves caller DYLD_INSERT_LIBRARIES and marks injected");
    free_env(env);
  }

  // 6. Null caller env + >17 extra entries (capacity >= 32 check)
  {
    std::vector<std::string> strs;
    std::vector<const char*> extra;
    for (int i = 0; i < 25; ++i) {
      strs.push_back("VAR_" + std::to_string(i) + "=val");
    }
    strs.push_back("DYLD_INSERT_LIBRARIES=/usr/libexec/libidroid_store.dylib");
    for (const auto& s : strs) extra.push_back(s.c_str());
    bool injected = false;
    char** env = build_merged_env(nullptr, extra.data(), static_cast<int>(extra.size()), &injected);
    auto v = to_vec(env);
    check(injected && v.size() == 26 &&
              v.back() == "DYLD_INSERT_LIBRARIES=/usr/libexec/libidroid_store.dylib",
          "build_merged_env handles null caller_envp and >17 extras");
    free_env(env);
  }
}

int main() {
  test_config_parsing();
  test_basename_matching();
  test_env_merging();
  if (failures) {
    fprintf(stderr, "injecttest: %d failed\n", failures);
    return 1;
  }
  printf("injecttest: all ok\n");
  return 0;
}
