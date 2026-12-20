// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of chmod_extended (kernel/darwin.cpp, used by B_chmod_extended and
// B_fchmod_extended in kernel/bsd_fs.cpp): preserves mode and owner when mode=-1 and
// uid/gid are -1 or KAUTH_UID_NONE/KAUTH_GID_NONE, updates guest mode and authorized
// ownership when specified, rejects sealed macOS targets with EROFS_, and fails with
// EBADF_ / ENOENT_ on invalid inputs.
//   scripts/test-host.sh
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>

#include "../../kernel/darwin.h"
#include "../../kernel/path.h"

namespace idroid {

uint32_t g_log_mask = 0;

void logf(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
}

[[noreturn]] void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
  abort();
}

}  // namespace idroid

using namespace idroid;
namespace d = idroid::darwin;

static int failures;

static void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  } else {
    printf("ok %s\n", what);
  }
}

static bool stat_guest(int fd, const char* host_path, struct stat* out) {
  if (fd >= 0) {
    if (fstat(fd, out) != 0) return false;
    d::apply_guest_mode(*out, nullptr, fd);
    return true;
  }
  if (stat(host_path, out) != 0) return false;
  d::apply_guest_mode(*out, host_path, -1);
  return true;
}

int main() {
  const char* tmp = getenv("TMPDIR");
  if (!tmp || !*tmp) tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
  char root[256];
  snprintf(root, sizeof root, "%s/fchmodtest.XXXXXX", tmp);
  if (!mkdtemp(root)) {
    perror("mkdtemp");
    return 2;
  }
  path::set_root(root);

  std::string data_dir = std::string(root) + "/private";
  std::string sys_dir = std::string(root) + "/System";
  std::string sys_lib = sys_dir + "/Library";
  check(mkdir(data_dir.c_str(), 0755) == 0 && mkdir(sys_dir.c_str(), 0755) == 0 &&
            mkdir(sys_lib.c_str(), 0755) == 0,
        "create test directories");

  std::string file_host = data_dir + "/doc.txt";
  int fd = open(file_host.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0644);
  check(fd >= 0, "create doc.txt");
  if (fd < 0) return 2;

  check(d::set_guest_mode(nullptr, fd, 0440) == 0, "seed guest mode 0440");
  check(d::set_owner(nullptr, fd, 0, 0) == 0, "seed owner 0:0");

  constexpr uint32_t kNoId = 0xffffffffu;
  constexpr uint32_t kKauthNone = 0xffffff9bu;

  // 1. mode=-1 preserves mode and owner and returns 0.
  struct stat st{};
  int r = d::chmod_extended(nullptr, fd, kNoId, kNoId, -1, 0);
  check(r == 0, "fchmod_extended(mode=-1) returns 0");
  check(stat_guest(fd, nullptr, &st) && (st.st_mode & 07777) == 0440 && st.st_uid == 0 && st.st_gid == 0,
        "fchmod_extended(mode=-1) preserves guest mode 0440 and owner 0:0");

  // KAUTH_UID_NONE/KAUTH_GID_NONE + mode=-1 as non-root preserves mode and owner and returns 0.
  r = d::chmod_extended(nullptr, fd, kKauthNone, kKauthNone, -1, 501);
  check(r == 0, "fchmod_extended(KAUTH_UID_NONE, mode=-1) succeeds as non-root");
  check(stat_guest(fd, nullptr, &st) && (st.st_mode & 07777) == 0440 && st.st_uid == 0 && st.st_gid == 0,
        "fchmod_extended(KAUTH_UID_NONE, mode=-1) preserves mode and owner");

  // 2. Explicit mode updates guest mode (and preserves owner).
  r = d::chmod_extended(nullptr, fd, kNoId, kNoId, 0750, 501);
  check(r == 0, "fchmod_extended(mode=0750) returns 0");
  check(stat_guest(fd, nullptr, &st) && (st.st_mode & 07777) == 0750 && st.st_uid == 0 && st.st_gid == 0,
        "fchmod_extended(mode=0750) updates guest mode to 0750");

  r = d::chmod_extended(nullptr, fd, kNoId, kNoId, 0400, 0);
  check(r == 0, "fchmod_extended(mode=0400) returns 0");
  check(stat_guest(fd, nullptr, &st) && (st.st_mode & 07777) == 0400,
        "fchmod_extended(mode=0400) updates restricted guest mode to 0400");

  // 3. Authorization and partial uid/gid updates.
  r = d::chmod_extended(nullptr, fd, 501, kNoId, -1, 501);
  check(r == d::EPERM_, "fchmod_extended refuses uid change when euid != 0 and file owned by 0");

  r = d::chmod_extended(nullptr, fd, 501, kNoId, -1, 0);
  check(r == 0 && stat_guest(fd, nullptr, &st) && st.st_uid == 501 && st.st_gid == 0 &&
            (st.st_mode & 07777) == 0400,
        "fchmod_extended updates uid only and preserves gid and mode");

  r = d::chmod_extended(nullptr, fd, kNoId, 20, -1, 0);
  check(r == 0 && stat_guest(fd, nullptr, &st) && st.st_uid == 501 && st.st_gid == 20,
        "fchmod_extended updates gid only and preserves uid");

  r = d::chmod_extended(nullptr, fd, kNoId, 501, 0640, 501);
  check(r == 0 && stat_guest(fd, nullptr, &st) && st.st_uid == 501 && st.st_gid == 501 &&
            (st.st_mode & 07777) == 0640,
        "fchmod_extended allows owner to change gid and mode together");

  r = d::chmod_extended(nullptr, fd, 502, kNoId, 0600, 501);
  check(r == d::EPERM_ && stat_guest(fd, nullptr, &st) && st.st_uid == 501 &&
            (st.st_mode & 07777) == 0640,
        "fchmod_extended fails atomically with EPERM without mutating mode on unauthorized uid");

  // 4. Bad fd returns EBADF_.
  r = d::chmod_extended(nullptr, -1, kNoId, kNoId, 0644, 0);
  check(r == d::EBADF_, "fchmod_extended(-1) returns EBADF_");

  int closed_fd = dup(fd);
  check(closed_fd >= 0, "dup fd for closed test");
  if (closed_fd >= 0) {
    close(closed_fd);
    r = d::chmod_extended(nullptr, closed_fd, kNoId, kNoId, -1, 0);
    check(r == d::EBADF_, "fchmod_extended(closed_fd) returns EBADF_");
  }
  close(fd);

  // 5. Symlink O_SYMLINK fd (O_PATH | O_NOFOLLOW) does not fail with EBADF.
  std::string link_host = data_dir + "/lnk";
  check(symlink("doc.txt", link_host.c_str()) == 0, "create symlink");
  int lfd = open(link_host.c_str(), d::open_flags_to_linux(d::O_SYMLINK_ | d::O_NONBLOCK_, link_host.c_str()));
  check(lfd >= 0, "open symlink with O_SYMLINK");
  if (lfd >= 0) {
    r = d::chmod_extended(nullptr, lfd, 501, 501, 0644, 0);
    check(r == 0, "fchmod_extended on O_SYMLINK symlink fd succeeds");
    close(lfd);
  }
  unlink(link_host.c_str());

  // 6. Path mode (B_chmod_extended): preserves mode on -1, updates mode, ENOENT on missing.
  r = d::chmod_extended(file_host.c_str(), -1, kNoId, kNoId, -1, 501);
  check(r == 0 && stat_guest(-1, file_host.c_str(), &st) && (st.st_mode & 07777) == 0640,
        "chmod_extended(mode=-1) preserves mode and returns 0");

  r = d::chmod_extended(file_host.c_str(), -1, kNoId, kNoId, 0644, 501);
  check(r == 0 && stat_guest(-1, file_host.c_str(), &st) && (st.st_mode & 07777) == 0644,
        "chmod_extended(mode=0644) updates guest mode");

  std::string missing_host = data_dir + "/does-not-exist";
  r = d::chmod_extended(missing_host.c_str(), -1, kNoId, kNoId, -1, 0);
  check(r == d::ENOENT_, "chmod_extended on missing path returns ENOENT_");

  // 7. Sealed macOS volume returns EROFS_.
  std::string sealed_host = sys_lib + "/sealed.txt";
  int sfd = open(sealed_host.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0644);
  check(sfd >= 0, "create /System/Library/sealed.txt");
  if (sfd >= 0) {
    d::g_macos_ssv = true;
    r = d::chmod_extended(nullptr, sfd, kNoId, kNoId, 0600, 0);
    check(r == d::EROFS_, "fchmod_extended on sealed macOS fd returns EROFS_");
    r = d::chmod_extended(sealed_host.c_str(), -1, kNoId, kNoId, -1, 0);
    check(r == d::EROFS_, "chmod_extended on sealed macOS path returns EROFS_");
    d::g_macos_ssv = false;
    close(sfd);
    unlink(sealed_host.c_str());
  }

  // 8. cas_guest_flags (FSIOC_CAS_BSDFLAGS): swap on match, preserve on mismatch, EROFS on sealed.
  int cfd = open(file_host.c_str(), O_RDWR | O_CLOEXEC);
  check(cfd >= 0, "open doc.txt for cas_guest_flags");
  if (cfd >= 0) {
    uint32_t actual = 0xffffffffu;
    r = d::cas_guest_flags(file_host.c_str(), cfd, 0u, 0x40u /* UF_TRACKED */, &actual, true);
    check(r == 0 && actual == 0u && d::get_guest_flags(file_host.c_str(), cfd, true) == 0x40u,
          "cas_guest_flags match 0 -> 0x40 updates flags and reports actual=0");

    actual = 0u;
    r = d::cas_guest_flags(file_host.c_str(), cfd, 0u, 0x8000u, &actual, true);
    check(r == 0 && actual == 0x40u && d::get_guest_flags(file_host.c_str(), cfd, true) == 0x40u,
          "cas_guest_flags mismatch preserves 0x40 and reports actual=0x40");

    r = d::cas_guest_flags(file_host.c_str(), cfd, 0x40u, 0x8040u, &actual, true);
    check(r == 0 && actual == 0x40u && d::get_guest_flags(file_host.c_str(), cfd, true) == 0x8040u,
          "cas_guest_flags path match 0x40 -> 0x8040 updates flags");

    r = d::cas_guest_flags(missing_host.c_str(), -1, 0u, 0x40u, &actual, true);
    check(r == d::ENOENT_, "cas_guest_flags missing path returns ENOENT_");

    int sfd2 = open(sealed_host.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0644);
    if (sfd2 >= 0) {
      d::g_macos_ssv = true;
      r = d::cas_guest_flags(sealed_host.c_str(), sfd2, 0x00080000u, 0u, &actual, true);
      check(r == d::EROFS_ && actual == 0x00080000u, "cas_guest_flags sealed returns EROFS_");
      d::g_macos_ssv = false;
      close(sfd2);
      unlink(sealed_host.c_str());
    }
    uint32_t doc1 = d::get_guest_docid(file_host.c_str(), cfd, 12345ULL, true);
    check(doc1 != 0u, "get_guest_docid non-zero while UF_TRACKED (0x8040) is set");
    r = d::set_guest_flags(file_host.c_str(), cfd, 0u, true);
    check(r == 0 && d::get_guest_docid(file_host.c_str(), cfd, 12345ULL, true) == 0u,
          "get_guest_docid returns 0 after clearing flags");
    r = d::cas_guest_flags(file_host.c_str(), cfd, 0u, 0x40u, &actual, true);
    uint32_t doc2 = d::get_guest_docid(file_host.c_str(), cfd, 12345ULL, true);
    check(r == 0 && doc2 != 0u, "get_guest_docid assigns non-zero id on UF_TRACKED");
    r = d::cas_guest_flags(file_host.c_str(), cfd, 0x40u, 0x8040u, &actual, true);
    check(r == 0 && d::get_guest_docid(file_host.c_str(), cfd, 12345ULL, true) == doc2,
          "get_guest_docid preserves id across 0x40 -> 0x8040");
    d::set_guest_flags(file_host.c_str(), cfd, 0u, true);
    close(cfd);
  }

  {
    std::string sym_host = data_dir + "/doc.link";
    int tfd = open(file_host.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0644);
    if (tfd >= 0) close(tfd);
    int dir_flags = d::open_flags_to_linux(d::O_RDONLY_ | d::O_SYMLINK_, data_dir.c_str());
    check((dir_flags & O_PATH) == 0 && (dir_flags & O_NOFOLLOW) != 0,
          "O_SYMLINK on directory does not set O_PATH");
    int reg_flags = d::open_flags_to_linux(d::O_RDONLY_ | d::O_SYMLINK_, file_host.c_str());
    check((reg_flags & O_PATH) == 0 && (reg_flags & O_NOFOLLOW) != 0,
          "O_SYMLINK on regular file does not set O_PATH");
    if (symlink(file_host.c_str(), sym_host.c_str()) == 0) {
      int sym_flags = d::open_flags_to_linux(d::O_RDONLY_ | d::O_SYMLINK_, sym_host.c_str());
      check((sym_flags & O_PATH) != 0 && (sym_flags & O_NOFOLLOW) != 0,
            "O_SYMLINK on symlink sets O_PATH|O_NOFOLLOW");

      int opfd = open(file_host.c_str(), O_PATH | O_CLOEXEC);
      check(opfd >= 0, "open doc.txt with O_PATH");
      if (opfd >= 0) {
        uint32_t actual = 0xffffffffu;
        check(d::set_guest_flags(nullptr, opfd, 0x40u) == 0 && d::get_guest_flags(nullptr, opfd) == 0x40u,
              "O_PATH set_guest_flags/get_guest_flags persists UF_TRACKED");
        check(d::get_guest_docid(nullptr, opfd, 12345ULL) != 0u,
              "O_PATH get_guest_docid returns non-zero when UF_TRACKED is set");
        check(d::cas_guest_flags(nullptr, opfd, 0x40u, 0x8040u, &actual) == 0 &&
                  actual == 0x40u && d::get_guest_flags(nullptr, opfd) == 0x8040u,
              "O_PATH cas_guest_flags updates 0x40 -> 0x8040");
        int64_t sec = 0, nsec = 0;
        check(d::set_guest_crtime(nullptr, opfd, 1700000000LL, 123456789LL) == 0 &&
                  d::get_guest_crtime(nullptr, opfd, true, &sec, &nsec) &&
                  sec == 1700000000LL && nsec == 123456789LL,
              "O_PATH set_guest_crtime/get_guest_crtime persists crtime");
        check(d::set_guest_mode(nullptr, opfd, 0440) == 0 &&
                  stat_guest(opfd, nullptr, &st) && (st.st_mode & 07777) == 0440,
              "O_PATH set_guest_mode updates guest mode");

        int sym_opfd = open(sym_host.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC);
        check(sym_opfd >= 0, "open symlink with O_PATH|O_NOFOLLOW");
        if (sym_opfd >= 0) {
          check(d::get_guest_flags(nullptr, sym_opfd, false) == 0u,
                "O_PATH symlink get_guest_flags does not leak target flags");
          check(d::get_guest_docid(nullptr, sym_opfd, 99999ULL, false) == 0u,
                "O_PATH symlink get_guest_docid does not leak target docid");
          check(!d::get_guest_crtime(nullptr, sym_opfd, false, &sec, &nsec),
                "O_PATH symlink get_guest_crtime does not leak target crtime");
          close(sym_opfd);
        }

        d::set_guest_mode(nullptr, opfd, 0644);
        d::set_guest_flags(nullptr, opfd, 0u);
        close(opfd);
      }
      unlink(sym_host.c_str());
    }
  }

  unlink(file_host.c_str());
  rmdir(sys_lib.c_str());
  rmdir(sys_dir.c_str());
  rmdir(data_dir.c_str());
  rmdir(root);

  if (failures) {
    fprintf(stderr, "fchmodtest: %d failed\n", failures);
    return 1;
  }
  printf("fchmodtest: all ok\n");
  return 0;
}
