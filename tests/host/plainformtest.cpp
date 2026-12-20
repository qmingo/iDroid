// SPDX-License-Identifier: GPL-3.0-or-later

// The plain forms ikernel writes over the instructions a processor lacks, and the sections of an
// image it looks for them in (kernel/plain_forms.h). The cases are those of
// tools/fwprep/cache_test.go: the two must do the same to the same instruction.
#include <sys/mman.h>

#include <cstdio>
#include <cstdlib>
#include <vector>

#include "../../kernel/plain_forms.h"

using namespace idroid::plain_forms;

namespace {

int g_fails;

void check(bool ok, const char* what) {
  printf("  %-60s %s\n", what, ok ? "ok" : "FAIL");
  if (!ok) ++g_fails;
}

struct Case {
  const char* name;
  uint32_t in, want;
};

constexpr Case kPauth[] = {
    {"retab", 0xd65f0fffu, 0xd65f03c0u},
    {"retaa", 0xd65f0bffu, 0xd65f03c0u},
    {"braa x9, x13 -> br x9", 0xd71f092du, 0xd61f0120u},
    {"blrab x1, x2 -> blr x1", 0xd73f0c22u, 0xd63f0020u},
    {"braaz x3 -> br x3", 0xd61f087fu, 0xd61f0060u},
    {"blrabz x4 -> blr x4", 0xd63f0c9fu, 0xd63f0080u},
    {"pacia x9, x13", 0xdac101a9u, 0xd503201fu},
    {"autdb x1, x2", 0xdac11c41u, 0xd503201fu},
    {"paciza x5", 0xdac123e5u, 0xd503201fu},
    {"autdzb x6", 0xdac13fe6u, 0xd503201fu},
    {"ldraa x0, [x1, #8] -> ldr", 0xf8201420u, 0xf9400420u},
    {"ldrab x2, [sp, #4088] -> ldr", 0xf8bff7e2u, 0xf947ffe2u},
    {"ldraa x0, [x1, #-8] -> ldur", 0xf87ff420u, 0xf85f8020u},
    {"ldrab x0, [sp, #-256] -> ldur", 0xf8fe07e0u, 0xf85003e0u},
    {"ldraa x0, [x1, #-264]: no LDR takes it", 0xf87df420u, 0u},
    {"ldraa x0, [x1, #-4096]: no LDR takes it", 0xf8600420u, 0u},
    {"ldraa x0, [x1, #8]! -> ldr pre-index", 0xf8201c20u, 0xf8408c20u},
    {"ldraa x0, [x1, #-256]! -> ldr pre-index", 0xf87e0c20u, 0xf8500c20u},
    {"ldraa x0, [x1, #248]! -> ldr pre-index", 0xf821fc20u, 0xf84f8c20u},
    {"ldraa x0, [x1, #256]!: no LDR takes it", 0xf8220c20u, 0u},
    {"xpacd x17", 0xdac147f1u, 0xd503201fu},
    {"xpaci x0", 0xdac143e0u, 0xd503201fu},
    {"pacga x0, x1, x2: left", 0x9ac23020u, 0u},
    {"fjcvtzs w0, d1: left", 0x1e7e0020u, 0u},
    {"pacibsp: a hint, left", 0xd503237fu, 0u},
    {"ret", 0xd65f03c0u, 0u},
};

constexpr Case kRcpc[] = {
    {"ldapr x0, [x1] -> ldar", 0xf8bfc020u, 0xc8dffc20u},
    {"ldapr w2, [x3] -> ldar", 0xb8bfc062u, 0x88dffc62u},
    {"ldaprh w4, [x5] -> ldarh", 0x78bfc0a4u, 0x48dffca4u},
    {"ldaprb w6, [x7] -> ldarb", 0x38bfc0e6u, 0x08dffce6u},
    {"ldar x0, [x1]: left", 0xc8dffc20u, 0},
};

constexpr Case kCntpct[] = {
    {"mrs x0, cntpct_el0 -> cntvct_el0", 0xd53be020u, 0xd53be040u},
    {"mrs x30, cntpct_el0 -> cntvct_el0", 0xd53be03eu, 0xd53be05eu},
    {"mrs xzr, cntpct_el0 -> cntvct_el0", 0xd53be03fu, 0xd53be05fu},
    {"mrs x0, cntvct_el0: left", 0xd53be040u, 0},
    {"mrs x0, cntfrq_el0: left", 0xd53be000u, 0},
};

// arm64e_x1's Armv9.5 forms (an iPhone Duo's firmware), as TestPlainPcPauthAndCpa has them.
constexpr Case kX1[] = {
    {"pacibsppc -> pacibsp", 0xdac1a7feu, 0xd503237fu},
    {"paciasppc -> paciasp", 0xdac1a3feu, 0xd503233fu},
    {"pacnbibsppc -> pacibsp", 0xdac187feu, 0xd503237fu},
    {"pacib171615 -> pacib1716", 0xdac18ffeu, 0xd503215fu},
    {"autia171615 -> autia1716", 0xdac1bbfeu, 0xd503219fu},
    {"autiasppc . -> autiasp", 0xf380001fu, 0xd50323bfu},
    {"autibsppc label -> autibsp", 0xf3a0045fu, 0xd50323ffu},
    {"autibsppcr x7 -> autibsp", 0xdac194feu, 0xd50323ffu},
    {"retabsppc label -> retab", 0x5520039fu, 0xd65f0fffu},
    {"retaasppcr x9 -> retaa", 0xd65f0be9u, 0xd65f0bffu},
    {"addpt x1, x2, x3, lsl #2 -> add uxtx", 0x9a032841u, 0x8b236841u},
    {"addpt sp, sp, x3 -> add sp, sp, x3", 0x9a0323ffu, 0x8b2363ffu},
    {"subpt x9, x20, x13, lsl #3 -> sub uxtx", 0xda0d2e89u, 0xcb2d6e89u},
    {"addpt x9, x8, x20, lsl #6 -> add lsl", 0x9a143909u, 0x8b141909u},
    {"addpt sp, x8, x20, lsl #6: no ADD takes it", 0x9a14391fu, 0u},
    {"maddpt -> madd", 0x9b631041u, 0x9b031041u},
    {"msubpt -> msub", 0x9b639041u, 0x9b039041u},
    {"ctz x1, x2: left (done in software)", 0xdac01841u, 0u},
};

// Without PAuth as well, a PAuth_LR return goes on to RET.
constexpr Case kX1NoPauth[] = {
    {"retabsppc label -> ret", 0x5520039fu, 0xd65f03c0u},
    {"retabsppcr x9 -> ret", 0xd65f0fe9u, 0xd65f03c0u},
    {"pacibsppc -> pacibsp (a NOP there)", 0xdac1a7feu, 0xd503237fu},
};

template <size_t N>
void test_cases(const char* what, const Case (&cases)[N], Lacks lacks) {
  bool right = true, known = true, none = true;
  for (const Case& c : cases) {
    const uint32_t got = plain_form(c.in, lacks);
    if (got != c.want) {
      printf("  %s: %#010x -> %#010x, want %#010x\n", c.name, c.in, got, c.want);
      right = false;
    }
    if (got && (!is_plain(got, lacks) || is_plain(c.in, lacks) || plain_form(got, lacks))) {
      printf("  %s: %#010x -> %#010x is not known as plain, or is again rewritten\n", c.name, c.in, got);
      known = false;
    }
    if (plain_form(c.in, {})) none = false;
  }
  printf("%s:\n", what);
  check(right, "each has its plain form, or none");
  check(known, "which is known for one, and is left when met again");
  check(none, "a processor that lacks nothing keeps them");
}

// An image's header and load commands: __TEXT (the header's segment) with code, with data that
// looks like code, and with a stub section whose end is past the file.
void test_sections() {
  std::vector<uint64_t> words(0x400);
  auto* b = reinterpret_cast<uint8_t*>(words.data());
  const uint64_t at = reinterpret_cast<uint64_t>(b), len = words.size() * 8, base = 0x100000000ull;
  const auto put = [&](uint64_t o, uint32_t v) { memcpy(b + o, &v, 4); };
  const auto put64 = [&](uint64_t o, uint64_t v) { memcpy(b + o, &v, 8); };
  const uint32_t seg = 72 + 3 * 80;
  put(0, 0xfeedfacfu);
  put(4, 0x0100000cu);
  put(16, 2);
  put(20, 16 + seg);
  put(32, 0x1b);  // LC_UUID, cut short: skipped by its size
  put(36, 16);
  const uint64_t lc = 48;
  put(lc, 0x19);
  put(lc + 4, seg);
  put64(lc + 24, base);
  put64(lc + 32, len);
  put64(lc + 48, len);
  put(lc + 64, 3);
  const auto section = [&](int i, uint64_t addr, uint64_t size, uint32_t flags) {
    const uint64_t o = lc + 72 + i * 80;
    put64(o + 32, addr);
    put64(o + 40, size);
    put(o + 64, flags);
  };
  section(0, base + 0x1000, 0x100, 0x80000400u);
  section(1, base + 0x1100, 0x100, 0);
  section(2, base + 0x1f00, 0x200, 0x80000408u);
  std::vector<uint64_t> got;
  const auto each = [&](uint64_t lo, uint64_t hi) { got.insert(got.end(), {lo - at, hi - at}); };
  printf("sections:\n");
  each_code_section(at, len, each);
  check(got == std::vector<uint64_t>{0x1000, 0x1100}, "the code inside the file, and nothing else");
  got.clear();
  each_code_section(at, 40, each);
  check(got.empty(), "nothing where the load commands are cut off");
  put(lc + 4, 4);
  each_code_section(at, len, each);
  check(got.empty(), "nothing of a load command with no size");
  put(lc + 4, seg);
  put(0, 0xbebafecau);
  each_code_section(at, len, each);
  check(got.empty(), "nothing in bytes that are no arm64 Mach-O");
}

void test_corecrypto_kept() {
  std::vector<uint64_t> words(0x400);
  auto* b = reinterpret_cast<uint8_t*>(words.data());
  const uint64_t at = reinterpret_cast<uint64_t>(b), len = words.size() * 8, base = 0x100000000ull;
  const auto put = [&](uint64_t o, uint32_t v) { memcpy(b + o, &v, 4); };
  const auto put64 = [&](uint64_t o, uint64_t v) { memcpy(b + o, &v, 8); };
  static constexpr char kName[] = "/usr/lib/system/libcorecrypto.dylib";
  const uint32_t id_size = (24 + sizeof(kName) + 7) & ~7u;
  const uint32_t seg = 72 + 80;
  put(0, 0xfeedfacfu);
  put(4, 0x0100000cu);
  put(16, 2);
  put(20, id_size + seg);
  put(32, 0xd);  // LC_ID_DYLIB
  put(36, id_size);
  put(40, 24);
  memcpy(b + 32 + 24, kName, sizeof(kName));
  const uint64_t lc = 32 + id_size;
  put(lc, 0x19);
  put(lc + 4, seg);
  put64(lc + 24, base);
  put64(lc + 32, len);
  put64(lc + 48, len);
  put(lc + 64, 1);
  put64(lc + 72 + 32, base + 0x1000);
  put64(lc + 72 + 40, 0x100);
  put(lc + 72 + 64, 0x80000400u);
  std::vector<uint64_t> got;
  each_code_section(at, len, [&](uint64_t lo, uint64_t hi) { got.push_back(lo); got.push_back(hi); });
  check(got.empty(), "libcorecrypto.dylib sections stay excluded");
}

void test_ranges() {
  CodeRanges code;
  code.add(0x1000, 0x1010);
  code.add(0x1014, 0x1020);
  check(code.contains(0x100c) && !code.contains(0x1010) && code.contains(0x1014),
        "one word of data between sections stays untouched");
  code.copy(0x1001, 0x2001, 0x1e);
  check(!code.contains(0x2000) && code.contains(0x2004) && !code.contains(0x2010) &&
        code.contains(0x2018) && !code.contains(0x201c), "only complete words in an unaligned remap");
  code.copy(0x1001, 0x2000, 0x20);
  check(!code.contains(0x2004), "a shifted remap drops the old image and adds no instructions");
  code.forget(0x1005, 0x1007);
  check(code.contains(0x1000) && !code.contains(0x1004) && code.contains(0x1008),
        "forgetting a partial instruction splits its range at word boundaries");
}

#if defined(__aarch64__)
// What a CSSC instruction gives, from the Arm ARM's pseudocode.
uint64_t cssc_ref(uint32_t w, const uint64_t* x) {
  const bool wide = w >> 31;
  const uint64_t mask = wide ? ~0ull : 0xffffffffull, n = x[(w >> 5) & 31] & mask;
  const auto sx = [&](uint64_t v) { return wide ? static_cast<int64_t>(v) : static_cast<int64_t>(static_cast<int32_t>(v)); };
  switch (cssc_kind(w)) {
    case kCtz: return n ? __builtin_ctzll(n) : (wide ? 64 : 32);
    case kCnt: return __builtin_popcountll(n);
    case kAbs: return (sx(n) < 0 ? 0 - n : n) & mask;
    default: break;
  }
  unsigned opc;
  uint64_t b;
  if (cssc_kind(w) == kMinMax) {
    opc = (w >> 10) & 3;
    b = x[(w >> 16) & 31] & mask;
  } else {
    opc = (w >> 18) & 3;
    const uint32_t imm8 = (w >> 10) & 0xff;
    b = ((opc & 1) ? imm8 : static_cast<uint64_t>(static_cast<int64_t>(static_cast<int8_t>(imm8)))) & mask;
  }
  const bool less = (opc & 1) ? n < b : sx(n) < sx(b);
  return (less == static_cast<bool>(opc & 2)) ? n : b;
}

// Each island, run: it gives what the instruction would, into its register alone, and keeps the
// flags (where it is to), x9 and v31.
void test_islands() {
  void* mapped = mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  printf("CSSC islands:\n");
  if (mapped == MAP_FAILED) {
    check(false, "a page to run them in");
    return;
  }
  auto* page = static_cast<uint32_t*>(mapped);
  srand(7);
  const uint64_t special[] = {0, 1, 2, 0x7f, 0x80, 0xff, 200, 0x7fffffff, 0x80000000, 0xffffffff, 0x100000000ull,
                              0x7fffffffffffffffull, 0x8000000000000000ull, ~0ull, 0xfffffffffffffffdull, 0x8000000000000001ull};
  const auto any = [&] { return (rand() & 1) ? special[rand() % 16] : (uint64_t(rand()) << 33) ^ (uint64_t(rand()) << 2) ^ rand(); };
  int wrong = 0, runs = 0;
  for (int c = 0; c < 3000; ++c) {
    const uint32_t sf = uint32_t(rand() & 1) << 31, rd = 1 + rand() % 5, rn = 1 + rand() % 5, rm = 1 + rand() % 5;
    const uint32_t kinds[] = {sf | 0x5ac01800u | rn << 5 | rd, sf | 0x5ac01c00u | rn << 5 | rd, sf | 0x5ac02000u | rn << 5 | rd,
                              sf | 0x1ac06000u | rm << 16 | uint32_t(rand() % 4) << 10 | rn << 5 | rd,
                              sf | 0x11c00000u | uint32_t(rand() % 4) << 18 | uint32_t(rand() % 256) << 10 | rn << 5 | rd};
    const uint32_t w = kinds[rand() % 5];
    const bool dead = rand() & 1;
    const uint64_t at = reinterpret_cast<uint64_t>(page), pc = at + 2048;
    const int n = cssc_island(w, pc, at, dead, page);
    if (n <= 0 || n > kIslandMax) { ++wrong; continue; }
    page[n - 1] = 0xd65f03c0u;  // RET for the branch back
    for (int i = 0; i < n - 1; ++i)
      if ((page[i] & 0xfc000000u) == 0x14000000u && at + i * 4 + (int64_t(int32_t(page[i] << 6)) >> 4) == pc + 4)
        page[i] = 0xd65f03c0u;
    __builtin___clear_cache(reinterpret_cast<char*>(page), reinterpret_cast<char*>(page + n));
    for (int t = 0; t < 30; ++t) {
      uint64_t x[10], want[10], v[2] = {0x1122334455667788ull, 0x99aabbccddeeff00ull};
      for (uint64_t& r : x) r = any();
      memcpy(want, x, sizeof x);
      want[rd] = cssc_ref(w, x);
      const uint64_t flags = uint64_t(rand() & 15) << 28;  // NZCV going in
      uint64_t out;                                           // and coming out
      asm volatile(
          "ldr q31, [%[v]]\n msr nzcv, %[flags]\n ldp x1, x2, [%[x], #8]\n ldp x3, x4, [%[x], #24]\n"
          "ldr x5, [%[x], #40]\n ldr x9, [%[x], #72]\n blr %[code]\n stp x1, x2, [%[x], #8]\n"
          "stp x3, x4, [%[x], #24]\n str x5, [%[x], #40]\n str x9, [%[x], #72]\n mrs %[out], nzcv\n"
          "str q31, [%[v]]\n"
          : [out] "=&r"(out)
          : [x] "r"(x), [v] "r"(v), [code] "r"(page), [flags] "r"(flags)
          : "x1", "x2", "x3", "x4", "x5", "x9", "x30", "v31", "cc", "memory");
      ++runs;
      const bool flags_kept = dead || cssc_kind(w) == kCtz || cssc_kind(w) == kCnt || out == flags;
      if (memcmp(x + 1, want + 1, 5 * 8) || x[9] != want[9] || v[0] != 0x1122334455667788ull ||
          v[1] != 0x99aabbccddeeff00ull || !flags_kept) {
        if (wrong++ < 5) printf("  %#010x (flags %s): x%u %#llx, want %#llx\n", w, dead ? "dead" : "kept", rd,
                                (unsigned long long)x[rd], (unsigned long long)want[rd]);
      }
    }
  }
  check(wrong == 0 && runs > 0, "each does what its instruction does, and keeps the rest");
  check(cssc_island(0x5ac0181fu, 0x1000, 0x2000, true, page) == -1, "a result into ZR is a NOP");
  munmap(page, 4096);
}
#endif

}  // namespace

int main() {
  test_cases("without PAuth", kPauth, {.address_pac = true, .rcpc = false, .cntpct = false});
  test_cases("without RCpc", kRcpc, {.address_pac = false, .rcpc = true, .cntpct = false});
  test_cases("trapped CNTPCT_EL0", kCntpct, {.address_pac = false, .rcpc = false, .cntpct = true});
  test_cases("arm64e_x1", kX1, {.address_pac = false, .rcpc = false, .cntpct = false, .x1 = true});
  test_cases("arm64e_x1 without PAuth", kX1NoPauth, {.address_pac = true, .rcpc = false, .cntpct = false, .x1 = true});
  test_sections();
  test_corecrypto_kept();
  test_ranges();
#if defined(__aarch64__)
  test_islands();
#endif
  printf("plainformtest: %s\n", g_fails ? "FAILED" : "all ok");
  return g_fails ? 1 : 0;
}
