// SPDX-License-Identifier: GPL-3.0-or-later

#include "isa_compat.h"

#include <asm/sigcontext.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/uio.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <bit>
#include <cfenv>
#include <cmath>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <new>

#include "loader.h"
#include "lock.h"
#include "log.h"
#include "pacga.h"
#include "plain_forms.h"
#include "signals.h"
#include "trap.h"
#include "vm.h"

namespace idroid::isa_compat {
namespace {

bool g_lse, g_jscvt, g_address_pac, g_generic_pac, g_rcpc, g_rcpc2, g_sha3, g_sha512, g_dit, g_sb, g_frintts;
std::atomic<bool> g_cntpct{false};
bool g_pacga_stubs = true;
bool g_soft_pacga = false;
bool g_x1;  // the firmware is arm64e_x1's (set_x1)
std::array<uint64_t, 2> g_generic_key;

fpsimd_context* fp_context(mcontext_t& m) {
  auto* p = m.__reserved;
  auto* end = p + sizeof m.__reserved;
  while (static_cast<size_t>(end - p) >= sizeof(_aarch64_ctx)) {
    auto* header = reinterpret_cast<_aarch64_ctx*>(p);
    if (header->size < sizeof *header || (header->size & 15) || header->size > end - p)
      break;
    if (header->magic == FPSIMD_MAGIC && header->size == sizeof(fpsimd_context))
      return reinterpret_cast<fpsimd_context*>(p);
    p += header->size;
  }
  return nullptr;
}

// FJCVTZS truncates toward zero modulo 2^32. The Z flag records whether the
// signed conversion was exact, with negative zero treated as inexact.
bool jscvt(mcontext_t& m, uint32_t insn) {
  auto* fp = fp_context(m);
  if (!fp || (fp->fpcr & 3)) return false;  // Alternate FP modes (AH/FIZ).
  const uint64_t bits = fp->vregs[(insn >> 5) & 31];
  const unsigned exponent = (bits >> 52) & 0x7ff;
  const uint64_t fraction = bits & ((1ull << 52) - 1);
  const bool negative = bits >> 63;
  constexpr uint32_t kInvalid = 1u, kInexact = 1u << 4, kInputDenormal = 1u << 7;
  uint32_t result = 0, exception = 0;
  bool exact = bits == 0;

  if (exponent == 0x7ff) {
    exception = kInvalid;
  } else if (exponent < 1023) {
    if (exponent || fraction)
      exception = exponent == 0 && (fp->fpcr & (1u << 24)) ? kInputDenormal : kInexact;
  } else {
    const unsigned shift = exponent - 1023;
    const uint64_t significand = (1ull << 52) | fraction;
    uint64_t magnitude = 0;
    bool integral = true;
    if (shift < 52) {
      const unsigned right = 52 - shift;
      magnitude = significand >> right;
      integral = (significand & ((1ull << right) - 1)) == 0;
    } else if (shift < 84) {
      magnitude = significand << (shift - 52);
    }
    result = static_cast<uint32_t>(negative ? 0 - magnitude : magnitude);
    const bool in_range = shift <= 31 && magnitude <= (negative ? 0x80000000ull : 0x7fffffffull);
    exception = !in_range ? kInvalid : !integral ? kInexact : 0;
    exact = exception == 0;
  }
  if (fp->fpcr & (exception << 8)) return false;  // Trapping FP exceptions.
  fp->fpsr |= exception;
  if ((insn & 31) != 31) m.regs[insn & 31] = result;
  m.pstate = (m.pstate & ~0xf0000000ull) | (exact ? 1ull << 30 : 0);
  m.pc += 4;
  return true;
}

// FRINT{32,64}{Z,X} (FEAT_FRINTTS), scalar: round to an integral value that fits a 32- or 64-bit
// integer, toward zero (Z) or as FPCR says (X); NaN, infinities and what does not fit give the most
// negative such integer and Invalid. JavaScriptCore's JIT emits them where the CPU is Apple's.
bool frintts(mcontext_t& m, uint32_t insn) {
  auto* fp = fp_context(m);
  if (!fp || (fp->fpcr & 3)) return false;  // Alternate FP modes (AH/FIZ).
  const bool dbl = insn & (1u << 22), x = insn & (1u << 15), wide = insn & (1u << 16);
  const unsigned rn = (insn >> 5) & 31, rd = insn & 31;
  double v;
  if (dbl) memcpy(&v, &fp->vregs[rn], 8);
  else { float f; memcpy(&f, &fp->vregs[rn], 4); v = f; }
  double r;
  if (!x) {
    r = std::trunc(v);
  } else {
    static constexpr int kModes[] = {FE_TONEAREST, FE_UPWARD, FE_DOWNWARD, FE_TOWARDZERO};
    const int saved = fegetround();
    fesetround(kModes[(fp->fpcr >> 22) & 3]);
    r = std::nearbyint(v);
    fesetround(saved);
  }
  const double limit = wide ? 0x1p63 : 0x1p31;
  uint32_t exception = 0;
  if (std::isnan(v) || r < -limit || r >= limit) r = -limit, exception = 1;  // Invalid
  else if (r != v) exception = 1u << 4;                                      // Inexact
  if (fp->fpcr & (exception << 8)) return false;  // Trapping FP exceptions.
  fp->fpsr |= exception;
  fp->vregs[rd] = 0;
  if (dbl) memcpy(&fp->vregs[rd], &r, 8);
  else { const float f = static_cast<float>(r); memcpy(&fp->vregs[rd], &f, 4); }
  m.pc += 4;
  return true;
}

// Software PACGA yields a keyed 32-bit code in the upper half of the result
// (kernel/pacga.cpp). Keep the key across guest forks so related processes compute the
// same code; the stubs that replace a trapping PACGA read this same key (patch_pacga).
uint64_t generic_code(uint64_t pointer, uint64_t modifier) {
  return pacga::code(g_generic_key.data(), pointer, modifier);
}

// PACGA Xd, Xn, Xm|SP.
bool generic_pac(mcontext_t& m, unsigned rm, unsigned rn, unsigned rd) {
  if (rd != 31) m.regs[rd] = generic_code(rn == 31 ? 0 : m.regs[rn], rm == 31 ? m.sp : m.regs[rm]);
  m.pc += 4;
  return true;
}

// ---- traps replaced by plain instructions ----
//
// Each instruction the processor lacks costs a signal and its return, some microseconds, every
// time. The shared cache has its plain forms already (tools/fwprep/cache.go); the programs, their
// frameworks and the GPU's Metal bundle have not, and nearly every function of theirs returns with
// one. So the first trap in a page of such an image rewrites the page: only the pages that run are
// copied, and only what the Mach-O header calls instructions is looked at. PACGA and FJCVTZS have no
// plain form and go on being done in software.
plain_forms::CodeRanges g_ranges;
Lock g_ranges_lock;

plain_forms::Lacks lacks() {
  return {g_address_pac, g_rcpc, g_cntpct.load(std::memory_order_relaxed), g_x1};
}

// Whether any instruction of the guest's may need a plain form here.
bool rewrites() { return g_address_pac || g_rcpc || g_cntpct.load(std::memory_order_relaxed) || g_x1; }

// CSSC's islands for images outside the cache (plain_forms::cssc_island), in pages of their own
// that a branch reaches from the code: 64 KiB at a time, under the lock. Inherited by a fork, gone
// with the address space at exec (forget_all).
struct IslandChunk {
  uint64_t next, end;
};
IslandChunk g_islands[64];
int g_nislands;
constexpr uint64_t kIslandChunk = 0x10000, kIslandReach = 120ull << 20;

uint64_t island_room(uint64_t pc, int words) {
  const auto near = [pc](uint64_t a) { return (a > pc ? a - pc : pc - a) < kIslandReach; };
  for (int i = 0; i < g_nislands; ++i)
    if (g_islands[i].next + words * 4u <= g_islands[i].end && near(g_islands[i].next)) return g_islands[i].next;
  if (g_nislands == static_cast<int>(sizeof g_islands / sizeof g_islands[0])) return 0;
  const uint64_t hint = pc > vm::kGuestLo + (96ull << 20) ? pc - (96ull << 20) : vm::kGuestLo;
  const uint64_t base = vm::allocate(kIslandChunk, hint);
  if (!base) return 0;
  if (!near(base) || !near(base + kIslandChunk) ||
      mmap(reinterpret_cast<void*>(base), kIslandChunk, PROT_READ | PROT_EXEC,
           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED) {
    // Nothing of the guest's is there yet: only the reservation goes. (Not vm::release, whose
    // unmapping callback takes g_ranges_lock, which the caller holds.)
    vm::mark(base, kIslandChunk, false);
    return 0;
  }
  g_islands[g_nislands++] = {base, base + kIslandChunk};
  return base;
}

// words[k], the instruction at `at` in the section [lo, hi), becomes a branch to its island.
void island(uint32_t* words, uint64_t at, uint64_t lo, uint64_t hi) {
  const uint32_t w = *words;
  // The code after it as the page will be: plain forms read as they will be written.
  const auto word = [](uint64_t a) {
    const uint32_t v = *reinterpret_cast<const uint32_t*>(a);
    const uint32_t p = plain_forms::plain_form(v, lacks());
    return p ? p : v;
  };
  int budget = 64;
  const bool dead = plain_forms::flags_dead(word, at + 4, lo, hi, &budget);
  uint32_t code[plain_forms::kIslandMax];
  const uint64_t room = island_room(at, plain_forms::kIslandMax);
  if (!room) return;
  const int n = plain_forms::cssc_island(w, at, room, dead, code);
  if (n < 0) {
    *words = 0xd503201fu;  // NOP: the result was ZR's
    return;
  }
  if (n == 0 || !vm::write_code(room, code, n * 4u)) return;
  for (int i = 0; i < g_nislands; ++i)
    if (g_islands[i].next == room) g_islands[i].next += n * 4u;
  *words = plain_forms::branch_to(at, room);
}

// The trap at pc: true when its page has been rewritten and the instruction is to run again.
bool rewrite_page(uint64_t pc) {
  static uint32_t words[vm::kPage / 4];  // (under the lock)
  if (!rewrites()) return false;
  Hold hold(g_ranges_lock);
  if (!g_ranges.contains(pc)) return false;
  const uint64_t page = vm::round_down(pc), page_end = page + vm::kPage;
  // Runs of sections are written each for itself: what lies between them may not even be mapped.
  bool done = false;
  for (int i = 0; i < g_ranges.count; ++i) {
    const auto& r = g_ranges.ranges[i];
    const uint64_t lo = r.lo > page ? r.lo : page;
    const uint64_t hi = r.hi < page_end ? r.hi : page_end;
    if (lo >= hi) continue;
    const size_t count = (hi - lo) / 4;
    if (!trap::copy_in(words, lo, count * 4)) continue;
    bool changed = false;
    for (size_t k = 0; k < count; ++k) {
      if (const uint32_t p = plain_forms::plain_form(words[k], lacks())) {
        words[k] = p, changed = true;
      } else if (g_x1 && plain_forms::cssc_kind(words[k])) {
        const uint32_t was = words[k];
        island(&words[k], lo + k * 4, r.lo, r.hi);
        changed |= words[k] != was;
      }
    }
    if (!changed) continue;
    // A plain form does for the next program too: the cache is kept across its exec.
    if (!vm::write_code(lo, words, count * 4, /*cache_kept=*/true)) continue;
    if (pc >= lo && pc < hi) done = true;
  }
  return done;
}

// The trap at pc was taken before another thread rewrote its page: the word is plain by now.
bool rewritten_meanwhile(uint64_t pc) {
  if (!rewrites()) return false;
  Hold hold(g_ranges_lock);
  uint32_t insn = 0;
  return g_ranges.contains(pc) && trap::copy_in(&insn, pc, sizeof insn) && plain_forms::is_plain(insn, lacks());
}

// The cache already contains unsigned addresses and ikernel disables guest
// address-authentication keys on hosts that implement them. The shared cache's
// authenticated branches, PAC/AUT, XPACD and most LDRAA are rewritten to plain forms when
// it is prepared, and XPACI and the stubs' BRAA where fwprep ran on a host without PAuth
// (tools/fwprep/cache.go: rewriteCode); what reaches here is the LDRAA whose offset no LDR
// takes, corecrypto, and code outside the cache (dyld, the programs).
bool address_pac(mcontext_t& m, uint32_t insn) {
  const uint32_t op = insn & 0xffffe000u;
  const uint32_t unary = insn & 0xffffffe0u;
  if (op == 0xdac10000u || (op == 0xdac12000u && ((insn >> 5) & 31) == 31) ||
      unary == 0xdac143e0u || unary == 0xdac147e0u) {
    m.pc += 4;  // PAC/AUT, their zero-modifier variants, and XPAC.
    return true;
  }

  const uint32_t branch = insn & 0xffdff800u;
  const bool reg_branch = branch == 0xd71f0800u ||
      (branch == 0xd61f0800u && (insn & 31) == 31);
  const bool ret = insn == 0xd65f0bffu || insn == 0xd65f0fffu;
  if (reg_branch || ret) {
    const unsigned reg = ret ? 30 : (insn >> 5) & 31;
    if (reg == 31) return false;
    const uint64_t target = m.regs[reg];
    if ((target & 3) || !vm::range_in_guest(target, 4)) return false;
    if (!ret && (insn & (1u << 21))) m.regs[30] = m.pc + 4;
    m.pc = target;
    return true;
  }

  if ((insn & 0xff200400u) != 0xf8200400u) return false;  // LDRAA/LDRAB.
  const unsigned rn = (insn >> 5) & 31;
  const unsigned rt = insn & 31;
  const bool write_back = insn & (1u << 11);
  if (write_back && rn == rt && rn != 31) return false;
  if (rn == 31 && (m.sp & 15)) return false;
  const int imm = static_cast<int>((insn >> 12) & 0x1ff) - static_cast<int>((insn >> 13) & 0x200);
  const uint64_t addr = (rn == 31 ? m.sp : m.regs[rn]) + imm * 8;
  uint64_t value;
  if (!vm::range_in_guest(addr, sizeof value)) return false;
  iovec local{&value, sizeof value};
  iovec remote{reinterpret_cast<void*>(addr), sizeof value};
  // A bad guest operand should fail without faulting in the host signal handler.
  const int saved_errno = errno;
  const auto bytes = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
  errno = saved_errno;
  if (bytes != sizeof value) return false;
  if (rt != 31) m.regs[rt] = value;
  if (write_back) {
    if (rn == 31) m.sp = addr;
    else m.regs[rn] = addr;
  }
  m.pc += 4;
  return true;
}

// LDAPR{B,H}: a load-acquire, done as LDAR's stronger one. The shared cache's are LDAR
// already where fwprep ran on a host without RCpc (tools/fwprep/cache.go); this is for the
// rest (corecrypto, dyld, the programs).
bool ldapr(mcontext_t& m, uint32_t insn) {
  const unsigned size = 1u << (insn >> 30);
  const unsigned rn = (insn >> 5) & 31;
  const unsigned rt = insn & 31;
  const uint64_t addr = rn == 31 ? m.sp : m.regs[rn];
  // What the hardware would fault on faults here too: unaligned, or not readable (looked at
  // without touching it, so as not to fault in the signal handler).
  if ((addr & (size - 1)) || !vm::range_in_guest(addr, size)) return false;
  uint64_t probe;
  iovec local{&probe, size};
  iovec remote{reinterpret_cast<void*>(addr), size};
  const int saved_errno = errno;
  const auto bytes = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
  errno = saved_errno;
  if (bytes != static_cast<ssize_t>(size)) return false;
  uint64_t value;
  switch (size) {
    case 1: value = __atomic_load_n(reinterpret_cast<uint8_t*>(addr), __ATOMIC_ACQUIRE); break;
    case 2: value = __atomic_load_n(reinterpret_cast<uint16_t*>(addr), __ATOMIC_ACQUIRE); break;
    case 4: value = __atomic_load_n(reinterpret_cast<uint32_t*>(addr), __ATOMIC_ACQUIRE); break;
    default: value = __atomic_load_n(reinterpret_cast<uint64_t*>(addr), __ATOMIC_ACQUIRE); break;
  }
  if (rt != 31) m.regs[rt] = value;
  m.pc += 4;
  return true;
}

// FEAT_LRCPC2 (LDAPUR{B,H,SB,SH,SW,}, STLUR{B,H,}): unscaled-offset load-acquire RCpc and
// store-release instructions introduced in Armv8.4-A. Apple Silicon binaries (such as
// Firefox and Rustudio on macOS) emit these unconditionally, trapping with SIGILL on
// hosts that have FEAT_LRCPC (HWCAP_LRCPC) but lack FEAT_LRCPC2 (HWCAP_ILRCPC).
bool rcpc2(mcontext_t& m, uint32_t insn) {
  const unsigned size_bits = insn >> 30;
  const unsigned opc = (insn >> 22) & 3u;
  // Unallocated encodings: size=10 opc=11, size=11 opc=10/11.
  if ((size_bits == 2 && opc == 3) || (size_bits == 3 && opc >= 2)) return false;

  const unsigned size = 1u << size_bits;
  const unsigned rn = (insn >> 5) & 31u;
  const unsigned rt = insn & 31u;
  if (rn == 31 && (m.sp & 15)) return false;  // CheckSPAlignment()

  const int raw_imm = static_cast<int>((insn >> 12) & 0x1ffu);
  const int imm = raw_imm >= 256 ? raw_imm - 512 : raw_imm;
  const uint64_t addr = (rn == 31 ? m.sp : m.regs[rn]) + static_cast<uint64_t>(static_cast<int64_t>(imm));
  if (!vm::range_in_guest(addr, size)) return false;

  if (opc == 0) {
    const uint64_t value = rt == 31 ? 0 : m.regs[rt];
    if (idroid_guest_store_rel(reinterpret_cast<void*>(addr), value, size) < 0) return false;
    m.pc += 4;
    return true;
  }

  uint64_t value = 0;
  if (idroid_guest_load_acq(reinterpret_cast<const void*>(addr), &value, size) < 0) return false;
  if (opc == 2) {
    // Sign-extend to 64 bits (LDAPURSB X, LDAPURSH X, LDAPURSW X).
    switch (size) {
      case 1: value = static_cast<uint64_t>(static_cast<int64_t>(static_cast<int8_t>(value))); break;
      case 2: value = static_cast<uint64_t>(static_cast<int64_t>(static_cast<int16_t>(value))); break;
      default: value = static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(value))); break;
    }
  } else if (opc == 3) {
    // Sign-extend to 32 bits, zero-extended into the 64-bit register (LDAPURSB W, LDAPURSH W).
    switch (size) {
      case 1: value = static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(value))); break;
      default: value = static_cast<uint32_t>(static_cast<int32_t>(static_cast<int16_t>(value))); break;
    }
  }
  if (rt != 31) m.regs[rt] = value;
  m.pc += 4;
  return true;
}

bool is_lse(uint32_t insn) {
  return ((insn & 0x3f200c00u) == 0x38200000u && ((insn >> 12) & 15) <= 8) ||  // LD<op>, SWP
         (insn & 0x3fa07c00u) == 0x08a07c00u ||                                // CAS
         (insn & 0xbfa17c01u) == 0x08207c00u;                                  // CASP
}

// What LD<op> or SWP leaves in memory. The bits above the size do not count.
uint64_t lse_result(unsigned op, uint64_t old, uint64_t v, unsigned size) {
  const unsigned up = 64 - 8 * size;
  const auto a = static_cast<int64_t>(old << up), b = static_cast<int64_t>(v << up);
  switch (op) {
    case 0: return old + v;
    case 1: return old & ~v;
    case 2: return old ^ v;
    case 3: return old | v;
    case 4: return a > b ? old : v;  // SMAX
    case 5: return a < b ? old : v;
    case 6: return old > v ? old : v;  // UMAX
    case 7: return old < v ? old : v;
    default: return v;  // SWP
  }
}

// LSE (Armv8.1), which the Cortex-A53, A57, A72 and A73 lack. The shared cache's are branches to
// LL/SC loops where fwprep ran on such a host (tools/fwprep/lse.go); this is for the rest
// (corecrypto, dyld, the programs). All are done with the strongest order there is.
bool lse(mcontext_t& m, uint32_t insn, siginfo_t* fault) {
  const bool pair = (insn & 0x3f000000u) == 0x08000000u && !(insn & (1u << 23));
  const bool cas = (insn & 0x3f000000u) == 0x08000000u;
  const unsigned size = pair ? 4u << ((insn >> 30) & 1) : 1u << (insn >> 30);
  const unsigned rs = (insn >> 16) & 31, rn = (insn >> 5) & 31, rt = insn & 31;
  const uint64_t mask = ~0ull >> (64 - 8 * size);
  const auto reg = [&](unsigned r) { return r == 31 ? 0 : m.regs[r] & mask; };
  const auto set = [&](unsigned r, uint64_t v) { if (r != 31) m.regs[r] = v; };
  // The processor leaves an address's top byte out of account.
  const uint64_t addr = (rn == 31 ? m.sp : m.regs[rn]) & ~(0xffull << 56);
  const unsigned bytes = pair ? 2 * size : size;
  const auto fails = [&](int sig, int code) {
    fault->si_signo = sig;
    fault->si_code = code;
    fault->si_addr = reinterpret_cast<void*>(addr);
    return false;
  };
  if ((addr & (bytes - 1)) || (rn == 31 && (addr & 15))) return fails(SIGBUS, BUS_ADRALN);
  if (!vm::range_in_guest(addr, bytes)) return fails(SIGSEGV, SEGV_MAPERR);
  auto* p = reinterpret_cast<void*>(addr);
  int r;
  uint64_t old[2] = {};
  if (pair) {
    old[0] = reg(rs), old[1] = reg(rs + 1);
    const uint64_t desired[2] = {reg(rt), reg(rt + 1)};
    r = idroid_guest_cas_pair(p, old, desired, size);
  } else if (cas) {
    old[0] = reg(rs);
    r = idroid_guest_cas(p, old, reg(rt), size);
  } else {
    const uint64_t v = reg(rs);
    do r = idroid_guest_cas(p, old, lse_result((insn >> 12) & 15, old[0], v, size), size);
    while (r == 0);
  }
  // (deliver_guest_fault tells an unmapped address from one whose protection refuses)
  if (r < 0) return fails(SIGSEGV, SEGV_MAPERR);
  set(cas ? rs : rt, old[0]);
  if (pair) set(rs + 1, old[1]);
  m.pc += 4;
  return true;
}

// FEAT_SHA3 (EOR3, BCAX, RAX1, XAR): Apple Silicon arm64e binaries (such as macOS
// Installer Progress and SecurityAgent) emit these without a runtime capability check,
// trapping with SIGILL on ARMv8.2-A CPUs like Cortex-A76/A55.
bool sha3(mcontext_t& m, uint32_t insn) {
  auto* fp = fp_context(m);
  if (!fp) return false;
  const unsigned rd = insn & 31;
  const unsigned rn = (insn >> 5) & 31;
  const unsigned rm = (insn >> 16) & 31;
  if ((insn & 0xffe08000u) == 0xce000000u) {  // EOR3 Vd.16B, Vn.16B, Vm.16B, Va.16B
    const unsigned ra = (insn >> 10) & 31;
    fp->vregs[rd] = fp->vregs[rn] ^ fp->vregs[rm] ^ fp->vregs[ra];
  } else if ((insn & 0xffe08000u) == 0xce200000u) {  // BCAX Vd.16B, Vn.16B, Vm.16B, Va.16B
    const unsigned ra = (insn >> 10) & 31;
    fp->vregs[rd] = fp->vregs[rn] ^ (fp->vregs[rm] & ~fp->vregs[ra]);
  } else if ((insn & 0xffe0fc00u) == 0xce608c00u) {  // RAX1 Vd.2D, Vn.2D, Vm.2D
    uint64_t n[2], b[2], d[2];
    memcpy(n, &fp->vregs[rn], sizeof n);
    memcpy(b, &fp->vregs[rm], sizeof b);
    d[0] = n[0] ^ std::rotl(b[0], 1);
    d[1] = n[1] ^ std::rotl(b[1], 1);
    memcpy(&fp->vregs[rd], d, sizeof d);
  } else if ((insn & 0xffe00000u) == 0xce800000u) {  // XAR Vd.2D, Vn.2D, Vm.2D, #imm6
    const int imm6 = static_cast<int>((insn >> 10) & 63u);
    uint64_t n[2], b[2], d[2];
    memcpy(n, &fp->vregs[rn], sizeof n);
    memcpy(b, &fp->vregs[rm], sizeof b);
    d[0] = std::rotr(n[0] ^ b[0], imm6);
    d[1] = std::rotr(n[1] ^ b[1], imm6);
    memcpy(&fp->vregs[rd], d, sizeof d);
  } else if ((insn & 0xffe0f000u) == 0xce608000u || (insn & 0xfffffc00u) == 0xcec08000u) {
    // FEAT_SHA512 (SHA512H, SHA512H2, SHA512SU1, SHA512SU0): BoringSSL's SHA-512 (Brave) uses
    // them on Apple Silicon. Element 0 is the low half of each register.
    uint64_t x[2], y[2], w[2], t[2];
    memcpy(x, &fp->vregs[rn], sizeof x);
    memcpy(y, &fp->vregs[rm], sizeof y);
    memcpy(w, &fp->vregs[rd], sizeof w);
    auto s1 = [](uint64_t v) { return std::rotr(v, 14) ^ std::rotr(v, 18) ^ std::rotr(v, 41); };
    auto s0 = [](uint64_t v) { return std::rotr(v, 28) ^ std::rotr(v, 34) ^ std::rotr(v, 39); };
    if ((insn & 0xfffffc00u) == 0xcec08000u) {  // SHA512SU0 Vd.2D, Vn.2D
      t[0] = w[0] + (std::rotr(w[1], 1) ^ std::rotr(w[1], 8) ^ (w[1] >> 7));
      t[1] = w[1] + (std::rotr(x[0], 1) ^ std::rotr(x[0], 8) ^ (x[0] >> 7));
    } else if (((insn >> 10) & 3) == 0) {  // SHA512H Qd, Qn, Vm.2D
      t[1] = ((y[1] & x[0]) ^ (~y[1] & x[1])) + s1(y[1]) + w[1];
      const uint64_t tmp = t[1] + y[0];
      t[0] = ((tmp & y[1]) ^ (~tmp & x[0])) + s1(tmp) + w[0];
    } else if (((insn >> 10) & 3) == 1) {  // SHA512H2 Qd, Qn, Vm.2D
      t[1] = ((x[0] & y[1]) ^ (x[0] & y[0]) ^ (y[1] & y[0])) + s0(y[0]) + w[1];
      t[0] = ((t[1] & y[0]) ^ (t[1] & y[1]) ^ (y[1] & y[0])) + s0(t[1]) + w[0];
    } else {  // SHA512SU1 Vd.2D, Vn.2D, Vm.2D
      t[1] = w[1] + (std::rotr(x[1], 19) ^ std::rotr(x[1], 61) ^ (x[1] >> 6)) + y[1];
      t[0] = w[0] + (std::rotr(x[0], 19) ^ std::rotr(x[0], 61) ^ (x[0] >> 6)) + y[0];
    }
    memcpy(&fp->vregs[rd], t, sizeof t);
  } else {
    return false;
  }
  m.pc += 4;
  return true;
}

// ---- arm64e_x1 ----
//
// An arm64e_x1 firmware's code (an iPhone Duo's) is built for Armv9.5: PAuth_LR in most functions'
// prologue and return, CPA's checked pointer arithmetic, and CSSC's scalar CTZ, CNT, ABS and
// minimum and maximum. The cache has the first two in their plain forms (tools/fwprep/cache.go),
// and the pages of other images get them as they first trap (rewrite_page). What reaches here is
// what no page holds in a plain form: corecrypto's (which checks its own code), code that was never
// an image's (JIT), an ADDPT whose shift no ADD with SP takes; and a CSSC instruction, which has
// no one-instruction form, where the cache's islands (fwprep's islands.go) do not take it.

// PAuth_LR, with the address keys off (or no PAuth at all), as its plain form: signs and checks
// that do nothing, and returns.
bool pc_pauth(mcontext_t& m, uint32_t insn) {
  const uint32_t p = plain_forms::plain_pc_pauth(insn);
  if (!p) return false;
  if (p == 0xd65f0bffu || p == 0xd65f0fffu) {  // RETAA, RETAB
    const uint64_t target = m.regs[30];
    if ((target & 3) || !vm::range_in_guest(target, 4)) return false;
    m.pc = target;
    return true;
  }
  m.pc += 4;
  return true;
}

uint64_t reg_or_zero(const mcontext_t& m, unsigned r) { return r == 31 ? 0 : m.regs[r]; }

// ADDPT, SUBPT, MADDPT, MSUBPT: the arithmetic without the check.
bool cpa(mcontext_t& m, uint32_t insn) {
  const unsigned rd = insn & 31, rn = (insn >> 5) & 31, rm = (insn >> 16) & 31;
  if ((insn & 0xbfe0e000u) == 0x9a002000u) {
    const uint64_t n = rn == 31 ? m.sp : m.regs[rn];
    const uint64_t v = reg_or_zero(m, rm) << ((insn >> 10) & 7);
    const uint64_t r = (insn & (1u << 30)) ? n - v : n + v;
    if (rd == 31) m.sp = r;
    else m.regs[rd] = r;
  } else if ((insn & 0xffe00000u) == 0x9b600000u) {
    const uint64_t prod = reg_or_zero(m, rn) * reg_or_zero(m, rm), a = reg_or_zero(m, (insn >> 10) & 31);
    const uint64_t r = (insn & (1u << 15)) ? a - prod : a + prod;
    if (rd != 31) m.regs[rd] = r;
  } else {
    return false;
  }
  m.pc += 4;
  return true;
}

// CSSC: CTZ, CNT, ABS; SMAX, UMAX, SMIN, UMIN of two registers or of a register and an immediate.
bool cssc(mcontext_t& m, uint32_t insn) {
  const bool wide = insn >> 31;
  const unsigned rd = insn & 31, rn = (insn >> 5) & 31;
  const uint64_t mask = wide ? ~0ull : 0xffffffffull;
  const uint64_t n = reg_or_zero(m, rn) & mask;
  const auto sext = [&](uint64_t v) { return wide ? static_cast<int64_t>(v) : static_cast<int64_t>(static_cast<int32_t>(v)); };
  uint64_t r;
  if ((insn & 0x7ffffc00u) == 0x5ac01800u) {         // CTZ
    r = n ? std::countr_zero(n) : (wide ? 64 : 32);
  } else if ((insn & 0x7ffffc00u) == 0x5ac01c00u) {  // CNT
    r = std::popcount(n);
  } else if ((insn & 0x7ffffc00u) == 0x5ac02000u) {  // ABS
    const int64_t v = sext(n);
    r = static_cast<uint64_t>(v < 0 ? -static_cast<uint64_t>(v) : static_cast<uint64_t>(v));
  } else {
    unsigned opc;
    uint64_t b;
    if ((insn & 0x7fe0f000u) == 0x1ac06000u) {  // the register forms
      opc = (insn >> 10) & 3;
      b = reg_or_zero(m, (insn >> 16) & 31) & mask;
    } else if ((insn & 0x7ff00000u) == 0x11c00000u) {  // the immediate forms
      opc = (insn >> 18) & 3;
      const uint32_t imm8 = (insn >> 10) & 0xff;
      b = (opc & 1) ? imm8 : static_cast<uint64_t>(static_cast<int64_t>(static_cast<int8_t>(imm8)));
      b &= mask;
    } else {
      return false;
    }
    // opc: 0 SMAX, 1 UMAX, 2 SMIN, 3 UMIN.
    const bool sign = !(opc & 1), min = opc & 2;
    const bool less = sign ? sext(n) < sext(b) : n < b;
    r = (less == min) ? n : b;
  }
  if (rd != 31) m.regs[rd] = r & mask;
  // Each costs a trap: say so as they add up (at 2^20, 2^22, ...), with where the last was.
  static std::atomic<uint64_t> done{0};
  const uint64_t count = done.fetch_add(1, std::memory_order_relaxed) + 1;
  if (count >= (1u << 20) && (count & (count - 1)) == 0 && (std::countr_zero(count) & 1) == 0)
    logf("ikernel: %llu CSSC instructions done in software, the last at %#llx", static_cast<unsigned long long>(count),
         static_cast<unsigned long long>(m.pc));
  m.pc += 4;
  return true;
}

}  // namespace

bool emulates_address_pac() { return g_address_pac; }
bool emulates_generic_pac() { return g_generic_pac; }
const uint64_t* generic_key() { return g_generic_key.data(); }
void set_pacga_stubs(bool on) { g_pacga_stubs = on; }
void set_soft_pacga(bool on) { g_soft_pacga = on; }
bool pacga_stubs() { return (g_generic_pac || g_soft_pacga) && g_pacga_stubs; }
void set_x1(bool x1) {
  if (x1 && !g_x1) ILOG(kLoad, "arm64e_x1: PAuth_LR and CPA in plain forms, CSSC in islands or software");
  g_x1 = x1;
}

void init() {
  const unsigned long hwcap = getauxval(AT_HWCAP);
  g_lse = !(hwcap & HWCAP_ATOMICS);
  g_jscvt = !(hwcap & HWCAP_JSCVT);
  g_address_pac = !(hwcap & HWCAP_PACA);
  g_generic_pac = !(hwcap & HWCAP_PACG);
  g_rcpc = !(hwcap & HWCAP_LRCPC);
  g_rcpc2 = !(hwcap & HWCAP_ILRCPC);
  g_sha3 = !(hwcap & HWCAP_SHA3);
  g_sha512 = !(hwcap & HWCAP_SHA512);
  g_dit = !(hwcap & HWCAP_DIT);
  g_sb = !(hwcap & HWCAP_SB);
  g_frintts = !(getauxval(AT_HWCAP2) & HWCAP2_FRINT);
  // (also where the processor has PACGA: the shared cache may ask for it all the same, see emulate())
  if (getrandom(g_generic_key.data(), sizeof g_generic_key, 0) != sizeof g_generic_key)
    fatal("cannot initialize software PACGA key");
  if (g_lse || g_jscvt || g_address_pac || g_generic_pac || g_rcpc || g_rcpc2 || g_sha3 || g_sha512 || g_dit || g_sb || g_frintts)
    ILOG(kLoad, "software ARM64 instructions:%s%s%s%s%s%s%s%s%s%s%s", g_lse ? " LSE" : "", g_jscvt ? " JSCVT" : "",
         g_address_pac ? " address PAuth" : "", g_generic_pac ? " PACGA" : "",
         g_rcpc ? " RCpc" : "", g_rcpc2 ? " RCpc2" : "", g_sha3 ? " SHA3" : "", g_sha512 ? " SHA512" : "", g_dit ? " DIT" : "", g_sb ? " SB" : "",
         g_frintts ? " FRINTTS" : "");
}

// The host lets a guest read these counters only where its kernel enables them at EL0 (CNTKCTL_EL1),
// and Android leaves the physical counter off: a guest that times its frames reads CNTPCT_EL0 and
// takes SIGILL. Both counters count the same ticks at the same rate, so the physical one answers
// with the virtual one's reading, and CNTFRQ_EL0 with the host's rate.
static uint64_t host_counter() {
  uint64_t v;
  asm volatile("isb; mrs %0, cntvct_el0" : "=r"(v));
  return v;
}

static uint64_t host_frequency() {
  uint64_t f;
  asm volatile("mrs %0, cntfrq_el0" : "=r"(f));
  return f;
}

void note_image(uint64_t header, uint64_t len) {
  Hold hold(g_ranges_lock);
  g_ranges.forget(header, header + len);
  plain_forms::each_code_section(header, len, [](uint64_t lo, uint64_t hi) { g_ranges.add(lo, hi); });
}

void rewrite_image(uint64_t header, uint64_t len) {
  const auto l = lacks();
  if (!l.address_pac && !l.rcpc && !l.cntpct) return;
  plain_forms::each_code_section(header, len, [&](uint64_t lo, uint64_t hi) {
    auto* w = reinterpret_cast<uint32_t*>((lo + 3) & ~3ull);
    for (const auto* end = reinterpret_cast<uint32_t*>(hi & ~3ull); w < end; ++w)
      if (const uint32_t p = plain_forms::plain_form(*w, l)) *w = p;
  });
}

void note_code(uint64_t lo, uint64_t hi) {
  Hold hold(g_ranges_lock);
  g_ranges.add(lo, hi);
}

void note_copy(uint64_t src, uint64_t dst, uint64_t len) {
  Hold hold(g_ranges_lock);
  g_ranges.copy(src, dst, len);
}

void forget(uint64_t addr, uint64_t len) {
  Hold hold(g_ranges_lock);
  g_ranges.forget(addr, addr + len);
}

void reset_after_fork() { new (&g_ranges_lock) Lock(); }  // (the lock may be another thread's, not here)

void forget_all() {
  reset_after_fork();
  g_ranges.count = 0;
  g_nislands = 0;
}

bool emulate(ucontext_t* uc, siginfo_t* fault) {
  auto& m = uc->uc_mcontext;
  uint32_t insn;
  if (!trap::copy_in(&insn, m.pc, sizeof insn)) return false;
  // Before the feature flags: a host that has all of JSCVT, PAuth and RCpc still traps these.
  const uint32_t op = insn & 0xffffffe0u;
  if (op == 0xd53be020u) {  // mrs xN, CNTPCT_EL0
    g_cntpct.store(true, std::memory_order_relaxed);
    if (rewrite_page(m.pc)) return true;
  }
  if (op == 0xd53be000u ||  // mrs xN, CNTFRQ_EL0
      op == 0xd53be020u ||  // mrs xN, CNTPCT_EL0
      op == 0xd53be040u) {  // mrs xN, CNTVCT_EL0
    const unsigned rt = insn & 31;
    if (rt != 31) m.regs[rt] = op == 0xd53be000u ? host_frequency() : host_counter();
    m.pc += 4;
    return true;
  }
  // PACGA where fwprep found the host's cores to disagree on it: UDF #(1<<15 | m<<10 | n<<5 | d), in
  // the shared cache alone (tools/fwprep/cache.go: Options.SoftPacga).
  if (pacga::is_soft_pacga(insn) && m.pc >= vm::kSharedRegionBase && m.pc < vm::kAllocHint) {
    const uint64_t site = m.pc;
    generic_pac(m, (insn >> 10) & 31, (insn >> 5) & 31, insn & 31);
    if (pacga_stubs()) loader::patch_pacga(site, insn);
    return true;
  }
  // Another thread may have rewritten a shared-cache PACGA or SoftPacga UDF to its stub after this thread trapped.
  if (pacga_stubs() && loader::is_pacga_branch(m.pc, insn)) return true;
  // DIT (Armv8.4) only bounds the timing of data-processing instructions, not their results:
  // corecrypto's timingsafe_enable_if_supported and _restore set and clear it around every digest,
  // without asking first, as every Apple Silicon core has it. Without it, DIT reads as clear and a
  // write does nothing. SB, which follows the write, is an ISB's stronger cousin; the return from
  // this signal is a context synchronization already.
  if (g_dit && (op == 0xd53b42a0u ||                 // mrs xN, DIT
                op == 0xd51b42a0u ||                 // msr DIT, xN
                (insn & 0xfffff0ffu) == 0xd503405fu)) {  // msr DIT, #imm
    if (op == 0xd53b42a0u && (insn & 31) != 31) m.regs[insn & 31] = 0;
    m.pc += 4;
    return true;
  }
  if (g_sb && insn == 0xd50330ffu) {  // sb
    m.pc += 4;
    return true;
  }
  if (g_frintts && (insn & 0xffbe7c00u) == 0x1e284000u)  // FRINT{32,64}{Z,X} Sd/Dd
    return frintts(m, insn);
  if (g_lse && is_lse(insn)) return lse(m, insn, fault);
  if (!g_jscvt && !g_address_pac && !g_generic_pac && !g_rcpc && !g_rcpc2 && !g_sha3 && !g_sha512 && !g_x1)
    return false;
  if (g_address_pac) loader::corecrypto_trap(m.pc);
  if ((plain_forms::plain_form(insn, lacks()) || (g_x1 && plain_forms::cssc_kind(insn))) && rewrite_page(m.pc))
    return true;
  if (g_x1) {
    if (cssc(m, insn) || pc_pauth(m, insn) || cpa(m, insn)) return true;
  }
  if (g_jscvt && (insn & 0xfffffc00u) == 0x1e7e0000u)
    return jscvt(m, insn);
  if ((g_sha3 || g_sha512) && (insn & 0xff000000u) == 0xce000000u)
    return sha3(m, insn);
  if (g_generic_pac && pacga::is_pacga(insn)) {
    const unsigned rd = insn & 31;
    const unsigned rn = (insn >> 5) & 31;
    const unsigned rm = (insn >> 16) & 31;
    if (rd != 31) m.regs[rd] = generic_code(rn == 31 ? 0 : m.regs[rn], rm == 31 ? m.sp : m.regs[rm]);
    // This one is done; the next run at this site takes a stub instead, where it can.
    if (pacga_stubs()) loader::patch_pacga(m.pc, insn);
    m.pc += 4;
    return true;
  }
  if (g_rcpc && (insn & 0x3ffffc00u) == 0x38bfc000u)
    return ldapr(m, insn);
  if (g_rcpc2 && (insn & 0x3f200c00u) == 0x19000000u)
    return rcpc2(m, insn);
  if (g_address_pac && address_pac(m, insn)) return true;
  return rewritten_meanwhile(m.pc);
}

}  // namespace idroid::isa_compat
