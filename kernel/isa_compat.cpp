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
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <new>

#include "loader.h"
#include "lock.h"
#include "log.h"
#include "pacga.h"
#include "plain_forms.h"
#include "vm.h"

namespace idroid::isa_compat {
namespace {

bool g_jscvt, g_address_pac, g_generic_pac, g_rcpc, g_sha3;
std::atomic<bool> g_cntpct{false};
bool g_pacga_stubs = true;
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
    memcpy(words, reinterpret_cast<const void*>(lo), count * 4);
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
    if (!vm::write_code(lo, words, count * 4)) continue;
    if (pc >= lo && pc < hi) done = true;
  }
  return done;
}

// The trap at pc was taken before another thread rewrote its page: the word is plain by now.
bool rewritten_meanwhile(uint64_t pc) {
  if (!rewrites()) return false;
  Hold hold(g_ranges_lock);
  return g_ranges.contains(pc) && plain_forms::is_plain(*reinterpret_cast<const uint32_t*>(pc), lacks());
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

// Armv9.5 FEAT_PAuth_LR and FEAT_CPA instructions (used by arm64e_x1 slices such as iPhone19,4)
// trap on Armv9.2 and older hosts even when classic FEAT_PAuth is present in hardware.
// The shared cache's occurrences are lowered statically by fwprep; this handles corecrypto,
// dyld, standalone executables, and edge cases like ADDPT/SUBPT with SP and imm3 > 4.
bool armv9_5(mcontext_t& m, uint32_t insn) {
  // FEAT_PAuth_LR PAC*SPPC / AUT*SPPC (no-op with unsigned pointers).
  if ((insn & 0xffff8000u) == 0xdac18000u ||
      (insn & 0xffc0001fu) == 0xf380001fu) {
    m.pc += 4;
    return true;
  }
  // FEAT_PAuth_LR RETAASPPC / RETABSPPC (immediate and register variants).
  if ((insn & 0xffc0001fu) == 0x5500001fu || (insn & 0xfffffbe0u) == 0xd65f0be0u) {
    const uint64_t target = m.regs[30];
    if ((target & 3) || !vm::range_in_guest(target, 4)) return false;
    m.pc = target;
    return true;
  }
  // FEAT_CPA ADDPT / SUBPT Xd|SP, Xn|SP, Xm{, LSL #imm3}.
  if ((insn & 0xbfe0e000u) == 0x9a002000u) {
    const unsigned rd = insn & 31;
    const unsigned rn = (insn >> 5) & 31;
    const unsigned rm = (insn >> 16) & 31;
    const unsigned shift = (insn >> 10) & 7;
    const uint64_t base = rn == 31 ? m.sp : m.regs[rn];
    const uint64_t off = (rm == 31 ? 0ull : m.regs[rm]) << shift;
    const uint64_t res = (insn & 0x40000000u) ? (base - off) : (base + off);
    if (rd == 31) m.sp = res;
    else m.regs[rd] = res;
    m.pc += 4;
    return true;
  }
  // FEAT_CPA MADDPT / MSUBPT Xd, Xn, Xm, Xa.
  if ((insn & 0xffe00000u) == 0x9b600000u) {
    const unsigned rd = insn & 31;
    const unsigned rn = (insn >> 5) & 31;
    const unsigned ra = (insn >> 10) & 31;
    const unsigned rm = (insn >> 16) & 31;
    const uint64_t va = ra == 31 ? 0ull : m.regs[ra];
    const uint64_t vn = rn == 31 ? 0ull : m.regs[rn];
    const uint64_t vm_ = rm == 31 ? 0ull : m.regs[rm];
    const uint64_t prod = vn * vm_;
    if (rd != 31) m.regs[rd] = (insn & (1u << 15)) ? (va - prod) : (va + prod);
    m.pc += 4;
    return true;
  }
  // FEAT_HBC BC.cond label (0x54000010, mask 0xFF000010).
  if ((insn & 0xff000010u) == 0x54000010u) {
    const unsigned cond = insn & 15;
    const bool N = (m.pstate >> 31) & 1;
    const bool Z = (m.pstate >> 30) & 1;
    const bool C = (m.pstate >> 29) & 1;
    const bool V = (m.pstate >> 28) & 1;
    bool take = false;
    switch (cond >> 1) {
      case 0: take = Z; break;                  // EQ / NE
      case 1: take = C; break;                  // CS / CC
      case 2: take = N; break;                  // MI / PL
      case 3: take = V; break;                  // VS / VC
      case 4: take = C && !Z; break;            // HI / LS
      case 5: take = N == V; break;             // GE / LT
      case 6: take = !Z && (N == V); break;     // GT / LE
      case 7: take = true; break;               // AL / NV
    }
    if ((cond & 1) && cond < 14) take = !take;
    int32_t imm19 = static_cast<int32_t>((insn >> 5) & 0x7ffffu);
    if (imm19 & 0x40000) imm19 -= 0x80000;
    m.pc = take ? (m.pc + static_cast<int64_t>(imm19) * 4) : (m.pc + 4);
    return true;
  }
  // FEAT_CSSC unary: CTZ (0x5AC01800), CNT (0x5AC01C00), ABS (0x5AC02000).
  const uint32_t cssc1 = insn & 0x7ffffc00u;
  if (cssc1 == 0x5ac01800u || cssc1 == 0x5ac01c00u || cssc1 == 0x5ac02000u) {
    const bool sf = (insn >> 31) & 1;
    const unsigned rd = insn & 31;
    const unsigned rn = (insn >> 5) & 31;
    const uint64_t v = rn == 31 ? 0ull : m.regs[rn];
    uint64_t res = 0;
    if (cssc1 == 0x5ac01800u) {  // CTZ
      res = sf ? static_cast<uint64_t>(std::countr_zero(v))
               : static_cast<uint64_t>(std::countr_zero(static_cast<uint32_t>(v)));
    } else if (cssc1 == 0x5ac01c00u) {  // CNT
      res = sf ? static_cast<uint64_t>(std::popcount(v))
               : static_cast<uint64_t>(std::popcount(static_cast<uint32_t>(v)));
    } else {  // ABS
      if (sf) {
        int64_t sv = static_cast<int64_t>(v);
        res = sv < 0 ? static_cast<uint64_t>(0ull - v) : v;
      } else {
        uint32_t uv = static_cast<uint32_t>(v);
        int32_t sv = static_cast<int32_t>(uv);
        res = sv < 0 ? static_cast<uint32_t>(0u - uv) : uv;
      }
    }
    if (rd != 31) m.regs[rd] = sf ? res : static_cast<uint32_t>(res);
    m.pc += 4;
    return true;
  }
  // FEAT_CSSC binary register: SMAX/UMAX/SMIN/UMIN (0x1AC06000, mask 0x7FE0F000).
  if ((insn & 0x7fe0f000u) == 0x1ac06000u) {
    const bool sf = (insn >> 31) & 1;
    const unsigned opc = (insn >> 10) & 3;  // 0=SMAX, 1=UMAX, 2=SMIN, 3=UMIN
    const unsigned rd = insn & 31;
    const unsigned rn = (insn >> 5) & 31;
    const unsigned rm = (insn >> 16) & 31;
    const uint64_t vn = rn == 31 ? 0ull : m.regs[rn];
    const uint64_t vm_ = rm == 31 ? 0ull : m.regs[rm];
    uint64_t res = 0;
    if (sf) {
      switch (opc) {
        case 0: res = static_cast<int64_t>(vn) >= static_cast<int64_t>(vm_) ? vn : vm_; break;
        case 1: res = vn >= vm_ ? vn : vm_; break;
        case 2: res = static_cast<int64_t>(vn) <= static_cast<int64_t>(vm_) ? vn : vm_; break;
        case 3: res = vn <= vm_ ? vn : vm_; break;
      }
    } else {
      const uint32_t a = static_cast<uint32_t>(vn), b = static_cast<uint32_t>(vm_);
      switch (opc) {
        case 0: res = static_cast<int32_t>(a) >= static_cast<int32_t>(b) ? a : b; break;
        case 1: res = a >= b ? a : b; break;
        case 2: res = static_cast<int32_t>(a) <= static_cast<int32_t>(b) ? a : b; break;
        case 3: res = a <= b ? a : b; break;
      }
    }
    if (rd != 31) m.regs[rd] = sf ? res : static_cast<uint32_t>(res);
    m.pc += 4;
    return true;
  }
  // FEAT_CSSC immediate: SMAX/UMAX/SMIN/UMIN (0x11C00000, mask 0x7FF00000).
  if ((insn & 0x7ff00000u) == 0x11c00000u) {
    const bool sf = (insn >> 31) & 1;
    const unsigned opc = (insn >> 18) & 3;  // 0=SMAX, 1=UMAX, 2=SMIN, 3=UMIN
    const uint8_t raw8 = static_cast<uint8_t>((insn >> 10) & 0xffu);
    const unsigned rd = insn & 31;
    const unsigned rn = (insn >> 5) & 31;
    const uint64_t vn = rn == 31 ? 0ull : m.regs[rn];
    uint64_t res = 0;
    if (sf) {
      const int64_t si = static_cast<int8_t>(raw8);
      const uint64_t ui = raw8;
      switch (opc) {
        case 0: res = static_cast<int64_t>(vn) >= si ? vn : static_cast<uint64_t>(si); break;
        case 1: res = vn >= ui ? vn : ui; break;
        case 2: res = static_cast<int64_t>(vn) <= si ? vn : static_cast<uint64_t>(si); break;
        case 3: res = vn <= ui ? vn : ui; break;
      }
    } else {
      const uint32_t a = static_cast<uint32_t>(vn);
      const int32_t si = static_cast<int8_t>(raw8);
      const uint32_t ui = raw8;
      switch (opc) {
        case 0: res = static_cast<int32_t>(a) >= si ? a : static_cast<uint32_t>(si); break;
        case 1: res = a >= ui ? a : ui; break;
        case 2: res = static_cast<int32_t>(a) <= si ? a : static_cast<uint32_t>(si); break;
        case 3: res = a <= ui ? a : ui; break;
      }
    }
    if (rd != 31) m.regs[rd] = sf ? res : static_cast<uint32_t>(res);
    m.pc += 4;
    return true;
  }
  return false;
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
bool pacga_stubs() { return g_generic_pac && g_pacga_stubs; }
void set_x1(bool x1) {
  if (x1 && !g_x1) ILOG(kLoad, "arm64e_x1: PAuth_LR and CPA in plain forms, CSSC in islands or software");
  g_x1 = x1;
}

void init() {
  const unsigned long hwcap = getauxval(AT_HWCAP);
  g_jscvt = !(hwcap & HWCAP_JSCVT);
  g_address_pac = !(hwcap & HWCAP_PACA);
  g_generic_pac = !(hwcap & HWCAP_PACG);
  g_rcpc = !(hwcap & HWCAP_LRCPC);
  g_sha3 = !(hwcap & HWCAP_SHA3);
  // (also where the processor has PACGA: the shared cache may ask for it all the same, see emulate())
  if (getrandom(g_generic_key.data(), sizeof g_generic_key, 0) != sizeof g_generic_key)
    fatal("cannot initialize software PACGA key");
  if (g_jscvt || g_address_pac || g_generic_pac || g_rcpc || g_sha3)
    ILOG(kLoad, "software ARM64 instructions:%s%s%s%s%s", g_jscvt ? " JSCVT" : "",
         g_address_pac ? " address PAuth" : "", g_generic_pac ? " PACGA" : "",
         g_rcpc ? " RCpc" : "", g_sha3 ? " SHA3" : "");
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

bool emulate(ucontext_t* uc) {
  auto& m = uc->uc_mcontext;
  uint32_t insn;
  memcpy(&insn, reinterpret_cast<void*>(m.pc), sizeof insn);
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
  if (armv9_5(m, insn)) return true;
  // PACGA where fwprep found the host's cores to disagree on it: UDF #(1<<15 | m<<10 | n<<5 | d), in
  // the shared cache alone (tools/fwprep/cache.go: Options.SoftPacga).
  if ((insn & 0xffff8000u) == 0x8000u && m.pc >= vm::kSharedRegionBase && m.pc < vm::kAllocHint)
    return generic_pac(m, (insn >> 10) & 31, (insn >> 5) & 31, insn & 31);
  if (!g_jscvt && !g_address_pac && !g_generic_pac && !g_rcpc && !g_sha3 && !g_x1) return false;
  if ((plain_forms::plain_form(insn, lacks()) || (g_x1 && plain_forms::cssc_kind(insn))) && rewrite_page(m.pc))
    return true;
  if (g_x1) {
    if (cssc(m, insn) || pc_pauth(m, insn) || cpa(m, insn)) return true;
  }
  if (g_jscvt && (insn & 0xfffffc00u) == 0x1e7e0000u)
    return jscvt(m, insn);
  if (g_sha3 && (insn & 0xff000000u) == 0xce000000u)
    return sha3(m, insn);
  if (g_generic_pac && pacga::is_pacga(insn)) {
    const unsigned rd = insn & 31;
    const unsigned rn = (insn >> 5) & 31;
    const unsigned rm = (insn >> 16) & 31;
    if (rd != 31) m.regs[rd] = generic_code(rn == 31 ? 0 : m.regs[rn], rm == 31 ? m.sp : m.regs[rm]);
    // This one is done; the next run at this site takes a stub instead, where it can.
    if (g_pacga_stubs) loader::patch_pacga(m.pc, insn);
    m.pc += 4;
    return true;
  }
  if (g_rcpc && (insn & 0x3ffffc00u) == 0x38bfc000u)
    return ldapr(m, insn);
  if (g_address_pac && address_pac(m, insn)) return true;
  // Another thread may have rewritten a shared-cache PACGA to its stub after this thread trapped.
  if (g_generic_pac && g_pacga_stubs && loader::is_pacga_branch(m.pc, insn)) return true;
  return rewritten_meanwhile(m.pc);
}

}  // namespace idroid::isa_compat
