// SPDX-License-Identifier: GPL-3.0-or-later

#include "isa_compat.h"

#include <asm/sigcontext.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/uio.h>
#include <unistd.h>

#include <array>
#include <bit>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <mutex>

#include "log.h"
#include "vm.h"

namespace idroid::isa_compat {
namespace {

bool g_jscvt, g_address_pac, g_generic_pac, g_rcpc;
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

// Software PACGA yields a keyed 32-bit code in the upper half of the result.
// Keep the key across guest forks so related processes compute the same code.
uint64_t generic_code(uint64_t pointer, uint64_t modifier) {
  const auto [k0, k1] = g_generic_key;
  uint64_t v0 = 0x736f6d6570736575ull ^ k0;
  uint64_t v1 = 0x646f72616e646f6dull ^ k1;
  uint64_t v2 = 0x6c7967656e657261ull ^ k0;
  uint64_t v3 = 0x7465646279746573ull ^ k1;
  // SipHash-2-4 over the two 64-bit operands.
  const auto round = [&] {
    v0 += v1;
    v1 = std::rotl(v1, 13) ^ v0;
    v0 = std::rotl(v0, 32);
    v2 += v3;
    v3 = std::rotl(v3, 16) ^ v2;
    v0 += v3;
    v3 = std::rotl(v3, 21) ^ v0;
    v2 += v1;
    v1 = std::rotl(v1, 17) ^ v2;
    v2 = std::rotl(v2, 32);
  };
  for (const uint64_t word : {pointer, modifier, uint64_t{16} << 56}) {
    v3 ^= word;
    round();
    round();
    v0 ^= word;
  }
  v2 ^= 0xff;
  for (unsigned i = 0; i < 4; ++i) round();
  return (v0 ^ v1 ^ v2 ^ v3) & 0xffffffff00000000ull;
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

// Lazy in-place hot-patching for Armv9.5 / FEAT_CSSC / FEAT_HBC instructions that trap
// via SIGILL (e.g. CSSC in the shared cache, or PAuth_LR/CPA in dynamically loaded dylibs
// and appexes). On first SIGILL, 1:1 lowerable instructions are rewritten in place, and
// CSSC instructions are redirected via a 32-byte native ARMv8 trampoline within +-128 MiB,
// eliminating subsequent SIGILL overhead completely.
std::mutex g_patch_lock;

struct TrampPool {
  uint64_t base = 0;
  uint32_t used = 0;
};
constexpr uint32_t kPoolSize = 64u << 10;
constexpr uint32_t kSlotSize = 32u;
constexpr int kMaxPools = 16;
TrampPool g_pools[kMaxPools];
int g_npools = 0;
uint64_t g_no_patch_lo = 0, g_no_patch_hi = 0;

// Open-addressed hash set of PCs hot-patched in this process. When two threads hit
// SIGILL on the same instruction simultaneously, the first thread rewrites *pc to a
// legal ARMv8 instruction while the second thread is entering the signal handler; the
// second thread then reads the already-patched instruction and must retry instead of
// dying with SIGILL.
constexpr size_t kPatchedCap = 8192;
uint64_t g_patched_pcs[kPatchedCap];

void record_patched_pc_locked(uint64_t pc) {
  size_t idx = (pc >> 2) & (kPatchedCap - 1);
  for (size_t i = 0; i < kPatchedCap; ++i) {
    uint64_t& slot = g_patched_pcs[(idx + i) & (kPatchedCap - 1)];
    if (slot == 0 || slot == pc) {
      slot = pc;
      return;
    }
  }
}

bool was_patched_pc(uint64_t pc) {
  std::lock_guard<std::mutex> hold(g_patch_lock);
  size_t idx = (pc >> 2) & (kPatchedCap - 1);
  for (size_t i = 0; i < kPatchedCap; ++i) {
    uint64_t slot = g_patched_pcs[(idx + i) & (kPatchedCap - 1)];
    if (slot == 0) return false;
    if (slot == pc) return true;
  }
  return false;
}

bool can_hotpatch(uint64_t pc) {
  if (pc >= g_no_patch_lo && pc < g_no_patch_hi) return false;
  return true;
}

bool encode_b(uint64_t from, uint64_t to, uint32_t* out) {
  int64_t diff = static_cast<int64_t>(to) - static_cast<int64_t>(from);
  if ((diff & 3) != 0) return false;
  diff >>= 2;
  if (diff < -(1ll << 25) || diff >= (1ll << 25)) return false;
  *out = 0x14000000u | (static_cast<uint32_t>(diff) & 0x03ffffffu);
  return true;
}

uint64_t alloc_tramp_slot(uint64_t near_pc) {
  auto in_range = [](uint64_t a, uint64_t b) {
    int64_t d = static_cast<int64_t>(a) - static_cast<int64_t>(b);
    return d > -(120ll << 20) && d < (120ll << 20);
  };
  for (int i = 0; i < g_npools; ++i) {
    if (vm::is_free(g_pools[i].base, kPoolSize)) {
      g_npools = 0;
      break;
    }
    if (g_pools[i].used + kSlotSize <= kPoolSize && in_range(g_pools[i].base + g_pools[i].used, near_pc)) {
      uint64_t slot = g_pools[i].base + g_pools[i].used;
      g_pools[i].used += kSlotSize;
      return slot;
    }
  }
  if (g_npools >= kMaxPools) return 0;
  uint64_t hints[2] = {
      near_pc > (vm::kGuestLo + (64ull << 20)) ? (near_pc - (64ull << 20)) : vm::kGuestLo,
      near_pc + (1ull << 20),
  };
  uint64_t base = 0;
  for (uint64_t h : hints) {
    uint64_t cand = vm::allocate(kPoolSize, h);
    if (cand) {
      if (in_range(cand, near_pc)) {
        base = cand;
        break;
      }
      vm::release(cand, kPoolSize);
    }
  }
  if (!base) return 0;
  void* mem = mmap(reinterpret_cast<void*>(base), kPoolSize, PROT_READ | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
  if (mem == MAP_FAILED) {
    vm::release(base, kPoolSize);
    return 0;
  }
  g_pools[g_npools++] = {base, kSlotSize};
  return base;
}

uint32_t plain_v95_single(uint32_t w) {
  if ((w & 0xffff8000u) == 0xdac18000u || (w & 0xffc0001fu) == 0xf380001fu) return 0xd503201fu;  // NOP
  if ((w & 0xffc0001fu) == 0x5500001fu || (w & 0xfffffbe0u) == 0xd65f0be0u) return 0xd65f03c0u;  // RET
  if ((w & 0xbfe0e000u) == 0x9a002000u) {
    uint32_t imm3 = (w >> 10) & 7u, rn = (w >> 5) & 31u, rd = w & 31u, op = w & 0x40000000u;
    if (imm3 <= 4u) return 0x8b206000u | op | (w & 0x001f1fffu);
    if (rn != 31u && rd != 31u) return 0x8b000000u | op | (w & 0x001f1fffu);
    return 0;
  }
  if ((w & 0xffe00000u) == 0x9b600000u) return w & ~0x00600000u;  // MADD/MSUB
  if ((w & 0xff000010u) == 0x54000010u) return w & ~0x10u;        // BC.cond -> B.cond
  return 0;
}

bool try_hotpatch_v95(uint64_t pc, uint32_t insn) {
  if (!can_hotpatch(pc) || (pc & 3) || !vm::range_in_guest(pc, 4)) return false;
  std::lock_guard<std::mutex> hold(g_patch_lock);
  uint32_t cur = 0;
  memcpy(&cur, reinterpret_cast<const void*>(pc), 4);
  if (cur != insn) {
    __builtin___clear_cache(reinterpret_cast<char*>(pc), reinterpret_cast<char*>(pc + 4));
    return true;  // Another thread already patched it; retry execution.
  }

  if (uint32_t plain = plain_v95_single(insn)) {
    if (vm::write_code(pc, &plain, 4)) {
      __builtin___clear_cache(reinterpret_cast<char*>(pc), reinterpret_cast<char*>(pc + 4));
      record_patched_pc_locked(pc);
      return true;
    }
    return false;
  }

  // Build native ARMv8 trampoline for FEAT_CSSC (CTZ, ABS, SMAX/UMAX/SMIN/UMIN).
  uint32_t code[8];
  int n = 0;
  const uint32_t sf = (insn >> 31) & 1u;
  const uint32_t rd = insn & 31u;
  const uint32_t rn = (insn >> 5) & 31u;
  const uint32_t cssc1 = insn & 0x7ffffc00u;

  auto pick_temps = [](uint32_t a, uint32_t b, uint32_t c, uint32_t& t1, uint32_t& t2) {
    static constexpr uint32_t kCands[] = {16, 17, 15, 14, 13};
    t1 = t2 = 31;
    for (uint32_t r : kCands) {
      if (r == a || r == b || r == c) continue;
      if (t1 == 31) t1 = r;
      else { t2 = r; return; }
    }
  };

  if (rd == 31u) {
    // Writing to WZR/XZR has no observable effect.
    uint32_t nop = 0xd503201fu;
    if (cssc1 == 0x5ac01800u || cssc1 == 0x5ac01c00u || cssc1 == 0x5ac02000u ||
        (insn & 0x7fe0f000u) == 0x1ac06000u || (insn & 0x7ff00000u) == 0x11c00000u) {
      if (vm::write_code(pc, &nop, 4)) {
        __builtin___clear_cache(reinterpret_cast<char*>(pc), reinterpret_cast<char*>(pc + 4));
        record_patched_pc_locked(pc);
        return true;
      }
    }
    return false;
  }

  if (cssc1 == 0x5ac01800u) {  // CTZ Rd, Rn -> rbit Rd, Rn; clz Rd, Rd; b pc+4
    code[n++] = (sf << 31) | 0x5ac00000u | (rn << 5) | rd;
    code[n++] = (sf << 31) | 0x5ac01000u | (rd << 5) | rd;
  } else if (cssc1 == 0x5ac02000u) {  // ABS Rd, Rn
    uint32_t t1, t2;
    pick_temps(rd, rn, 31, t1, t2);
    code[n++] = 0xa9b703e0u | (t2 << 10) | t1;               // stp xt1, xt2, [sp, #-144]!
    code[n++] = 0xd53b4200u | t1;                            // mrs xt1, nzcv
    code[n++] = (sf << 31) | 0x6b1f001fu | (rn << 5);        // cmp Rn, wzr/xzr (Rn=31 is ZR, not SP)
    code[n++] = (sf << 31) | 0x5a805400u | (rn << 16) | (rn << 5) | rd;  // cneg Rd, Rn, mi
    code[n++] = 0xd51b4200u | t1;                            // msr nzcv, xt1
    code[n++] = 0xa8c903e0u | (t2 << 10) | t1;               // ldp xt1, xt2, [sp], #144
  } else if ((insn & 0x7fe0f000u) == 0x1ac06000u) {  // SMAX/UMAX/SMIN/UMIN (reg)
    static constexpr uint32_t kCond[4] = {10u, 2u, 13u, 9u};  // ge, hs, le, ls
    const uint32_t rm = (insn >> 16) & 31u;
    const uint32_t cond = kCond[(insn >> 10) & 3u];
    uint32_t t1, t2;
    pick_temps(rd, rn, rm, t1, t2);
    code[n++] = 0xa9b703e0u | (t2 << 10) | t1;
    code[n++] = 0xd53b4200u | t1;
    code[n++] = (sf << 31) | 0x6b00001fu | (rm << 16) | (rn << 5);  // cmp Rn, Rm
    code[n++] = (sf << 31) | 0x1a800000u | (rm << 16) | (cond << 12) | (rn << 5) | rd;  // csel
    code[n++] = 0xd51b4200u | t1;
    code[n++] = 0xa8c903e0u | (t2 << 10) | t1;
  } else if ((insn & 0x7ff00000u) == 0x11c00000u) {  // SMAX/UMAX/SMIN/UMIN (imm)
    static constexpr uint32_t kCond[4] = {10u, 2u, 13u, 9u};
    const uint32_t opc = (insn >> 18) & 3u;
    const uint32_t cond = kCond[opc];
    const uint8_t raw8 = static_cast<uint8_t>((insn >> 10) & 0xffu);
    const int32_t imm = (opc == 0 || opc == 2) ? static_cast<int8_t>(raw8) : static_cast<int32_t>(raw8);
    uint32_t t1, t2;
    pick_temps(rd, rn, 31, t1, t2);
    code[n++] = 0xa9b703e0u | (t2 << 10) | t1;
    code[n++] = 0xd53b4200u | t1;
    if (imm >= 0) {
      code[n++] = (sf << 31) | 0x52800000u | (static_cast<uint32_t>(imm) << 5) | t2;  // movz
    } else {
      code[n++] = (sf << 31) | 0x12800000u | (static_cast<uint32_t>(~imm & 0xffff) << 5) | t2;  // movn
    }
    code[n++] = (sf << 31) | 0x6b00001fu | (t2 << 16) | (rn << 5);
    code[n++] = (sf << 31) | 0x1a800000u | (t2 << 16) | (cond << 12) | (rn << 5) | rd;
    code[n++] = 0xd51b4200u | t1;
    code[n++] = 0xa8c903e0u | (t2 << 10) | t1;
  } else {
    return false;
  }

  uint64_t slot = alloc_tramp_slot(pc);
  if (!slot) return false;
  uint32_t b_back = 0, b_to = 0;
  if (!encode_b(slot + static_cast<uint64_t>(n) * 4, pc + 4, &b_back) || !encode_b(pc, slot, &b_to))
    return false;
  code[n++] = b_back;
  if (!vm::write_code(slot, code, static_cast<size_t>(n) * 4)) return false;
  __builtin___clear_cache(reinterpret_cast<char*>(slot), reinterpret_cast<char*>(slot + static_cast<size_t>(n) * 4));
  if (!vm::write_code(pc, &b_to, 4)) return false;
  __builtin___clear_cache(reinterpret_cast<char*>(pc), reinterpret_cast<char*>(pc + 4));
  record_patched_pc_locked(pc);
  return true;
}

// Armv9.5 FEAT_PAuth_LR and FEAT_CPA instructions (used by arm64e_x1 slices such as iPhone19,4)
// trap on Armv9.2 and older hosts even when classic FEAT_PAuth is present in hardware.
// The shared cache's occurrences are lowered statically by fwprep; this handles corecrypto,
// dyld, standalone executables, and edge cases like ADDPT/SUBPT with SP and imm3 > 4.
bool armv9_5(mcontext_t& m, uint32_t insn) {
  if (try_hotpatch_v95(m.pc, insn)) return true;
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

}  // namespace

void set_no_patch_range(uint64_t lo, uint64_t hi) {
  g_no_patch_lo = lo;
  g_no_patch_hi = hi;
}

void reset_pools() {
  std::lock_guard<std::mutex> hold(g_patch_lock);
  g_npools = 0;
  memset(g_patched_pcs, 0, sizeof g_patched_pcs);
}

void init() {
  const unsigned long hwcap = getauxval(AT_HWCAP);
  g_jscvt = !(hwcap & HWCAP_JSCVT);
  g_address_pac = !(hwcap & HWCAP_PACA);
  g_generic_pac = !(hwcap & HWCAP_PACG);
  g_rcpc = !(hwcap & HWCAP_LRCPC);
  if (g_generic_pac && getrandom(g_generic_key.data(), sizeof g_generic_key, 0) != sizeof g_generic_key)
    fatal("cannot initialize software PACGA key");
  if (g_jscvt || g_address_pac || g_generic_pac || g_rcpc)
    ILOG(kLoad, "software ARM64 instructions:%s%s%s%s", g_jscvt ? " JSCVT" : "",
         g_address_pac ? " address PAuth" : "", g_generic_pac ? " PACGA" : "", g_rcpc ? " RCpc" : "");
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

bool emulate(ucontext_t* uc) {
  auto& m = uc->uc_mcontext;
  uint32_t insn;
  memcpy(&insn, reinterpret_cast<void*>(m.pc), sizeof insn);
  // Before the feature flags: a host that has all of JSCVT, PAuth and RCpc still traps these.
  const uint32_t op = insn & 0xffffffe0u;
  if (op == 0xd53be000u ||  // mrs xN, CNTFRQ_EL0
      op == 0xd53be020u ||  // mrs xN, CNTPCT_EL0
      op == 0xd53be040u) {  // mrs xN, CNTVCT_EL0
    const unsigned rt = insn & 31;
    if (rt != 31) m.regs[rt] = op == 0xd53be000u ? host_frequency() : host_counter();
    m.pc += 4;
    return true;
  }
  if (armv9_5(m, insn)) return true;
  if (!g_jscvt && !g_address_pac && !g_generic_pac && !g_rcpc) return false;
  if (g_jscvt && (insn & 0xfffffc00u) == 0x1e7e0000u)
    return jscvt(m, insn);
  if (g_generic_pac && (insn & 0xffe0fc00u) == 0x9ac03000u) {
    const unsigned rd = insn & 31;
    const unsigned rn = (insn >> 5) & 31;
    const unsigned rm = (insn >> 16) & 31;
    if (rd != 31) m.regs[rd] = generic_code(rn == 31 ? 0 : m.regs[rn], rm == 31 ? m.sp : m.regs[rm]);
    m.pc += 4;
    return true;
  }
  if (g_rcpc && (insn & 0x3ffffc00u) == 0x38bfc000u)
    return ldapr(m, insn);
  if (g_address_pac && address_pac(m, insn)) return true;
  if (was_patched_pc(m.pc)) {
    __builtin___clear_cache(reinterpret_cast<char*>(m.pc), reinterpret_cast<char*>(m.pc + 4));
    return true;
  }
  return false;
}

}  // namespace idroid::isa_compat
