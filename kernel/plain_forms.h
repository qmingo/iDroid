// SPDX-License-Identifier: GPL-3.0-or-later

// Plain instructions in place of the Armv8.3 ones a processor lacks, and where in a Mach-O image
// instructions lie. Nothing of the guest's process here, so that tests/host/plainformtest.cpp runs
// the same code.
#pragma once
#include <cstdint>
#include <cstring>

namespace idroid::plain_forms {

struct Lacks {
  bool address_pac, rcpc, cntpct;
  // Armv9.5's PAuth_LR and CPA, which an arm64e_x1 firmware's code (an iPhone Duo's) has
  // throughout and no host this runs on implements.
  bool x1 = false;
};

// The Armv8.3 form of an Armv9.5 PAuth_LR instruction, or 0: the PC is dropped from the
// signature and its check alike (plainPcPauth in tools/fwprep/cache.go). The returns are RETAA
// and RETAB, which plain_form makes RET where the host lacks PAuth.
inline uint32_t plain_pc_pauth(uint32_t w) {
  switch (w) {
    case 0xdac1a3feu: case 0xdac183feu: return 0xd503233fu;  // PAC{,NB}IASPPC: PACIASP
    case 0xdac1a7feu: case 0xdac187feu: return 0xd503237fu;  // PAC{,NB}IBSPPC: PACIBSP
    case 0xdac18bfeu: return 0xd503211fu;                    // PACIA171615: PACIA1716
    case 0xdac18ffeu: return 0xd503215fu;                    // PACIB171615: PACIB1716
    case 0xdac1bbfeu: return 0xd503219fu;                    // AUTIA171615: AUTIA1716
    case 0xdac1bffeu: return 0xd50321dfu;                    // AUTIB171615: AUTIB1716
  }
  if ((w & 0xffe0001fu) == 0xf380001fu || (w & 0xfffffc1fu) == 0xdac1901eu) return 0xd50323bfu;  // AUTIASPPC{,R}
  if ((w & 0xffe0001fu) == 0xf3a0001fu || (w & 0xfffffc1fu) == 0xdac1941eu) return 0xd50323ffu;  // AUTIBSPPC{,R}
  if ((w & 0xffe0001fu) == 0x5500001fu || ((w & 0xffffffe0u) == 0xd65f0be0u && w != 0xd65f0bffu))
    return 0xd65f0bffu;  // RETAASPPC{,R} (RETAASPPCR with Xm = 31 is RETAA)
  if ((w & 0xffe0001fu) == 0x5520001fu || ((w & 0xffffffe0u) == 0xd65f0fe0u && w != 0xd65f0fffu))
    return 0xd65f0fffu;  // RETABSPPC{,R}
  return 0;
}

// The plain arithmetic of an Armv9.5 checked pointer instruction, or 0 (plainCpa in
// tools/fwprep/cache.go): ADDPT and SUBPT are ADD and SUB (extended, which take SP, for a shift of
// up to 4; shifted beyond it, where no register is SP), MADDPT and MSUBPT are MADD and MSUB.
inline uint32_t plain_cpa(uint32_t w) {
  if ((w & 0xbfe0e000u) == 0x9a002000u) {  // ADDPT, SUBPT
    const uint32_t sub = w & (1u << 30), imm3 = (w >> 10) & 7, rest = w & 0x001f03ffu;
    if (imm3 <= 4) return 0x8b206000u | sub | imm3 << 10 | rest;
    if (((w >> 5) & 31) != 31 && (w & 31) != 31) return 0x8b000000u | sub | imm3 << 10 | rest;
    return 0;
  }
  if ((w & 0xffe00000u) == 0x9b600000u) return 0x9b000000u | (w & 0x001fffffu);  // MADDPT, MSUBPT
  return 0;
}

// The plain form of w, which does what ikernel does for it in software where the address keys are
// off (isa_compat.cpp), or 0 where it has none or is no such instruction: as plainPauth, plainLdapr
// and Options.NoPauth in tools/fwprep/cache.go have it for the shared cache.
inline uint32_t plain_form(uint32_t w, Lacks lacks) {
  if (lacks.x1) {
    if (const uint32_t p = plain_pc_pauth(w)) {
      // A hint stays (a NOP without PAuth); a return goes on to RET below where PAuth is lacking.
      if (!lacks.address_pac || (p != 0xd65f0bffu && p != 0xd65f0fffu)) return p;
      w = p;
    } else if (const uint32_t p = plain_cpa(w)) {
      return p;
    }
  }
  if (lacks.address_pac) {
    if (w == 0xd65f0bffu || w == 0xd65f0fffu) return 0xd65f03c0u;  // RETAA, RETAB: RET
    const uint32_t branch = w & 0xffdff800u;
    if (branch == 0xd71f0800u || (branch == 0xd61f0800u && (w & 31) == 31))
      return 0xd61f0000u | (w & (1u << 21)) | (w & (31u << 5));  // B{L}RA{A,B}{Z}: B{L}R
    const uint32_t unary = w & 0xffffffe0u;
    if ((w & 0xffffe000u) == 0xdac10000u || ((w & 0xffffe000u) == 0xdac12000u && ((w >> 5) & 31) == 31) ||
        unary == 0xdac143e0u || unary == 0xdac147e0u)
      return 0xd503201fu;                    // PAC*, AUT*, XPACI, XPACD: NOP
    if ((w & 0xff200400u) == 0xf8200400u) {  // LDRA{A,B}
      const uint32_t regs = w & 0x3ffu;
      const int off = (static_cast<int>((w >> 12) & 0x1ff) - static_cast<int>((w >> 13) & 0x200)) * 8;
      const uint32_t imm9 = (static_cast<uint32_t>(off) & 0x1ff) << 12;
      if (w & (1u << 11))  // written back
        return ((w >> 5) & 31) == (w & 31) || off < -256 || off > 255 ? 0 : 0xf8400c00u | imm9 | regs;
      if (off >= 0) return 0xf9400000u | static_cast<uint32_t>(off / 8) << 10 | regs;
      return off >= -256 ? 0xf8400000u | imm9 | regs : 0;
    }
  }
  if (lacks.rcpc && (w & 0x3ffffc00u) == 0x38bfc000u) return 0x08dffc00u | (w & 0xc00003ffu);  // LDAPR: LDAR
  if (lacks.cntpct && (w & 0xffffffe0u) == 0xd53be020u) return 0xd53be040u | (w & 31u);         // CNTPCT_EL0: CNTVCT_EL0
  return 0;
}

// Whether w may be what plain_form made of something, for a processor that lacks `lacks`.
inline bool is_plain(uint32_t w, Lacks lacks) {
  if (w == 0xd65f03c0u || w == 0xd503201fu || (w & 0xffdffc1fu) == 0xd61f0000u ||
      (w & 0xffc00000u) == 0xf9400000u || (w & 0xffe00000u) == 0xf8400000u ||
      (w & 0x3ffffc00u) == 0x08dffc00u || (w & 0xffffffe0u) == 0xd53be040u)
    return true;
  // What plain_pc_pauth and plain_cpa make: the PAC hints, RETAA and RETAB (where they run),
  // ADD and SUB, MADD and MSUB.
  return lacks.x1 && ((w & 0xfffff01fu) == 0xd503201fu || (w & 0xfc000000u) == 0x14000000u ||  // B: an island's
                      (!lacks.address_pac && (w & 0xfffffbffu) == 0xd65f0bffu) ||
                      (w & 0xbfe0e000u) == 0x8b206000u || (w & 0xbfe00000u) == 0x8b000000u ||
                      (w & 0xffe00000u) == 0x9b000000u);
}

// Protected by the caller's lock. Keep only complete instruction words.
// When the table fills, untracked code still uses per-instruction emulation.
struct CodeRanges {
  struct Range { uint64_t lo, hi; };
  static constexpr int kMax = 2048;
  Range ranges[kMax];
  int count = 0;

  bool contains(uint64_t pc) const {
    for (int i = 0; i < count; ++i)
      if (pc >= ranges[i].lo && pc < ranges[i].hi) return true;
    return false;
  }

  void add(uint64_t lo, uint64_t hi) {
    lo = (lo + 3) & ~3ull;
    hi &= ~3ull;
    if (lo >= hi) return;
    // Even a one-word gap between instruction sections can hold data.
    if (count && ranges[count - 1].hi == lo) ranges[count - 1].hi = hi;
    else if (count < kMax) ranges[count++] = {lo, hi};
  }

  void forget(uint64_t lo, uint64_t hi) {
    if (lo >= hi) return;
    lo &= ~3ull;
    hi = (hi + 3) & ~3ull;
    for (int i = 0; i < count;) {
      Range& r = ranges[i];
      if (r.lo >= hi || r.hi <= lo) { ++i; continue; }
      if (r.lo < lo) {
        if (hi < r.hi && count < kMax) ranges[count++] = {hi, r.hi};
        r.hi = lo;
        ++i;
      } else if (hi < r.hi) {
        r.lo = hi;
        ++i;
      } else {
        r = ranges[--count];
      }
    }
  }

  void copy(uint64_t src, uint64_t dst, uint64_t len) {
    forget(dst, dst + len);
    if ((src ^ dst) & 3) return;
    const int n = count;
    for (int i = 0; i < n; ++i) {
      const Range r = ranges[i];
      const uint64_t lo = r.lo > src ? r.lo : src, hi = r.hi < src + len ? r.hi : src + len;
      if (lo < hi) add(lo - src + dst, hi - src + dst);
    }
  }
};

// Calls each(lo, hi) for every section of instructions of the arm64 Mach-O image whose header is
// mapped at `header` with the `len` bytes of its file after it; for nothing in other bytes.
template <class F>
void each_code_section(uint64_t header, uint64_t len, F each) {
  if (len < 32) return;
  const auto* h = reinterpret_cast<const uint8_t*>(header);
  const auto u32 = [&](uint64_t o) { uint32_t v; memcpy(&v, h + o, 4); return v; };
  const auto u64 = [&](uint64_t o) { uint64_t v; memcpy(&v, h + o, 8); return v; };
  if (u32(0) != 0xfeedfacfu || u32(4) != 0x0100000cu) return;  // MH_MAGIC_64, CPU_TYPE_ARM64
  const uint32_t ncmds = u32(16);
  const uint64_t end = 32ull + u32(20);
  if (end > len) return;
  static constexpr char kCoreCrypto[] = "/usr/lib/system/libcorecrypto.dylib";
  for (uint32_t k = 0, cmd_at = 32; k < ncmds && cmd_at + 8 <= end; ++k) {
    const uint32_t cmd = u32(cmd_at), size = u32(cmd_at + 4);
    if (size < 8 || cmd_at + size > end) return;
    if (cmd == 0xd && size >= 24) {  // LC_ID_DYLIB: FIPS self-test hashes __TEXT
      const uint32_t name_off = u32(cmd_at + 8);
      if (name_off >= 24 && name_off + sizeof(kCoreCrypto) <= size &&
          memcmp(h + cmd_at + name_off, kCoreCrypto, sizeof(kCoreCrypto)) == 0)
        return;
    }
    cmd_at += size;
  }
  bool have_slide = false;
  uint64_t slide = 0, at = 32;
  for (uint32_t k = 0; k < ncmds && at + 8 <= end; ++k) {
    const uint32_t cmd = u32(at), size = u32(at + 4);
    if (size < 8 || at + size > end) return;
    if (cmd == 0x19 && size >= 72) {                         // LC_SEGMENT_64
      if (!have_slide && u64(at + 40) == 0 && u64(at + 48)) {  // the one that maps the header
        slide = header - u64(at + 24);
        have_slide = true;
      }
      const uint32_t nsects = u32(at + 64);
      for (uint32_t s = 0; have_slide && s < nsects && 72 + (s + 1) * 80ull <= size; ++s) {
        const uint64_t o = at + 72 + s * 80ull;
        const uint64_t lo = (u64(o + 32) + slide + 3) & ~3ull, hi = u64(o + 32) + slide + u64(o + 40);
        // S_ATTR_PURE_INSTRUCTIONS or S_ATTR_SOME_INSTRUCTIONS
        if ((u32(o + 64) & 0x80000400u) && lo >= header && hi <= header + len && lo < hi) each(lo, hi);
      }
    }
    at += size;
  }
}

// ---- CSSC's islands (tools/fwprep/islands.go has the same, for the shared cache) ----
//
// An arm64e_x1 image's CTZ, CNT, ABS and minimum and maximum (Armv8.9's CSSC, which no host this
// runs on has) become a branch to an island of plain instructions that does the same and branches
// back. Where the flags may be read before they are set again, the island keeps them in a
// register saved below the stack's red zone; CNT keeps the vector register it counts in likewise.

enum CsscKind { kNoCssc, kCtz, kCnt, kAbs, kMinMax, kMinMaxImm };

inline CsscKind cssc_kind(uint32_t w) {
  if ((w & 0x7ffffc00u) == 0x5ac01800u) return kCtz;
  if ((w & 0x7ffffc00u) == 0x5ac01c00u) return kCnt;
  if ((w & 0x7ffffc00u) == 0x5ac02000u) return kAbs;
  if ((w & 0x7fe0f000u) == 0x1ac06000u) return kMinMax;
  if ((w & 0x7ff00000u) == 0x11c00000u) return kMinMaxImm;
  return kNoCssc;
}

// What w does with NZCV, as flagRole in islands.go: 'r' reads them (or may), 'w' sets them, 'c'
// calls or returns, 'b' branches to a label, 'z' compares or tests and branches, 'u' is not
// looked into, 0 none of these.
inline char flag_role(uint32_t w) {
  if ((w & 0xfffff01fu) == 0xd503201fu || (w & 0xfffff01fu) == 0xd503301fu ||
      ((w & 0xfff00000u) == 0xd5300000u && (w & 0xffffffe0u) != 0xd53b4200u))
    return 0;  // hints, barriers, MRS of anything but NZCV
  if ((w & 0xff000010u) == 0x54000000u || (w & 0xff000010u) == 0x54000010u) return 'r';  // B.cond, BC.cond
  if ((w & 0x1fe00000u) == 0x1a800000u || (w & 0x3fe00000u) == 0x3a400000u ||           // CSEL..., CCMP...
      (w & 0x1fe0fc00u) == 0x1a000000u || (w & 0x5f200c00u) == 0x1e200c00u ||           // ADC..., FCSEL
      (w & 0x5f200c00u) == 0x1e200400u || (w & 0xffffffe0u) == 0xd53b4200u ||           // FCCMP, MRS NZCV
      (w & 0xffe07c10u) == 0xba000400u || (w & 0xbfffbc1fu) == 0x3a00080du ||           // RMIF, SETF
      (w & 0xfffff0ffu) == 0xd500401fu)                                                // CFINV, XAFLAG...
    return 'r';
  if ((w & 0xffffffe0u) == 0xd51b4200u) return 'w';                                     // MSR NZCV
  if (((w & 0x1f800000u) == 0x11000000u || (w & 0x1f000000u) == 0x0b000000u) && (w & (1u << 29)))
    return 'w';                                                                          // ADDS, SUBS
  if ((w & 0x7f800000u) == 0x72000000u || (w & 0x7f000000u) == 0x6a000000u) return 'w';  // ANDS, BICS
  if ((w & 0xff20fc07u) == 0x1e202000u) return 'w';                                     // FCMP{E}
  if ((w & 0xfc000000u) == 0x94000000u || (w & 0xfffffc1fu) == 0xd63f0000u ||           // BL, BLR
      (w & 0xfefff800u) == 0xd63f0800u || (w & 0xfffffc1fu) == 0xd65f0000u ||           // BLRA*, RET
      w == 0xd65f0bffu || w == 0xd65f0fffu)
    return 'c';
  if ((w & 0xfc000000u) == 0x14000000u) return 'b';
  if ((w & 0x7e000000u) == 0x34000000u || (w & 0x7e000000u) == 0x36000000u) return 'z';
  if ((w & 0xfe000000u) == 0xd6000000u) return 'u';                                     // BR...
  if ((w & 0x1e000000u) == 0x04000000u || (w & 0x9e000000u) == 0x80000000u) return 'u';  // SVE, SME
  if ((w & 0xffc00000u) == 0xd5000000u || (w & 0xff800000u) == 0xd5000000u) return 'u';  // system
  return 0;
}

// Whether, on every way on from the instruction at pc (words read with word(addr), the code in
// [lo, hi)), NZCV are set again, or a call or return comes, before anything may read them.
template <class Word>
bool flags_dead(Word word, uint64_t pc, uint64_t lo, uint64_t hi, int* budget) {
  for (;;) {
    if (*budget <= 0 || pc < lo || pc + 4 > hi) return false;
    --*budget;
    const uint32_t w = word(pc);
    switch (flag_role(w)) {
      case 'r': case 'u': return false;
      case 'w': case 'c': return true;
      case 'b': pc += static_cast<int64_t>(static_cast<int32_t>(w << 6) >> 4); continue;
      case 'z': {
        const int64_t off = (w & 0x7e000000u) == 0x34000000u ? static_cast<int32_t>(w << 8) >> 11
                                                              : static_cast<int32_t>(w << 13) >> 16;
        if (!flags_dead(word, pc + off, lo, hi, budget)) return false;
        break;
      }
    }
    pc += 4;
  }
}

inline uint32_t branch_to(uint64_t from, uint64_t to) {
  return 0x14000000u | (static_cast<uint32_t>((to - from) >> 2) & 0x3ffffffu);
}

constexpr int kIslandMax = 12;  // words of the longest island

// The island for CSSC instruction w at pc, put at `at`, into out (kIslandMax words): its length;
// -1 where w writes ZR (it is to become a NOP); 0 where w is no CSSC instruction.
inline int cssc_island(uint32_t w, uint64_t pc, uint64_t at, bool dead, uint32_t* out) {
  const uint32_t sf = w & (1u << 31), rd = w & 31, rn = (w >> 5) & 31, rm = (w >> 16) & 31;
  const CsscKind kind = cssc_kind(w);
  if (kind == kNoCssc) return 0;
  if (rd == 31) return -1;
  constexpr uint32_t kSubSp = 0xd10243ffu, kAddSp = 0x910243ffu;  // SUB/ADD SP, SP, #144
  constexpr uint32_t kCond[] = {0xc, 0x8, 0xb, 0x3};               // GT, HI, LT, LO
  constexpr uint32_t kKeep[] = {0xa, 0x2, 0xd, 0x9};               // GE, HS, LE, LS
  uint32_t body[10];
  int n = 0;
  bool flags = false;
  switch (kind) {
    case kCtz:
      body[n++] = sf | 0x5ac00000u | rn << 5 | rd;  // RBIT
      body[n++] = sf | 0x5ac01000u | rd << 5 | rd;  // CLZ
      break;
    case kCnt:
      body[n++] = kSubSp;
      body[n++] = 0x3d8003ffu;                                       // STR Q31, [SP]
      body[n++] = (sf ? 0x9e67001fu : 0x1e27001fu) | rn << 5;        // FMOV D31, Xn / S31, Wn
      body[n++] = 0x0e205bffu;                                       // CNT V31.8B, V31.8B
      body[n++] = 0x0e31bbffu;                                       // ADDV B31, V31.8B
      body[n++] = 0x1e2603e0u | rd;                                  // FMOV Wd, S31
      body[n++] = 0x3dc003ffu;                                       // LDR Q31, [SP]
      body[n++] = kAddSp;
      break;
    case kAbs:
      flags = true;
      body[n++] = sf | 0x7100001fu | rn << 5;                        // CMP Rn, #0
      body[n++] = sf | 0x5a800400u | rn << 16 | 0x5u << 12 | rn << 5 | rd;  // CSNEG Rd, Rn, Rn, PL
      break;
    case kMinMax:
      flags = true;
      body[n++] = sf | 0x6b00001fu | rm << 16 | rn << 5;             // CMP Rn, Rm
      body[n++] = sf | 0x1a800000u | rm << 16 | kCond[(w >> 10) & 3] << 12 | rn << 5 | rd;  // CSEL
      break;
    case kMinMaxImm: {
      flags = true;
      const uint32_t opc = (w >> 18) & 3, imm8 = (w >> 10) & 0xff;
      const int64_t v = (opc & 1) ? static_cast<int64_t>(imm8) : static_cast<int64_t>(static_cast<int8_t>(imm8));
      const uint32_t mov = v < 0 ? sf | 0x12800000u | (static_cast<uint32_t>(~v) & 0xffffu) << 5 | rd  // MOVN
                                 : sf | 0x52800000u | static_cast<uint32_t>(v) << 5 | rd;                // MOVZ
      if (rd != rn) {
        body[n++] = mov;
        body[n++] = sf | 0x6b00001fu | rd << 16 | rn << 5;
        body[n++] = sf | 0x1a800000u | rd << 16 | kCond[opc] << 12 | rn << 5 | rd;
        break;
      }
      const uint32_t cmp = v < 0 ? sf | 0x3100001fu | static_cast<uint32_t>(-v) << 10 | rn << 5   // CMN
                                 : sf | 0x7100001fu | static_cast<uint32_t>(v) << 10 | rn << 5;   // CMP
      body[n++] = cmp;
      if (!sf) {  // a W result has its upper half zero: the kept register is written again
        body[n++] = 0x54000060u | kKeep[opc];
        body[n++] = mov;
        body[n++] = 0x14000002u;
        body[n++] = 0x2a0003e0u | rn << 16 | rd;  // MOV Wd, Wn
      } else {
        body[n++] = 0x54000040u | kKeep[opc];
        body[n++] = mov;
      }
      break;
    }
    case kNoCssc:
      return 0;
  }
  int k = 0;
  uint32_t t = 9;  // any register but the instruction's own holds the flags meanwhile
  while (t == rd || t == rn || t == rm) ++t;
  const bool keep = flags && !dead;
  if (keep) {
    out[k++] = kSubSp;
    out[k++] = 0xf90003e0u | t;  // STR Xt, [SP]
    out[k++] = 0xd53b4200u | t;  // MRS Xt, NZCV
  }
  for (int i = 0; i < n; ++i) out[k++] = body[i];
  if (keep) {
    out[k++] = 0xd51b4200u | t;  // MSR NZCV, Xt
    out[k++] = 0xf94003e0u | t;  // LDR Xt, [SP]
    out[k++] = kAddSp;
  }
  out[k] = branch_to(at + k * 4ull, pc + 4);
  return k + 1;
}

}  // namespace idroid::plain_forms
