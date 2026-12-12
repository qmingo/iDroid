// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <cstdint>
#include <sys/ucontext.h>

namespace idroid::isa_compat {

void init();
void set_no_patch_range(uint64_t lo, uint64_t hi);
void reset_pools();
bool emulate(ucontext_t* uc);

}  // namespace idroid::isa_compat
