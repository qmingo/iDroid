// SPDX-License-Identifier: MIT
// Copyright (c) 2013, Facebook, Inc.
// Clean-room Mach-O symbol rebinding helper for iOS 64-bit / arm64e.

#ifndef IDROID_STORE_FISHHOOK_H
#define IDROID_STORE_FISHHOOK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct rebinding {
  const char *name;
  void *replacement;
  void **replaced;
};

int rebind_symbols(struct rebinding rebindings[], size_t rebindings_nel);
int rebind_symbols_image(void *header, intptr_t slide, struct rebinding rebindings[],
                         size_t rebindings_nel);

#ifdef __cplusplus
}
#endif

#endif /* IDROID_STORE_FISHHOOK_H */
