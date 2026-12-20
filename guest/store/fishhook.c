// SPDX-License-Identifier: MIT
// Copyright (c) 2013, Facebook, Inc.
// Clean-room Mach-O symbol rebinding implementation for iOS 64-bit / arm64e.

#include "fishhook.h"

#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#ifndef SEG_DATA_CONST
#define SEG_DATA_CONST "__DATA_CONST"
#endif
#ifndef SEG_AUTH_CONST
#define SEG_AUTH_CONST "__AUTH_CONST"
#endif
#ifndef SEG_AUTH
#define SEG_AUTH "__AUTH"
#endif

struct rebindings_entry {
  struct rebinding *rebindings;
  size_t rebindings_nel;
  struct rebindings_entry *next;
};

static struct rebindings_entry *g_rebindings_head = NULL;
static pthread_mutex_t g_fishhook_mu = PTHREAD_MUTEX_INITIALIZER;
static bool g_fishhook_cb_registered = false;

static const void *
self_image_base(void)
{
  Dl_info info;
  if (dladdr((const void *)&rebind_symbols, &info) != 0) {
    return info.dli_fbase;
  }
  return NULL;
}

static int
prepend_rebindings(struct rebindings_entry **head, struct rebinding rebindings[], size_t nel)
{
  struct rebindings_entry *entry = (struct rebindings_entry *)malloc(sizeof(*entry));
  if (!entry) {
    return -1;
  }
  entry->rebindings = (struct rebinding *)malloc(sizeof(struct rebinding) * nel);
  if (!entry->rebindings) {
    free(entry);
    return -1;
  }
  memcpy(entry->rebindings, rebindings, sizeof(struct rebinding) * nel);
  entry->rebindings_nel = nel;
  entry->next = *head;
  *head = entry;
  return 0;
}

static void
perform_rebinding_with_section(struct rebindings_entry *rebindings,
                               struct section_64 *section,
                               intptr_t slide,
                               struct nlist_64 *symtab,
                               uint32_t nsyms,
                               char *strtab,
                               uint32_t strsize,
                               uint32_t *indirect_symtab,
                               bool is_const_data)
{
  uint32_t *indirect_symbol_indices = indirect_symtab + section->reserved1;
  void **indirect_symbol_bindings = (void **)((uintptr_t)slide + section->addr);
  size_t count = section->size / sizeof(void *);
  if (count == 0) {
    return;
  }

  vm_prot_t old_prot = VM_PROT_READ | (is_const_data ? 0 : VM_PROT_WRITE);
  bool prot_changed = false;
  if (is_const_data) {
    uintptr_t start = (uintptr_t)indirect_symbol_bindings;
    uintptr_t end = start + section->size;
    uintptr_t page_sz = (uintptr_t)vm_page_size;
    uintptr_t page_start = start & ~(page_sz - 1u);
    uintptr_t page_len = ((end + page_sz - 1u) & ~(page_sz - 1u)) - page_start;
    if (vm_protect(mach_task_self(), (vm_address_t)page_start, (vm_size_t)page_len, 0,
                   VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) == KERN_SUCCESS) {
      prot_changed = true;
    } else if (mprotect((void *)page_start, page_len, PROT_READ | PROT_WRITE) == 0) {
      prot_changed = true;
    }
  }

  for (size_t i = 0; i < count; i++) {
    uint32_t symtab_index = indirect_symbol_indices[i];
    if (symtab_index == INDIRECT_SYMBOL_ABS || symtab_index == INDIRECT_SYMBOL_LOCAL ||
        symtab_index == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS) ||
        symtab_index >= nsyms) {
      continue;
    }
    uint32_t strtab_offset = symtab[symtab_index].n_un.n_strx;
    if (strtab_offset >= strsize) {
      continue;
    }
    char *symbol_name = strtab + strtab_offset;
    if (symbol_name[0] == '\0' || symbol_name[1] == '\0') {
      continue;
    }
    struct rebindings_entry *cur = rebindings;
    while (cur != NULL) {
      for (size_t j = 0; j < cur->rebindings_nel; j++) {
        if (strcmp(&symbol_name[1], cur->rebindings[j].name) == 0) {
          void *current = indirect_symbol_bindings[i];
          void *replacement = cur->rebindings[j].replacement;
          if (cur->rebindings[j].replaced != NULL &&
              *(cur->rebindings[j].replaced) == NULL &&
              current != replacement) {
            *(cur->rebindings[j].replaced) = current;
          }
          if (current != replacement) {
            indirect_symbol_bindings[i] = replacement;
          }
          goto next_slot;
        }
      }
      cur = cur->next;
    }
  next_slot:;
  }

  if (prot_changed) {
    uintptr_t start = (uintptr_t)indirect_symbol_bindings;
    uintptr_t end = start + section->size;
    uintptr_t page_sz = (uintptr_t)vm_page_size;
    uintptr_t page_start = start & ~(page_sz - 1u);
    uintptr_t page_len = ((end + page_sz - 1u) & ~(page_sz - 1u)) - page_start;
    (void)vm_protect(mach_task_self(), (vm_address_t)page_start, (vm_size_t)page_len, 0, old_prot);
  }
}

static void
rebind_symbols_for_image(struct rebindings_entry *rebindings,
                         const struct mach_header *header,
                         intptr_t slide)
{
  if (header == NULL || header->magic != MH_MAGIC_64) {
    return;
  }
  if ((const void *)header == self_image_base()) {
    return;
  }

  const struct mach_header_64 *mh64 = (const struct mach_header_64 *)header;
  struct segment_command_64 *cur_seg_cmd = NULL;
  struct segment_command_64 *linkedit_segment = NULL;
  struct symtab_command *symtab_cmd = NULL;
  struct dysymtab_command *dysymtab_cmd = NULL;

  uintptr_t cur = (uintptr_t)header + sizeof(struct mach_header_64);
  for (uint32_t i = 0; i < mh64->ncmds; i++, cur += cur_seg_cmd->cmdsize) {
    cur_seg_cmd = (struct segment_command_64 *)cur;
    if (cur_seg_cmd->cmd == LC_SEGMENT_64) {
      if (strcmp(cur_seg_cmd->segname, SEG_LINKEDIT) == 0) {
        linkedit_segment = cur_seg_cmd;
      }
    } else if (cur_seg_cmd->cmd == LC_SYMTAB) {
      symtab_cmd = (struct symtab_command *)cur_seg_cmd;
    } else if (cur_seg_cmd->cmd == LC_DYSYMTAB) {
      dysymtab_cmd = (struct dysymtab_command *)cur_seg_cmd;
    }
  }

  if (!symtab_cmd || !dysymtab_cmd || !linkedit_segment || dysymtab_cmd->nindirectsyms == 0) {
    return;
  }

  uintptr_t linkedit_base = (uintptr_t)slide + linkedit_segment->vmaddr - linkedit_segment->fileoff;
  struct nlist_64 *symtab = (struct nlist_64 *)(linkedit_base + symtab_cmd->symoff);
  char *strtab = (char *)(linkedit_base + symtab_cmd->stroff);
  uint32_t *indirect_symtab = (uint32_t *)(linkedit_base + dysymtab_cmd->indirectsymoff);

  cur = (uintptr_t)header + sizeof(struct mach_header_64);
  for (uint32_t i = 0; i < mh64->ncmds; i++, cur += cur_seg_cmd->cmdsize) {
    cur_seg_cmd = (struct segment_command_64 *)cur;
    if (cur_seg_cmd->cmd != LC_SEGMENT_64) {
      continue;
    }
    bool is_data = (strcmp(cur_seg_cmd->segname, SEG_DATA) == 0 ||
                    strcmp(cur_seg_cmd->segname, SEG_AUTH) == 0);
    bool is_const = (strcmp(cur_seg_cmd->segname, SEG_DATA_CONST) == 0 ||
                     strcmp(cur_seg_cmd->segname, SEG_AUTH_CONST) == 0);
    if (!is_data && !is_const) {
      continue;
    }
    for (uint32_t j = 0; j < cur_seg_cmd->nsects; j++) {
      struct section_64 *sect = (struct section_64 *)(cur + sizeof(struct segment_command_64)) + j;
      uint32_t stype = sect->flags & SECTION_TYPE;
      if (stype == S_LAZY_SYMBOL_POINTERS || stype == S_NON_LAZY_SYMBOL_POINTERS) {
        perform_rebinding_with_section(rebindings, sect, slide, symtab, symtab_cmd->nsyms,
                                       strtab, symtab_cmd->strsize, indirect_symtab, is_const);
      }
    }
  }
}

static void
fishhook_image_added(const struct mach_header *header, intptr_t slide)
{
  pthread_mutex_lock(&g_fishhook_mu);
  struct rebindings_entry *head = g_rebindings_head;
  pthread_mutex_unlock(&g_fishhook_mu);
  if (head != NULL) {
    rebind_symbols_for_image(head, header, slide);
  }
}

int
rebind_symbols_image(void *header, intptr_t slide, struct rebinding rebindings[],
                     size_t rebindings_nel)
{
  if (header == NULL || rebindings == NULL || rebindings_nel == 0) {
    return -1;
  }
  struct rebindings_entry *entry = NULL;
  int retval = prepend_rebindings(&entry, rebindings, rebindings_nel);
  if (retval < 0) {
    return retval;
  }
  rebind_symbols_for_image(entry, (const struct mach_header *)header, slide);
  free(entry->rebindings);
  free(entry);
  return 0;
}

int
rebind_symbols(struct rebinding rebindings[], size_t rebindings_nel)
{
  if (rebindings == NULL || rebindings_nel == 0) {
    return -1;
  }
  pthread_mutex_lock(&g_fishhook_mu);
  int retval = prepend_rebindings(&g_rebindings_head, rebindings, rebindings_nel);
  if (retval < 0) {
    pthread_mutex_unlock(&g_fishhook_mu);
    return retval;
  }
  bool need_reg = !g_fishhook_cb_registered;
  if (need_reg) {
    g_fishhook_cb_registered = true;
  }
  struct rebindings_entry *head = g_rebindings_head;
  pthread_mutex_unlock(&g_fishhook_mu);

  if (need_reg) {
    _dyld_register_func_for_add_image(fishhook_image_added);
  } else {
    uint32_t c = _dyld_image_count();
    for (uint32_t i = 0; i < c; i++) {
      rebind_symbols_for_image(head, _dyld_get_image_header(i), _dyld_get_image_vmaddr_slide(i));
    }
  }
  return 0;
}
