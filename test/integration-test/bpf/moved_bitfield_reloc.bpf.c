#include "reloc.h"

struct relocated_moved_bitfield {
#ifndef TARGET
  unsigned int prefix : 5;
#else
  unsigned int prefix : 13;
#endif
  unsigned int x : 6;
} __attribute__((preserve_access_index))
#ifndef TARGET
__attribute__((packed))
#endif
;

// Clang reads the field with two byte loads, one of them through a relocated
// address, and doesn't relocate the shifts.
SEC("uprobe") int program(void *ctx) {
  // The target's prefix is 0x1fff and x is 0x2a.
  __u8 bytes[4] __attribute__((aligned(4))) = {0xff, 0x5f, 0x05};
  struct relocated_moved_bitfield *record = (void *)bytes;
  return set_output(record->x);
}
