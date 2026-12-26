#include "reloc.h"

struct relocated_moved_bitfield {
#ifdef TARGET
  unsigned int prefix : 12;
  unsigned int x : 4;
#else
  unsigned char prefix : 4;
  unsigned char x : 4;
#endif
} __attribute__((preserve_access_index));

// Clang relocates the offset of the load, but not the shift.
SEC("uprobe") int program(void *ctx) {
  // The target's x is 0xa, in either half of the second byte depending on the
  // byte order.
  __u8 bytes[4] __attribute__((aligned(4))) = {0xff, 0xaa};
  struct relocated_moved_bitfield *record = (void *)bytes;
  return set_output(record->x);
}
