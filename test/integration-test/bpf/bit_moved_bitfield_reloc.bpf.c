#include "reloc.h"

struct relocated_bit_moved_bitfield {
#ifdef TARGET
  unsigned char prefix : 4;
#else
  unsigned char prefix : 2;
#endif
  unsigned char x : 4;
} __attribute__((preserve_access_index));

// Clang doesn't relocate the shift, so this can't read the target's x.
SEC("uprobe") int program(void *ctx) {
  __u8 bytes[1] = {0xff};
  struct relocated_bit_moved_bitfield *record = (void *)bytes;
  return set_output(record->x);
}
