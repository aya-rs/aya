#include "reloc.h"

struct relocated_unmoved_bitfield {
  __u32 a;
  __u8 b;
  unsigned int x : 4;
  unsigned int y : 4;
} __attribute__((preserve_access_index));

// Clang accesses the byte that contains x and y, not the word at offset 4.
SEC("uprobe") int program(void *ctx) {
  __u8 bytes[8] __attribute__((aligned(8))) = {[5] = 0xaa};
  struct relocated_unmoved_bitfield *record = (void *)bytes;
  __u64 before = record->x;
  record->x = 5;
  barrier_var(record);
  return set_output(before << 8 | record->x << 4 | record->y);
}
