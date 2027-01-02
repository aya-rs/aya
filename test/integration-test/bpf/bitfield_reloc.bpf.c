#include "reloc.h"

struct relocated_bitfield {
#ifdef TARGET
  unsigned char prefix : 4;
#else
  unsigned char prefix : 2;
#endif
  unsigned char x : 4;
};

// The macros relocate the shifts, so x can move by some bits.
SEC("uprobe") int program(void *ctx) {
  // The target's x is 9 in both byte orders.
  __u8 bytes[1] = {0x99};
  struct relocated_bitfield *record = (void *)bytes;
  __u64 before = BPF_CORE_READ_BITFIELD(record, x);
  BPF_CORE_WRITE_BITFIELD(record, x, 5);
  return set_output(before << 4 | BPF_CORE_READ_BITFIELD(record, x));
}
