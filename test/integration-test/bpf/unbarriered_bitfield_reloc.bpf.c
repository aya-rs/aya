#include "reloc.h"

struct relocated_unbarriered_bitfield {
  unsigned int prefix : 10;
  unsigned int x : 8;
} __attribute__((preserve_access_index));

// Like BPF_CORE_READ_BITFIELD, but without the barrier that keeps Clang from
// folding the relocated offset into the loads.
SEC("uprobe") int program(void *ctx) {
  __u8 bytes[4] __attribute__((aligned(4))) = {0xff, 0xff, 0xff, 0xff};
  struct relocated_unbarriered_bitfield *record = (void *)bytes;
  const void *field =
      bytes + __builtin_preserve_field_info(record->x, BPF_FIELD_BYTE_OFFSET);
  record->x = 0xa5;
  __u64 value = 0;
  switch (__builtin_preserve_field_info(record->x, BPF_FIELD_BYTE_SIZE)) {
  case 1:
    value = *(const __u8 *)field;
    break;
  case 2:
    value = *(const __u16 *)field;
    break;
  case 4:
    value = *(const __u32 *)field;
    break;
  }
  value <<= __builtin_preserve_field_info(record->x, BPF_FIELD_LSHIFT_U64);
  value >>= __builtin_preserve_field_info(record->x, BPF_FIELD_RSHIFT_U64);
  return set_output(value);
}
