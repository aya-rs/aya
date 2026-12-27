#include "reloc.h"

struct relocated_moved_unbarriered_bitfield {
#ifdef TARGET
  unsigned int prefix : 12;
#else
  unsigned int prefix : 4;
#endif
  unsigned int x : 8;
} __attribute__((preserve_access_index));

// Like BPF_CORE_READ_BITFIELD, but without the barrier that keeps Clang from
// folding the relocated offset into the loads. With fixed shifts, the load
// would have to move by a byte. With these relocated ones, it must not move.
SEC("uprobe") int program(void *ctx) {
  __u8 bytes[4] __attribute__((aligned(4))) = {0x11, 0x22, 0x33, 0x44};
  struct relocated_moved_unbarriered_bitfield *record = (void *)bytes;
  barrier_var(record);
  const void *field = (void *)record + __builtin_preserve_field_info(
                                           record->x, BPF_FIELD_BYTE_OFFSET);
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
