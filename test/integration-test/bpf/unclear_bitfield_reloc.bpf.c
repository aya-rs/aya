#include "reloc.h"

struct relocated_unclear_bitfield {
#ifdef TARGET
  unsigned int prefix : 12;
  unsigned int x : 4;
#else
  unsigned char prefix : 4;
  unsigned char x : 4;
#endif
} __attribute__((preserve_access_index));

#define RECORD ((struct relocated_unclear_bitfield *)0)

// The relocated shifts are in .text, not in the section of the load.
static __noinline __u64 extract(__u64 value) {
  value <<= __builtin_preserve_field_info(RECORD->x, BPF_FIELD_LSHIFT_U64);
  return value >>
         __builtin_preserve_field_info(RECORD->x, BPF_FIELD_RSHIFT_U64);
}

SEC("uprobe") int program(void *ctx) {
  __u8 bytes[4] __attribute__((aligned(4))) = {0xff, 0xaa};
  const void *record = bytes;
  // Without a barrier, Clang relocates the load itself.
  const __u8 *value =
      record + __builtin_preserve_field_info(RECORD->x, BPF_FIELD_BYTE_OFFSET);
  return set_output(extract(*value));
}
