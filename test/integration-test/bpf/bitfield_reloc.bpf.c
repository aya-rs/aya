#include "reloc.h"

struct relocated_bitfield {
  unsigned int x : 8;
}
#ifdef TARGET
__attribute__((packed))
#endif
;

struct relocated_bitfield_record {
#ifdef TARGET
  __u8 prefix;
#endif
  struct relocated_bitfield member;
};

SEC("uprobe") int program(void *ctx) {
  __u8 bytes[8] __attribute__((aligned(8))) = {0x17, 0xa5};
  struct relocated_bitfield_record *record = (void *)bytes;
  if (bpf_core_field_offset(record->member.x) != 1 ||
      bpf_core_field_size(record->member.x) != 1)
    return set_output(0);
  return set_output(BPF_CORE_READ_BITFIELD(record, member.x));
}
