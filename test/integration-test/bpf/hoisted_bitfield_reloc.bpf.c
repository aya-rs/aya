#include "reloc.h"

struct relocated_loop_bitfield {
  unsigned int prefix : 16;
  unsigned int x : 8;
} __attribute__((preserve_access_index))
#ifdef TARGET
__attribute__((packed))
#endif
;

// Clang hoists the CO-RE byte offset out of this loop. The word load and
// shift in the loop still use the source record's bitfield layout.
static __noinline unsigned int sum(struct relocated_loop_bitfield *p) {
  unsigned int sum = 0;
#pragma clang loop unroll(disable)
  for (unsigned int k = 0; k < 2; k++)
    sum += p[k].x;
  return sum;
}

SEC("uprobe") int program(void *ctx) {
  struct relocated_loop_bitfield records[] = {{1, 2}, {3, 4}};
  return set_output(sum(records));
}
