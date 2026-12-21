// clang-format off
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
// clang-format on

// The bundled vmlinux.h predates sched_ext. Deliberately use a minimal,
// reordered definition: the loader must match members by name, not offset.
struct scx_exit_info;
struct sched_ext_ops {
  char name[128];
  void (*exit)(struct scx_exit_info *ei);
  s32 (*init)(void);
};

SEC("struct_ops.s/init")
int BPF_PROG(scx_init) { return 0; }

// Keep this global and void-returning to exercise loading without a linkage
// rewrite. Loading the callback alone does not activate a scheduler.
SEC("struct_ops/exit")
void BPF_PROG(scx_exit, struct scx_exit_info *ei) {}

// Attaching an initializer must not load unrelated struct_ops programs.
SEC("struct_ops.s/init")
int BPF_PROG(scx_unreferenced) { return 0; }

// Neither callback symbol has the same name as its struct member.
struct sched_ext_ops ops SEC(".struct_ops") = {
    .name = "aya_struct_ops",
    .exit = (void *)scx_exit,
    .init = (void *)scx_init,
};

typedef struct sched_ext_ops sched_ext_ops_t;
const volatile sched_ext_ops_t qualified_ops SEC(".struct_ops.link") = {
    .name = "aya_qualified",
    .exit = (void *)scx_exit,
    .init = (void *)scx_init,
};

char _license[] SEC("license") = "GPL";
