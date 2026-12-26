#include "helpers.h"

#include <linux/bpf.h>
#include <linux/bpf_perf_event.h>
// needed for PERF_MAX_STACK_DEPTH
#include <linux/perf_event.h>
// needed for TC_ACT_*
#include <linux/pkt_cls.h>
#include <linux/ptrace.h>
#include <sys/socket.h>
