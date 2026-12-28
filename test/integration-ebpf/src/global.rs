#![no_std]
#![no_main]
#![expect(internal_features, reason = "atomic_xadd is unstable")]
#![expect(unstable_features, reason = "atomic_xadd is unstable")]
#![feature(core_intrinsics)]

use core::intrinsics::{AtomicOrdering, atomic_xadd};

use aya_ebpf::{
    bindings::{
        bpf_spin_lock,
        xdp_action::{XDP_ABORTED, XDP_PASS},
    },
    btf_maps::Array,
    helpers,
    macros::{btf_map, global, xdp},
    programs::XdpContext,
};

#[cfg(not(test))]
extern crate ebpf_panic;

#[repr(C)]
struct Lock {
    lock: bpf_spin_lock,
}

#[btf_map]
static LOCKS: Array<Lock, 1> = Array::new();

// Userspace reads the entire section as a single u64.
#[global(section = ".bss.packets")]
static mut PACKETS: u64 = 0;

#[xdp]
fn map_lock(_ctx: XdpContext) -> u32 {
    let Some(entry) = LOCKS.get_ptr_mut(0) else {
        return XDP_ABORTED;
    };

    // SAFETY: Only map_lock runs in this test. All invocations use the lock
    // at index 0, and userspace reads PACKETS after they finish.
    unsafe {
        let lock = &raw mut (*entry).lock;
        helpers::bpf_spin_lock(lock);
        PACKETS.store(PACKETS.load().wrapping_add(1));
        helpers::bpf_spin_unlock(lock);
    }
    XDP_PASS
}

#[xdp]
fn atomic_add(_ctx: XdpContext) -> u32 {
    // SAFETY: Only atomic_add runs in this test. All invocations increment
    // PACKETS atomically, and userspace reads it after they finish.
    unsafe {
        atomic_xadd::<u64, u64, { AtomicOrdering::Relaxed }>(PACKETS.as_ptr(), 1);
    }
    XDP_PASS
}

// Leave both sections to the compiler. Only ACTION should be writable,
// even though the eBPF program never calls store().
#[global]
static READ_ONLY_ACTION: u32 = XDP_PASS;

#[global]
static mut ACTION: u32 = XDP_PASS;

#[xdp]
fn read_action(_ctx: XdpContext) -> u32 {
    // SAFETY: Only userspace writes ACTION, between program runs.
    unsafe { ACTION.load() }
}
