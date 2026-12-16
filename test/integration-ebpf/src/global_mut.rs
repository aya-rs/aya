#![no_std]
#![no_main]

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

// Give the counter its own section so userspace can read it as a single map value.
#[global]
#[unsafe(link_section = ".data.packets")]
static mut PACKETS: u64 = 0;

#[xdp]
fn map_lock(_ctx: XdpContext) -> u32 {
    let Some(entry) = LOCKS.get_ptr_mut(0) else {
        return XDP_ABORTED;
    };

    // SAFETY: All invocations use the lock at index 0. Userspace reads
    // PACKETS only after the runs finish.
    unsafe {
        let lock = &raw mut (*entry).lock;
        helpers::bpf_spin_lock(lock);
        PACKETS.store(PACKETS.load().wrapping_add(1));
        helpers::bpf_spin_unlock(lock);
    }
    XDP_PASS
}

#[global]
static mut ACTION: u32 = XDP_PASS;

#[xdp]
fn read_action(_ctx: XdpContext) -> u32 {
    // SAFETY: Only userspace writes ACTION, between program runs.
    unsafe { ACTION.load() }
}
