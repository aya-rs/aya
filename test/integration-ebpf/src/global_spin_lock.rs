#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::{bpf_spin_lock, xdp_action::XDP_PASS},
    helpers,
    macros::xdp,
    programs::XdpContext,
};
#[cfg(not(test))]
extern crate ebpf_panic;

static mut LOCK: bpf_spin_lock = bpf_spin_lock { val: 0 };

// In a section of its own, so that user space can read it as a map's value.
#[unsafe(link_section = ".data.packets")]
static mut PACKETS: u64 = 0;

#[xdp]
fn count_packets(_ctx: XdpContext) -> u32 {
    let lock = &raw mut LOCK;
    unsafe {
        helpers::bpf_spin_lock(lock);
        PACKETS += 1;
        helpers::bpf_spin_unlock(lock);
    }
    XDP_PASS
}
