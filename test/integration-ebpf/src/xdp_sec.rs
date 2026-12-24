#![no_std]
#![no_main]

use aya_ebpf::{bindings::xdp_action::XDP_PASS, macros::xdp, programs::XdpContext};

#[cfg(not(test))]
extern crate ebpf_panic;

macro_rules! probe {
    ($name:ident, ($($arg:ident),*)) => {
        #[xdp($($arg),*)]
        const fn $name(_ctx: XdpContext) -> u32 {
            XDP_PASS
        }
    };
}

probe!(xdp_plain, ());
probe!(xdp_frags, (frags));
probe!(xdp_cpumap, (cpumap));
probe!(xdp_devmap, (devmap));
probe!(xdp_frags_cpumap, (frags, cpumap));
probe!(xdp_frags_devmap, (frags, devmap));
