use std::{ffi::CStr, fs::File, net::Ipv4Addr};

use aya::test_helpers::{AyaTestError, AyaTestResult, NetNsGuard};

pub(super) struct VethPair {
    peer: File,
    _local: NetNsGuard,
}

impl VethPair {
    pub(super) const IFACE: &CStr = c"veth0";
    pub(super) const LOCAL_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    pub(super) const PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    pub(super) fn new() -> AyaTestResult<Self> {
        let (local, peer) = NetNsGuard::new_with_veth(
            (Self::IFACE, Self::LOCAL_IP, [2, 0, 0, 0, 0, 1]),
            (c"veth1", Self::PEER_IP, [2, 0, 0, 0, 0, 2]),
        )?;
        Ok(Self {
            peer,
            _local: local,
        })
    }

    pub(super) fn run_in_peer<F, R>(&self, f: F) -> AyaTestResult<R>
    where
        F: FnOnce() -> R + Send,
        R: Send,
    {
        let Self { peer, _local: _ } = self;
        std::thread::scope(|scope| {
            scope
                .spawn(move || {
                    nix::sched::setns(peer, nix::sched::CloneFlags::CLONE_NEWNET).map_err(
                        |source| AyaTestError::Syscall {
                            syscall: "setns",
                            path: None,
                            source,
                        },
                    )?;
                    Ok(f())
                })
                .join()
                .expect("peer namespace closure panicked")
        })
    }
}
