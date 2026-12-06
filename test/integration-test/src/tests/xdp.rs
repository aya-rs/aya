use std::{
    net::{SocketAddr, UdpSocket},
    num::NonZeroU32,
    os::fd::AsRawFd as _,
    time::Duration,
};

use aya::{
    Ebpf,
    maps::{Array, CpuMap, DevMap, DevMapHash, XskMap},
    programs::{Xdp, XdpMode},
    sys::is_devmap_prog_id_supported,
    test_helpers::{NetNsGuard, VethPair, with_netlink_xdp},
    util::KernelVersion,
};
use aya_obj::generated::XDP_FLAGS_DRV_MODE;
use libbpf_rs::libbpf_sys::bpf_xdp_query_id;
use object::{Object as _, ObjectSection as _, ObjectSymbol as _, SymbolSection};
use rstest::rstest;
use xdpilone::{BufIdx, IfInfo, Socket, SocketConfig, Umem, UmemConfig};

#[test_log::test]
fn netlink_attach_to_link_replaces_program() {
    if KernelVersion::current().unwrap() < KernelVersion::new(5, 7, 0) {
        eprintln!("skipping test - atomic netlink XDP replacement requires Linux 5.7");
        return;
    }
    let _pair = VethPair::new().unwrap();
    let if_index = unsafe { libc::if_nametoindex(VethPair::IFACE.as_ptr()) };
    assert_ne!(if_index, 0);
    let attached_program = || {
        let mut id = 0;
        // SAFETY: The output pointer is writable. Query the driver attachment on this interface.
        let result =
            unsafe { bpf_xdp_query_id(if_index as i32, XDP_FLAGS_DRV_MODE as i32, &raw mut id) };
        assert_eq!(result, 0);
        id
    };
    let mut old_bpf = Ebpf::load(crate::XDP_SEC).unwrap();
    let old: &mut Xdp = old_bpf
        .program_mut("xdp_plain")
        .unwrap()
        .try_into()
        .unwrap();
    old.load().unwrap();
    let old_program_id = old.info().unwrap().id();
    let id = with_netlink_xdp(|| old.attach(if_index, XdpMode::Driver)).unwrap();
    let old_link = old.take_link(id).unwrap();
    assert_eq!(attached_program(), old_program_id);

    let mut new_bpf = Ebpf::load(crate::XDP_SEC).unwrap();
    let new: &mut Xdp = new_bpf
        .program_mut("xdp_plain")
        .unwrap()
        .try_into()
        .unwrap();
    new.load().unwrap();
    let new_program_id = new.info().unwrap().id();
    assert_ne!(old_program_id, new_program_id);
    let id = new.attach_to_link(old_link).unwrap();
    drop(old_bpf);
    assert_eq!(attached_program(), new_program_id);
    new.detach(id).unwrap();
    assert_eq!(attached_program(), 0);
}

fn peer_udp(pair: &VethPair, target: SocketAddr) -> UdpSocket {
    pair.run_in_peer(|| {
        let socket = UdpSocket::bind((VethPair::PEER_IP, 0)).unwrap();
        socket.connect(target).unwrap();
        socket
    })
    .unwrap()
}

#[test_log::test]
fn veth_connectivity() {
    let pair = VethPair::new().unwrap();
    let receiver = UdpSocket::bind((VethPair::LOCAL_IP, 0)).unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let sender = peer_udp(&pair, receiver.local_addr().unwrap());
    const PAYLOAD: &[u8] = b"veth connectivity";
    sender.send(PAYLOAD).unwrap();
    let mut buf = [0; PAYLOAD.len() + 1];
    let (len, source) = receiver.recv_from(&mut buf).unwrap();
    assert_eq!(source, sender.local_addr().unwrap());
    assert_eq!(&buf[..len], PAYLOAD);
}

#[rstest]
#[case::legacy("SOCKS", "redirect_sock")]
#[case::btf("SOCKS_BTF", "redirect_sock_btf")]
#[test_attr(test_log::test)]
fn af_xdp(#[case] socks_name: &str, #[case] prog_name: &str) {
    let pair = VethPair::new().unwrap();
    let udp = UdpSocket::bind((VethPair::LOCAL_IP, 0)).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let target = udp.local_addr().unwrap();
    let sender = peer_udp(&pair, target);

    let mut bpf = Ebpf::load(crate::XSK_MAP).unwrap();
    let mut socks: XskMap<_> = bpf.take_map(socks_name).unwrap().try_into().unwrap();

    let xdp: &mut Xdp = bpf.program_mut(prog_name).unwrap().try_into().unwrap();
    xdp.load().unwrap();
    xdp.attach(VethPair::IFACE, XdpMode::Driver).unwrap();

    const SIZE: usize = 2 * 4096;

    // So this needs to be page aligned. Pages are 4k on all mainstream architectures except for
    // Apple Silicon which uses 16k pages. So let's align on that for tests to run natively there.
    #[repr(C, align(16384))]
    struct PageAligned([u8; SIZE]);

    let mut alloc = Box::new(PageAligned([0; SIZE]));
    let umem = {
        let PageAligned(mem) = alloc.as_mut();
        let mem = mem.as_mut().into();
        // Safety: we cannot access `mem` further down the line because it falls out of scope.
        unsafe { Umem::new(UmemConfig::default(), mem).unwrap() }
    };

    let mut iface = IfInfo::invalid();
    iface.from_name(VethPair::IFACE).unwrap();
    let sock = match Socket::with_shared(&iface, &umem) {
        Ok(sock) => sock,
        Err(err) => {
            if err.get_raw() == libc::ENOPROTOOPT {
                eprintln!("skipping test - AF_XDP sockets not available: {err}");
                return;
            }
            panic!("failed to create AF_XDP socket: {err} {}", err.get_raw());
        }
    };

    let mut fq_cq = umem.fq_cq(&sock).unwrap(); // Fill Queue / Completion Queue

    let cfg = SocketConfig {
        rx_size: NonZeroU32::new(32),
        ..Default::default()
    };
    let rxtx = umem.rx_tx(&sock, &cfg).unwrap(); // RX + TX Queues
    let mut rx = rxtx.map_rx().unwrap();

    umem.bind(&rxtx).unwrap();

    let rx_fd = rx.as_raw_fd();
    socks.set(0, rx_fd, 0).unwrap();

    let frames = [
        umem.frame(BufIdx(0)).unwrap(),
        umem.frame(BufIdx(1)).unwrap(),
    ];
    let mut writer = fq_cq.fill(2);
    for frame in &frames {
        assert!(writer.insert_once(frame.offset));
    }
    writer.commit();

    let mut receive_redirected = |payload: &[u8]| {
        sender.send(payload).unwrap();
        // Native veth uses NAPI, so returning from send does not imply RX completion.
        let mut poll = libc::pollfd {
            fd: rx_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll points to a live pollfd for the duration of the call.
        let ready = unsafe { libc::poll(&raw mut poll, 1, 5000) };
        assert_eq!(ready, 1, "AF_XDP RX did not become ready");
        assert_ne!(
            poll.revents & libc::POLLIN,
            0,
            "AF_XDP poll returned events {}",
            poll.revents
        );
        let mut reader = rx.receive(1);
        let desc = reader.read().expect("missing AF_XDP descriptor");
        let frame = frames
            .iter()
            .rev()
            .find(|frame| frame.offset <= desc.addr)
            .unwrap();
        let offset = (desc.addr - frame.offset) as usize;
        // SAFETY: the kernel transferred this frame to userspace through the RX ring.
        let bytes = unsafe { &frame.addr.as_ref()[offset..offset + desc.len as usize] };
        let (eth, bytes) = bytes.split_first_chunk::<14>().unwrap();
        assert_eq!(eth[12..14], [0x08, 0x00]);
        let (ip, bytes) = bytes.split_first_chunk::<20>().unwrap();
        assert_eq!(ip[9], 17);
        assert_eq!(ip[12..16], VethPair::PEER_IP.octets());
        assert_eq!(ip[16..20], VethPair::LOCAL_IP.octets());
        let (udp, received) = bytes.split_first_chunk::<8>().unwrap();
        #[expect(
            clippy::big_endian_bytes,
            reason = "packet headers are encoded in network byte order"
        )]
        let (src, dst) = (
            sender.local_addr().unwrap().port().to_be_bytes(),
            target.port().to_be_bytes(),
        );
        assert_eq!(udp[..2], src);
        assert_eq!(udp[2..4], dst);
        assert_eq!(received, payload);
        reader.release();
    };

    receive_redirected(b"first redirect");
    socks.unset(0).unwrap();

    // A map miss returns XDP_PASS. Receiving this datagram through UDP proves
    // the packet crossed XDP before the map entry is restored.
    const PASSED: &[u8] = b"map entry absent";
    sender.send(PASSED).unwrap();
    let mut buf = [0; PASSED.len() + 1];
    let (len, source) = udp.recv_from(&mut buf).unwrap();
    assert_eq!(source, sender.local_addr().unwrap());
    assert_eq!(&buf[..len], PASSED);

    socks.set(0, rx_fd, 0).unwrap();
    receive_redirected(b"redirect after reinsertion");
    assert_eq!(rx.available(), 0);
}

#[test_log::test]
fn prog_sections() {
    let obj_file = object::File::parse(crate::XDP_SEC).unwrap();

    ensure_symbol(&obj_file, "xdp", "xdp_plain");
    ensure_symbol(&obj_file, "xdp.frags", "xdp_frags");
    ensure_symbol(&obj_file, "xdp/cpumap", "xdp_cpumap");
    ensure_symbol(&obj_file, "xdp/devmap", "xdp_devmap");
    ensure_symbol(&obj_file, "xdp.frags/cpumap", "xdp_frags_cpumap");
    ensure_symbol(&obj_file, "xdp.frags/devmap", "xdp_frags_devmap");
}

#[track_caller]
fn ensure_symbol(obj_file: &object::File<'_>, sec_name: &str, sym_name: &str) {
    let sec = obj_file.section_by_name(sec_name).unwrap_or_else(|| {
        let secs = obj_file
            .sections()
            .filter_map(|sec| sec.name().ok().map(ToOwned::to_owned))
            .collect::<Vec<_>>();
        panic!("section {sec_name} not found. available sections: {secs:?}");
    });
    let sec = SymbolSection::Section(sec.index());

    let syms = obj_file
        .symbols()
        .filter(|sym| sym.section() == sec)
        .filter_map(|sym| sym.name().ok())
        .collect::<Vec<_>>();
    assert!(
        syms.contains(&sym_name),
        "symbol not found. available symbols in section: {syms:?}"
    );
}

#[test_log::test]
fn map_load() {
    let bpf = Ebpf::load(crate::XDP_SEC).unwrap();

    bpf.program("xdp_plain").unwrap();
    bpf.program("xdp_frags").unwrap();
    bpf.program("xdp_cpumap").unwrap();
    bpf.program("xdp_devmap").unwrap();
    bpf.program("xdp_frags_cpumap").unwrap();
    bpf.program("xdp_frags_devmap").unwrap();
}

#[rstest]
#[case::legacy("CPUS", "redirect_cpu")]
#[case::btf("CPUS_BTF", "redirect_cpu_btf")]
#[test_attr(test_log::test)]
fn cpumap_chain(#[case] cpus_name: &str, #[case] prog_name: &str) {
    let pair = VethPair::new().unwrap();

    let mut bpf = Ebpf::load(crate::CPU_MAP).unwrap();

    // Load our cpumap and our canary map
    let mut cpus: CpuMap<_> = bpf.take_map(cpus_name).unwrap().try_into().unwrap();
    let hits: Array<_, u32> = bpf.take_map("HITS").unwrap().try_into().unwrap();

    let xdp_chain_fd = {
        // Load the chained program to run on the target CPU
        let xdp: &mut Xdp = bpf
            .program_mut("redirect_cpu_chain")
            .unwrap()
            .try_into()
            .unwrap();
        xdp.load().unwrap();
        xdp.fd().unwrap()
    };
    cpus.set(0, 2048, Some(xdp_chain_fd), 0).unwrap();

    // Load the main program
    let xdp: &mut Xdp = bpf.program_mut(prog_name).unwrap().try_into().unwrap();
    xdp.load().unwrap();
    xdp.attach(VethPair::IFACE, XdpMode::Driver).unwrap();

    const PAYLOAD: &str = "hello cpumap";

    let sock = UdpSocket::bind((VethPair::LOCAL_IP, 0)).unwrap();
    let addr = sock.local_addr().unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let sender = peer_udp(&pair, addr);
    // CPUMAP builds a new skb without the original checksum-offload state.
    // IPv4 UDP permits a zero checksum, so do not send a partial checksum.
    let no_check = 1i32;
    // SAFETY: the option points to a live int and the socket remains open.
    let result = unsafe {
        libc::setsockopt(
            sender.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NO_CHECK,
            (&raw const no_check).cast(),
            size_of::<i32>() as libc::socklen_t,
        )
    };
    assert_eq!(
        result,
        0,
        "setting SO_NO_CHECK: {}",
        std::io::Error::last_os_error()
    );
    sender.send(PAYLOAD.as_bytes()).unwrap();

    // Read back the packet to ensure it went through the entire network stack, including our two
    // probes.
    let mut buf = [0u8; PAYLOAD.len() + 1];
    let n = sock.recv(&mut buf).unwrap_or_else(|err| {
        let entry = hits.get(&0, 0);
        let chained = hits.get(&1, 0);
        panic!("CPUMAP UDP receive failed: {err}; entry {entry:?}, chained {chained:?}");
    });

    assert_eq!(&buf[..n], PAYLOAD.as_bytes());
    assert_eq!(hits.get(&0, 0).unwrap(), 1);
    assert_eq!(hits.get(&1, 0).unwrap(), 1);
}

#[rstest]
#[case::legacy(
    "DEVS",
    "DEVS_HASH",
    "redirect_dev",
    "redirect_dev_hash",
    "get_dev",
    "get_dev_hash"
)]
#[case::btf(
    "DEVS_BTF",
    "DEVS_HASH_BTF",
    "redirect_dev_btf",
    "redirect_dev_hash_btf",
    "get_dev_btf",
    "get_dev_hash_btf"
)]
#[test_attr(test_log::test)]
fn devmap_set(
    #[case] devs_name: &str,
    #[case] devs_hash_name: &str,
    #[case] dev_prog: &str,
    #[case] dev_hash_prog: &str,
    #[case] dev_get_prog: &str,
    #[case] dev_hash_get_prog: &str,
) {
    let _pair = VethPair::new().unwrap();

    let mut bpf = Ebpf::load(crate::DEV_MAP).unwrap();
    let mut devs: DevMap<_> = bpf.take_map(devs_name).unwrap().try_into().unwrap();
    let mut devs_hash: DevMapHash<_> = bpf.take_map(devs_hash_name).unwrap().try_into().unwrap();

    // SAFETY: the test interface name is a live C string.
    let if_index = unsafe { libc::if_nametoindex(VethPair::IFACE.as_ptr()) };
    assert_ne!(if_index, 0);
    devs.set(0, if_index, None, 0).unwrap();
    devs_hash.insert(10, if_index, None, 0).unwrap();

    // Load each probe so the BPF verifier validates the wrapper-generated
    // bytecode. `redirect` works on every kernel that supports the map type;
    // `get` reads `bpf_devmap_val::bpf_prog.id` so it requires program-ID support.
    for prog in [dev_prog, dev_hash_prog] {
        let xdp: &mut Xdp = bpf.program_mut(prog).unwrap().try_into().unwrap();
        xdp.load().unwrap();
    }
    if !is_devmap_prog_id_supported().unwrap() {
        let kernel_version = KernelVersion::current().unwrap();
        eprintln!(
            "skipping {dev_get_prog} and {dev_hash_get_prog} on kernel {kernel_version:?}, devmap program IDs are unavailable; see https://github.com/torvalds/linux/commit/fbee97fee"
        );
        return;
    }
    for prog in [dev_get_prog, dev_hash_get_prog] {
        let xdp: &mut Xdp = bpf.program_mut(prog).unwrap().try_into().unwrap();
        xdp.load().unwrap();
    }
}

#[rstest]
#[case::legacy_array("get_ifindex_dev")]
#[case::legacy_hash("get_ifindex_dev_hash")]
#[case::btf_array("get_ifindex_dev_btf")]
#[case::btf_hash("get_ifindex_dev_hash_btf")]
#[test_attr(test_log::test)]
fn devmap_get_ifindex(#[case] prog_name: &str) {
    let _netns = NetNsGuard::new().unwrap();
    let mut bpf = Ebpf::load(crate::DEV_MAP).unwrap();
    let xdp: &mut Xdp = bpf.program_mut(prog_name).unwrap().try_into().unwrap();
    xdp.load().unwrap();
}
