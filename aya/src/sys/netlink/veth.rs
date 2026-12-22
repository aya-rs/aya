use std::{
    ffi::CStr,
    net::Ipv4Addr,
    os::fd::{AsRawFd as _, BorrowedFd},
};

use aya_obj::generated::{VETH_INFO_PEER, ifaddrmsg, ndmsg};
use libc::{
    AF_INET, AF_UNSPEC, IFA_ADDRESS, IFA_LOCAL, IFLA_ADDRESS, IFLA_IFNAME, IFLA_INFO_DATA,
    IFLA_INFO_KIND, IFLA_LINKINFO, IFLA_NET_NS_FD, NDA_DST, NDA_LLADDR, NLA_F_NESTED, NLM_F_ACK,
    NLM_F_CREATE, NLM_F_EXCL, NLM_F_REQUEST, NUD_PERMANENT,
};

use super::{
    NetlinkErrorInternal, NetlinkSocket, Pod, ifinfomsg,
    request::{attr, attr_bufs, attr_header, bufs_len, message, padding},
};
use crate::util::bytes_of;

const CREATE_FLAGS: u16 = (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL) as u16;

// SAFETY: all fields are integers and cover the complete wire headers.
unsafe impl Pod for ifaddrmsg {}

// SAFETY: the generated structure has explicit fields for all padding.
unsafe impl Pod for ndmsg {}

pub(crate) fn create(
    sock: &NetlinkSocket,
    name: &CStr,
    mac: [u8; 6],
    peer: &CStr,
    peer_mac: [u8; 6],
    peer_ns: BorrowedFd<'_>,
) -> Result<(), NetlinkErrorInternal> {
    let link = ifinfomsg {
        ifi_family: AF_UNSPEC as u8,
        __ifi_pad: 0,
        ifi_type: 0,
        ifi_index: 0,
        ifi_flags: 0,
        ifi_change: 0,
    };
    let peer_ns = peer_ns.as_raw_fd();
    let name = attr(IFLA_IFNAME, Some(name.to_bytes_with_nul()));
    let mac = attr(IFLA_ADDRESS, Some(&mac));
    let kind = attr(IFLA_INFO_KIND, Some(c"veth".to_bytes_with_nul()));
    let peer_name = attr(IFLA_IFNAME, Some(peer.to_bytes_with_nul()));
    let peer_mac = attr(IFLA_ADDRESS, Some(&peer_mac));
    let peer_ns = attr(IFLA_NET_NS_FD, Some(bytes_of(&peer_ns)));

    let kind = attr_bufs(&kind);
    let peer_name = attr_bufs(&peer_name);
    let peer_mac = attr_bufs(&peer_mac);
    let peer_ns = attr_bufs(&peer_ns);

    let peer_children = [peer_name, peer_mac, peer_ns];
    let peer_children_len = bufs_len(&peer_children);
    // VETH_INFO_PEER starts with an ifinfomsg followed by the peer's attributes.
    let peer_header = nested_header(VETH_INFO_PEER as u16, bytes_of(&link), peer_children_len);
    let peer = attr_bufs(&peer_header);
    let data_children_len = bufs_len(&[peer]) + peer_children_len;
    let data_header = nested_header(IFLA_INFO_DATA, &[], data_children_len);
    let data = attr_bufs(&data_header);
    let info_header = nested_header(
        IFLA_LINKINFO,
        &[],
        bufs_len(&[kind, data]) + data_children_len,
    );
    let [peer_name, peer_mac, peer_ns] = peer_children;
    let attrs = [
        attr_bufs(&name),
        attr_bufs(&mac),
        attr_bufs(&info_header),
        kind,
        data,
        peer,
        peer_name,
        peer_mac,
        peer_ns,
    ];
    let (header, family) = message(libc::RTM_NEWLINK, CREATE_FLAGS, &link, &attrs);
    let [
        name,
        mac,
        info,
        kind,
        data,
        peer,
        peer_name,
        peer_mac,
        peer_ns,
    ] = attrs;
    send_and_ack(
        sock,
        [
            [bytes_of(&header), family, padding(family.len())],
            name,
            mac,
            info,
            kind,
            data,
            peer,
            peer_name,
            peer_mac,
            peer_ns,
        ],
    )
}

/// `NETKIT_INFO_PEER` from `linux/if_link.h`; not in the generated bindings.
const NETKIT_INFO_PEER: u16 = 1;

pub(crate) fn create_netkit(
    sock: &NetlinkSocket,
    name: &CStr,
    peer: &CStr,
) -> Result<(), NetlinkErrorInternal> {
    let link = ifinfomsg {
        ifi_family: AF_UNSPEC as u8,
        __ifi_pad: 0,
        ifi_type: 0,
        ifi_index: 0,
        ifi_flags: 0,
        ifi_change: 0,
    };
    let name = attr(IFLA_IFNAME, Some(name.to_bytes_with_nul()));
    let kind = attr(IFLA_INFO_KIND, Some(c"netkit".to_bytes_with_nul()));
    let peer_name = attr(IFLA_IFNAME, Some(peer.to_bytes_with_nul()));

    let kind = attr_bufs(&kind);
    let peer_name = attr_bufs(&peer_name);

    let peer_children_len = bufs_len(&[peer_name]);
    // NETKIT_INFO_PEER starts with an ifinfomsg followed by the peer's attributes.
    let peer_header = nested_header(NETKIT_INFO_PEER, bytes_of(&link), peer_children_len);
    let peer = attr_bufs(&peer_header);
    let data_children_len = bufs_len(&[peer]) + peer_children_len;
    let data_header = nested_header(IFLA_INFO_DATA, &[], data_children_len);
    let data = attr_bufs(&data_header);
    let info_header = nested_header(
        IFLA_LINKINFO,
        &[],
        bufs_len(&[kind, data]) + data_children_len,
    );
    let attrs = [
        attr_bufs(&name),
        attr_bufs(&info_header),
        kind,
        data,
        peer,
        peer_name,
    ];
    let (header, family) = message(libc::RTM_NEWLINK, CREATE_FLAGS, &link, &attrs);
    let [name, info, kind, data, peer, peer_name] = attrs;
    send_and_ack(
        sock,
        [
            [bytes_of(&header), family, padding(family.len())],
            name,
            info,
            kind,
            data,
            peer,
            peer_name,
        ],
    )
}

pub(crate) fn assign(
    sock: &NetlinkSocket,
    if_index: u32,
    local: Ipv4Addr,
    peer: Ipv4Addr,
    peer_mac: [u8; 6],
) -> Result<(), NetlinkErrorInternal> {
    let local = local.octets();
    let address = ifaddrmsg {
        ifa_family: AF_INET as u8,
        ifa_prefixlen: 24,
        ifa_flags: 0,
        ifa_scope: 0,
        ifa_index: if_index,
    };
    let local_addr = attr(IFA_LOCAL, Some(&local));
    let addr = attr(IFA_ADDRESS, Some(&local));
    let attrs = [attr_bufs(&local_addr), attr_bufs(&addr)];
    let (header, family) = message(libc::RTM_NEWADDR, CREATE_FLAGS, &address, &attrs);
    let [local_addr, addr] = attrs;
    send_and_ack(
        sock,
        [
            [bytes_of(&header), family, padding(family.len())],
            local_addr,
            addr,
        ],
    )?;

    let dest = peer.octets();
    let neighbor = ndmsg {
        ndm_family: AF_INET as u8,
        ndm_pad1: 0,
        ndm_pad2: 0,
        ndm_ifindex: if_index as i32,
        ndm_state: NUD_PERMANENT,
        ndm_flags: 0,
        ndm_type: 0,
    };
    let dest = attr(NDA_DST, Some(&dest));
    let mac = attr(NDA_LLADDR, Some(&peer_mac));
    let attrs = [attr_bufs(&dest), attr_bufs(&mac)];
    let (header, family) = message(libc::RTM_NEWNEIGH, CREATE_FLAGS, &neighbor, &attrs);
    let [dest, mac] = attrs;
    send_and_ack(
        sock,
        [
            [bytes_of(&header), family, padding(family.len())],
            dest,
            mac,
        ],
    )
}

fn nested_header(kind: u16, prefix: &[u8], children_len: usize) -> (Option<libc::nlattr>, &[u8]) {
    let len = prefix.len() + padding(prefix.len()).len() + children_len;
    (Some(attr_header(kind | NLA_F_NESTED as u16, len)), prefix)
}

fn send_and_ack<const N: usize>(
    sock: &NetlinkSocket,
    bufs: [[&[u8]; 3]; N],
) -> Result<(), NetlinkErrorInternal> {
    sock.send(bufs)?;
    for reply in sock.recv() {
        reply?;
    }
    Ok(())
}
