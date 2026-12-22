use core::ffi::c_void;

use aya_ebpf_bindings::helpers::bpf_sock_ops_cb_flags_set;

use crate::{
    EbpfContext, Errno, SocketError,
    bindings::{
        BPF_SOCK_OPS_RETRANS_CB_FLAG, BPF_SOCK_OPS_RTO_CB_FLAG, BPF_SOCK_OPS_STATE_CB_FLAG,
        bpf_sock_ops,
    },
};

pub struct SockOpsContext {
    pub ops: *mut bpf_sock_ops,
}

impl SockOpsContext {
    pub const fn new(ops: *mut bpf_sock_ops) -> Self {
        Self { ops }
    }

    pub fn op(&self) -> u32 {
        unsafe { (*self.ops).op }
    }

    pub fn family(&self) -> u32 {
        unsafe { (*self.ops).family }
    }

    pub fn cb_flags(&self) -> u32 {
        unsafe { (*self.ops).bpf_sock_ops_cb_flags }
    }

    /// Sets the socket callbacks. On partial success, [`SocketError::UnsupportedCallbackFlags`] holds
    /// the mask of flags the kernel could not set.
    #[inline(always)]
    pub fn set_cb_flags(&self, flags: i32) -> Result<(), SocketError> {
        let ret = unsafe { bpf_sock_ops_cb_flags_set(self.ops, flags) };
        Errno::check(ret).map_err(|errno| {
            // A rejected mask can look like an errno (e.g. -128 for flags = -1).
            // It contains only requested bits and excludes the three callbacks
            // supported since this helper was introduced [1]. Both -EINVAL and
            // -EOPNOTSUPP have at least one of those bits set [2].
            //
            // [1] https://github.com/torvalds/linux/blob/0adb32858/include/uapi/linux/bpf.h#L1007-L1011
            // [2] https://github.com/torvalds/linux/blob/028ef9c96/net/core/filter.c#L5959-L5974
            const ALWAYS_SUPPORTED: u32 = BPF_SOCK_OPS_RTO_CB_FLAG
                | BPF_SOCK_OPS_RETRANS_CB_FLAG
                | BPF_SOCK_OPS_STATE_CB_FLAG;
            let mask = errno.raw_code().cast_unsigned();
            let rejectable = flags.cast_unsigned() & !ALWAYS_SUPPORTED;
            if mask & !rejectable == 0 {
                SocketError::UnsupportedCallbackFlags(mask)
            } else {
                SocketError::Errno(errno)
            }
        })
    }

    pub fn remote_ip4(&self) -> u32 {
        unsafe { (*self.ops).remote_ip4 }
    }

    pub fn local_ip4(&self) -> u32 {
        unsafe { (*self.ops).local_ip4 }
    }

    pub fn remote_ip6(&self) -> [u32; 4] {
        unsafe { (*self.ops).remote_ip6 }
    }

    pub fn local_ip6(&self) -> [u32; 4] {
        unsafe { (*self.ops).local_ip6 }
    }

    pub fn local_port(&self) -> u32 {
        unsafe { (*self.ops).local_port }
    }

    pub fn remote_port(&self) -> u32 {
        unsafe { (*self.ops).remote_port }
    }

    pub fn arg(&self, n: usize) -> u32 {
        unsafe { (*self.ops).__bindgen_anon_1.args[n] }
    }

    pub fn set_reply(&self, reply: u32) {
        unsafe { (*self.ops).__bindgen_anon_1.reply = reply }
    }
}

impl EbpfContext for SockOpsContext {
    fn as_ptr(&self) -> *mut c_void {
        self.ops.cast()
    }
}
