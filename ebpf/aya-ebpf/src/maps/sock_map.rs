use crate::{
    EbpfContext as _, Errno, MapError,
    bindings::{bpf_map_type::BPF_MAP_TYPE_SOCKMAP, bpf_sock_ops},
    cty::c_long,
    helpers::{
        bpf_msg_redirect_map, bpf_sk_assign, bpf_sk_redirect_map, bpf_sk_release,
        bpf_sock_map_update,
    },
    lookup,
    maps::{MapDef, PinningType},
    programs::{SkBuffContext, SkLookupContext, SkMsgContext},
};

#[repr(transparent)]
pub struct SockMap {
    def: MapDef,
}

impl super::private::Map for SockMap {
    type Key = u32;
    type Value = u32;
}

impl SockMap {
    map_constructors!(u32, u32, BPF_MAP_TYPE_SOCKMAP);

    /// Inserts the socket from `sk_ops` into the map at `index`.
    ///
    /// Wraps `bpf_sock_map_update`. Intended for `SOCK_OPS` programs.
    ///
    /// # Safety
    ///
    /// `sk_ops` must be a valid pointer to a `bpf_sock_ops` structure,
    /// typically the `ops` field of a [`SockOpsContext`]. The kernel
    /// guarantees its validity within the program's execution context.
    ///
    /// [`SockOpsContext`]: crate::programs::SockOpsContext
    pub unsafe fn update(
        &self,
        mut index: u32,
        sk_ops: *mut bpf_sock_ops,
        flags: u64,
    ) -> Result<(), MapError> {
        let ret = unsafe {
            bpf_sock_map_update(
                sk_ops,
                self.def.as_ptr().cast(),
                core::ptr::from_mut(&mut index).cast(),
                flags,
            )
        };
        Errno::check(ret).map_err(MapError::array_update)
    }

    /// Redirects the message in `ctx` to the socket at `index`.
    pub fn redirect_msg(&self, ctx: &SkMsgContext, index: u32, flags: u64) -> c_long {
        unsafe { bpf_msg_redirect_map(ctx.as_ptr().cast(), self.def.as_ptr().cast(), index, flags) }
    }

    /// Redirects the socket buffer in `ctx` to the socket at `index`.
    pub fn redirect_skb(&self, ctx: &SkBuffContext, index: u32, flags: u64) -> c_long {
        unsafe { bpf_sk_redirect_map(ctx.as_ptr().cast(), self.def.as_ptr().cast(), index, flags) }
    }

    pub fn redirect_sk_lookup(
        &self,
        ctx: &SkLookupContext,
        index: u32,
        flags: u64,
    ) -> Result<(), MapError> {
        // A null lookup means there is no usable socket to assign. Keep
        // errors from the subsequent assignment separate.
        // https://github.com/torvalds/linux/blob/028ef9c96/net/core/sock_map.c#L388-L397
        let sk = lookup(self.def.as_ptr(), &index).ok_or(MapError::KeyNotFound)?;
        let ret = unsafe { bpf_sk_assign(ctx.as_ptr().cast(), sk.as_ptr(), flags) };
        let _: c_long = unsafe { bpf_sk_release(sk.as_ptr()) };
        Errno::check(ret).map_err(MapError::Errno)
    }
}
