use core::ptr;

use crate::{
    EbpfContext as _, Errno, MapError,
    bindings::bpf_sock_ops,
    btf_maps::btf_map_def,
    cty::c_long,
    helpers::{
        bpf_msg_redirect_hash, bpf_sk_assign, bpf_sk_redirect_hash, bpf_sk_release,
        bpf_sock_hash_update,
    },
    lookup,
    programs::{SkBuffContext, SkLookupContext, SkMsgContext},
};

btf_map_def!(
    /// A BTF-compatible BPF sockhash.
    ///
    /// `SockHash` stores sockets keyed by an arbitrary `K`. Sockets can be
    /// inserted from `SOCK_OPS` programs via [`SockHash::update`] or from
    /// userspace, and consumed by `SK_SKB`, `SK_MSG`, or `SK_LOOKUP`
    /// programs to redirect or assign packets.
    ///
    /// # Minimum kernel version
    ///
    /// The minimum kernel version required to use this feature is 4.18.
    ///
    /// # Example
    ///
    /// ```rust
    /// use aya_ebpf::{btf_maps::SockHash, macros::btf_map};
    ///
    /// #[btf_map]
    /// static SOCKS: SockHash<u32, 128> = SockHash::new();
    /// ```
    pub struct SockHash<K; const MAX_ENTRIES: usize, const FLAGS: usize = 0>,
    map_type: BPF_MAP_TYPE_SOCKHASH,
    max_entries: MAX_ENTRIES,
    map_flags: FLAGS,
    key_type: K,
    value_type: u32,
);

impl<K, const MAX_ENTRIES: usize, const FLAGS: usize> SockHash<K, MAX_ENTRIES, FLAGS> {
    // Enforces kernel constraints (kernel/net/core/sock_map.c sock_hash_alloc):
    // key_size must be > 0 and <= MAX_BPF_STACK (512). `const _: ()` is
    // forbidden in a generic impl, and a named associated const is lazy
    // without a reference, hence `let () = Self::CHECK` in every method.
    const CHECK: () = {
        assert!(size_of::<K>() > 0, "SockHash key must be non-zero sized.");
        assert!(
            size_of::<K>() <= 512,
            "SockHash key must be at most 512 bytes (MAX_BPF_STACK).",
        );
        assert!(
            MAX_ENTRIES > 0,
            "SockHash max_entries must be greater than zero.",
        );
    };

    /// Inserts the socket from `sk_ops` into the map under `key`.
    pub fn update(
        &self,
        key: &mut K,
        sk_ops: &mut bpf_sock_ops,
        flags: u64,
    ) -> Result<(), MapError> {
        let () = Self::CHECK;
        let ret = unsafe {
            bpf_sock_hash_update(
                ptr::from_mut(sk_ops),
                self.as_ptr().cast(),
                ptr::from_mut(key).cast(),
                flags,
            )
        };
        Errno::check(ret).map_err(MapError::hash_update)
    }

    /// Redirects the message in `ctx` to the socket at `key`.
    pub fn redirect_msg(&self, ctx: &SkMsgContext, key: &mut K, flags: u64) -> c_long {
        let () = Self::CHECK;
        unsafe {
            bpf_msg_redirect_hash(
                ctx.msg,
                self.as_ptr().cast(),
                ptr::from_mut(key).cast(),
                flags,
            )
        }
    }

    /// Redirects the socket buffer in `ctx` to the socket at `key`.
    pub fn redirect_skb(&self, ctx: &SkBuffContext, key: &mut K, flags: u64) -> c_long {
        let () = Self::CHECK;
        unsafe {
            bpf_sk_redirect_hash(
                ctx.skb.as_raw_ptr(),
                self.as_ptr().cast(),
                ptr::from_mut(key).cast(),
                flags,
            )
        }
    }

    /// Assigns the socket at `key` as the result of the `SK_LOOKUP` `ctx`.
    ///
    /// # Minimum kernel version
    ///
    /// The minimum kernel version required to use this method is
    /// [5.9](https://github.com/torvalds/linux/commit/e9ddbb770),
    /// when `bpf_sk_assign` was extended to `SK_LOOKUP` programs.
    ///
    /// # Errors
    ///
    /// Returns `Err(MapError::KeyNotFound)` if `key` is not present in the map. Otherwise
    /// propagates the [`bpf_sk_assign`] errno.
    ///
    /// [`bpf_sk_assign`]: https://docs.ebpf.io/linux/helper-function/bpf_sk_assign/
    pub fn redirect_sk_lookup(
        &self,
        ctx: &SkLookupContext,
        key: &K,
        flags: u64,
    ) -> Result<(), MapError> {
        let () = Self::CHECK;
        // A null lookup means there is no usable socket to assign. Keep
        // errors from the subsequent assignment separate.
        // https://github.com/torvalds/linux/blob/028ef9c96/net/core/sock_map.c#L1212-L1222
        let sk = lookup(self.as_ptr(), key).ok_or(MapError::KeyNotFound)?;
        let ret = unsafe { bpf_sk_assign(ctx.as_ptr().cast(), sk.as_ptr(), flags) };
        let _: c_long = unsafe { bpf_sk_release(sk.as_ptr()) };
        Errno::check(ret).map_err(MapError::Errno)
    }
}
