include!("generated/errno.rs");

impl Errno {
    /// Wraps a raw helper error code. Pass negative errno values directly.
    #[inline(always)]
    pub const fn from_raw_code(code: i32) -> Self {
        Self(code)
    }

    /// Returns the original helper error code.
    ///
    /// # Portability
    ///
    /// Avoid comparing raw codes with hard-coded numbers in CO-RE programs.
    /// For example, `-95` means `-EOPNOTSUPP` on `x86_64` and `-ENOTSOCK` on MIPS.
    #[inline(always)]
    pub const fn raw_code(self) -> i32 {
        self.0
    }
}
