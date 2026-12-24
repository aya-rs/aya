use proc_macro2::TokenStream;
use syn::{ItemFn, Result};

use crate::program::{CtxArg, ProgramSpec, RetMode, RetTy, expand_program, parse_no_attr};

pub(crate) struct SchedClassifier {
    item: ItemFn,
}

impl SchedClassifier {
    pub(crate) fn parse(attrs: TokenStream, item: TokenStream) -> Result<Self> {
        let item = parse_no_attr(attrs, item)?;
        Ok(Self { item })
    }

    pub(crate) fn expand(&self) -> TokenStream {
        expand_program(
            &self.item,
            "classifier",
            ProgramSpec {
                ctx_arg: CtxArg::SkBuff,
                context_ty: "TcContext",
                ret_ty: RetTy::I32,
                ret_mode: RetMode::Forward,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use quote::quote;
    use syn::parse_quote;

    use super::*;

    #[test]
    fn test_sched_classifier() {
        let prog = SchedClassifier::parse(
            parse_quote! {},
            parse_quote! {
                fn prog(ctx: &mut ::aya_ebpf::programs::TcContext) -> i32 {
                    0
                }
            },
        )
        .unwrap();
        let expanded = prog.expand();
        let expected = quote! {
            #[unsafe(no_mangle)]
            #[unsafe(link_section = "classifier")]
            fn prog(ctx: *mut ::aya_ebpf::bindings::__sk_buff) -> i32 {
                // SAFETY: The `ctx` pointer provided by the kernel should be valid.
                let ctx = unsafe { ::core::ptr::NonNull::new_unchecked(ctx) };
                return prog(::aya_ebpf::programs::TcContext::new(ctx));

                fn prog(ctx: &mut ::aya_ebpf::programs::TcContext) -> i32 {
                    0
                }
            }
        };
        assert_eq!(expected.to_string(), expanded.to_string());
    }
}
