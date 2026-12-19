use proc_macro2::TokenStream;
use syn::{ItemFn, Result};

use crate::program::{CtxArg, ProgramSpec, RetMode, RetTy, expand_program, parse_no_attr};

pub(crate) struct SockOps {
    item: ItemFn,
}

impl SockOps {
    pub(crate) fn parse(attrs: TokenStream, item: TokenStream) -> Result<Self> {
        let item = parse_no_attr(attrs, item)?;
        Ok(Self { item })
    }

    pub(crate) fn expand(&self) -> TokenStream {
        expand_program(
            &self.item,
            "sockops",
            ProgramSpec {
                ctx_arg: CtxArg::Binding("bpf_sock_ops"),
                context_ty: "SockOpsContext",
                ret_ty: RetTy::U32,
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
    fn test_sock_ops() {
        let prog = SockOps::parse(
            parse_quote! {},
            parse_quote! {
                fn prog(ctx: &mut ::aya_ebpf::programs::SockOpsContext) -> u32 {
                    0
                }
            },
        )
        .unwrap();
        let expanded = prog.expand();
        let expected = quote! {
            #[unsafe(no_mangle)]
            #[unsafe(link_section = "sockops")]
            fn prog(ctx: *mut ::aya_ebpf::bindings::bpf_sock_ops) -> u32 {
                return prog(::aya_ebpf::programs::SockOpsContext::new(ctx));

                fn prog(ctx: &mut ::aya_ebpf::programs::SockOpsContext) -> u32 {
                    0
                }
            }
        };
        assert_eq!(expected.to_string(), expanded.to_string());
    }
}
