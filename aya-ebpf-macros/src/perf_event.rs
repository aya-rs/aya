use proc_macro2::TokenStream;
use syn::{ItemFn, Result};

use crate::program::{CtxArg, ProgramSpec, RetMode, RetTy, expand_program, parse_no_attr};

pub(crate) struct PerfEvent {
    item: ItemFn,
}

impl PerfEvent {
    pub(crate) fn parse(attrs: TokenStream, item: TokenStream) -> Result<Self> {
        let item = parse_no_attr(attrs, item)?;
        Ok(Self { item })
    }

    pub(crate) fn expand(&self) -> TokenStream {
        expand_program(
            &self.item,
            "perf_event",
            ProgramSpec {
                ctx_arg: CtxArg::VoidCast,
                context_ty: "PerfEventContext",
                ret_ty: RetTy::U32,
                ret_mode: RetMode::Zero,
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
    fn test_perf_event() {
        let prog = PerfEvent::parse(
            parse_quote!(),
            parse_quote!(
                fn foo(ctx: PerfEventContext) -> i32 {
                    0
                }
            ),
        )
        .unwrap();
        let expanded = prog.expand();
        let expected = quote! {
            #[unsafe(no_mangle)]
            #[unsafe(link_section = "perf_event")]
            fn foo(ctx: *mut ::core::ffi::c_void) -> u32 {
               let _ = foo(::aya_ebpf::programs::PerfEventContext::new(ctx.cast()));
               return 0;

               fn foo(ctx: PerfEventContext) -> i32 {
                    0
                }
            }
        };
        assert_eq!(expected.to_string(), expanded.to_string());
    }
}
