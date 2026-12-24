use proc_macro2::TokenStream;
use syn::{ItemFn, Result};

use crate::program::{CtxArg, ProgramSpec, RetMode, RetTy, expand_program, parse_no_attr};

pub(crate) struct CgroupDevice {
    item: ItemFn,
}

impl CgroupDevice {
    pub(crate) fn parse(attrs: TokenStream, item: TokenStream) -> Result<Self> {
        let item = parse_no_attr(attrs, item)?;
        Ok(Self { item })
    }

    pub(crate) fn expand(&self) -> TokenStream {
        expand_program(
            &self.item,
            "cgroup/dev",
            ProgramSpec {
                ctx_arg: CtxArg::Binding("bpf_cgroup_dev_ctx"),
                context_ty: "DeviceContext",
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
    fn test_cgroup_device() {
        let prog = CgroupDevice::parse(
            parse_quote!(),
            parse_quote!(
                fn foo(ctx: DeviceContext) -> i32 {
                    0
                }
            ),
        )
        .unwrap();
        let expanded = prog.expand();
        let expected = quote! {
            #[unsafe(no_mangle)]
            #[unsafe(link_section = "cgroup/dev")]
            fn foo(ctx: *mut ::aya_ebpf::bindings::bpf_cgroup_dev_ctx) -> i32 {
                return foo(::aya_ebpf::programs::DeviceContext::new(ctx));

                fn foo(ctx: DeviceContext) -> i32 {
                    0
                }
            }
        };
        assert_eq!(expected.to_string(), expanded.to_string());
    }
}
