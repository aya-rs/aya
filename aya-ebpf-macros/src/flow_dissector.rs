use proc_macro2::TokenStream;
use quote::quote;
use syn::{ItemFn, spanned::Spanned as _};

pub(crate) struct FlowDissector {
    item: ItemFn,
}

impl FlowDissector {
    pub(crate) fn parse(attrs: TokenStream, item: TokenStream) -> syn::Result<Self> {
        if !attrs.is_empty() {
            return Err(syn::Error::new(attrs.span(), "unexpected attribute"));
        }
        let item = syn::parse2(item)?;
        Ok(Self { item })
    }

    pub(crate) fn expand(&self) -> TokenStream {
        let Self { item } = self;
        let ItemFn {
            attrs: _,
            vis,
            modifiers: _,
            sig,
            block: _,
        } = item;
        let fn_name = &sig.ident;
        quote! {
            #[unsafe(no_mangle)]
            #[unsafe(link_section = "flow_dissector")]
            #vis unsafe fn #fn_name(ctx: *mut ::aya_ebpf::bindings::__sk_buff) -> u32 {
                // SAFETY: The `ctx` pointer provided by the kernel should be valid.
                let ctx = unsafe { ::core::ptr::NonNull::new_unchecked(ctx) };
                return #fn_name(::aya_ebpf::programs::FlowDissectorContext::new(ctx));

                #item
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use syn::parse_quote;

    use super::*;

    #[test]
    fn test_flow_dissector() {
        let prog = FlowDissector::parse(
            parse_quote! {},
            parse_quote! {
                fn prog(ctx: &mut ::aya_ebpf::programs::FlowDissectorContext) -> u32 {
                    0
                }
            },
        )
        .unwrap();
        let expanded = prog.expand();
        let expected = quote! {
            #[unsafe(no_mangle)]
            #[unsafe(link_section = "flow_dissector")]
            unsafe fn prog(ctx: *mut ::aya_ebpf::bindings::__sk_buff) -> u32 {
                // SAFETY: The `ctx` pointer provided by the kernel should be valid.
                let ctx = unsafe { ::core::ptr::NonNull::new_unchecked(ctx) };
                return prog(::aya_ebpf::programs::FlowDissectorContext::new(ctx));

                fn prog(ctx: &mut ::aya_ebpf::programs::FlowDissectorContext) -> u32 {
                    0
                }
            }
        };
        assert_eq!(expected.to_string(), expanded.to_string());
    }
}
