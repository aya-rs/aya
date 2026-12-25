use proc_macro2::TokenStream;
use quote::quote;
use syn::{ItemFn, spanned::Spanned as _};

use crate::args::Args;

pub(crate) struct Xdp {
    item: ItemFn,
    frags: bool,
    map: Option<XdpMap>,
}

#[derive(Clone, Copy)]
pub(crate) enum XdpMap {
    CpuMap,
    DevMap,
}

impl Xdp {
    pub(crate) fn parse(attrs: TokenStream, item: TokenStream) -> syn::Result<Self> {
        let item = syn::parse2(item)?;
        let span = attrs.span();
        let mut args: Args = syn::parse2(attrs)?;

        let frags = args.pop_bool("frags");
        let map = match (args.pop_bool("cpumap"), args.pop_bool("devmap")) {
            (false, false) => None,
            (true, false) => Some(XdpMap::CpuMap),
            (false, true) => Some(XdpMap::DevMap),
            (true, true) => {
                return Err(syn::Error::new(
                    span,
                    "`cpumap` and `devmap` are mutually exclusive",
                ));
            }
        };

        args.into_error()?;
        Ok(Self { item, frags, map })
    }

    pub(crate) fn expand(&self) -> TokenStream {
        let Self { item, frags, map } = self;
        let ItemFn {
            attrs: _,
            vis,
            modifiers: _,
            sig,
            block: _,
        } = item;
        let mut section_name = vec![if *frags { "xdp.frags" } else { "xdp" }];
        match map {
            Some(XdpMap::CpuMap) => section_name.push("cpumap"),
            Some(XdpMap::DevMap) => section_name.push("devmap"),
            None => (),
        }
        let section_name = section_name.join("/");
        let fn_name = &sig.ident;
        quote! {
            #[unsafe(no_mangle)]
            #[unsafe(link_section = #section_name)]
            #vis unsafe fn #fn_name(ctx: *mut ::aya_ebpf::bindings::xdp_md) -> u32 {
                return #fn_name(::aya_ebpf::programs::XdpContext::new(ctx));

                #item
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::plain("", "xdp")]
    #[case::frags("frags", "xdp.frags")]
    #[case::cpumap("cpumap", "xdp/cpumap")]
    #[case::devmap("devmap", "xdp/devmap")]
    #[case::frags_cpumap("frags, cpumap", "xdp.frags/cpumap")]
    #[case::frags_devmap("frags, devmap", "xdp.frags/devmap")]
    fn expands_xdp(#[case] attrs: &str, #[case] section_name: &str) {
        let item = quote! {
            fn prog(_ctx: ::aya_ebpf::programs::XdpContext) -> u32 {
                0
            }
        };
        let prog = Xdp::parse(attrs.parse().unwrap(), item.clone()).unwrap();
        let expected = quote! {
            #[unsafe(no_mangle)]
            #[unsafe(link_section = #section_name)]
            unsafe fn prog(ctx: *mut ::aya_ebpf::bindings::xdp_md) -> u32 {
                return prog(::aya_ebpf::programs::XdpContext::new(ctx));

                #item
            }
        };
        assert_eq!(prog.expand().to_string(), expected.to_string());
    }

    #[rstest]
    #[case::conflicting_maps("cpumap, devmap", "`cpumap` and `devmap` are mutually exclusive")]
    #[case::duplicate_map("cpumap, cpumap", "invalid argument")]
    #[case::unknown_map("badmap", "invalid argument")]
    #[case::legacy_map(r#"map = "cpumap""#, "invalid argument")]
    fn rejects_invalid_map(#[case] attrs: &str, #[case] message: &str) {
        let Err(err) = Xdp::parse(attrs.parse().unwrap(), quote! { fn prog() {} }) else {
            panic!("expected {attrs} to be rejected");
        };
        assert_eq!(err.to_string(), message);
    }
}
