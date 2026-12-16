use proc_macro2::TokenStream;
use quote::quote;
use syn::{ItemStatic, Meta, Result, StaticMutability};

use crate::args::Args;

pub(crate) struct Global {
    item: ItemStatic,
    wrapper: TokenStream,
}

impl Global {
    pub(crate) fn parse(attrs: TokenStream, item: TokenStream) -> Result<Self> {
        let mut args: Args = syn::parse2(attrs.clone())?;
        let section = args.pop_string("section");
        args.into_error()?;

        let mut item: ItemStatic = syn::parse2(item)?;
        let (wrapper, prefixes, expected): (TokenStream, &[&str], &str) = match &item.mutability {
            StaticMutability::None => (
                quote!(::aya_ebpf::Global),
                &[".rodata."],
                "`.rodata.<name>`",
            ),
            StaticMutability::Mut(_) => (
                quote!(::aya_ebpf::GlobalMut),
                &[".data.", ".bss."],
                "`.data.<name>` or `.bss.<name>`",
            ),
            other => {
                return Err(syn::Error::new_spanned(
                    other,
                    "unsupported static mutability",
                ));
            }
        };
        if let Some(section) = section {
            if !prefixes.iter().any(|prefix| {
                section
                    .strip_prefix(prefix)
                    .is_some_and(|name| !name.is_empty())
            }) {
                return Err(syn::Error::new_spanned(
                    attrs,
                    format!("expected a section named {expected}"),
                ));
            }
            // Aya uses the section name as the BPF map name, so enforce
            // the kernel's character restrictions [1].
            //
            // [1]: https://github.com/torvalds/linux/blob/adc218676/kernel/bpf/syscall.c#L1055-L1073
            if !section
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
            {
                return Err(syn::Error::new_spanned(
                    attrs,
                    "section names may contain only ASCII letters, digits, underscores, and dots",
                ));
            }
            // TODO(https://github.com/rust-lang/rust/issues/142836): Remove this
            // check if rustc starts rejecting duplicate `link_section` attributes.
            for attr in &item.attrs {
                if attr.path().is_ident("link_section")
                    || (attr.path().is_ident("unsafe")
                        && attr.parse_args::<Meta>()?.path().is_ident("link_section"))
                {
                    return Err(syn::Error::new_spanned(
                        attr,
                        "`section` cannot be combined with `link_section`",
                    ));
                }
            }
            item.attrs
                .push(syn::parse_quote!(#[unsafe(link_section = #section)]));
        }
        Ok(Self { item, wrapper })
    }

    pub(crate) fn expand(&self) -> TokenStream {
        let Self { item, wrapper } = self;
        let ItemStatic {
            attrs,
            vis,
            static_token: _,
            mutability: _,
            ident,
            colon_token: _,
            ty,
            eq_token: _,
            expr,
            semi_token: _,
        } = item;
        quote! {
            #(#attrs)*
            #[unsafe(no_mangle)]
            #vis static #ident: #wrapper<#ty> = #wrapper::new(#expr);
        }
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::read_only(
        quote!(),
        quote! { pub static LIMIT: u32 = 1 << 10; },
        quote! {
            #[unsafe(no_mangle)]
            pub static LIMIT: ::aya_ebpf::Global<u32> = ::aya_ebpf::Global::new(1 << 10);
        },
    )]
    #[case::writable(
        quote!(),
        quote! { static mut ACTION: u32 = 2; },
        quote! {
            #[unsafe(no_mangle)]
            static ACTION: ::aya_ebpf::GlobalMut<u32> = ::aya_ebpf::GlobalMut::new(2);
        },
    )]
    #[case::read_only_section(
        quote!(section = ".rodata.cfg_V2.x"),
        quote! { static LIMIT: u32 = 42; },
        quote! {
            #[unsafe(link_section = ".rodata.cfg_V2.x")]
            #[unsafe(no_mangle)]
            static LIMIT: ::aya_ebpf::Global<u32> = ::aya_ebpf::Global::new(42);
        },
    )]
    #[case::writable_section(
        quote!(section = ".data.packets"),
        quote! { pub static mut PACKETS: u64 = 0; },
        quote! {
            #[unsafe(link_section = ".data.packets")]
            #[unsafe(no_mangle)]
            pub static PACKETS: ::aya_ebpf::GlobalMut<u64> = ::aya_ebpf::GlobalMut::new(0);
        },
    )]
    #[case::bss_section(
        quote!(section = ".bss.hits"),
        quote! { static mut HITS: u64 = 0; },
        quote! {
            #[unsafe(link_section = ".bss.hits")]
            #[unsafe(no_mangle)]
            static HITS: ::aya_ebpf::GlobalMut<u64> = ::aya_ebpf::GlobalMut::new(0);
        },
    )]
    #[case::writable_preserves_section(
        quote!(),
        quote! {
            #[unsafe(link_section = ".data.packets")]
            static mut PACKETS: u64 = 0;
        },
        quote! {
            #[unsafe(link_section = ".data.packets")]
            #[unsafe(no_mangle)]
            static PACKETS: ::aya_ebpf::GlobalMut<u64> = ::aya_ebpf::GlobalMut::new(0);
        },
    )]
    fn expand(
        #[case] attrs: TokenStream,
        #[case] item: TokenStream,
        #[case] expected: TokenStream,
    ) {
        let expanded = Global::parse(attrs, item).unwrap().expand();
        assert_eq!(expanded.to_string(), expected.to_string());
    }

    #[rstest]
    #[case::arguments(quote!(mut), quote! { static VALUE: u32 = 0; })]
    #[case::unknown(quote!(unknown), quote! { static mut VALUE: u32 = 0; })]
    #[case::duplicate(
        quote!(section = ".data.a", section = ".data.b"),
        quote! { static mut VALUE: u32 = 0; },
    )]
    #[case::missing_prefix(quote!(section = "value"), quote! { static mut VALUE: u32 = 0; })]
    #[case::missing_name(quote!(section = ".data."), quote! { static mut VALUE: u32 = 0; })]
    #[case::missing_bss_name(quote!(section = ".bss."), quote! { static mut VALUE: u32 = 0; })]
    #[case::hyphen(quote!(section = ".data.x-y"), quote! { static mut VALUE: u32 = 0; })]
    #[case::non_ascii(quote!(section = ".rodata.é"), quote! { static VALUE: u32 = 0; })]
    #[case::read_only_in_bss(quote!(section = ".bss.value"), quote! { static VALUE: u32 = 0; })]
    #[case::read_only_in_data(quote!(section = ".data.value"), quote! { static VALUE: u32 = 0; })]
    #[case::writable_in_rodata(
        quote!(section = ".rodata.value"),
        quote! { static mut VALUE: u32 = 0; },
    )]
    #[case::explicit_section(
        quote!(section = ".data.value"),
        quote! {
            #[unsafe(link_section = ".data.other")]
            static mut VALUE: u32 = 0;
        },
    )]
    #[case::legacy_section(
        quote!(section = ".data.value"),
        quote! {
            #[link_section = ".data.other"]
            static mut VALUE: u32 = 0;
        },
    )]
    #[case::non_static(quote!(), quote! { const VALUE: u32 = 0; })]
    fn rejects(#[case] attrs: TokenStream, #[case] item: TokenStream) {
        assert!(Global::parse(attrs, item).is_err());
    }
}
