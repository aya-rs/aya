use proc_macro2::TokenStream;
use quote::quote;
use syn::{ItemStatic, Result, StaticMutability};

pub(crate) struct Global {
    item: ItemStatic,
}

impl Global {
    pub(crate) fn parse(attrs: TokenStream, item: TokenStream) -> Result<Self> {
        if !attrs.is_empty() {
            return Err(syn::Error::new_spanned(attrs, "unexpected attribute"));
        }
        let item = syn::parse2(item)?;
        Ok(Self { item })
    }

    pub(crate) fn expand(&self) -> TokenStream {
        let ItemStatic {
            attrs,
            vis,
            static_token: _,
            mutability,
            ident,
            colon_token: _,
            ty,
            eq_token: _,
            expr,
            semi_token: _,
        } = &self.item;
        let wrapper = if matches!(mutability, StaticMutability::Mut(_)) {
            quote!(::aya_ebpf::GlobalMut)
        } else {
            quote!(::aya_ebpf::Global)
        };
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
        quote! { pub static LIMIT: u32 = 1 << 10; },
        quote! {
            #[unsafe(no_mangle)]
            pub static LIMIT: ::aya_ebpf::Global<u32> = ::aya_ebpf::Global::new(1 << 10);
        },
    )]
    #[case::writable_preserves_section(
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
    fn expand(#[case] item: TokenStream, #[case] expected: TokenStream) {
        let expanded = Global::parse(quote!(), item).unwrap().expand();
        assert_eq!(expanded.to_string(), expected.to_string());
    }

    #[rstest]
    #[case::arguments(quote!(mut), quote! { static VALUE: u32 = 0; })]
    #[case::non_static(quote!(), quote! { const VALUE: u32 = 0; })]
    fn rejects(#[case] attrs: TokenStream, #[case] item: TokenStream) {
        assert!(Global::parse(attrs, item).is_err());
    }
}
