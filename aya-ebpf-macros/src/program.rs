use proc_macro2::{Span, TokenStream};
use quote::quote;
use syn::{Error, Ident, ItemFn, Result, spanned::Spanned as _};

#[derive(Clone, Copy)]
pub(crate) enum CtxArg {
    Binding(&'static str),
    SkBuff,
    VoidCast,
}

#[derive(Clone, Copy)]
pub(crate) enum RetTy {
    I32,
    U32,
    I64,
}

#[derive(Clone, Copy)]
pub(crate) enum RetMode {
    Forward,
    Zero,
}

#[derive(Clone, Copy)]
pub(crate) struct ProgramSpec {
    pub(crate) ctx_arg: CtxArg,
    pub(crate) context_ty: &'static str,
    pub(crate) ret_ty: RetTy,
    pub(crate) ret_mode: RetMode,
}

pub(crate) fn parse_no_attr(attrs: TokenStream, item: TokenStream) -> Result<ItemFn> {
    if !attrs.is_empty() {
        return Err(Error::new(attrs.span(), "unexpected attribute"));
    }
    syn::parse2(item)
}

pub(crate) fn expand_program(item: &ItemFn, section_name: &str, spec: ProgramSpec) -> TokenStream {
    let ItemFn {
        attrs: _,
        vis,
        modifiers: _,
        sig,
        block: _,
    } = item;
    let fn_name = &sig.ident;
    let ProgramSpec {
        ctx_arg,
        context_ty,
        ret_ty,
        ret_mode,
    } = spec;

    let (raw_ctx_ty, ctx_prelude, ctx_expr) = match ctx_arg {
        CtxArg::Binding(binding) => {
            let binding = Ident::new(binding, Span::call_site());
            (
                quote! { *mut ::aya_ebpf::bindings::#binding },
                quote! {},
                quote! { ctx },
            )
        }
        CtxArg::SkBuff => (
            quote! { *mut ::aya_ebpf::bindings::__sk_buff },
            quote! {
                // SAFETY: The `ctx` pointer provided by the kernel should be valid.
                let ctx = unsafe { ::core::ptr::NonNull::new_unchecked(ctx) };
            },
            quote! { ctx },
        ),
        CtxArg::VoidCast => (
            quote! { *mut ::core::ffi::c_void },
            quote! {},
            quote! { ctx.cast() },
        ),
    };

    let context_ty = Ident::new(context_ty, Span::call_site());

    let ret_ty = match ret_ty {
        RetTy::I32 => quote! { i32 },
        RetTy::U32 => quote! { u32 },
        RetTy::I64 => quote! { i64 },
    };

    let call = quote! { #fn_name(::aya_ebpf::programs::#context_ty::new(#ctx_expr)) };
    let body = match ret_mode {
        RetMode::Forward => quote! {
            return #call;
        },
        RetMode::Zero => quote! {
            let _ = #call;
            return 0;
        },
    };

    quote! {
        #[unsafe(no_mangle)]
        #[unsafe(link_section = #section_name)]
        #vis fn #fn_name(ctx: #raw_ctx_ty) -> #ret_ty {
            #ctx_prelude
            #body

            #item
        }
    }
}

#[cfg(test)]
mod tests {
    use syn::parse_quote;

    use super::*;

    #[test]
    fn test_parse_no_attr_rejects_attributes() {
        let err = parse_no_attr(
            parse_quote!(unexpected),
            parse_quote!(
                fn foo() -> u32 {
                    0
                }
            ),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "unexpected attribute");
    }

    #[test]
    fn test_parse_no_attr_rejects_non_fn() {
        let err = parse_no_attr(
            parse_quote!(),
            parse_quote!(
                static FOO: u32 = 0;
            ),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "expected `fn`");
    }
}
