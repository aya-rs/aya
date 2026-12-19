use proc_macro2::TokenStream;
use quote::quote;
use syn::{ItemFn, spanned::Spanned as _};

use crate::args::Args;

#[derive(Debug, Copy, Clone)]
pub(crate) enum KProbeKind {
    KProbe,
    KRetProbe,
}

impl std::fmt::Display for KProbeKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KProbe => write!(f, "kprobe"),
            Self::KRetProbe => write!(f, "kretprobe"),
        }
    }
}

pub(crate) struct KProbe {
    kind: KProbeKind,
    function: Option<String>,
    offset: Option<u64>,
    is_multi: bool,
    item: ItemFn,
}

impl KProbe {
    pub(crate) fn parse(
        kind: KProbeKind,
        attrs: TokenStream,
        item: TokenStream,
    ) -> syn::Result<Self> {
        let item = syn::parse2(item)?;
        let span = attrs.span();
        let mut args: Args = syn::parse2(attrs)?;
        let function = args.pop_string_literal("function");
        let offset = args
            .pop_string("offset")
            .as_deref()
            .map(str::parse)
            .transpose()
            .map_err(|err| {
                syn::Error::new(span, format!("failed to parse `offset` argument: {err}"))
            })?;
        let is_multi = args.pop_bool("multi");
        args.into_error()?;

        // `kprobe.multi` sections accept a function-name pattern, but no offset:
        // https://github.com/torvalds/linux/blob/46d9f15a5/tools/lib/bpf/libbpf.c#L12351-L12363
        if is_multi && offset.is_some() {
            return Err(syn::Error::new(
                span,
                "`multi` cannot be combined with `offset`",
            ));
        }
        if is_multi
            && let Some(function) = &function
            && function.value().contains('+')
        {
            return Err(syn::Error::new_spanned(
                function,
                "`multi` function patterns cannot contain an offset",
            ));
        }

        Ok(Self {
            kind,
            function: function.map(|function| function.value()),
            offset,
            is_multi,
            item,
        })
    }

    pub(crate) fn expand(&self) -> TokenStream {
        let Self {
            kind,
            function,
            offset,
            is_multi,
            item,
        } = self;
        let ItemFn {
            attrs: _,
            vis,
            modifiers: _,
            sig,
            block: _,
        } = item;
        let multi = if *is_multi { ".multi" } else { "" };
        let section_name = match (function, offset) {
            (Some(function), Some(offset)) => format!("{kind}/{function}+{offset}"),
            (Some(function), None) => format!("{kind}{multi}/{function}"),
            (None, _) => format!("{kind}{multi}"),
        };
        let probe_type = match kind {
            KProbeKind::KProbe => quote! { ProbeContext },
            KProbeKind::KRetProbe => quote! { RetProbeContext },
        };
        let fn_name = &sig.ident;
        quote! {
            #[unsafe(no_mangle)]
            #[unsafe(link_section = #section_name)]
            #vis fn #fn_name(ctx: *mut ::core::ffi::c_void) -> u32 {
                let _ = #fn_name(::aya_ebpf::programs::#probe_type::new(ctx));
                return 0;

                #item
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;
    use syn::parse_quote;

    use super::*;

    #[rstest]
    #[case::kprobe(KProbeKind::KProbe, "", "kprobe")]
    #[case::kprobe_with_function(
        KProbeKind::KProbe,
        r#"function = "fib_lookup""#,
        "kprobe/fib_lookup"
    )]
    #[case::kprobe_with_function_and_offset(
        KProbeKind::KProbe,
        r#"function = "fib_lookup", offset = "10""#,
        "kprobe/fib_lookup+10"
    )]
    #[case::kretprobe(KProbeKind::KRetProbe, "", "kretprobe")]
    #[case::kprobe_multi(KProbeKind::KProbe, "multi", "kprobe.multi")]
    #[case::kprobe_multi_with_function(
        KProbeKind::KProbe,
        r#"multi, function = "fib_lookup""#,
        "kprobe.multi/fib_lookup"
    )]
    #[case::kretprobe_multi(KProbeKind::KRetProbe, "multi", "kretprobe.multi")]
    #[case::kretprobe_multi_with_pattern(
        KProbeKind::KRetProbe,
        r#"multi, function = "fib_*""#,
        "kretprobe.multi/fib_*"
    )]
    fn emits_expected_section(
        #[case] kind: KProbeKind,
        #[case] attrs: &str,
        #[case] section_name: &str,
    ) {
        let probe_type = match kind {
            KProbeKind::KProbe => quote! { ProbeContext },
            KProbeKind::KRetProbe => quote! { RetProbeContext },
        };
        let kprobe = KProbe::parse(
            kind,
            attrs.parse().unwrap(),
            quote! { fn foo(ctx: #probe_type) -> u32 { 0 } },
        )
        .unwrap();
        let expanded: ItemFn = syn::parse2(kprobe.expand()).unwrap();
        let expected: syn::Attribute = parse_quote! { #[unsafe(link_section = #section_name)] };
        assert_eq!(expanded.attrs[1], expected);
    }

    #[rstest]
    #[case::entry(KProbeKind::KProbe, quote! { ProbeContext })]
    #[case::returning(KProbeKind::KRetProbe, quote! { RetProbeContext })]
    fn passes_context_to_probe(#[case] kind: KProbeKind, #[case] context: TokenStream) {
        let item = quote! { fn foo(ctx: #context) -> u32 { 0 } };
        let kprobe = KProbe::parse(kind, quote! { multi }, item.clone()).unwrap();
        let mut expanded: ItemFn = syn::parse2(kprobe.expand()).unwrap();
        expanded.attrs.clear();
        let expected: ItemFn = parse_quote! {
            fn foo(ctx: *mut ::core::ffi::c_void) -> u32 {
                let _ = foo(::aya_ebpf::programs::#context::new(ctx));
                return 0;
                #item
            }
        };
        assert_eq!(expanded, expected);
    }

    #[rstest]
    #[case::offset(r#"multi, offset = "10""#, "`multi` cannot be combined with `offset`")]
    #[case::function_and_offset(
        r#"multi, function = "fib_lookup", offset = "10""#,
        "`multi` cannot be combined with `offset`"
    )]
    #[case::embedded_offset(
        r#"multi, function = "foo+8""#,
        "`multi` function patterns cannot contain an offset"
    )]
    #[case::embedded_zero_offset(
        r#"multi, function = "foo+0""#,
        "`multi` function patterns cannot contain an offset"
    )]
    fn kprobe_multi_rejects_offset(#[case] attrs: &str, #[case] message: &str) {
        let Err(err) = KProbe::parse(
            KProbeKind::KProbe,
            attrs.parse().unwrap(),
            parse_quote! {
                fn foo(ctx: ProbeContext) -> u32 {
                    0
                }
            },
        ) else {
            panic!("expected multi-kprobe offset to be rejected");
        };

        assert_eq!(err.to_string(), message);
    }
}
