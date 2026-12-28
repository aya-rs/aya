use proc_macro2::TokenStream;
use quote::quote;
use syn::{ItemFn, LitStr};

use crate::args::{Args, parse_offset};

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

enum KProbeSection {
    Single(KProbeKind, Option<String>),
    EntryWithOffset { function: String, offset: u32 },
    Multi(KProbeKind, Option<String>),
}

pub(crate) struct KProbe {
    section: KProbeSection,
    item: ItemFn,
}

impl KProbe {
    pub(crate) fn parse(
        kind: KProbeKind,
        attrs: TokenStream,
        item: TokenStream,
    ) -> syn::Result<Self> {
        let item = syn::parse2(item)?;
        let mut args: Args = syn::parse2(attrs)?;
        let function = args.pop_string_literal("function");
        let offset = args.pop_string_literal("offset");
        let is_multi = args.pop_bool("multi");
        args.into_error()?;

        let parse_function = |literal: LitStr| {
            let name = literal.value();
            // libbpf can accept just the matching prefix of a name [1] or
            // pattern [2]. Validate the entire input so auto-attachment can't
            // silently change targets.
            //
            // [1]: https://github.com/torvalds/linux/blob/46d9f15a5/tools/lib/bpf/libbpf.c#L12299-L12311
            // [2]: https://github.com/torvalds/linux/blob/46d9f15a5/tools/lib/bpf/libbpf.c#L12356-L12365
            let valid = !name.is_empty()
                && name.chars().all(|c| {
                    c.is_ascii_alphanumeric() || "_.".contains(c) || (is_multi && "*?".contains(c))
                });
            if !valid {
                let message = if is_multi {
                    "`multi` function patterns must match [a-zA-Z0-9_.*?]+"
                } else {
                    "`function` must match [a-zA-Z0-9_.]+"
                };
                return Err(syn::Error::new_spanned(literal, message));
            }
            Ok(name)
        };

        let section = match (is_multi, kind, offset) {
            // `kprobe.multi` sections accept a function-name pattern, but no offset [1].
            //
            // [1]: https://github.com/torvalds/linux/blob/46d9f15a5/tools/lib/bpf/libbpf.c#L12351-L12365
            (true, _, Some(offset)) => {
                return Err(syn::Error::new_spanned(
                    offset,
                    "`multi` cannot be combined with `offset`",
                ));
            }
            // libbpf rejects nonzero return-probe offsets [1]. Require callers to
            // omit the argument even for zero, as with `multi`.
            //
            // [1]: https://github.com/torvalds/linux/blob/46d9f15a5/tools/lib/bpf/libbpf.c#L12304-L12308
            (false, KProbeKind::KRetProbe, Some(offset)) => {
                return Err(syn::Error::new_spanned(
                    offset,
                    "`kretprobe` does not support `offset`",
                ));
            }
            (false, KProbeKind::KProbe, Some(offset)) => {
                let function = function.ok_or_else(|| {
                    syn::Error::new_spanned(&offset, "`offset` requires `function`")
                })?;
                KProbeSection::EntryWithOffset {
                    offset: parse_offset(offset)?,
                    function: parse_function(function)?,
                }
            }
            (false, kind, None) => {
                KProbeSection::Single(kind, function.map(parse_function).transpose()?)
            }
            (true, kind, None) => {
                KProbeSection::Multi(kind, function.map(parse_function).transpose()?)
            }
        };
        Ok(Self { section, item })
    }

    pub(crate) fn expand(&self) -> TokenStream {
        let Self { section, item } = self;
        let ItemFn {
            attrs: _,
            vis,
            modifiers: _,
            sig,
            block: _,
        } = item;
        let (kind, section_name) = match section {
            KProbeSection::Single(kind, None) => (*kind, kind.to_string()),
            KProbeSection::Single(kind, Some(function)) => (*kind, format!("{kind}/{function}")),
            KProbeSection::EntryWithOffset { function, offset } => {
                let kind = KProbeKind::KProbe;
                (kind, format!("{kind}/{function}+{offset}"))
            }
            KProbeSection::Multi(kind, None) => (*kind, format!("{kind}.multi")),
            KProbeSection::Multi(kind, Some(pattern)) => (*kind, format!("{kind}.multi/{pattern}")),
        };
        let probe_type = match kind {
            KProbeKind::KProbe => quote! { ProbeContext },
            KProbeKind::KRetProbe => quote! { RetProbeContext },
        };
        let fn_name = &sig.ident;
        quote! {
            #[unsafe(no_mangle)]
            #[unsafe(link_section = #section_name)]
            #vis unsafe fn #fn_name(ctx: *mut ::core::ffi::c_void) -> u32 {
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
    #[case::kprobe_max_offset(
        KProbeKind::KProbe,
        r#"function = "fib_lookup", offset = "4294967295""#,
        "kprobe/fib_lookup+4294967295"
    )]
    #[case::kprobe_zero_offset(
        KProbeKind::KProbe,
        r#"function = "foo", offset = "0""#,
        "kprobe/foo+0"
    )]
    #[case::kretprobe(KProbeKind::KRetProbe, "", "kretprobe")]
    #[case::kretprobe_with_function(
        KProbeKind::KRetProbe,
        r#"function = "fib_lookup.isra.0""#,
        "kretprobe/fib_lookup.isra.0"
    )]
    #[case::kprobe_multi(KProbeKind::KProbe, "multi", "kprobe.multi")]
    #[case::kprobe_multi_with_function(
        KProbeKind::KProbe,
        r#"multi, function = "fib_lookup""#,
        "kprobe.multi/fib_lookup"
    )]
    #[case::kretprobe_multi(KProbeKind::KRetProbe, "multi", "kretprobe.multi")]
    #[case::kretprobe_multi_with_pattern(
        KProbeKind::KRetProbe,
        r#"multi, function = "fib_*.isra.0?""#,
        "kretprobe.multi/fib_*.isra.0?"
    )]
    fn expands_probe(#[case] kind: KProbeKind, #[case] attrs: &str, #[case] section_name: &str) {
        let context = match kind {
            KProbeKind::KProbe => quote! { ProbeContext },
            KProbeKind::KRetProbe => quote! { RetProbeContext },
        };
        let item = quote! { fn foo(ctx: #context) -> u32 { 0 } };
        let kprobe = KProbe::parse(kind, attrs.parse().unwrap(), item.clone()).unwrap();
        let expanded: ItemFn = syn::parse2(kprobe.expand()).unwrap();
        let expected: ItemFn = parse_quote! {
            #[unsafe(no_mangle)]
            #[unsafe(link_section = #section_name)]
            unsafe fn foo(ctx: *mut ::core::ffi::c_void) -> u32 {
                let _ = foo(::aya_ebpf::programs::#context::new(ctx));
                return 0;
                #item
            }
        };
        assert_eq!(expanded, expected);
    }

    const INVALID_FUNCTION: &str = "`function` must match [a-zA-Z0-9_.]+";
    const INVALID_PATTERN: &str = "`multi` function patterns must match [a-zA-Z0-9_.*?]+";

    #[rstest]
    #[case::missing_function(KProbeKind::KProbe, r#"offset = "8""#, "`offset` requires `function`")]
    #[case::non_numeric_offset(
        KProbeKind::KProbe,
        r#"function = "foo", offset = "abc""#,
        "failed to parse `offset` argument: invalid digit found in string"
    )]
    #[case::offset_overflow(
        KProbeKind::KProbe,
        r#"function = "foo", offset = "4294967296""#,
        "failed to parse `offset` argument: number too large to fit in target type"
    )]
    #[case::multi(
        KProbeKind::KProbe,
        r#"multi, offset = "10""#,
        "`multi` cannot be combined with `offset`"
    )]
    #[case::multi_zero(
        KProbeKind::KProbe,
        r#"multi, function = "foo", offset = "0""#,
        "`multi` cannot be combined with `offset`"
    )]
    #[case::multi_retprobe(
        KProbeKind::KRetProbe,
        r#"multi, function = "foo*", offset = "8""#,
        "`multi` cannot be combined with `offset`"
    )]
    #[case::retprobe(
        KProbeKind::KRetProbe,
        r#"function = "foo", offset = "8""#,
        "`kretprobe` does not support `offset`"
    )]
    #[case::retprobe_zero(
        KProbeKind::KRetProbe,
        r#"function = "foo", offset = "0""#,
        "`kretprobe` does not support `offset`"
    )]
    #[case::embedded_and_explicit(
        KProbeKind::KProbe,
        r#"function = "foo+8", offset = "16""#,
        INVALID_FUNCTION
    )]
    #[case::empty(KProbeKind::KProbe, r#"function = """#, INVALID_FUNCTION)]
    #[case::invalid_suffix(KProbeKind::KProbe, r#"function = "foo-bar""#, INVALID_FUNCTION)]
    #[case::wildcard(KProbeKind::KProbe, r#"function = "foo*""#, INVALID_FUNCTION)]
    #[case::retprobe_wildcard(KProbeKind::KRetProbe, r#"function = "foo?""#, INVALID_FUNCTION)]
    #[case::embedded_offset(KProbeKind::KProbe, r#"function = "foo+8""#, INVALID_FUNCTION)]
    #[case::empty_pattern(KProbeKind::KProbe, r#"multi, function = """#, INVALID_PATTERN)]
    #[case::multi_embedded_offset(
        KProbeKind::KProbe,
        r#"multi, function = "foo+8""#,
        INVALID_PATTERN
    )]
    #[case::character_class(KProbeKind::KProbe, r#"multi, function = "fib_[ab]""#, INVALID_PATTERN)]
    #[case::non_ascii(
        KProbeKind::KProbe,
        r#"multi, function = "foo\u{e9}""#,
        INVALID_PATTERN
    )]
    fn rejects_invalid_arguments(
        #[case] kind: KProbeKind,
        #[case] attrs: &str,
        #[case] message: &str,
    ) {
        let Err(err) = KProbe::parse(kind, attrs.parse().unwrap(), quote! { fn foo() {} }) else {
            panic!("expected {attrs} to be rejected");
        };
        assert_eq!(err.to_string(), message);
    }
}
