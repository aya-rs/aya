use std::{
    fs::{File, create_dir_all},
    path::Path,
};

use anyhow::{Context as _, Result};
use aya_tool::bindgen;
use proc_macro2::TokenStream;
use quote::ToTokens as _;
use syn::{
    ForeignItem, GenericArgument, Item, PathArguments, PathSegment, Type, TypePath, parse_quote,
    parse_str,
};
use xtask::{exec, install_libbpf_headers_cmd};

use crate::codegen::{
    Architecture, SysrootOptions,
    helpers::{expand_helpers, extract_helpers},
};

pub(crate) fn codegen(opts: &SysrootOptions, libbpf_dir: &Path) -> Result<()> {
    let tmp_dir = tempfile::tempdir().context("tempdir failed")?;
    let libbpf_headers_dir = tmp_dir.path().join("libbpf_headers");

    let mut cmd = install_libbpf_headers_cmd(libbpf_dir, &libbpf_headers_dir);
    exec(&mut cmd)?;

    let dir = Path::new("ebpf/aya-ebpf-bindings");

    let builder = || {
        let mut bindgen = bindgen::bpf_builder()
            .header(dir.join("include/bindings.h").to_str().unwrap())
            .clang_args(["-I", libbpf_dir.join("include/uapi").to_str().unwrap()])
            .clang_args(["-I", libbpf_dir.join("include").to_str().unwrap()])
            .clang_args(["-I", libbpf_headers_dir.to_str().unwrap()])
            // aya-tool uses aya_ebpf::cty. We can't use that here since aya-bpf
            // depends on aya-ebpf-bindings so it would create a circular dep.
            .ctypes_prefix("::aya_ebpf_cty")
            // we define our own version which is compatible with both libbpf
            // and iproute2.
            .blocklist_type("bpf_map_def")
            // BPF_F_LINK is defined twice. Once in an anonymous enum
            // which bindgen will constify, and once via #define macro
            // which generates a duplicate const.
            .blocklist_var("BPF_F_LINK")
            // open aya-ebpf-bindings/.../bindings.rs and look for mod
            // _bindgen, those are anonymous enums
            .constified_enum("BPF_F_.*")
            .constified_enum("BPF_REG_.*")
            .constified_enum("BPF_CSUM_.*")
            .constified_enum("BPF_ADJ_.*")
            .constified_enum("BPF_SK_.*")
            .constified_enum("BPF_RB_.*")
            .constified_enum("BPF_RINGBUF_.*")
            .constified_enum("BPF_SOCK_.*")
            .constified_enum("BPF_TCP_.*")
            .constified_enum("BPF_DEVCG_.*")
            .constified_enum("BPF_FIB_.*")
            .constified_enum("BPF_FLOW_.*");

        let types = [
            "bpf_.*",
            "sk_action",
            "pt_regs",
            "user_pt_regs",
            "user_regs_struct",
            "xdp_action",
            "tcx_action_base",
        ];
        let vars = [
            "BPF_.*",
            "bpf_.*",
            "PERF_MAX_STACK_DEPTH",
            "TC_ACT_.*",
            "SOL_SOCKET",
            "SO_.*",
        ];

        for x in &types {
            bindgen = bindgen.allowlist_type(x);
        }

        for x in &vars {
            bindgen = bindgen.allowlist_var(x);
        }

        bindgen
    };

    for arch in Architecture::supported() {
        let mut bindgen = builder();

        // Set target triple. This will set the right flags (which you can see
        // running clang -target=X  -E - -dM </dev/null)
        let target = arch.target();
        bindgen = bindgen.clang_args(["-target", target]);

        // Set the sysroot. This is needed to ensure that the correct arch
        // specific headers are imported.
        let sysroot = arch.sysroot(opts);
        bindgen = bindgen.clang_args(["-I", sysroot.to_str().unwrap()]);

        let bindings = bindgen.generate().context("bindgen failed")?;
        let bindings = bindings.to_string();

        let mut tree = parse_str::<syn::File>(&bindings).unwrap();

        // Pointers are 64 bits wide on the BPF target [1], but 32-bit kernels
        // lay out these structures with 32-bit pointers, so declare pointer
        // fields as uintptr_t, which aya-ebpf-cty sizes like the kernel's
        // pointers. Unions are left alone: the uapi pads the pointers in them
        // to 64 bits with __bpf_md_ptr [2].
        //
        // bpf_task_pt_regs is declared to return long [3], but the kernel
        // returns a pointer [4] as a u64 [5]. Keep its return type 64 bits
        // wide so that casting it back to a pointer doesn't narrow it: the
        // verifier rejects 32-bit and shift operations on pointers [6][7].
        //
        // [1] https://github.com/rust-lang/rust/blob/781473635/compiler/rustc_target/src/spec/targets/bpfel_unknown_none.rs#L15-L16
        // [2] https://github.com/libbpf/libbpf/blob/f5dcbae73/include/uapi/linux/bpf.h#L6314-L6318
        // [3] https://github.com/libbpf/libbpf/blob/f5dcbae73/src/bpf_helper_defs.h#L4131
        // [4] https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/trace/bpf_trace.c#L778-L792
        // [5] https://github.com/torvalds/linux/blob/7d0a66e4b/include/linux/filter.h#L610-L620
        // [6] https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/bpf/verifier.c#L14553-L14563
        // [7] https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/bpf/verifier.c#L14737-L14741
        match arch {
            Architecture::ARMv7 | Architecture::Mips => {
                for item in &mut tree.items {
                    match item {
                        Item::Struct(item) => {
                            for field in &mut item.fields {
                                if let Type::Ptr(_) = field.ty {
                                    field.ty = parse_quote!(::aya_ebpf_cty::uintptr_t);
                                }
                            }
                        }
                        Item::ForeignMod(module) => {
                            for item in &mut module.items {
                                if let ForeignItem::Static(item) = item
                                    && item.ident == "bpf_task_pt_regs"
                                    && let Type::Path(TypePath { path, .. }) = &mut *item.ty
                                    && let Some(PathSegment {
                                        arguments: PathArguments::AngleBracketed(arguments),
                                        ..
                                    }) = path.segments.last_mut()
                                    && let Some(GenericArgument::Type(Type::FnPtr(ty))) =
                                        arguments.args.first_mut()
                                {
                                    ty.output = parse_quote!(-> ::aya_ebpf_cty::c_longlong);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            Architecture::AArch64
            | Architecture::LoongArch64
            | Architecture::Mips64
            | Architecture::PowerPC64
            | Architecture::RISCV64
            | Architecture::S390X
            | Architecture::X86_64 => {}
        }

        let (indexes, helpers) = extract_helpers(&tree.items);
        let helpers = expand_helpers(&helpers);
        for index in indexes {
            tree.items[index] = Item::Verbatim(TokenStream::new())
        }

        let generated = dir.join("src").join(arch.to_string());
        create_dir_all(&generated)?;

        // write the bindings, with the original helpers removed
        //
        // write the new helpers as expanded by expand_helpers()
        for (path, code) in [
            (
                generated.join("bindings.rs"),
                &tree.to_token_stream().to_string(),
            ),
            (
                generated.join("helpers.rs"),
                &format!("use super::bindings::*; {helpers}"),
            ),
        ] {
            use std::io::Write as _;

            let mut file = File::create(path)?;
            file.write_all(code.as_bytes())?;
        }
    }

    Ok(())
}
