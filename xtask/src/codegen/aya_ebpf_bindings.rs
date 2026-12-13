use std::{
    fs::{self, create_dir_all},
    path::Path,
};

use anyhow::{Context as _, Result};
use aya_tool::bindgen;
use quote::{ToTokens as _, quote};
use syn::{Fields, Item, Type, parse_quote, parse_str};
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

    let builder = |header: &str| {
        bindgen::bpf_builder()
            .header(dir.join("include").join(header).to_str().unwrap())
            .clang_args(["-I", libbpf_dir.join("include/uapi").to_str().unwrap()])
            .clang_args(["-I", libbpf_dir.join("include").to_str().unwrap()])
            .clang_args(["-I", libbpf_headers_dir.to_str().unwrap()])
    };

    let bindings_builder = || {
        let mut bindgen = builder("bindings.h")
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

    let src_dir = dir.join("src");

    // Helpers have the BPF target's ABI rather than the kernel's, so they are the
    // same for every architecture. Their types come from the architectures'
    // bindings.
    {
        let bindings = builder("helpers.h")
            // The kernel reads and writes helpers' arguments and return values as
            // the BPF target defines their types [1], which core::ffi's match.
            // aya-ebpf-cty's types are the kernel's.
            //
            // [1] https://github.com/torvalds/linux/commit/cfe69c50b
            .ctypes_prefix("::core::ffi")
            .allowlist_var("bpf_.*")
            // BPF has no C library, and glibc's headers reject its target.
            .clang_args(["-target", "bpf", "-ffreestanding"])
            // Any architecture's asm headers will do.
            .clang_args(["-I", Architecture::X86_64.sysroot(opts).to_str().unwrap()])
            .generate()
            .context("bindgen failed")?;
        let tree = parse_str::<syn::File>(&bindings.to_string()).unwrap();
        let helpers = expand_helpers(&extract_helpers(&tree.items));
        fs::write(
            src_dir.join("helpers.rs"),
            format!("use super::bindings::*; {helpers}"),
        )?;
    }

    for arch in Architecture::supported() {
        let mut bindgen = bindings_builder();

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

        // Pointers are 64 bits wide on the BPF target [1], but 32-bit kernels lay
        // out these structures with 32-bit pointers, so declare pointer fields as
        // uintptr_t, which aya-ebpf-cty sizes like the kernel's pointers. Unions
        // are left alone: the uapi pads the pointers in them to 64 bits with
        // __bpf_md_ptr [2].
        //
        // [1] https://github.com/llvm/llvm-project/blob/51c50a79a/llvm/lib/TargetParser/TargetDataLayout.cpp#L88-L92
        // [2] https://github.com/libbpf/libbpf/blob/f5dcbae73/include/uapi/linux/bpf.h#L6314-L6318
        match arch {
            Architecture::ARMv7 | Architecture::Mips | Architecture::X86 => {
                for item in &mut tree.items {
                    if let Item::Struct(item) = item {
                        for field in &mut item.fields {
                            if let Type::Ptr(_) = field.ty {
                                field.ty = parse_quote!(::aya_ebpf_cty::uintptr_t);
                            }
                        }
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

        // The kernel hands kprobe and perf event programs its internal pt_regs [1],
        // which on MIPS isn't the uapi one that ptrace exposes. The header that
        // defines it only compiles in a configured kernel tree, so spell it out.
        //
        // Leave out what follows lo, because its offsets depend on the kernel's
        // configuration: CONFIG_CPU_HAS_SMARTMIPS adds a field there, and
        // CONFIG_CPU_CAVIUM_OCTEON adds more at the end. The same goes for what
        // follows the registers in bpf_perf_event_data.
        //
        // TODO(https://github.com/aya-rs/aya/issues/349): add those fields once
        // programs can relocate their offsets with CO-RE.
        //
        // [1] https://github.com/torvalds/linux/blob/7d0a66e4b/arch/mips/include/asm/ptrace.h#L28-L52
        if let Architecture::Mips | Architecture::Mips64 = arch {
            // Only 32-bit kernels save the syscall arguments.
            let args = matches!(arch, Architecture::Mips)
                .then(|| quote!(pub args: [::aya_ebpf_cty::c_ulong; 8usize],));
            for (name, fields) in [
                (
                    "pt_regs",
                    parse_quote!({
                        #args
                        pub regs: [::aya_ebpf_cty::c_ulong; 32usize],
                        pub cp0_status: ::aya_ebpf_cty::c_ulong,
                        pub hi: ::aya_ebpf_cty::c_ulong,
                        pub lo: ::aya_ebpf_cty::c_ulong,
                    }),
                ),
                (
                    "bpf_perf_event_data",
                    parse_quote!({
                        pub regs: bpf_user_pt_regs_t,
                    }),
                ),
            ] {
                let item = tree
                    .items
                    .iter_mut()
                    .find_map(|item| match item {
                        Item::Struct(item) if item.ident == name => Some(item),
                        _ => None,
                    })
                    .with_context(|| format!("no {name}"))?;
                item.fields = Fields::Named(fields);
            }
        }

        // i386 aligns 64-bit integers to 4 bytes [1], where the BPF target aligns
        // them to 8 and would pad these.
        //
        // [1] https://github.com/llvm/llvm-project/blob/4434dabb6/clang/lib/Basic/Targets/X86.h#L456
        if matches!(arch, Architecture::X86) {
            for name in ["bpf_cgroup_storage_key", "bpf_perf_event_data"] {
                let attr = tree
                    .items
                    .iter_mut()
                    .find_map(|item| match item {
                        Item::Struct(item) if item.ident == name => Some(&mut item.attrs),
                        _ => None,
                    })
                    .with_context(|| format!("no {name}"))?
                    .iter_mut()
                    .find(|attr| attr.path().is_ident("repr"))
                    .with_context(|| format!("no repr on {name}"))?;
                *attr = parse_quote!(#[repr(C, packed(4))]);
            }
        }

        // The bindings declare the helpers too, for the sake of the types in their
        // signatures. Those declarations are the only foreign items.
        tree.items
            .retain(|item| !matches!(item, Item::ForeignMod(_)));

        let generated = src_dir.join(arch.as_str());
        create_dir_all(&generated)?;
        fs::write(
            generated.join("bindings.rs"),
            tree.to_token_stream().to_string(),
        )?;
    }

    Ok(())
}
