use std::{
    fs::{self, create_dir_all},
    path::Path,
};

use anyhow::{Context as _, Result, ensure};
use aya_tool::bindgen;
use proc_macro2::TokenStream;
use quote::ToTokens as _;
use syn::{Item, parse_str};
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

    // Helpers have the BPF target's ABI rather than the kernel's, so they are the
    // same for every architecture.
    let mut shared_helpers = None;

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

        let (indexes, helpers) = extract_helpers(&tree.items);
        // The kernel reads and writes helpers' arguments and return values as the
        // BPF target defines their types [1], which core::ffi's match.
        // aya-ebpf-cty's types are the kernel's.
        //
        // [1] https://github.com/torvalds/linux/commit/cfe69c50b
        let helpers = expand_helpers(&helpers)
            .to_string()
            .replace(":: aya_ebpf_cty ::", ":: core :: ffi ::");
        for index in indexes {
            tree.items[index] = Item::Verbatim(TokenStream::new())
        }

        let shared_helpers = shared_helpers.get_or_insert_with(|| helpers.clone());
        ensure!(
            *shared_helpers == helpers,
            "{arch}'s helpers differ from the other architectures'"
        );

        let generated = dir.join("src").join(arch.to_string());
        create_dir_all(&generated)?;

        // write the bindings, with the original helpers removed
        fs::write(
            generated.join("bindings.rs"),
            tree.to_token_stream().to_string(),
        )?;
    }

    // write the new helpers as expanded by expand_helpers()
    let helpers = shared_helpers.context("no supported architectures")?;
    fs::write(
        dir.join("src/helpers.rs"),
        format!("use super::bindings::*; {helpers}"),
    )?;

    Ok(())
}
