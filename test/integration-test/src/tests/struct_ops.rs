use aya::{
    Btf, EbpfLoader,
    programs::{ProgramError, StructOps},
    util::KernelVersion,
};
use aya_obj::{
    btf::{BtfError, BtfKind, BtfType},
    generated::bpf_prog_type::BPF_PROG_TYPE_STRUCT_OPS,
};
use libbpf_rs::btf::types::{Func, Linkage};
use rstest::rstest;

#[rstest]
#[case::sleepable_init("init")]
#[case::void_exit("exit")]
#[test_attr(test_log::test)]
fn sched_ext_callbacks(#[case] callback: &str) {
    let Some((btf, type_id)) = sched_ext_btf() else {
        return;
    };
    let BtfType::Struct(ops) = btf.type_by_id(type_id).unwrap() else {
        panic!("sched_ext_ops is not a struct");
    };
    let member_index = ops
        .members
        .iter()
        .position(|member| btf.string_at(member.name_offset).unwrap() == callback)
        .unwrap_or_else(|| panic!("sched_ext_ops has no {callback} callback"));

    let mut bpf = EbpfLoader::new().btf(&btf).load(crate::STRUCT_OPS).unwrap();
    let program_name = format!("scx_{callback}");
    let program: &mut StructOps = bpf.program_mut(&program_name).unwrap().try_into().unwrap();
    program.load(type_id, member_index as u32).unwrap();
    let info = program.info().unwrap();
    assert_eq!(info.program_type(), BPF_PROG_TYPE_STRUCT_OPS);

    // Inspect the BTF actually loaded into the kernel so a loader-side rewrite
    // to static linkage cannot hide a verifier regression.
    let loaded_btf = libbpf_rs::Btf::from_prog_id(info.id()).unwrap();
    let function = loaded_btf.type_by_name::<Func<'_>>(&program_name).unwrap();
    assert_eq!(function.linkage(), Linkage::Global);
}

#[test_log::test]
fn sched_ext_initializers() {
    let Some((btf, type_id)) = sched_ext_btf() else {
        return;
    };
    let BtfType::Struct(ops) = btf.type_by_id(type_id).unwrap() else {
        panic!("sched_ext_ops is not a struct");
    };
    let init_index = ops
        .members
        .iter()
        .position(|member| btf.string_at(member.name_offset).unwrap() == "init")
        .unwrap();

    let mut bpf = EbpfLoader::new().btf(&btf).load(crate::STRUCT_OPS).unwrap();
    // Mix a manually loaded callback with one loaded by attach_struct_ops.
    let init: &mut StructOps = bpf.program_mut("scx_init").unwrap().try_into().unwrap();
    init.load(type_id, init_index as u32).unwrap();
    let init_id = init.info().unwrap().id();
    let mut exit_id = None;

    // A nonempty scheduler name is required for registration, so successful
    // attachment also checks scalar copying from the reordered local struct.
    // Run sequentially because only one sched_ext scheduler can be active.
    for map_name in ["ops", "ops", "qualified_ops"] {
        let link = bpf.attach_struct_ops(map_name).unwrap();
        let init: &StructOps = bpf.program("scx_init").unwrap().try_into().unwrap();
        assert_eq!(init.info().unwrap().id(), init_id);
        let exit: &StructOps = bpf.program("scx_exit").unwrap().try_into().unwrap();
        let id = exit.info().unwrap().id();
        assert_eq!(*exit_id.get_or_insert(id), id);
        let unreferenced: &StructOps = bpf.program("scx_unreferenced").unwrap().try_into().unwrap();
        assert!(matches!(unreferenced.fd(), Err(ProgramError::NotLoaded)));
        // The next attachment must reuse both callbacks after detachment,
        // including when a second, qualified initializer references them.
        drop(link);
    }
}

fn sched_ext_btf() -> Option<(Btf, u32)> {
    let kernel_version = KernelVersion::current().unwrap();
    if kernel_version < KernelVersion::new(6, 12, 0) {
        eprintln!("skipping test on kernel {kernel_version:?}, sched_ext requires kernel >= 6.12");
        return None;
    }

    let btf = Btf::from_sys_fs().unwrap();
    let type_id = match btf.id_by_type_name_kind("sched_ext_ops", BtfKind::Struct) {
        Ok(type_id) => type_id,
        Err(BtfError::UnknownBtfTypeName { .. }) => {
            eprintln!("skipping test, kernel was built without CONFIG_SCHED_CLASS_EXT");
            return None;
        }
        Err(err) => panic!("failed to find sched_ext_ops: {err:?}"),
    };
    Some((btf, type_id))
}
