use std::{
    cmp::Ordering,
    ffi::{CStr, c_char},
};

use aya::{
    Ebpf,
    maps::{Array, MapData},
    programs::{UProbe, uprobe::UProbeScope},
    util::KernelVersion,
};
use integration_common::strncmp::TestResult;

#[test_log::test]
fn bpf_strncmp() {
    let kernel_version = KernelVersion::current().unwrap();
    if kernel_version < KernelVersion::new(5, 17, 0) {
        eprintln!("skipping test on kernel {kernel_version:?}, bpf_strncmp was added in 5.17");
        return;
    }

    let mut bpf = Ebpf::load(crate::STRNCMP).unwrap();

    {
        let prog: &mut UProbe = bpf
            .program_mut("test_bpf_strncmp")
            .unwrap()
            .try_into()
            .unwrap();
        prog.load().unwrap();

        prog.attach(
            ["trigger_bpf_strncmp"],
            "/proc/self/exe",
            UProbeScope::CallingProcess,
        )
        .unwrap();
    }

    let array = Array::<_, TestResult>::try_from(bpf.map("RESULT").unwrap()).unwrap();

    assert_eq!(do_bpf_strncmp(&array, c"ff"), Ordering::Equal);

    // This is truncated in BPF; the buffer size is 3 including the null terminator.
    assert_eq!(do_bpf_strncmp(&array, c"fff"), Ordering::Equal);

    assert_eq!(do_bpf_strncmp(&array, c"aa"), Ordering::Less);
    assert_eq!(do_bpf_strncmp(&array, c"zz"), Ordering::Greater);
}

fn do_bpf_strncmp(array: &Array<&MapData, TestResult>, s1: &CStr) -> Ordering {
    // `bpf_probe_read_user_str` copies with `strncpy_from_user_nofault` [1], which disables page
    // faults [2]. A literal in a `.rodata` page this process has not touched yet fails to read,
    // the program returns early, and the test observes the previous result. Copy the string to
    // the heap so the program reads resident memory.
    //
    // [1]: https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/trace/bpf_trace.c#L214
    // [2]: https://github.com/torvalds/linux/blob/7d0a66e4b/mm/maccess.c#L191-L193
    let s1 = s1.to_owned();
    trigger_bpf_strncmp(s1.as_ptr());
    let TestResult(ord) = array.get(&0, 0).unwrap();
    ord
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn trigger_bpf_strncmp(s1: *const c_char) {
    core::hint::black_box(s1);
}
