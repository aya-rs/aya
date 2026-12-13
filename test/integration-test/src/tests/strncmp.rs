use std::{
    cmp::Ordering,
    ffi::{CStr, c_char},
    ptr,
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
    // The program reads `s1` with `bpf_probe_read_user_str`, which copies with
    // `strncpy_from_user_nofault` [1]. That copy runs with page faults disabled [2]: if the page
    // holding `s1` is not mapped into this process yet, the copy returns -EFAULT instead of
    // faulting the page in. The program then returns before writing `RESULT`, and this function
    // returns the previous call's result; the nightly shuffled run failed with
    // `left: Equal, right: Less` after `c"aa"` read back `c"fff"`'s result.
    //
    // A literal lives in a file-backed `.rodata` page that this process may never have touched.
    // It is mapped only if something nearby faulted it in, and fault-around maps only pages
    // already in the page cache [3], so the outcome depends on what earlier test processes read.
    // Read the bytes here first to map the page; the reads are volatile so the compiler cannot
    // elide them.
    //
    // [1]: https://github.com/torvalds/linux/blob/7d0a66e4b/kernel/trace/bpf_trace.c#L214
    // [2]: https://github.com/torvalds/linux/blob/7d0a66e4b/mm/maccess.c#L191-L193
    // [3]: https://github.com/torvalds/linux/blob/7d0a66e4b/mm/memory.c#L5630-L5636
    for byte in s1.to_bytes_with_nul() {
        let _: u8 = unsafe { ptr::read_volatile(byte) };
    }
    trigger_bpf_strncmp(s1.as_ptr());
    let TestResult(ord) = array.get(&0, 0).unwrap();
    ord
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn trigger_bpf_strncmp(s1: *const c_char) {
    core::hint::black_box(s1);
}
