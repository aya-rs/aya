use std::{
    cmp::Ordering,
    ffi::{CStr, c_char},
};

use aya::{
    Ebpf,
    maps::{Array, MapData},
    programs::{UProbe, uprobe::UProbeScope},
    sys::BpfHelper,
    util::KernelVersion,
};
use integration_common::{Outcome, Status};

use super::{resident_ptr, run_outcome};

#[test_log::test]
fn bpf_strncmp() {
    let mut bpf = Ebpf::load(crate::STRNCMP).unwrap();

    {
        let prog: &mut UProbe = bpf
            .program_mut("test_bpf_strncmp")
            .unwrap()
            .try_into()
            .unwrap();
        // bpf_strncmp was added in 5.17:
        // https://github.com/torvalds/linux/commit/c5fb19937
        let since = KernelVersion::new(5, 17, 0);
        let loaded = prog.load();
        let Some(()) = (if KernelVersion::current().unwrap() < since {
            super::ok_or_expect_before(loaded, since, |error| {
                super::assert_unsupported_helper(error, BpfHelper::BPF_FUNC_strncmp);
            })
        } else {
            super::ok_or_expect_32bit_jit_rejection(loaded, crate::STRNCMP, "test_bpf_strncmp")
        }) else {
            return;
        };

        prog.attach(
            ["trigger_bpf_strncmp"],
            "/proc/self/exe",
            UProbeScope::CallingProcess,
        )
        .unwrap();
    }

    let mut array = Array::<_, Outcome>::try_from(bpf.map_mut("RESULT").unwrap()).unwrap();

    assert_eq!(do_bpf_strncmp(&mut array, c"ff"), Ok(Ordering::Equal));

    // This is truncated in BPF; the buffer size is 3 including the null terminator.
    assert_eq!(do_bpf_strncmp(&mut array, c"fff"), Ok(Ordering::Equal));

    assert_eq!(do_bpf_strncmp(&mut array, c"aa"), Ok(Ordering::Less));
    assert_eq!(do_bpf_strncmp(&mut array, c"zz"), Ok(Ordering::Greater));
}

fn do_bpf_strncmp(
    array: &mut Array<&mut MapData, Outcome>,
    s1: &CStr,
) -> Result<Ordering, (Status, i64)> {
    run_outcome(array, 0, || {
        trigger_bpf_strncmp(resident_ptr(s1.to_bytes_with_nul()).cast())
    })
    .map(|ord| ord.cmp(&0))
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn trigger_bpf_strncmp(s1: *const c_char) {
    core::hint::black_box(s1);
}
