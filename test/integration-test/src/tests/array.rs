use aya::{
    EbpfLoader,
    maps::Array,
    programs::{UProbe, uprobe::UProbeScope},
};
use integration_common::{
    Outcome,
    array::{ARRAY_LEN, GET_INDEX, GET_PTR_INDEX, GET_PTR_MUT_INDEX, SET_INDEX},
};
use rstest::rstest;

use super::run_outcome;

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn set(index: u32, value: u32) {
    std::hint::black_box((index, value));
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn get(index: u32) {
    std::hint::black_box(index);
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn get_ptr(index: u32) {
    std::hint::black_box(index);
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn get_ptr_mut(index: u32) {
    std::hint::black_box(index);
}

#[rstest]
#[case::legacy(
    "RESULT_LEGACY",
    "ARRAY_LEGACY",
    "set_legacy",
    "get_legacy",
    "get_ptr_legacy",
    "get_ptr_mut_legacy"
)]
#[case::btf("RESULT", "ARRAY", "set", "get", "get_ptr", "get_ptr_mut")]
#[test_attr(test_log::test)]
fn test_array(
    #[case] result_map: &str,
    #[case] array_map: &str,
    #[case] set_prog: &str,
    #[case] get_prog: &str,
    #[case] get_ptr_prog: &str,
    #[case] get_ptr_mut_prog: &str,
) {
    let mut ebpf = EbpfLoader::new().load(crate::ARRAY).unwrap();

    for (prog_name, symbol) in [
        (set_prog, "set"),
        (get_prog, "get"),
        (get_ptr_prog, "get_ptr"),
        (get_ptr_mut_prog, "get_ptr_mut"),
    ] {
        let prog: &mut UProbe = ebpf
            .program_mut(prog_name)
            .unwrap_or_else(|| panic!("missing program {prog_name}"))
            .try_into()
            .unwrap_or_else(|err| panic!("program {prog_name} is not a uprobe: {err}"));
        prog.load()
            .unwrap_or_else(|err| panic!("load {prog_name}: {err}"));
        prog.attach([symbol], "/proc/self/exe", UProbeScope::CallingProcess)
            .unwrap_or_else(|err| panic!("attach {prog_name}: {err}"));
    }

    let mut result_array =
        Array::<_, Outcome>::try_from(ebpf.take_map(result_map).unwrap()).unwrap();
    let array = Array::<_, u32>::try_from(ebpf.map(array_map).unwrap()).unwrap();

    // Only OutOfBounds is handled in the probe. Other errors propagate as Err.
    assert_eq!(
        run_outcome(&mut result_array, SET_INDEX, || set(ARRAY_LEN, 0)),
        Ok(-i64::from(libc::E2BIG))
    );

    let seq = 0..ARRAY_LEN;
    for i in seq.clone() {
        let value = i.pow(2);
        assert_eq!(
            run_outcome(&mut result_array, SET_INDEX, || set(i, value)),
            Ok(i64::from(value))
        );
    }
    for i in seq.clone() {
        // Assert the value returned by user-space API.
        let expected_value = i.pow(2);
        let value = array.get(&i, 0).unwrap();
        assert_eq!(value, expected_value);
        // Assert the value returned by eBPF in-kernel API.
        let expected = Ok(i64::from(expected_value));
        assert_eq!(
            run_outcome(&mut result_array, GET_INDEX, || get(i)),
            expected
        );
        assert_eq!(
            run_outcome(&mut result_array, GET_PTR_INDEX, || get_ptr(i)),
            expected
        );
    }
    for i in seq {
        let expected = Ok(i64::from(i.pow(2)));
        assert_eq!(
            run_outcome(&mut result_array, GET_PTR_MUT_INDEX, || get_ptr_mut(i)),
            expected
        );
    }
}
