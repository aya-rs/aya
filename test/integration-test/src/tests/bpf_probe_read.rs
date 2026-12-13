use aya::{
    Ebpf,
    maps::Array,
    programs::{UProbe, uprobe::UProbeScope},
};
use integration_common::{
    Outcome, Status,
    bpf_probe_read::{RESULT_BUF_LEN, TestResult},
};

use super::resident_ptr;

/// Fills the result buffer before each read; see [`load_and_attach_uprobe`].
const FILL: u8 = 0xFF;

#[test_log::test]
fn bpf_probe_read_user_str_bytes() {
    assert_eq!(read_user_str(b"foo\0", RESULT_BUF_LEN), b"foo");
}

#[test_log::test]
fn bpf_probe_read_user_str_bytes_truncate() {
    let s = vec![b'a'; RESULT_BUF_LEN];
    // The kernel truncates the string and the last byte is the null terminator
    assert_eq!(read_user_str(&s, RESULT_BUF_LEN), &s[..RESULT_BUF_LEN - 1]);
}

#[test_log::test]
fn bpf_probe_read_user_str_bytes_empty_string() {
    assert_eq!(read_user_str(b"\0", RESULT_BUF_LEN), b"");
}

#[test_log::test]
fn bpf_probe_read_user_str_bytes_empty_dest() {
    assert_eq!(read_user_str(b"foo\0", 0), b"");
}

#[test_log::test]
fn bpf_probe_read_user_str_bytes_fault() {
    // Page zero is never mapped, so the copy faults.
    let bpf = read_user_ptr(std::ptr::null(), RESULT_BUF_LEN);
    let TestResult { buf: _, result } = test_result(&bpf);
    assert_eq!(
        result.result(),
        Err((Status::Err, i64::from(-libc::EFAULT)))
    );
}

#[test_log::test]
fn bpf_probe_read_kernel_str_bytes() {
    assert_eq!(read_kernel_str(b"foo\0", RESULT_BUF_LEN), b"foo");
}

#[test_log::test]
fn bpf_probe_read_kernel_str_bytes_truncate() {
    let s = vec![b'a'; RESULT_BUF_LEN];
    // The kernel truncates the string and the last byte is the null terminator
    assert_eq!(
        read_kernel_str(&s, RESULT_BUF_LEN),
        &s[..RESULT_BUF_LEN - 1]
    );
}

#[test_log::test]
fn bpf_probe_read_kernel_str_bytes_empty_string() {
    assert_eq!(read_kernel_str(b"\0", RESULT_BUF_LEN), b"");
}

#[test_log::test]
fn bpf_probe_read_kernel_str_bytes_empty_dest() {
    assert_eq!(read_kernel_str(b"foo\0", 0), b"");
}

fn read_user_str(bytes: &[u8], dest_len: usize) -> Vec<u8> {
    let bpf = read_user_ptr(resident_ptr(bytes), dest_len);
    result_bytes(&bpf, dest_len)
}

fn read_user_ptr(ptr: *const u8, dest_len: usize) -> Ebpf {
    let bpf = load_and_attach_uprobe(
        "test_bpf_probe_read_user_str_bytes",
        "trigger_bpf_probe_read_user",
        crate::BPF_PROBE_READ,
    );
    trigger_bpf_probe_read_user(ptr, dest_len);
    bpf
}

fn read_kernel_str(bytes: &[u8], dest_len: usize) -> Vec<u8> {
    let mut bpf = load_and_attach_uprobe(
        "test_bpf_probe_read_kernel_str_bytes",
        "trigger_bpf_probe_read_kernel",
        crate::BPF_PROBE_READ,
    );
    set_kernel_buffer_element(&mut bpf, bytes);
    trigger_bpf_probe_read_kernel(dest_len);
    result_bytes(&bpf, dest_len)
}

fn set_kernel_buffer_element(bpf: &mut Ebpf, bytes: &[u8]) {
    let mut bytes = bytes.to_vec();
    bytes.resize(1024, 0xFF);
    let bytes: [u8; 1024] = bytes.try_into().unwrap();
    let mut m = Array::<_, [u8; 1024]>::try_from(bpf.map_mut("KERNEL_BUFFER").unwrap()).unwrap();
    m.set(0, &bytes, 0).unwrap();
}

fn test_result(bpf: &Ebpf) -> TestResult {
    let m = Array::<_, TestResult>::try_from(bpf.map("RESULT").unwrap()).unwrap();
    m.get(&0, 0).unwrap()
}

#[track_caller]
fn result_bytes(bpf: &Ebpf, dest_len: usize) -> Vec<u8> {
    let TestResult { buf, result } = test_result(bpf);
    let len = usize::try_from(result.result().unwrap()).unwrap();
    let (dest, rest) = buf.split_at(dest_len);
    assert!(
        rest.iter().all(|&b| b == FILL),
        "helper wrote past its {dest_len}-byte destination: {rest:?}"
    );
    if dest_len == 0 {
        // An empty destination has no room for a terminator.
        assert_eq!(len, 0);
    } else {
        // A non-empty destination is always null terminated.
        assert_eq!(dest[len], 0);
    }
    dest[..len].to_vec()
}

fn load_and_attach_uprobe(prog_name: &str, func_name: &str, bytes: &[u8]) -> Ebpf {
    let mut bpf = Ebpf::load(bytes).unwrap();

    let prog: &mut UProbe = bpf.program_mut(prog_name).unwrap().try_into().unwrap();
    prog.load().unwrap();

    prog.attach([func_name], "/proc/self/exe", UProbeScope::CallingProcess)
        .unwrap();

    // A zeroed buffer would hide a missing terminator, so fill it with a
    // nonzero byte that the helper must overwrite.
    let mut m = Array::<_, TestResult>::try_from(bpf.map_mut("RESULT").unwrap()).unwrap();
    let fill = TestResult {
        buf: [FILL; RESULT_BUF_LEN],
        result: Outcome::default(),
    };
    m.set(0, &fill, 0).unwrap();

    bpf
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn trigger_bpf_probe_read_user(string: *const u8, len: usize) {
    core::hint::black_box((string, len));
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn trigger_bpf_probe_read_kernel(len: usize) {
    core::hint::black_box(len);
}
