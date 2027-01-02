//! Parsing and validation of attach targets embedded in ELF section names.

use thiserror::Error;

use crate::ProgramSection;

/// An attach target extracted from a program's ELF section name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SectionTarget<'a> {
    /// A `kprobe` or `kretprobe` target (`kprobe/<func>[+<offset>]`,
    /// `kretprobe/<func>`).
    KProbe {
        /// The target kernel function name.
        function: &'a str,
        /// Byte offset from the start of `function`. Always `0` for
        /// `kretprobe`.
        offset: u64,
    },
    /// A `uprobe` or `uretprobe` target
    /// (`uprobe/<path>:<func>[+<offset>]`, `uretprobe/<path>:<func>`).
    UProbe {
        /// Path or library name of the target binary.
        path: &'a str,
        /// Target symbol name.
        function: &'a str,
        /// Byte offset from `function`. Always `0` for `uretprobe` and
        /// `uprobe.multi`.
        offset: u64,
    },
    /// A tracepoint target (`tracepoint/<category>/<name>`,
    /// `tp/<category>/<name>`).
    TracePoint {
        /// Tracepoint category.
        category: &'a str,
        /// Tracepoint name.
        name: &'a str,
    },
    /// A raw tracepoint target (`raw_tp/<name>`, `raw_tracepoint/<name>`).
    RawTracePoint(&'a str),
    /// A BTF-enabled raw tracepoint target (`tp_btf/<name>`).
    BtfTracePoint(&'a str),
    /// An `fentry` or `fentry.s` target (`fentry/<func>`).
    FEntry(&'a str),
    /// An `fexit` or `fexit.s` target (`fexit/<func>`).
    FExit(&'a str),
    /// An `lsm` or `lsm.s` target (`lsm/<hook>`).
    Lsm(&'a str),
    /// An `lsm_cgroup` target (`lsm_cgroup/<hook>`).
    LsmCgroup(&'a str),
    /// A BPF iterator target (`iter/<target>`, `iter.s/<target>`).
    Iter(&'a str),
    /// An `freplace` extension target (`freplace/<func>`).
    Extension(&'a str),
}

/// Error returned when extracting an attach target from an ELF section name.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum SectionTargetError {
    /// The program does not have an ELF section name (for example, it was
    /// opened from a pin or queried from the kernel).
    #[error("program has no ELF section name")]
    NoSectionName,

    /// The ELF section name is valid, but does not specify an attach target.
    #[error("section `{section}` does not specify an attach target")]
    MissingTarget {
        /// The program's ELF section name.
        section: String,
    },

    /// The attach target suffix of the ELF section name is malformed.
    #[error("invalid attach target in section `{section}`: {reason}")]
    InvalidTarget {
        /// The program's ELF section name.
        section: String,
        /// Description of why the target was rejected.
        reason: &'static str,
    },

    /// The ELF section kind does not match the program type's target format.
    #[error("section `{section}` does not support extracting an attach target for this program")]
    UnsupportedSection {
        /// The program's ELF section name.
        section: String,
    },
}

impl<'a> SectionTarget<'a> {
    /// Extracts and validates the attach target encoded in `section_name`.
    ///
    /// Returns `Ok(None)` when the section omits a target (such as bare
    /// `kprobe` or `fentry`) or when `section` does not carry an attach target.
    pub fn parse(
        section: &ProgramSection,
        section_name: &'a str,
    ) -> Result<Option<Self>, SectionTargetError> {
        let invalid = |reason| SectionTargetError::InvalidTarget {
            section: section_name.to_owned(),
            reason,
        };

        let Some((_, rest)) = section_name.split_once('/') else {
            return Ok(None);
        };

        match section {
            ProgramSection::KProbe | ProgramSection::KRetProbe => {
                if rest.is_empty() {
                    return Err(invalid("empty kprobe target"));
                }
                if let Some((function, off)) = rest.split_once('+') {
                    if matches!(section, ProgramSection::KRetProbe) {
                        return Err(invalid("kretprobe does not support an offset"));
                    }
                    if !is_valid_kernel_ident(function) {
                        return Err(invalid("function name must match [a-zA-Z0-9_.]+"));
                    }
                    let offset = parse_offset(off).map_err(invalid)?;
                    Ok(Some(Self::KProbe { function, offset }))
                } else {
                    if !is_valid_kernel_ident(rest) {
                        return Err(invalid("function name must match [a-zA-Z0-9_.]+"));
                    }
                    Ok(Some(Self::KProbe {
                        function: rest,
                        offset: 0,
                    }))
                }
            }
            ProgramSection::UProbe {
                sleepable: _,
                multi,
            }
            | ProgramSection::URetProbe {
                sleepable: _,
                multi,
            } => {
                let Some((path, func_spec)) = rest.split_once(':') else {
                    return Err(invalid(
                        "uprobe target must be in `<path>:<function>[+<offset>]` format",
                    ));
                };
                if path.is_empty() || has_control_separator(path) {
                    return Err(invalid("invalid binary path"));
                }
                if func_spec.is_empty() || has_control_separator(func_spec) {
                    return Err(invalid("invalid function specification"));
                }
                if let Some((function, off)) = func_spec.rsplit_once('+') {
                    if *multi {
                        return Err(invalid("uprobe.multi does not support an offset"));
                    }
                    if matches!(section, ProgramSection::URetProbe { .. }) {
                        return Err(invalid("uretprobe does not support an offset"));
                    }
                    if function.is_empty() {
                        return Err(invalid("empty function name"));
                    }
                    let offset = parse_offset(off).map_err(invalid)?;
                    Ok(Some(Self::UProbe {
                        path,
                        function,
                        offset,
                    }))
                } else {
                    Ok(Some(Self::UProbe {
                        path,
                        function: func_spec,
                        offset: 0,
                    }))
                }
            }
            ProgramSection::TracePoint => {
                let Some((category, name)) = rest.split_once('/') else {
                    return Err(invalid(
                        "tracepoint target must be in `<category>/<name>` format",
                    ));
                };
                if !is_valid_tracepoint_ident(category) || !is_valid_tracepoint_ident(name) {
                    return Err(invalid(
                        "tracepoint category and name must match [a-zA-Z0-9_.-]+",
                    ));
                }
                Ok(Some(Self::TracePoint { category, name }))
            }
            ProgramSection::RawTracePoint => {
                if !is_valid_tracepoint_ident(rest) {
                    return Err(invalid("tracepoint name must match [a-zA-Z0-9_.-]+"));
                }
                Ok(Some(Self::RawTracePoint(rest)))
            }
            ProgramSection::BtfTracePoint => {
                validate_kernel_ident(rest, invalid)?;
                Ok(Some(Self::BtfTracePoint(rest)))
            }
            ProgramSection::FEntry { .. } => {
                validate_kernel_ident(rest, invalid)?;
                Ok(Some(Self::FEntry(rest)))
            }
            ProgramSection::FExit { .. } => {
                validate_kernel_ident(rest, invalid)?;
                Ok(Some(Self::FExit(rest)))
            }
            ProgramSection::Lsm { .. } => {
                validate_kernel_ident(rest, invalid)?;
                Ok(Some(Self::Lsm(rest)))
            }
            ProgramSection::LsmCgroup => {
                validate_kernel_ident(rest, invalid)?;
                Ok(Some(Self::LsmCgroup(rest)))
            }
            ProgramSection::Iter { .. } => {
                validate_kernel_ident(rest, invalid)?;
                Ok(Some(Self::Iter(rest)))
            }
            ProgramSection::Extension => {
                validate_kernel_ident(rest, invalid)?;
                Ok(Some(Self::Extension(rest)))
            }
            ProgramSection::SocketFilter
            | ProgramSection::Xdp { .. }
            | ProgramSection::SkMsg
            | ProgramSection::SkSkbStream { .. }
            | ProgramSection::SockOps
            | ProgramSection::SchedClassifier { .. }
            | ProgramSection::CgroupSkb { .. }
            | ProgramSection::CgroupSockAddr { .. }
            | ProgramSection::CgroupSysctl
            | ProgramSection::CgroupSockopt { .. }
            | ProgramSection::LircMode2
            | ProgramSection::PerfEvent
            | ProgramSection::FlowDissector
            | ProgramSection::SkLookup
            | ProgramSection::SkReuseport { .. }
            | ProgramSection::CgroupSock { .. }
            | ProgramSection::CgroupDevice => Ok(None),
        }
    }
}

fn validate_kernel_ident(
    name: &str,
    invalid: impl FnOnce(&'static str) -> SectionTargetError,
) -> Result<(), SectionTargetError> {
    if !is_valid_kernel_ident(name) {
        return Err(invalid("target name must match [a-zA-Z0-9_.]+"));
    }
    Ok(())
}

fn is_valid_kernel_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
}

fn is_valid_tracepoint_ident(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn has_control_separator(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, b'\0' | b'\n' | b'\r'))
}

fn parse_offset(s: &str) -> Result<u64, &'static str> {
    if s.is_empty() {
        return Err("offset must not be empty");
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("offset must be a non-negative decimal or hexadecimal integer");
        }
        return u64::from_str_radix(hex, 16)
            .ok()
            .ok_or("offset overflows u64");
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("offset must be a non-negative decimal or hexadecimal integer");
    }
    s.parse::<u64>().ok().ok_or("offset overflows u64")
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case("kprobe")]
    #[case("kretprobe")]
    #[case("uprobe")]
    #[case("uprobe.s")]
    #[case("uprobe.multi")]
    #[case("uretprobe.multi.s")]
    #[case("tracepoint")]
    #[case("tp")]
    #[case("raw_tp")]
    #[case("raw_tracepoint")]
    #[case("tp_btf")]
    #[case("fentry")]
    #[case("fentry.s")]
    #[case("fexit")]
    #[case("fexit.s")]
    #[case("lsm")]
    #[case("lsm.s")]
    #[case("lsm_cgroup")]
    #[case("iter")]
    #[case("iter.s")]
    #[case("freplace")]
    #[case("xdp")]
    #[case("socket")]
    fn bare_or_untargeted_sections_return_none(#[case] section_name: &str) {
        let section = ProgramSection::from_str(section_name).unwrap();
        assert_eq!(SectionTarget::parse(&section, section_name), Ok(None));
    }

    #[rstest]
    #[case(
        "kprobe/try_to_wake_up",
        SectionTarget::KProbe {
            function: "try_to_wake_up",
            offset: 0,
        }
    )]
    #[case(
        "kprobe/foo.isra.0",
        SectionTarget::KProbe {
            function: "foo.isra.0",
            offset: 0,
        }
    )]
    #[case(
        "kprobe/vfs_read+12",
        SectionTarget::KProbe {
            function: "vfs_read",
            offset: 12,
        }
    )]
    #[case(
        "kprobe/vfs_read+0x10",
        SectionTarget::KProbe {
            function: "vfs_read",
            offset: 0x10,
        }
    )]
    #[case(
        "kretprobe/vfs_read",
        SectionTarget::KProbe {
            function: "vfs_read",
            offset: 0,
        }
    )]
    #[case(
        "uprobe/libc.so.6:malloc",
        SectionTarget::UProbe {
            path: "libc.so.6",
            function: "malloc",
            offset: 0,
        }
    )]
    #[case(
        "uprobe//usr/lib/libc.so.6:malloc+0x10",
        SectionTarget::UProbe {
            path: "/usr/lib/libc.so.6",
            function: "malloc",
            offset: 0x10,
        }
    )]
    #[case(
        "uprobe.s//proc/self/exe:trigger+8",
        SectionTarget::UProbe {
            path: "/proc/self/exe",
            function: "trigger",
            offset: 8,
        }
    )]
    #[case(
        "uprobe.multi//usr/lib/libc.so.6:malloc",
        SectionTarget::UProbe {
            path: "/usr/lib/libc.so.6",
            function: "malloc",
            offset: 0,
        }
    )]
    #[case(
        "uretprobe//usr/lib/libc.so.6:malloc",
        SectionTarget::UProbe {
            path: "/usr/lib/libc.so.6",
            function: "malloc",
            offset: 0,
        }
    )]
    #[case(
        "tracepoint/sched/sched_switch",
        SectionTarget::TracePoint {
            category: "sched",
            name: "sched_switch",
        }
    )]
    #[case(
        "tp/syscalls/sys_enter_openat",
        SectionTarget::TracePoint {
            category: "syscalls",
            name: "sys_enter_openat",
        }
    )]
    #[case("raw_tp/sys_enter", SectionTarget::RawTracePoint("sys_enter"))]
    #[case(
        "raw_tracepoint/task-rename",
        SectionTarget::RawTracePoint("task-rename")
    )]
    #[case(
        "tp_btf/sched_process_exec",
        SectionTarget::BtfTracePoint("sched_process_exec")
    )]
    #[case("fentry/do_unlinkat", SectionTarget::FEntry("do_unlinkat"))]
    #[case("fentry.s/do_unlinkat", SectionTarget::FEntry("do_unlinkat"))]
    #[case("fexit/vfs_read", SectionTarget::FExit("vfs_read"))]
    #[case("fexit.s/vfs_read", SectionTarget::FExit("vfs_read"))]
    #[case("lsm/bprm_check_security", SectionTarget::Lsm("bprm_check_security"))]
    #[case("lsm.s/bprm_check_security", SectionTarget::Lsm("bprm_check_security"))]
    #[case("lsm_cgroup/socket_bind", SectionTarget::LsmCgroup("socket_bind"))]
    #[case("iter/task", SectionTarget::Iter("task"))]
    #[case("iter.s/task", SectionTarget::Iter("task"))]
    #[case("freplace/my_func", SectionTarget::Extension("my_func"))]
    fn valid_targets(#[case] section_name: &str, #[case] expected: SectionTarget<'_>) {
        let section = ProgramSection::from_str(section_name).unwrap();
        assert_eq!(
            SectionTarget::parse(&section, section_name),
            Ok(Some(expected))
        );
    }

    #[rstest]
    #[case("kprobe/")]
    #[case("kprobe/foo+")]
    #[case("kprobe/foo+bar")]
    #[case("kprobe/foo+-1")]
    #[case("kprobe/foo+0x")]
    #[case("kprobe/foo/bar")]
    #[case("kprobe/foo*")]
    #[case("kretprobe/foo+0")]
    #[case("kretprobe/foo+8")]
    #[case("uprobe/foo")]
    #[case("uprobe/:foo")]
    #[case("uprobe/libc:")]
    #[case("uprobe/libc:+8")]
    #[case("uprobe/libc:foo+bar")]
    #[case("uretprobe/libc:foo+8")]
    #[case("uprobe.multi/libc:foo+8")]
    #[case("uprobe/libc:foo\0bar")]
    #[case("uprobe/libc\n:foo")]
    #[case("tracepoint/syscalls")]
    #[case("tracepoint/syscalls/")]
    #[case("tracepoint//sys_enter")]
    #[case("tracepoint/a/b/c")]
    #[case("tracepoint/../sys_enter")]
    #[case("raw_tp/")]
    #[case("raw_tp/a/b")]
    #[case("fentry/")]
    #[case("fentry/a/b")]
    #[case("fentry/mod:func")]
    #[case("lsm/")]
    #[case("tp_btf/")]
    #[case("iter/")]
    #[case("freplace/")]
    fn invalid_targets(#[case] section_name: &str) {
        let section = ProgramSection::from_str(section_name).unwrap();
        assert!(matches!(
            SectionTarget::parse(&section, section_name),
            Err(SectionTargetError::InvalidTarget { .. })
        ));
    }
}
