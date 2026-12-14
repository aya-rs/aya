//! Object file loading, parsing, and relocation.

use std::{
    borrow::{Cow, ToOwned as _},
    cell::LazyCell,
    collections::BTreeMap,
    ffi::{CStr, FromBytesWithNulError},
    mem,
    ops::Range,
    ptr,
    str::FromStr,
    string::ToString as _,
};

use log::debug;
use object::{
    Endian as _, Endianness, ObjectSymbol as _, ObjectSymbolTable as _, RelocationTarget,
    SectionIndex, SectionKind, SymbolIndex, SymbolKind,
    read::{Object as _, ObjectSection as _, Section as ObjSection},
};

use crate::{
    btf::{Array, Btf, BtfError, BtfExt, BtfType, DataSecEntry, FuncSecInfo, LineSecInfo, Struct},
    generated::{
        BPF_CALL, BPF_F_RDONLY_PROG, BPF_JMP, BPF_K, bpf_func_id, bpf_insn, bpf_map_info,
        bpf_map_type::BPF_MAP_TYPE_ARRAY,
    },
    maps::{self, BtfMap, BtfMapDef, LegacyMap, Map, PinningType, bpf_map_def},
    programs::{
        CgroupSkbAttachType, CgroupSockAddrAttachType, CgroupSockAttachType,
        CgroupSockoptAttachType, SkReuseportAttachType, SkSkbKind, XdpAttachType,
    },
    relocation::{INS_SIZE, Relocation, Symbol},
    util::HashMap,
};

const KERNEL_VERSION_ANY: u32 = 0xFFFF_FFFE;
const MAX_BSS_BYTES: u64 = 64 * 1024 * 1024;

/// The loaded object file representation
#[derive(Clone, Debug)]
pub struct Object<'a> {
    /// The endianness
    pub endianness: Endianness,
    /// Program license
    pub license: Cow<'a, CStr>,
    /// Kernel version
    pub kernel_version: Option<u32>,
    /// Program BTF
    pub btf: Option<Btf>,
    /// Program BTF.ext
    pub btf_ext: Option<BtfExt>,
    /// Referenced maps
    pub maps: HashMap<String, Map>,
    /// A hash map of programs, using the program names parsed
    /// in [`ProgramSection`]s as keys.
    pub programs: HashMap<String, Program<'a>>,
    /// Functions
    pub functions: BTreeMap<(usize, u64), Function>,
    pub(crate) relocations: HashMap<SectionIndex, HashMap<u64, Relocation>>,
    pub(crate) symbol_table: HashMap<usize, Symbol>,
    pub(crate) symbols_by_section: HashMap<SectionIndex, Vec<usize>>,
    pub(crate) section_infos: HashMap<String, (SectionIndex, u64)>,
    // symbol_offset_by_name caches symbols that could be referenced from a
    // BTF VAR type so the offsets can be fixed up
    pub(crate) symbol_offset_by_name: HashMap<String, u64>,
}

/// An eBPF program
#[derive(Debug, Clone)]
pub struct Program<'a> {
    /// The license
    pub license: Cow<'a, CStr>,
    /// The kernel version
    pub kernel_version: Option<u32>,
    /// The section containing the program
    pub section: ProgramSection,
    /// The section index of the program
    pub section_index: usize,
    /// The address of the program
    pub address: u64,
}

impl Program<'_> {
    fn into_owned(self) -> Program<'static> {
        let Self {
            license,
            kernel_version,
            section,
            section_index,
            address,
        } = self;
        Program {
            license: license.into_owned().into(),
            kernel_version,
            section,
            section_index,
            address,
        }
    }

    /// The key used by [`Object::functions`]
    pub const fn function_key(&self) -> (usize, u64) {
        (self.section_index, self.address)
    }
}

/// An eBPF function
#[derive(Debug, Clone)]
pub struct Function {
    /// The address
    pub address: u64,
    /// The function name
    pub name: String,
    /// The section index
    pub section_index: SectionIndex,
    /// The section offset
    pub section_offset: usize,
    /// The eBPF byte code instructions
    pub instructions: Vec<bpf_insn>,
    /// The function info
    pub func_info: FuncSecInfo,
    /// The line info
    pub line_info: LineSecInfo,
    /// Function info record size
    pub func_info_rec_size: usize,
    /// Line info record size
    pub line_info_rec_size: usize,
}

/// Section types containing eBPF programs
///
/// # Section Name Parsing
///
/// Section types are parsed from the section name strings.
///
/// In order for Aya to treat a section as a [`ProgramSection`],
/// there are a few requirements:
/// - The section must be an executable code section.
/// - The section name must conform to [Program Types and ELF Sections].
///
/// [Program Types and ELF Sections]: https://docs.kernel.org/bpf/libbpf/program_types.html
///
/// # Unsupported Sections
///
/// Currently, the following section names are not supported yet:
/// - `flow_dissector`: `BPF_PROG_TYPE_FLOW_DISSECTOR`
/// - `ksyscall+` or `kretsyscall+`
/// - `usdt+`
/// - `kprobe.multi+` or `kretprobe.multi+`: `BPF_TRACE_KPROBE_MULTI`
/// - `lsm_cgroup+`
/// - `lwt_in`, `lwt_out`, `lwt_seg6local`, `lwt_xmit`
/// - `raw_tp.w+`, `raw_tracepoint.w+`
/// - `action`
/// - `syscall`
/// - `struct_ops+`
/// - `fmod_ret+`, `fmod_ret.s+`
/// - `iter+`, `iter.s+`
#[derive(Debug, Clone)]
pub enum ProgramSection {
    /// A kretprobe, fired when a kernel function returns (`kretprobe`).
    KRetProbe,
    /// A kprobe, fired when a kernel function is entered (`kprobe`).
    KProbe,
    /// A uprobe, fired when a userspace function is entered (`uprobe`).
    UProbe {
        /// Whether the program is sleepable, parsed from the `.s` suffix.
        sleepable: bool,
        /// Whether the section name is `uprobe.multi` or `uprobe.multi.s`. Such
        /// programs are loaded with the `BPF_TRACE_UPROBE_MULTI` attach type
        /// and attached through a `uprobe_multi` link.
        multi: bool,
    },
    /// A uretprobe, fired when a userspace function returns (`uretprobe`).
    URetProbe {
        /// Whether the program is sleepable, parsed from the `.s` suffix.
        sleepable: bool,
        /// Whether the section name is `uretprobe.multi` or `uretprobe.multi.s`. Such
        /// programs are loaded with the `BPF_TRACE_UPROBE_MULTI` attach type
        /// and attached through a `uprobe_multi` link.
        multi: bool,
    },
    /// A kernel tracepoint program (`tracepoint`, `tp`).
    TracePoint,
    /// A socket filter program (`socket`).
    SocketFilter,
    /// An XDP packet processing program (`xdp`).
    Xdp {
        /// Whether the program supports multi-buffer (fragmented) packets,
        /// parsed from the `xdp.frags` section name.
        frags: bool,
        /// The target parsed from the section name: an interface (`xdp`), a
        /// CPU map (`xdp/cpumap`), or a device map (`xdp/devmap`). For an
        /// interface, generic, driver, or hardware mode is selected at attach
        /// time.
        attach_type: XdpAttachType,
    },
    /// A program run on messages sent from a socket in a sockmap (`sk_msg`).
    SkMsg,
    /// A sockmap program that parses a socket stream (`sk_skb/stream_parser`)
    /// or returns a verdict on it (`sk_skb/stream_verdict`).
    SkSkbStream {
        /// Whether this program is the stream parser or the stream verdict.
        kind: SkSkbKind,
    },
    /// A program invoked for socket operation callbacks (`sockops`).
    SockOps,
    /// A traffic control (tc) classifier program (`classifier`).
    SchedClassifier,
    /// A program filtering packets on a cgroup (`cgroup_skb/ingress`,
    /// `cgroup_skb/egress`, or `cgroup/skb`).
    CgroupSkb {
        /// The attach type parsed from the section name, or `None` when the
        /// section did not specify a direction.
        attach_type: Option<CgroupSkbAttachType>,
    },
    /// A program attached to socket address operations on a cgroup, such as
    /// `bind` or `connect` (`cgroup/bind4`, `cgroup/connect6`, ...).
    CgroupSockAddr {
        /// The attach type parsed from the section name.
        attach_type: CgroupSockAddrAttachType,
    },
    /// A program controlling `sysctl` access on a cgroup (`cgroup/sysctl`).
    CgroupSysctl,
    /// A program attached to `getsockopt`/`setsockopt` on a cgroup
    /// (`cgroup/getsockopt`, `cgroup/setsockopt`).
    CgroupSockopt {
        /// The attach type parsed from the section name.
        attach_type: CgroupSockoptAttachType,
    },
    /// A program decoding infrared signals in LIRC mode2 (`lirc_mode2`).
    LircMode2,
    /// A program attached to a perf event (`perf_event`).
    PerfEvent,
    /// A raw tracepoint program (`raw_tp`, `raw_tracepoint`).
    RawTracePoint,
    /// A Linux Security Module (LSM) hook program (`lsm`).
    Lsm {
        /// Whether the program is sleepable, parsed from the `.s` suffix.
        sleepable: bool,
    },
    /// A cgroup-scoped LSM hook program (`lsm_cgroup`).
    LsmCgroup,
    /// A BTF-typed raw tracepoint program (`tp_btf`).
    BtfTracePoint,
    /// A program attached to the entry of a kernel function via a BPF
    /// trampoline (`fentry`).
    FEntry {
        /// Whether the program is sleepable, parsed from the `.s` suffix.
        sleepable: bool,
    },
    /// A program attached to the exit of a kernel function via a BPF
    /// trampoline (`fexit`).
    FExit {
        /// Whether the program is sleepable, parsed from the `.s` suffix.
        sleepable: bool,
    },
    /// A flow dissector program (`flow_dissector`).
    FlowDissector,
    /// An extension program that replaces a function in another program
    /// (`freplace`).
    Extension,
    /// A program selecting a socket for an incoming packet (`sk_lookup`).
    SkLookup,
    /// A program selecting a socket from a reuseport group (`sk_reuseport`).
    /// Use `sk_reuseport/migrate` to also select a socket when a listener closes.
    SkReuseport {
        /// The attach type parsed from the section name.
        attach_type: SkReuseportAttachType,
    },
    /// A program attached to socket lifecycle events on a cgroup, such as
    /// socket creation or bind (`cgroup/sock`, `cgroup/post_bind4`, ...).
    CgroupSock {
        /// The attach type parsed from the section name.
        attach_type: CgroupSockAttachType,
    },
    /// A program controlling device access on a cgroup (`cgroup/dev`).
    CgroupDevice,
    /// A BPF iterator program (`iter`).
    Iter {
        /// Whether the program is sleepable, parsed from the `.s` suffix.
        sleepable: bool,
    },
    /// A callback implementing a kernel struct ops interface (`struct_ops`).
    StructOps {
        /// Whether the program is sleepable, parsed from the `.s` suffix.
        sleepable: bool,
    },
}

impl FromStr for ProgramSection {
    type Err = ParseError;

    fn from_str(section: &str) -> Result<Self, ParseError> {
        // parse the common case, eg "xdp/program_name" or
        // "sk_skb/stream_verdict/program_name"
        let mut pieces = section.split('/');
        let mut next = || {
            pieces
                .next()
                .ok_or_else(|| ParseError::InvalidProgramSection {
                    section: section.to_owned(),
                })
        };
        let kind = next()?;

        Ok(match kind {
            "kprobe" => Self::KProbe,
            "kretprobe" => Self::KRetProbe,
            "uprobe" => Self::UProbe {
                sleepable: false,
                multi: false,
            },
            "uprobe.s" => Self::UProbe {
                sleepable: true,
                multi: false,
            },
            "uprobe.multi" => Self::UProbe {
                sleepable: false,
                multi: true,
            },
            "uprobe.multi.s" => Self::UProbe {
                sleepable: true,
                multi: true,
            },
            "uretprobe" => Self::URetProbe {
                sleepable: false,
                multi: false,
            },
            "uretprobe.s" => Self::URetProbe {
                sleepable: true,
                multi: false,
            },
            "uretprobe.multi" => Self::URetProbe {
                sleepable: false,
                multi: true,
            },
            "uretprobe.multi.s" => Self::URetProbe {
                sleepable: true,
                multi: true,
            },
            "xdp" | "xdp.frags" => Self::Xdp {
                frags: kind == "xdp.frags",
                attach_type: match pieces.next() {
                    None => XdpAttachType::Interface,
                    Some("cpumap") => XdpAttachType::CpuMap,
                    Some("devmap") => XdpAttachType::DevMap,
                    Some(_) => {
                        return Err(ParseError::InvalidProgramSection {
                            section: section.to_owned(),
                        });
                    }
                },
            },
            "tp_btf" => Self::BtfTracePoint,
            "tracepoint" | "tp" => Self::TracePoint,
            "socket" => Self::SocketFilter,
            "sk_msg" => Self::SkMsg,
            "sk_skb" => {
                let name = next()?;
                let kind = match name {
                    "stream_parser" => SkSkbKind::StreamParser,
                    "stream_verdict" => SkSkbKind::StreamVerdict,
                    _ => {
                        return Err(ParseError::InvalidProgramSection {
                            section: section.to_owned(),
                        });
                    }
                };
                Self::SkSkbStream { kind }
            }
            "sockops" => Self::SockOps,
            "classifier" => Self::SchedClassifier,
            "cgroup_skb" => {
                let name = next()?;
                let attach_type = Some(match name {
                    "ingress" => CgroupSkbAttachType::Ingress,
                    "egress" => CgroupSkbAttachType::Egress,
                    _ => {
                        return Err(ParseError::InvalidProgramSection {
                            section: section.to_owned(),
                        });
                    }
                });
                Self::CgroupSkb { attach_type }
            }
            "cgroup" => {
                let name = next()?;
                match name {
                    "skb" => Self::CgroupSkb { attach_type: None },
                    "sysctl" => Self::CgroupSysctl,
                    "dev" => Self::CgroupDevice,
                    "getsockopt" => Self::CgroupSockopt {
                        attach_type: CgroupSockoptAttachType::Get,
                    },
                    "setsockopt" => Self::CgroupSockopt {
                        attach_type: CgroupSockoptAttachType::Set,
                    },
                    "sock" => Self::CgroupSock {
                        attach_type: CgroupSockAttachType::default(),
                    },
                    "post_bind4" => Self::CgroupSock {
                        attach_type: CgroupSockAttachType::PostBind4,
                    },
                    "post_bind6" => Self::CgroupSock {
                        attach_type: CgroupSockAttachType::PostBind6,
                    },
                    "sock_create" => Self::CgroupSock {
                        attach_type: CgroupSockAttachType::SockCreate,
                    },
                    "sock_release" => Self::CgroupSock {
                        attach_type: CgroupSockAttachType::SockRelease,
                    },
                    "bind4" => Self::CgroupSockAddr {
                        attach_type: CgroupSockAddrAttachType::Bind4,
                    },
                    "bind6" => Self::CgroupSockAddr {
                        attach_type: CgroupSockAddrAttachType::Bind6,
                    },
                    "connect4" => Self::CgroupSockAddr {
                        attach_type: CgroupSockAddrAttachType::Connect4,
                    },
                    "connect6" => Self::CgroupSockAddr {
                        attach_type: CgroupSockAddrAttachType::Connect6,
                    },
                    "getpeername4" => Self::CgroupSockAddr {
                        attach_type: CgroupSockAddrAttachType::GetPeerName4,
                    },
                    "getpeername6" => Self::CgroupSockAddr {
                        attach_type: CgroupSockAddrAttachType::GetPeerName6,
                    },
                    "getsockname4" => Self::CgroupSockAddr {
                        attach_type: CgroupSockAddrAttachType::GetSockName4,
                    },
                    "getsockname6" => Self::CgroupSockAddr {
                        attach_type: CgroupSockAddrAttachType::GetSockName6,
                    },
                    "sendmsg4" => Self::CgroupSockAddr {
                        attach_type: CgroupSockAddrAttachType::UDPSendMsg4,
                    },
                    "sendmsg6" => Self::CgroupSockAddr {
                        attach_type: CgroupSockAddrAttachType::UDPSendMsg6,
                    },
                    "recvmsg4" => Self::CgroupSockAddr {
                        attach_type: CgroupSockAddrAttachType::UDPRecvMsg4,
                    },
                    "recvmsg6" => Self::CgroupSockAddr {
                        attach_type: CgroupSockAddrAttachType::UDPRecvMsg6,
                    },
                    _ => {
                        return Err(ParseError::InvalidProgramSection {
                            section: section.to_owned(),
                        });
                    }
                }
            }
            "lirc_mode2" => Self::LircMode2,
            "perf_event" => Self::PerfEvent,
            "raw_tp" | "raw_tracepoint" => Self::RawTracePoint,
            "lsm" => Self::Lsm { sleepable: false },
            "lsm.s" => Self::Lsm { sleepable: true },
            "lsm_cgroup" => Self::LsmCgroup,
            "fentry" => Self::FEntry { sleepable: false },
            "fentry.s" => Self::FEntry { sleepable: true },
            "fexit" => Self::FExit { sleepable: false },
            "fexit.s" => Self::FExit { sleepable: true },
            "flow_dissector" => Self::FlowDissector,
            "freplace" => Self::Extension,
            "sk_lookup" => Self::SkLookup,
            "sk_reuseport" => {
                let attach_type = if let Some(attach_type) = pieces.next() {
                    if attach_type == "migrate" {
                        SkReuseportAttachType::SelectOrMigrate
                    } else {
                        return Err(ParseError::InvalidProgramSection {
                            section: section.to_owned(),
                        });
                    }
                } else {
                    SkReuseportAttachType::Select
                };
                Self::SkReuseport { attach_type }
            }
            "iter" => Self::Iter { sleepable: false },
            "iter.s" => Self::Iter { sleepable: true },
            "struct_ops" => Self::StructOps { sleepable: false },
            "struct_ops.s" => Self::StructOps { sleepable: true },
            _ => {
                return Err(ParseError::InvalidProgramSection {
                    section: section.to_owned(),
                });
            }
        })
    }
}

impl<'a> Object<'a> {
    /// Parses the binary data as an object file into an [Object].
    ///
    /// The total size of zero-initialized map sections is limited to 64 MiB.
    pub fn parse(data: &'a [u8]) -> Result<Self, ParseError> {
        let obj = object::read::File::parse(data).map_err(ParseError::ElfError)?;
        let endianness = obj.endianness();

        let license = if let Some(section) = obj.section_by_name("license") {
            let SectionIndex(index) = section.index();
            let data = section
                .data()
                .map_err(|error| ParseError::SectionError { index, error })?;
            parse_license(data)?
        } else {
            c"GPL"
        };

        let kernel_version = if let Some(section) = obj.section_by_name("version") {
            let section = Section::try_from(&section)?;
            parse_version(section.data, endianness)?
        } else {
            None
        };

        let mut bpf_obj = Self::new(endianness, license.into(), kernel_version);

        if let Some(symbol_table) = obj.symbol_table() {
            for symbol in symbol_table.symbols() {
                let SymbolIndex(index) = symbol.index();
                let name = symbol
                    .name()
                    .map_err(|error| ParseError::SymbolError { index, error })?;
                let sym = Symbol {
                    index,
                    name: Some(name.to_owned()),
                    section_index: symbol.section().index().map(|i| i.0),
                    address: symbol.address(),
                    size: symbol.size(),
                    is_definition: symbol.is_definition(),
                    kind: symbol.kind(),
                    is_weak: symbol.is_weak(),
                };
                bpf_obj.symbol_table.insert(index, sym);
                if let Some(section_idx) = symbol.section().index() {
                    bpf_obj
                        .symbols_by_section
                        .entry(section_idx)
                        .or_default()
                        .push(index);
                }
                if symbol.is_global() || symbol.kind() == SymbolKind::Data {
                    bpf_obj
                        .symbol_offset_by_name
                        .insert(name.to_owned(), symbol.address());
                }
            }
        }

        // .BTF and .BTF.ext sections must be parsed first
        // as they're required to prepare function and line information
        // when parsing program sections
        if let Some(s) = obj.section_by_name(".BTF") {
            bpf_obj.parse_section(Section::try_from(&s)?)?;
            if let Some(s) = obj.section_by_name(".BTF.ext") {
                bpf_obj.parse_section(Section::try_from(&s)?)?;
            }

            bpf_obj.collect_ksyms_from_btf()?;
        }

        let mut remaining_bss_bytes = MAX_BSS_BYTES;
        for s in obj.sections() {
            if let Ok(name) = s.name()
                && (name == ".BTF" || name == ".BTF.ext")
            {
                continue;
            }

            let section = Section::try_from(&s)?;
            if let Section {
                index: _,
                kind: EbpfSectionKind::Bss,
                address: _,
                name,
                data: _,
                size,
                relocations: _,
            } = &section
            {
                remaining_bss_bytes = remaining_bss_bytes.checked_sub(*size).ok_or_else(|| {
                    ParseError::BssSizeLimit {
                        name: (*name).to_owned(),
                        size: *size,
                        remaining: remaining_bss_bytes,
                    }
                })?;
            }
            bpf_obj.parse_section(section)?;
        }

        Ok(bpf_obj)
    }

    /// Converts this object into one that can outlive the input bytes.
    pub fn into_owned(self) -> Object<'static> {
        let Self {
            endianness,
            license,
            kernel_version,
            btf,
            btf_ext,
            maps,
            programs,
            functions,
            relocations,
            symbol_table,
            symbols_by_section,
            section_infos,
            symbol_offset_by_name,
        } = self;
        Object {
            endianness,
            license: license.into_owned().into(),
            kernel_version,
            btf,
            btf_ext,
            maps,
            programs: programs
                .into_iter()
                .map(|(name, program)| (name, program.into_owned()))
                .collect(),
            functions,
            relocations,
            symbol_table,
            symbols_by_section,
            section_infos,
            symbol_offset_by_name,
        }
    }

    fn new(endianness: Endianness, license: Cow<'a, CStr>, kernel_version: Option<u32>) -> Self {
        Self {
            endianness,
            license,
            kernel_version,
            btf: None,
            btf_ext: None,
            maps: HashMap::new(),
            programs: HashMap::new(),
            functions: BTreeMap::new(),
            relocations: HashMap::new(),
            symbol_table: HashMap::new(),
            symbols_by_section: HashMap::new(),
            section_infos: HashMap::new(),
            symbol_offset_by_name: HashMap::new(),
        }
    }

    /// Returns true if this object contains CO-RE relocations.
    pub fn has_btf_relocations(&self) -> bool {
        self.btf_ext
            .as_ref()
            .is_some_and(|ext| !ext.relocations().is_empty())
    }

    /// Overrides the initial values of global variables by symbol name.
    ///
    /// Each entry contains the replacement bytes and whether the symbol must exist.
    pub fn patch_map_data(
        &mut self,
        globals: &HashMap<&str, (&[u8], bool)>,
    ) -> Result<(), ParseError> {
        if globals.is_empty() {
            return Ok(());
        }

        let symbols: HashMap<&str, &Symbol> = self
            .symbol_table
            .values()
            .filter_map(|symbol| Some((symbol.name.as_deref()?, symbol)))
            .collect();

        for (&name, &(data, must_exist)) in globals {
            if let Some(symbol) = symbols.get(name) {
                if data.len() as u64 != symbol.size {
                    return Err(ParseError::InvalidGlobalData {
                        name: name.to_string(),
                        sym_size: symbol.size,
                        data_size: data.len(),
                    });
                }
                let (_, map) = self
                    .maps
                    .iter_mut()
                    // Struct ops maps hold one initializer each. Other data maps
                    // hold the whole section and can contain multiple globals.
                    .find(|(_, map)| match map {
                        Map::StructOps(map) => map.symbol_index == symbol.index,
                        _ => symbol.section_index == Some(map.section_index()),
                    })
                    .ok_or_else(|| ParseError::MapNotFound {
                        index: symbol.section_index.unwrap_or(0),
                    })?;
                let start = if matches!(map, Map::StructOps(_)) {
                    0
                } else {
                    symbol.address as usize
                };
                let end = start + symbol.size as usize;
                if start > end || end > map.data().len() {
                    return Err(ParseError::InvalidGlobalData {
                        name: name.to_string(),
                        sym_size: symbol.size,
                        data_size: data.len(),
                    });
                }
                map.data_mut()[start..end].copy_from_slice(data);
            } else if must_exist {
                return Err(ParseError::SymbolNotFound {
                    name: name.to_owned(),
                });
            }
        }
        Ok(())
    }

    fn parse_btf(&mut self, section: &Section<'_>) -> Result<(), BtfError> {
        self.btf = Some(Btf::parse(section.data, self.endianness)?);

        Ok(())
    }

    fn parse_btf_ext(&mut self, section: &Section<'_>) -> Result<(), BtfError> {
        self.btf_ext = Some(BtfExt::parse(
            section.data,
            self.endianness,
            self.btf.as_ref().unwrap(),
        )?);
        Ok(())
    }

    fn parse_programs(&mut self, section: &Section<'_>) -> Result<(), ParseError> {
        let program_section = ProgramSection::from_str(section.name)?;
        let syms = self.symbols_by_section.get(&section.index).ok_or_else(|| {
            ParseError::NoSymbolsForSection {
                section_name: section.name.to_string(),
            }
        })?;
        for symbol_index in syms {
            let symbol = self
                .symbol_table
                .get(symbol_index)
                .expect("all symbols in symbols_by_section are also in symbol_table");

            // Here we get both ::Label (LBB*) and ::Text symbols, and we only want the latter.
            let name = match (symbol.name.as_ref(), symbol.kind) {
                (Some(name), SymbolKind::Text) if !name.is_empty() => name,
                _ => continue,
            };

            let (p, f) =
                self.parse_program(section, program_section.clone(), name.clone(), symbol)?;
            let key = p.function_key();
            self.programs.insert(f.name.clone(), p);
            self.functions.insert(key, f);
        }
        Ok(())
    }

    fn parse_program(
        &self,
        section: &Section<'_>,
        program_section: ProgramSection,
        name: String,
        symbol: &Symbol,
    ) -> Result<(Program<'a>, Function), ParseError> {
        let Section {
            index: section_index,
            kind: _,
            address: section_address,
            name: _,
            data,
            size: _,
            relocations: _,
        } = section;
        let &SectionIndex(section_number) = section_index;
        let Symbol {
            index: symbol_index,
            section_index: _,
            name: symbol_name,
            address,
            size,
            is_definition: _,
            kind: _,
            is_weak: _,
        } = symbol;
        let range =
            symbol_range(*address, *size, *section_address, data.len()).ok_or_else(|| {
                ParseError::InvalidSymbol {
                    index: *symbol_index,
                    name: symbol_name.clone(),
                }
            })?;
        let range @ Range {
            start: offset,
            end: _,
        } = range;
        let (func_info, line_info, func_info_rec_size, line_info_rec_size) =
            get_func_and_line_info(self.btf_ext.as_ref(), symbol, section, offset, true);
        let instructions = copy_instructions(&data[range])?;

        let function = Function {
            name,
            address: *address,
            section_index: *section_index,
            section_offset: offset,
            instructions,
            func_info,
            line_info,
            func_info_rec_size,
            line_info_rec_size,
        };

        Ok((
            Program {
                license: self.license.clone(),
                kernel_version: self.kernel_version,
                section: program_section,
                section_index: section_number,
                address: *address,
            },
            function,
        ))
    }

    fn parse_text_section(&mut self, section: Section<'_>) -> Result<(), ParseError> {
        let Section {
            index,
            kind: _,
            address: section_address,
            name: _,
            data,
            size: _,
            relocations,
        } = &section;
        let &SectionIndex(section_number) = index;
        let mut symbols_by_address = HashMap::new();
        for sym in self.symbol_table.values() {
            let Symbol {
                index: _,
                section_index,
                name: _,
                address,
                size: _,
                is_definition,
                kind,
                is_weak: _,
            } = sym;
            if *is_definition && *kind == SymbolKind::Text && *section_index == Some(section_number)
            {
                match symbols_by_address.entry(*address) {
                    std::collections::hash_map::Entry::Occupied(entry) => {
                        return Err(ParseError::SymbolTableConflict {
                            section_index: section_number,
                            address: *entry.key(),
                        });
                    }
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(sym);
                    }
                }
            }
        }

        let mut offset = 0;
        while offset < data.len() {
            let address = section_address
                .checked_add(offset as u64)
                .ok_or(ParseError::InvalidProgramCode)?;
            let sym = symbols_by_address
                .get(&address)
                .ok_or(ParseError::UnknownSymbol {
                    section_index: section_number,
                    address,
                })?;
            let Symbol {
                index: symbol_index,
                section_index: _,
                name,
                address: _,
                size,
                is_definition: _,
                kind: _,
                is_weak: _,
            } = sym;
            let range = symbol_range(address, *size, *section_address, data.len())
                .filter(|range| !range.is_empty())
                .ok_or_else(|| ParseError::InvalidSymbol {
                    index: *symbol_index,
                    name: name.clone(),
                })?;
            let name = name.clone().ok_or(ParseError::InvalidSymbol {
                index: *symbol_index,
                name: None,
            })?;
            let range @ Range {
                start: _,
                end: next_offset,
            } = range;
            let instructions = copy_instructions(&data[range])?;

            let (func_info, line_info, func_info_rec_size, line_info_rec_size) =
                get_func_and_line_info(self.btf_ext.as_ref(), sym, &section, offset, false);

            self.functions.insert(
                (section_number, address),
                Function {
                    address,
                    name,
                    section_index: *index,
                    section_offset: offset,
                    instructions,
                    func_info,
                    line_info,
                    func_info_rec_size,
                    line_info_rec_size,
                },
            );

            offset = next_offset;
        }

        if !relocations.is_empty() {
            self.relocations.insert(
                *index,
                relocations
                    .iter()
                    .copied()
                    .map(|rel| {
                        let Relocation {
                            offset,
                            size: _,
                            symbol_index: _,
                        } = rel;
                        (offset, rel)
                    })
                    .collect(),
            );
        }

        Ok(())
    }

    fn parse_btf_maps(&mut self, section: &Section<'_>) -> Result<(), ParseError> {
        if self.btf.is_none() {
            return Err(ParseError::NoBTF);
        }
        let btf = self.btf.as_ref().unwrap();
        let maps: HashMap<&String, usize> = self
            .symbols_by_section
            .get(&section.index)
            .ok_or_else(|| ParseError::NoSymbolsForSection {
                section_name: section.name.to_owned(),
            })?
            .iter()
            .filter_map(|s| {
                let symbol = &self.symbol_table[s];
                symbol.name.as_ref().map(|name| (name, symbol.index))
            })
            .collect();

        for t in btf.types() {
            if let BtfType::DataSec(datasec) = &t {
                let type_name = btf.type_name(t)?;
                if type_name == section.name {
                    // each btf_var_secinfo contains a map
                    for info in &datasec.entries {
                        let (map_name, def, inner_def) = parse_btf_map_def(btf, info)?;
                        let symbol_index =
                            maps.get(&map_name)
                                .ok_or_else(|| ParseError::SymbolNotFound {
                                    name: map_name.clone(),
                                })?;
                        self.maps.insert(
                            map_name,
                            Map::Btf(BtfMap {
                                def,
                                inner_def,
                                section_index: section.index.0,
                                symbol_index: *symbol_index,
                                data: Vec::new(),
                            }),
                        );
                    }
                }
            }
        }
        Ok(())
    }

    // Parses multiple map definition contained in a single `maps` section (which is
    // different from `.maps` which is used for BTF). We can tell where each map is
    // based on the symbol table.
    fn parse_maps_section<'symbols, I: Iterator<Item = &'symbols usize>>(
        &self,
        maps: &mut HashMap<String, Map>,
        section: &Section<'_>,
        symbols: I,
    ) -> Result<(), ParseError> {
        let Section {
            index: SectionIndex(section_index),
            kind,
            address: section_address,
            name: section_name,
            data,
            size: _,
            relocations: _,
        } = section;
        let mut have_symbols = false;
        // each symbol in the section is a separate map
        for i in symbols {
            let sym = self
                .symbol_table
                .get(i)
                .ok_or_else(|| ParseError::SymbolNotFound {
                    name: i.to_string(),
                })?;
            let Symbol {
                index: symbol_index,
                section_index: _,
                name,
                address,
                size,
                is_definition: _,
                kind: _,
                is_weak: _,
            } = sym;
            let name = name
                .as_ref()
                .ok_or(ParseError::MapSymbolNameNotFound { i: *i })?;
            let range = symbol_range(*address, *size, *section_address, data.len())
                .ok_or_else(|| ParseError::InvalidMapDefinition { name: name.clone() })?;
            let def = parse_map_def(name, &data[range], self.endianness)?;
            maps.insert(
                name.clone(),
                Map::Legacy(LegacyMap {
                    section_index: *section_index,
                    section_kind: *kind,
                    symbol_index: Some(*symbol_index),
                    def,
                    inner_def: None,
                    data: Vec::new(),
                }),
            );
            have_symbols = true;
        }
        if !have_symbols {
            return Err(ParseError::NoSymbolsForSection {
                section_name: (*section_name).to_owned(),
            });
        }

        Ok(())
    }

    /// Parses a `.struct_ops` or `.struct_ops.link` section into a [`Map::StructOps`] entry.
    ///
    /// These sections contain the initializer data for a kernel struct (e.g.,
    /// `sched_ext_ops`). The struct type name is resolved from BTF by following
    /// the section's VAR type to its underlying STRUCT type.
    fn parse_struct_ops_section(&mut self, section: &Section<'_>) -> Result<(), ParseError> {
        let btf = self.btf.as_ref().ok_or(ParseError::NoBTF)?;
        let auto_attach = section.kind == EbpfSectionKind::StructOpsLink;
        // Static variables in different sections may share a name. Prefer the
        // section's DATASEC membership over an unscoped VAR name lookup.
        let mut section_vars = None;
        for ty in btf.types() {
            if let BtfType::DataSec(datasec) = ty
                && btf.type_name(ty)? == section.name
            {
                section_vars = Some(
                    datasec
                        .entries
                        .iter()
                        .map(|entry| btf.type_by_id(entry.btf_type))
                        .collect::<Result<Vec<_>, _>>()?,
                );
                break;
            }
        }
        let vars = section_vars.unwrap_or_else(|| btf.types().collect());

        // Find the symbol for this section to get the struct name
        let syms = self.symbols_by_section.get(&section.index).ok_or_else(|| {
            ParseError::NoSymbolsForSection {
                section_name: section.name.to_string(),
            }
        })?;

        for symbol_index in syms {
            let symbol = self
                .symbol_table
                .get(symbol_index)
                .expect("all symbols in symbols_by_section are also in symbol_table");

            let name = match symbol.name.as_ref() {
                Some(name) if !name.is_empty() && symbol.kind == SymbolKind::Data => name,
                _ => continue,
            };

            let invalid_symbol = || ParseError::InvalidSymbol {
                index: *symbol_index,
                name: symbol.name.clone(),
            };
            let mut struct_type_id = None;
            for &ty in &vars {
                if let BtfType::Var(var) = ty
                    && btf.type_name(ty)? == *name
                {
                    if struct_type_id.is_some() {
                        return Err(ParseError::InvalidMapDefinition { name: name.clone() });
                    }
                    struct_type_id = Some(btf.resolve_type(var.btf_type)?);
                }
            }
            let struct_type_id = struct_type_id
                .ok_or_else(|| ParseError::InvalidMapDefinition { name: name.clone() })?;
            let struct_type = btf.type_by_id(struct_type_id)?;
            let BtfType::Struct(local_struct) = struct_type else {
                return Err(BtfError::UnexpectedBtfType {
                    type_id: struct_type_id,
                }
                .into());
            };
            let struct_type_name = btf.type_name(struct_type)?.to_string();
            if struct_type_name.is_empty() {
                return Err(ParseError::InvalidMapDefinition { name: name.clone() });
            }

            // ELF symbol addresses include the section address. Never truncate or
            // substitute the whole section for a malformed initializer range.
            let start = symbol
                .address
                .checked_sub(section.address)
                .ok_or_else(invalid_symbol)?;
            let end = start.checked_add(symbol.size).ok_or_else(invalid_symbol)?;
            let data = usize::try_from(start)
                .ok()
                .zip(usize::try_from(end).ok())
                .and_then(|(start, end)| section.data.get(start..end))
                .filter(|_| symbol.size != 0 && symbol.size == u64::from(local_struct.size))
                .ok_or_else(invalid_symbol)?
                .to_vec();

            let mut relocations = BTreeMap::new();
            for rel in &section.relocations {
                if !(start..end).contains(&rel.offset) {
                    continue;
                }
                // BPF callback pointers occupy eight bytes in the initializer.
                if rel.size != 64
                    || rel
                        .offset
                        .checked_add(8)
                        .is_none_or(|end_offset| end_offset > end)
                {
                    return Err(invalid_symbol());
                }
                let target = self
                    .symbol_table
                    .get(&rel.symbol_index)
                    .ok_or_else(invalid_symbol)?;
                let target_name = target
                    .name
                    .as_ref()
                    .filter(|name| !name.is_empty())
                    .filter(|_| {
                        target.kind == SymbolKind::Text
                            && target.is_definition
                            && target.section_index.is_some()
                    })
                    .ok_or_else(invalid_symbol)?;
                let offset =
                    u32::try_from(rel.offset - start).map_err(|_error| invalid_symbol())?;
                // We retain callback symbols, not function interior addresses.
                // A nonzero implicit addend cannot be represented by that model.
                if data[offset as usize..offset as usize + 8]
                    .iter()
                    .any(|&byte| byte != 0)
                {
                    return Err(invalid_symbol());
                }
                if relocations.insert(offset, target_name.clone()).is_some() {
                    return Err(invalid_symbol());
                }
            }

            self.maps.insert(
                name.clone(),
                Map::StructOps(maps::StructOpsMap {
                    section_index: section.index.0,
                    symbol_index: *symbol_index,
                    struct_type_name,
                    btf: btf.clone(),
                    struct_type_id,
                    relocations,
                    endianness: self.endianness,
                    data,
                    auto_attach,
                }),
            );
        }

        Ok(())
    }

    fn parse_section(&mut self, section: Section<'_>) -> Result<(), ParseError> {
        self.section_infos
            .insert(section.name.to_owned(), (section.index, section.size));
        match section.kind {
            EbpfSectionKind::Data | EbpfSectionKind::Rodata | EbpfSectionKind::Bss => {
                let map = parse_data_map_section(&section)?;
                self.maps.insert(section.name.to_owned(), map);
            }
            EbpfSectionKind::Text => self.parse_text_section(section)?,
            EbpfSectionKind::Btf => self.parse_btf(&section)?,
            EbpfSectionKind::BtfExt => self.parse_btf_ext(&section)?,
            EbpfSectionKind::BtfMaps => self.parse_btf_maps(&section)?,
            EbpfSectionKind::Maps => {
                // take out self.maps so we can borrow the iterator below
                // without cloning or collecting
                let mut maps = mem::take(&mut self.maps);

                // extract the symbols for the .maps section, we'll need them
                // during parsing
                let symbols = self
                    .symbols_by_section
                    .get(&section.index)
                    .ok_or_else(|| ParseError::NoSymbolsForSection {
                        section_name: section.name.to_owned(),
                    })?
                    .iter();

                let res = self.parse_maps_section(&mut maps, &section, symbols);

                // put the maps back
                self.maps = maps;

                res?
            }
            EbpfSectionKind::Program => {
                self.parse_programs(&section)?;
                if !section.relocations.is_empty() {
                    self.relocations.insert(
                        section.index,
                        section
                            .relocations
                            .into_iter()
                            .map(|rel| (rel.offset, rel))
                            .collect(),
                    );
                }
            }
            EbpfSectionKind::StructOps | EbpfSectionKind::StructOpsLink => {
                self.parse_struct_ops_section(&section)?;
            }
            EbpfSectionKind::Undefined | EbpfSectionKind::License | EbpfSectionKind::Version => {}
        }

        Ok(())
    }

    /// Sanitizes BPF functions.
    pub fn sanitize_functions(&mut self, probe_read_kernel_supported: impl FnOnce() -> bool) {
        // Checking whether the kernel supports the address-space-specific probe-read
        // helpers can require loading a small BPF program. Defer the check until the
        // sanitization encounters a call to one of those helpers, then reuse the result.
        let support = LazyCell::new(probe_read_kernel_supported);
        let probe_read_kernel_supported = || *support;

        for function in self.functions.values_mut() {
            function.sanitize(&probe_read_kernel_supported);
        }
    }
}

fn insn_is_helper_call(ins: bpf_insn) -> bool {
    let klass = u32::from(ins.code & 0x07);
    let op = u32::from(ins.code & 0xF0);
    let src = u32::from(ins.code & 0x08);

    klass == BPF_JMP && op == BPF_CALL && src == BPF_K && ins.src_reg() == 0 && ins.dst_reg() == 0
}

impl Function {
    fn sanitize(&mut self, probe_read_kernel_supported: &impl Fn() -> bool) {
        const BPF_FUNC_PROBE_READ_KERNEL: i32 = bpf_func_id::BPF_FUNC_probe_read_kernel as i32;
        const BPF_FUNC_PROBE_READ_USER: i32 = bpf_func_id::BPF_FUNC_probe_read_user as i32;
        const BPF_FUNC_PROBE_READ: i32 = bpf_func_id::BPF_FUNC_probe_read as i32;
        const BPF_FUNC_PROBE_READ_KERNEL_STR: i32 =
            bpf_func_id::BPF_FUNC_probe_read_kernel_str as i32;
        const BPF_FUNC_PROBE_READ_USER_STR: i32 = bpf_func_id::BPF_FUNC_probe_read_user_str as i32;
        const BPF_FUNC_PROBE_READ_STR: i32 = bpf_func_id::BPF_FUNC_probe_read_str as i32;

        for inst in &mut self.instructions {
            if !insn_is_helper_call(*inst) {
                continue;
            }

            let fallback = match inst.imm {
                BPF_FUNC_PROBE_READ_KERNEL | BPF_FUNC_PROBE_READ_USER => BPF_FUNC_PROBE_READ,
                BPF_FUNC_PROBE_READ_KERNEL_STR | BPF_FUNC_PROBE_READ_USER_STR => {
                    BPF_FUNC_PROBE_READ_STR
                }
                _ => continue,
            };
            if !probe_read_kernel_supported() {
                inst.imm = fallback;
            }
        }
    }
}

/// Errors caught during parsing the object file
#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    /// The ELF data of the object file could not be parsed.
    #[error("error parsing ELF data")]
    ElfError(#[source] object::read::Error),

    /// Error parsing BTF object
    #[error("BTF error")]
    BtfError(#[from] BtfError),

    /// The license section does not contain a valid C string.
    #[error("invalid license `{data:?}`: {source}")]
    InvalidLicense {
        /// The original license section bytes.
        data: Vec<u8>,
        /// The error validating the C string.
        source: FromBytesWithNulError,
    },

    /// The `version` section must contain exactly four bytes.
    #[error("invalid kernel version `{data:?}`")]
    InvalidKernelVersion {
        /// The raw contents of the `version` section.
        data: Vec<u8>,
    },

    /// The section at the given index could not be parsed.
    #[error("error parsing section with index {index}")]
    SectionError {
        /// The index of the section that failed to parse.
        index: usize,
        /// The underlying parsing error.
        #[source]
        error: object::read::Error,
    },

    /// The symbol at the given index could not be parsed.
    #[error("error parsing symbol with index {index}")]
    SymbolError {
        /// The index of the symbol that failed to parse.
        index: usize,
        /// The underlying parsing error.
        #[source]
        error: object::read::Error,
    },

    /// A relocation refers to a target that is not supported.
    #[error("unsupported relocation target")]
    UnsupportedRelocationTarget,

    /// A program section name could not be parsed into a known section type.
    #[error("invalid program section `{section}`")]
    InvalidProgramSection {
        /// The section name that could not be parsed.
        section: String,
    },

    /// The instruction bytes end with a partial BPF instruction.
    #[error("invalid program code")]
    InvalidProgramCode,

    /// The definition of the named map could not be parsed.
    #[error("error parsing map `{name}`")]
    InvalidMapDefinition {
        /// The name of the map whose definition failed to parse.
        name: String,
    },

    /// A zero-initialized map exceeds the remaining per-object BSS budget.
    #[error("BSS map `{name}` needs {size} bytes but only {remaining} remain in the object budget")]
    BssSizeLimit {
        /// The name of the map.
        name: String,
        /// The number of bytes requested.
        size: u64,
        /// The remaining per-object budget.
        remaining: u64,
    },

    /// Allocating the backing bytes for a zero-initialized map failed.
    #[error("allocating {size} bytes for BSS map `{name}`: {source}")]
    BssAllocation {
        /// The name of the map.
        name: String,
        /// The number of bytes requested.
        size: usize,
        /// The allocation error.
        source: std::collections::TryReserveError,
    },

    /// A legacy map declares an unsupported pinning mode.
    #[error("invalid pinning mode for map `{name}`: {source}")]
    InvalidMapPinning {
        /// Name of the map.
        name: String,
        /// The unsupported mode.
        source: maps::PinningError,
    },

    /// Two or more symbols in the same section share the same address.
    #[error("two or more symbols in section `{section_index}` have the same address {address:#X}")]
    SymbolTableConflict {
        /// The index of the section containing the conflicting symbols.
        section_index: usize,
        /// The address shared by the conflicting symbols.
        address: u64,
    },

    /// While parsing a text section, no symbol starts at the address of the
    /// next instruction.
    #[error("unknown symbol in section `{section_index}` at address {address:#X}")]
    UnknownSymbol {
        /// The index of the text section being parsed.
        section_index: usize,
        /// The address in the section at which no symbol was found.
        address: u64,
    },

    /// A symbol in the symbol table is invalid.
    #[error("invalid symbol, index `{index}` name: {}", .name.as_deref().unwrap_or("[unknown]"))]
    InvalidSymbol {
        /// The index of the symbol in the symbol table.
        index: usize,
        /// The name of the symbol, if one is available.
        name: Option<String>,
    },

    /// Global data could not be patched into a map, either because the size of
    /// the provided data does not match the symbol's size, or because the
    /// symbol's address range lies outside the map's data.
    #[error("symbol {name} has size `{sym_size}`, but provided data is of size `{data_size}`")]
    InvalidGlobalData {
        /// The name of the symbol.
        name: String,
        /// The size declared by the symbol.
        sym_size: u64,
        /// The size of the data provided to patch the symbol with.
        data_size: usize,
    },

    /// A symbol required by a lookup was missing from the relevant symbol set.
    #[error("symbol with name {name} not found in the symbols table")]
    SymbolNotFound {
        /// The name or index used to look up the missing symbol.
        name: String,
    },

    /// No map was found for the section at the given index.
    #[error("map for section with index {index} not found")]
    MapNotFound {
        /// The index of the section.
        index: usize,
    },

    /// A symbol in the `maps` section has no name.
    #[error("the map number {i} in the `maps` section doesn't have a symbol name")]
    MapSymbolNameNotFound {
        /// The index of the unnamed symbol in the symbol table.
        i: usize,
    },

    /// The named section does not contain any symbols.
    #[error("no symbols found in the {section_name} section")]
    NoSymbolsForSection {
        /// The name of the section.
        section_name: String,
    },

    /// No BTF parsed for object
    #[error("no BTF parsed for object")]
    NoBTF,
}

/// Invalid bindings to the bpf type from the parsed/received value.
pub struct InvalidTypeBinding<T> {
    /// The value parsed/received.
    pub value: T,
}

/// The kind of an ELF section.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum EbpfSectionKind {
    /// Undefined
    Undefined,
    /// `maps`
    Maps,
    /// `.maps`
    BtfMaps,
    /// A program section
    Program,
    /// `.data`
    Data,
    /// `.rodata`
    Rodata,
    /// `.bss`
    Bss,
    /// `.text`
    Text,
    /// `.BTF`
    Btf,
    /// `.BTF.ext`
    BtfExt,
    /// `license`
    License,
    /// `version`
    Version,
    /// `.struct_ops`
    StructOps,
    /// `.struct_ops.link`
    StructOpsLink,
}

impl EbpfSectionKind {
    fn from_name(name: &str) -> Self {
        if name.starts_with("license") {
            Self::License
        } else if name.starts_with("version") {
            Self::Version
        } else if name.starts_with("maps") {
            Self::Maps
        } else if name.starts_with(".maps") {
            Self::BtfMaps
        } else if name.starts_with(".text") {
            Self::Text
        } else if name.starts_with(".bss") {
            Self::Bss
        } else if name.starts_with(".data") {
            Self::Data
        } else if name.starts_with(".rodata") {
            Self::Rodata
        } else if name == ".BTF" {
            Self::Btf
        } else if name == ".BTF.ext" {
            Self::BtfExt
        } else if name.starts_with(".struct_ops.link") {
            Self::StructOpsLink
        } else if name.starts_with(".struct_ops") {
            Self::StructOps
        } else {
            Self::Undefined
        }
    }
}

#[derive(Debug)]
struct Section<'a> {
    index: SectionIndex,
    kind: EbpfSectionKind,
    address: u64,
    name: &'a str,
    data: &'a [u8],
    size: u64,
    relocations: Vec<Relocation>,
}

impl<'a> TryFrom<&'a ObjSection<'_, '_>> for Section<'a> {
    type Error = ParseError;

    fn try_from(section: &'a ObjSection<'_, '_>) -> Result<Self, ParseError> {
        let index = section.index();
        let map_err = |error| ParseError::SectionError {
            index: index.0,
            error,
        };
        let name = section.name().map_err(map_err)?;
        let kind = match EbpfSectionKind::from_name(name) {
            EbpfSectionKind::Undefined => {
                if section.kind() == SectionKind::Text && section.size() > 0 {
                    EbpfSectionKind::Program
                } else {
                    EbpfSectionKind::Undefined
                }
            }
            k => k,
        };
        Ok(Section {
            index,
            kind,
            address: section.address(),
            name,
            data: section.data().map_err(map_err)?,
            size: section.size(),
            relocations: section
                .relocations()
                .map(|(offset, r)| {
                    if matches!(
                        kind,
                        EbpfSectionKind::StructOps | EbpfSectionKind::StructOpsLink
                    ) && r.addend() != 0
                    {
                        return Err(ParseError::InvalidMapDefinition {
                            name: name.to_owned(),
                        });
                    }
                    Ok(Relocation {
                        symbol_index: match r.target() {
                            RelocationTarget::Symbol(index) => index.0,
                            _ => return Err(ParseError::UnsupportedRelocationTarget),
                        },
                        offset,
                        // object does not yet decode R_BPF_64_ABS64 (2), which
                        // clang emits for pointers in struct ops initializers.
                        size: if matches!(
                            kind,
                            EbpfSectionKind::StructOps | EbpfSectionKind::StructOpsLink
                        ) && matches!(
                            r.flags(),
                            object::RelocationFlags::Elf {
                                r_type: object::elf::RelocationType(2)
                            }
                        ) {
                            64
                        } else {
                            r.size()
                        },
                    })
                })
                .collect::<Result<Vec<_>, _>>()?,
        })
    }
}

fn parse_license(data: &[u8]) -> Result<&CStr, ParseError> {
    CStr::from_bytes_with_nul(data).map_err(|source| ParseError::InvalidLicense {
        data: data.to_vec(),
        source,
    })
}

fn parse_version(data: &[u8], endianness: Endianness) -> Result<Option<u32>, ParseError> {
    let data = data
        .try_into()
        .map_err(
            |std::array::TryFromSliceError { .. }| ParseError::InvalidKernelVersion {
                data: data.to_vec(),
            },
        )?;

    let v = endianness.read_u32(data);

    Ok(if v == KERNEL_VERSION_ANY {
        None
    } else {
        Some(v)
    })
}

// Gets an integer value from a BTF map definition K/V pair.
// type_id should be a PTR to an ARRAY.
// the value is encoded in the array nr_elems field.
fn get_map_field(btf: &Btf, type_id: u32) -> Result<u32, BtfError> {
    let pty = match &btf.type_by_id(type_id)? {
        BtfType::Ptr(pty) => pty,
        other => {
            return Err(BtfError::UnexpectedBtfType {
                type_id: other.btf_type().unwrap_or(0),
            });
        }
    };
    let arr = match &btf.type_by_id(pty.btf_type)? {
        BtfType::Array(Array { array, .. }) => array,
        other => {
            return Err(BtfError::UnexpectedBtfType {
                type_id: other.btf_type().unwrap_or(0),
            });
        }
    };
    Ok(arr.len)
}

// Parse '.bss' '.data' and '.rodata' sections. These sections are arrays of
// bytes and are relocated based on their section index.
fn parse_data_map_section(section: &Section<'_>) -> Result<Map, ParseError> {
    let Section {
        index: SectionIndex(section_index),
        kind,
        address: _,
        name,
        data,
        size,
        relocations: _,
    } = section;
    let (def, data) = match kind {
        EbpfSectionKind::Data | EbpfSectionKind::Rodata => {
            let def = bpf_map_def {
                map_type: BPF_MAP_TYPE_ARRAY as u32,
                key_size: size_of::<u32>() as u32,
                // We need to use section.size here since
                // .bss will always have data.len() == 0
                value_size: *size as u32,
                max_entries: 1,
                map_flags: if *kind == EbpfSectionKind::Rodata {
                    BPF_F_RDONLY_PROG
                } else {
                    0
                },
                ..Default::default()
            };
            (def, data.to_vec())
        }
        EbpfSectionKind::Bss => {
            let def = bpf_map_def {
                map_type: BPF_MAP_TYPE_ARRAY as u32,
                key_size: size_of::<u32>() as u32,
                value_size: *size as u32,
                max_entries: 1,
                map_flags: 0,
                ..Default::default()
            };
            // Object::parse checks the aggregate BSS limit before parsing
            // map sections. That limit fits in usize on supported targets.
            let size = *size as usize;
            let mut data = Vec::new();
            data.try_reserve_exact(size)
                .map_err(|source| ParseError::BssAllocation {
                    name: (*name).to_owned(),
                    size,
                    source,
                })?;
            data.resize(size, 0);
            (def, data)
        }
        #[expect(clippy::unreachable, reason = "unexpected section kind")]
        kind => {
            unreachable!("unexpected section kind: {kind:?}")
        }
    };
    Ok(Map::Legacy(LegacyMap {
        section_index: *section_index,
        section_kind: *kind,
        // Data maps don't require symbols to be relocated
        symbol_index: None,
        def,
        inner_def: None,
        data,
    }))
}

fn symbol_range(address: u64, size: u64, base: u64, len: usize) -> Option<Range<usize>> {
    let start = address.checked_sub(base)?;
    let start = match usize::try_from(start) {
        Ok(start) => start,
        Err(std::num::TryFromIntError { .. }) => return None,
    };
    let size = match usize::try_from(size) {
        Ok(size) => size,
        Err(std::num::TryFromIntError { .. }) => return None,
    };
    let end = start.checked_add(size)?;
    (end <= len).then_some(start..end)
}

fn parse_map_def(
    name: &str,
    data: &[u8],
    endianness: Endianness,
) -> Result<bpf_map_def, ParseError> {
    let (words, _) = data.as_chunks::<{ size_of::<u32>() }>();
    let [
        map_type,
        key_size,
        value_size,
        max_entries,
        map_flags,
        optional @ ..,
    ] = words
    else {
        return Err(ParseError::InvalidMapDefinition {
            name: name.to_owned(),
        });
    };
    // Short legacy definitions omit the optional ID and pinning fields.
    let zero = [0; size_of::<u32>()];
    let (id, pinning) = match optional {
        [id, pinning, ..] => (id, pinning),
        [id] => (id, &zero),
        [] => (&zero, &zero),
    };
    let pinning = endianness.read_u32(*pinning);
    let pinning =
        PinningType::try_from(pinning).map_err(|source| ParseError::InvalidMapPinning {
            name: name.to_owned(),
            source,
        })?;
    Ok(bpf_map_def {
        map_type: endianness.read_u32(*map_type),
        key_size: endianness.read_u32(*key_size),
        value_size: endianness.read_u32(*value_size),
        max_entries: endianness.read_u32(*max_entries),
        map_flags: endianness.read_u32(*map_flags),
        id: endianness.read_u32(*id),
        pinning,
    })
}

fn parse_btf_map_def(
    btf: &Btf,
    info: &DataSecEntry,
) -> Result<(String, BtfMapDef, Option<BtfMapDef>), BtfError> {
    let ty = match btf.type_by_id(info.btf_type)? {
        BtfType::Var(var) => var,
        other => {
            return Err(BtfError::UnexpectedBtfType {
                type_id: other.btf_type().unwrap_or(0),
            });
        }
    };
    let map_name = btf.string_at(ty.name_offset)?;

    let root_type = btf.resolve_type(ty.btf_type)?;
    let s = match btf.type_by_id(root_type)? {
        BtfType::Struct(s) => s,
        other => {
            return Err(BtfError::UnexpectedBtfType {
                type_id: other.btf_type().unwrap_or(0),
            });
        }
    };

    let (map_def, inner_def) = parse_btf_map_struct(btf, s, &map_name, false)?;
    Ok((map_name.to_string(), map_def, inner_def))
}

/// Parses BTF struct members into a map definition.
///
/// When `is_inner` is true, rejects `values` and `pinning` fields, matching
/// libbpf behavior for inner map definitions.
fn parse_btf_map_struct(
    btf: &Btf,
    s: &Struct,
    map_name: &str,
    is_inner: bool,
) -> Result<(BtfMapDef, Option<BtfMapDef>), BtfError> {
    let mut map_def = BtfMapDef::default();
    let mut inner_map_def = None;

    for m in &s.members {
        match btf.string_at(m.name_offset)?.as_ref() {
            "type" => {
                map_def.map_type = get_map_field(btf, m.btf_type)?;
            }
            "key" => {
                if let BtfType::Ptr(pty) = btf.type_by_id(m.btf_type)? {
                    let t = pty.btf_type;
                    map_def.key_size = btf.type_size(t)? as u32;
                    map_def.btf_key_type_id = t;
                } else {
                    return Err(BtfError::UnexpectedBtfType {
                        type_id: m.btf_type,
                    });
                }
            }
            "key_size" => {
                map_def.key_size = get_map_field(btf, m.btf_type)?;
            }
            "value" => {
                if let BtfType::Ptr(pty) = btf.type_by_id(m.btf_type)? {
                    let t = pty.btf_type;
                    map_def.value_size = btf.type_size(t)? as u32;
                    map_def.btf_value_type_id = t;
                } else {
                    return Err(BtfError::UnexpectedBtfType {
                        type_id: m.btf_type,
                    });
                }
            }
            "value_size" => {
                map_def.value_size = get_map_field(btf, m.btf_type)?;
            }
            "max_entries" => {
                map_def.max_entries = get_map_field(btf, m.btf_type)?;
            }
            "map_flags" => {
                map_def.map_flags = get_map_field(btf, m.btf_type)?;
            }
            "map_extra" => {
                map_def.map_extra = get_map_field(btf, m.btf_type)?.into();
            }
            "pinning" => {
                if is_inner {
                    return Err(BtfError::InnerMapCannotBePinned {
                        name: map_name.to_owned(),
                    });
                }
                let pinning = get_map_field(btf, m.btf_type)?;
                map_def.pinning = PinningType::try_from(pinning).unwrap_or_else(|_| {
                    debug!("{pinning} is not a valid pin type. using PIN_NONE");
                    PinningType::None
                });
            }
            "values" => {
                if is_inner {
                    return Err(BtfError::MultiLevelMapInMapNotSupported {
                        name: map_name.to_owned(),
                    });
                }
                // The inner map type is encoded as a zero-length array of pointers
                // to the inner struct, matching libbpf's parse_btf_map_def().
                let arr = match btf.type_by_id(m.btf_type)? {
                    BtfType::Array(Array { array, .. }) => array,
                    other => {
                        return Err(BtfError::UnexpectedBtfType {
                            type_id: other.btf_type().unwrap_or(0),
                        });
                    }
                };
                if arr.len != 0 {
                    return Err(BtfError::InvalidValuesSpec {
                        name: map_name.to_owned(),
                    });
                }
                let elem_type_id = btf.resolve_type(arr.element_type)?;
                let ptr = match btf.type_by_id(elem_type_id)? {
                    BtfType::Ptr(ptr) => ptr,
                    other => {
                        return Err(BtfError::UnexpectedBtfType {
                            type_id: other.btf_type().unwrap_or(0),
                        });
                    }
                };
                let inner_struct_id = btf.resolve_type(ptr.btf_type)?;
                let inner_s = match btf.type_by_id(inner_struct_id)? {
                    BtfType::Struct(s) => s,
                    other => {
                        return Err(BtfError::UnexpectedBtfType {
                            type_id: other.btf_type().unwrap_or(0),
                        });
                    }
                };
                let (inner_def, _) = parse_btf_map_struct(btf, inner_s, map_name, true)?;
                inner_map_def = Some(inner_def);
                // Map-of-maps value is always an fd (u32).
                map_def.value_size = size_of::<u32>() as u32;
            }
            other => {
                debug!("skipping unknown map section: {other}");
            }
        }
    }
    Ok((map_def, inner_map_def))
}

/// Parses a [`bpf_map_info`] into a [`Map`].
pub const fn parse_map_info(info: bpf_map_info, pinned: PinningType) -> Map {
    // Some BTF maps are keyless, for example bloom filters, and may only set
    // `btf_value_type_id`. Checking the value type avoids treating those maps
    // as legacy maps.
    if info.btf_value_type_id != 0 {
        Map::Btf(BtfMap {
            def: BtfMapDef {
                map_type: info.type_,
                key_size: info.key_size,
                value_size: info.value_size,
                max_entries: info.max_entries,
                map_flags: info.map_flags,
                map_extra: info.map_extra,
                pinning: pinned,
                btf_key_type_id: info.btf_key_type_id,
                btf_value_type_id: info.btf_value_type_id,
            },
            inner_def: None,
            section_index: 0,
            symbol_index: 0,
            data: Vec::new(),
        })
    } else {
        Map::Legacy(LegacyMap {
            def: bpf_map_def {
                map_type: info.type_,
                key_size: info.key_size,
                value_size: info.value_size,
                max_entries: info.max_entries,
                map_flags: info.map_flags,
                pinning: pinned,
                id: info.id,
            },
            inner_def: None,
            section_index: 0,
            symbol_index: None,
            section_kind: EbpfSectionKind::Undefined,
            data: Vec::new(),
        })
    }
}

/// Copies a block of eBPF instructions
pub fn copy_instructions(data: &[u8]) -> Result<Vec<bpf_insn>, ParseError> {
    let (chunks, tail) = data.as_chunks::<{ size_of::<bpf_insn>() }>();
    if !tail.is_empty() {
        return Err(ParseError::InvalidProgramCode);
    }
    let instructions = chunks
        .iter()
        .map(|d| unsafe { ptr::read_unaligned(d.as_ptr().cast()) })
        .collect::<Vec<_>>();
    Ok(instructions)
}

fn get_func_and_line_info(
    btf_ext: Option<&BtfExt>,
    symbol: &Symbol,
    section: &Section<'_>,
    offset: usize,
    rewrite_insn_off: bool,
) -> (FuncSecInfo, LineSecInfo, usize, usize) {
    btf_ext.map_or_default(|btf_ext| {
        let instruction_offset = (offset / INS_SIZE) as u32;
        let symbol_size_instructions = (symbol.size as usize / INS_SIZE) as u32;

        let mut func_info = btf_ext.func_info.get(section.name);
        func_info.func_info.retain_mut(|f| {
            let retain = f.insn_off == instruction_offset;
            if retain && rewrite_insn_off {
                f.insn_off = 0;
            }
            retain
        });

        let mut line_info = btf_ext.line_info.get(section.name);
        line_info
            .line_info
            .retain_mut(|l| match l.insn_off.checked_sub(instruction_offset) {
                None => false,
                Some(insn_off) => {
                    let retain = insn_off < symbol_size_instructions;
                    if retain && rewrite_insn_off {
                        l.insn_off = insn_off
                    }
                    retain
                }
            });
        (
            func_info,
            line_info,
            btf_ext.func_info_rec_size(),
            btf_ext.line_info_rec_size(),
        )
    })
}

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;
    use rstest::rstest;

    use super::*;
    use crate::{
        btf::BtfFeature,
        generated::{bpf_map_type::BPF_MAP_TYPE_BLOOM_FILTER, btf_ext_header},
    };

    const FAKE_INS_LEN: u64 = 8;

    fn fake_section<'a>(
        kind: EbpfSectionKind,
        name: &'a str,
        data: &'a [u8],
        index: Option<usize>,
    ) -> Section<'a> {
        let idx = index.unwrap_or(0);
        Section {
            index: SectionIndex(idx),
            kind,
            address: 0,
            name,
            data,
            size: data.len() as u64,
            relocations: Vec::new(),
        }
    }

    fn fake_ins() -> bpf_insn {
        bpf_insn {
            code: 0,
            _bitfield_1: bpf_insn::new_bitfield_1(0, 0),
            off: 0,
            imm: 0,
        }
    }

    fn fake_sym(obj: &mut Object<'_>, section_index: usize, address: u64, name: &str, size: u64) {
        let idx = obj.symbol_table.len();
        obj.symbol_table.insert(
            idx + 1,
            Symbol {
                index: idx + 1,
                section_index: Some(section_index),
                name: Some(name.to_string()),
                address,
                size,
                is_definition: false,
                kind: SymbolKind::Text,
                is_weak: false,
            },
        );
        obj.symbols_by_section
            .entry(SectionIndex(section_index))
            .or_default()
            .push(idx + 1);
    }

    fn bytes_of<T>(val: &T) -> &[u8] {
        // Safety: This is for testing only
        unsafe { crate::util::bytes_of(val) }
    }

    #[test]
    fn test_parse_map_info_keyless_btf_map() {
        let mut info = unsafe { mem::zeroed::<bpf_map_info>() };
        info.type_ = BPF_MAP_TYPE_BLOOM_FILTER as u32;
        info.value_size = 4;
        info.max_entries = 64;
        info.map_extra = 3;
        info.btf_value_type_id = 7;

        let map = parse_map_info(info, PinningType::None);
        assert_matches!(map, Map::Btf(m) => {
            assert_eq!(m.def.map_type, BPF_MAP_TYPE_BLOOM_FILTER as u32);
            assert_eq!(m.def.key_size, 0);
            assert_eq!(m.def.value_size, 4);
            assert_eq!(m.def.max_entries, 64);
            assert_eq!(m.def.map_extra, 3);
            assert_eq!(m.def.btf_key_type_id, 0);
            assert_eq!(m.def.btf_value_type_id, 7);
        });
    }

    #[test]
    fn test_parse_generic_error() {
        assert_matches!(Object::parse(&b"foo"[..]), Err(ParseError::ElfError(_)))
    }

    #[test]
    fn test_parse_invalid_symbol_name() {
        use std::error::Error as _;

        use object::{Architecture, BinaryFormat};

        let mut elf =
            object::write::Object::new(BinaryFormat::Elf, Architecture::Bpf, Endianness::Little);
        // 0xff can never appear in a valid UTF-8 symbol name.
        elf.add_file_symbol(vec![0xff]);
        let data = elf.write().unwrap();

        let err = Object::parse(&data).unwrap_err();
        assert_matches!(err, ParseError::SymbolError { index, error } => {
            assert_eq!(index, 1);
            let source = err.source().and_then(|source| source.downcast_ref());
            assert_eq!(source, Some(&error));
        });
    }

    #[test]
    fn test_ksym_without_elf_symbol() {
        use crate::btf::{DataSec, Var, VarLinkage};

        let mut obj = fake_obj();
        let btf = obj.btf.insert(Btf::new());
        // Declare init_task in .ksyms without a corresponding ELF symbol.
        let name = btf.add_string("init_task");
        let var = btf.add_type(BtfType::Var(Var::new(name, 0, VarLinkage::Extern)));
        let section = btf.add_string(".ksyms");
        let entries = vec![DataSecEntry {
            btf_type: var,
            offset: 0,
            size: 0,
        }];
        btf.add_type(BtfType::DataSec(DataSec::new(section, entries, 0)));

        assert_matches!(
            obj.collect_ksyms_from_btf(),
            Err(BtfError::SymbolNotFound { name }) => assert_eq!(name, "init_task")
        );
    }

    #[rstest]
    #[case::gpl(b"GPL\0", Ok(c"GPL"))]
    #[case::empty_license(b"\0", Ok(c""))]
    #[case::empty_section(b"", Err(FromBytesWithNulError::NotNulTerminated))]
    #[case::missing_terminator(b"GPL", Err(FromBytesWithNulError::NotNulTerminated))]
    #[case::interior_nul(b"GP\0L\0", Err(FromBytesWithNulError::InteriorNul { position: 2 }))]
    fn test_parse_license(
        #[case] data: &[u8],
        #[case] expected: Result<&CStr, FromBytesWithNulError>,
    ) {
        let result = parse_license(data).map_err(|error| match error {
            ParseError::InvalidLicense { data: raw, source } => {
                assert_eq!(raw, data);
                source
            }
            error => panic!("unexpected license error: {error:?}"),
        });
        assert_eq!(result, expected);
    }

    #[expect(
        clippy::big_endian_bytes,
        clippy::little_endian_bytes,
        reason = "that's the point"
    )]
    #[test]
    fn test_parse_version() {
        assert_matches!(
            parse_version(b"", Endianness::Little),
            Err(ParseError::InvalidKernelVersion { .. })
        );

        assert_matches!(
            parse_version(b"123", Endianness::Little),
            Err(ParseError::InvalidKernelVersion { .. })
        );

        assert_matches!(
            parse_version(&0xFFFF_FFFEu32.to_le_bytes(), Endianness::Little),
            Ok(None)
        );

        assert_matches!(
            parse_version(&0xFFFF_FFFEu32.to_be_bytes(), Endianness::Big),
            Ok(None)
        );

        assert_matches!(
            parse_version(&1234u32.to_le_bytes(), Endianness::Little),
            Ok(Some(1234))
        );
    }

    const NATIVE_ENDIANNESS: Endianness = if cfg!(target_endian = "little") {
        Endianness::Little
    } else {
        Endianness::Big
    };

    #[test]
    fn test_parse_map_def_error() {
        assert_matches!(
            parse_map_def("foo", &[], NATIVE_ENDIANNESS),
            Err(ParseError::InvalidMapDefinition { .. })
        );
    }

    #[test]
    fn test_parse_map_short() {
        let def = bpf_map_def {
            map_type: 1,
            key_size: 2,
            value_size: 3,
            max_entries: 4,
            map_flags: 5,
            id: 0,
            pinning: PinningType::None,
        };

        assert_eq!(
            parse_map_def(
                "foo",
                &bytes_of(&def)[..mem::offset_of!(bpf_map_def, id)],
                NATIVE_ENDIANNESS
            )
            .unwrap(),
            def
        );
    }

    #[test]
    fn test_parse_map_def() {
        let def = bpf_map_def {
            map_type: 1,
            key_size: 2,
            value_size: 3,
            max_entries: 4,
            map_flags: 5,
            id: 6,
            pinning: PinningType::ByName,
        };

        assert_eq!(
            parse_map_def("foo", bytes_of(&def), NATIVE_ENDIANNESS).unwrap(),
            def
        );
    }

    #[test]
    fn test_parse_map_def_with_padding() {
        let def = bpf_map_def {
            map_type: 1,
            key_size: 2,
            value_size: 3,
            max_entries: 4,
            map_flags: 5,
            id: 6,
            pinning: PinningType::ByName,
        };
        let mut buf = [0u8; 128];
        unsafe { ptr::write_unaligned(buf.as_mut_ptr().cast(), def) }

        assert_eq!(parse_map_def("foo", &buf, NATIVE_ENDIANNESS).unwrap(), def);
    }

    #[test]
    fn test_parse_map_data() {
        let map_data = b"map data";
        assert_matches!(
            parse_data_map_section(
                &fake_section(
                    EbpfSectionKind::Data,
                    ".bss",
                    map_data,
                    None,
                ),
            ),
            Ok(Map::Legacy(LegacyMap {
                section_index: 0,
                section_kind: EbpfSectionKind::Data,
                symbol_index: None,
                def: bpf_map_def {
                    map_type: _map_type,
                    key_size: 4,
                    value_size,
                    max_entries: 1,
                    map_flags: 0,
                    id: 0,
                    pinning: PinningType::None,
                },
                data,
                ..
            })) if data == map_data && value_size == map_data.len() as u32
        )
    }

    fn fake_obj() -> Object<'static> {
        Object::new(Endianness::Little, c"GPL".into(), None)
    }

    #[test]
    fn sanitizes_empty_btf_files_to_none() {
        let mut obj = fake_obj();

        let btf = Btf::new();
        let btf_bytes = btf.to_bytes();
        obj.parse_section(fake_section(EbpfSectionKind::Btf, ".BTF", &btf_bytes, None))
            .unwrap();

        const FUNC_INFO_LEN: u32 = 4;
        const LINE_INFO_LEN: u32 = 4;
        const CORE_RELO_LEN: u32 = 16;
        let ext_header = btf_ext_header {
            magic: 0xeb9f,
            version: 1,
            flags: 0,
            hdr_len: 24,
            func_info_off: 0,
            func_info_len: FUNC_INFO_LEN,
            line_info_off: FUNC_INFO_LEN,
            line_info_len: LINE_INFO_LEN,
            core_relo_off: FUNC_INFO_LEN + LINE_INFO_LEN,
            core_relo_len: CORE_RELO_LEN,
        };
        let btf_ext_bytes = bytes_of::<btf_ext_header>(&ext_header).to_vec();
        obj.parse_section(fake_section(
            EbpfSectionKind::BtfExt,
            ".BTF.ext",
            &btf_ext_bytes,
            None,
        ))
        .unwrap();

        let btf = obj
            .fixup_and_sanitize_btf(|| Some(|_: BtfFeature| false))
            .unwrap();
        assert!(btf.is_none());
    }

    #[test]
    fn test_parse_program_error() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", 1);
        assert_matches!(
            obj.parse_programs(&fake_section(
                EbpfSectionKind::Program,
                "kprobe/foo",
                &42u32.to_ne_bytes(),
                None,
            )),
            Err(ParseError::InvalidProgramCode)
        );
    }

    #[test]
    fn test_parse_program() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);

        obj.parse_programs(&fake_section(
            EbpfSectionKind::Program,
            "kprobe/foo",
            bytes_of(&fake_ins()),
            None,
        ))
        .unwrap();

        let prog_foo = &obj.programs["foo"];

        assert_matches!(prog_foo, Program {
            license,
            kernel_version: None,
            section: ProgramSection::KProbe,
            ..
        } => assert_eq!(license.to_str().unwrap(), "GPL"));

        assert_matches!(
            obj.functions.get(&prog_foo.function_key()),
            Some(Function {
                name,
                address: 0,
                section_index: SectionIndex(0),
                section_offset: 0,
                instructions,
            ..}) if name == "foo" && instructions.len() == 1
        )
    }

    #[test]
    fn test_parse_section_map() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", size_of::<bpf_map_def>() as u64);
        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Maps,
                "maps/foo",
                bytes_of(&bpf_map_def {
                    map_type: 1,
                    key_size: 2,
                    value_size: 3,
                    max_entries: 4,
                    map_flags: 5,
                    ..Default::default()
                }),
                None,
            )),
            Ok(())
        );
        assert!(obj.maps.contains_key("foo"));
    }

    #[test]
    fn test_parse_multiple_program_in_same_section() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);
        fake_sym(&mut obj, 0, FAKE_INS_LEN, "bar", FAKE_INS_LEN);

        let insns = [fake_ins(), fake_ins()];
        let data = bytes_of(&insns);

        obj.parse_programs(&fake_section(
            EbpfSectionKind::Program,
            "kprobe",
            data,
            None,
        ))
        .unwrap();

        let prog_foo = &obj.programs["foo"];
        let function_foo = &obj.functions[&prog_foo.function_key()];
        let prog_bar = &obj.programs["bar"];
        let function_bar = &obj.functions[&prog_bar.function_key()];

        assert_matches!(prog_foo, Program {
            license,
            kernel_version: None,
            section: ProgramSection::KProbe,
            ..
        } => assert_eq!(license.to_str().unwrap(), "GPL"));
        assert_matches!(
            function_foo,
            Function {
                name,
                address: 0,
                section_index: SectionIndex(0),
                section_offset: 0,
                instructions,
                ..
            }  if name == "foo" && instructions.len() == 1
        );

        assert_matches!(prog_bar, Program {
            license,
            kernel_version: None,
            section: ProgramSection::KProbe ,
            ..
        } => assert_eq!(license.to_str().unwrap(), "GPL"));
        assert_matches!(
            function_bar,
            Function {
                name,
                address: 8,
                section_index: SectionIndex(0),
                section_offset: 8,
                instructions,
                ..
            }  if name == "bar" && instructions.len() == 1
        );
    }

    #[rstest]
    fn test_parse_section_multiple_maps(
        #[values(Endianness::Little, Endianness::Big)] endianness: Endianness,
    ) {
        let mut obj = Object::new(endianness, c"GPL".into(), None);
        fake_sym(&mut obj, 0, 0, "foo", size_of::<bpf_map_def>() as u64);
        fake_sym(&mut obj, 0, 28, "bar", size_of::<bpf_map_def>() as u64);
        fake_sym(&mut obj, 0, 60, "baz", size_of::<bpf_map_def>() as u64);
        let def = &bpf_map_def {
            map_type: 1,
            key_size: 2,
            value_size: 3,
            max_entries: 4,
            map_flags: 5,
            ..Default::default()
        };
        let &bpf_map_def {
            map_type,
            key_size,
            value_size,
            max_entries,
            map_flags,
            id,
            pinning,
        } = def;
        let map_data = [
            map_type,
            key_size,
            value_size,
            max_entries,
            map_flags,
            id,
            pinning as u32,
        ]
        .map(|word| endianness.write_u32(word));
        let map_data = map_data.as_flattened();
        let mut buf = vec![];
        buf.extend_from_slice(map_data);
        buf.extend_from_slice(map_data);
        // throw in some padding
        buf.extend([0, 0, 0, 0]);
        buf.extend_from_slice(map_data);
        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Maps,
                "maps",
                buf.as_slice(),
                None
            )),
            Ok(())
        );
        assert!(obj.maps.contains_key("foo"));
        assert!(obj.maps.contains_key("bar"));
        assert!(obj.maps.contains_key("baz"));
        for map in obj.maps.values() {
            assert_matches!(map, Map::Legacy(m) => {
                assert_eq!(&m.def, def);
            })
        }
    }

    #[test]
    fn test_parse_section_data() {
        let mut obj = fake_obj();
        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Data,
                ".bss",
                b"map data",
                None
            )),
            Ok(())
        );
        assert!(obj.maps.contains_key(".bss"));

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Data,
                ".rodata",
                b"map data",
                None
            )),
            Ok(())
        );
        assert!(obj.maps.contains_key(".rodata"));

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Data,
                ".rodata.boo",
                b"map data",
                None
            )),
            Ok(())
        );
        assert!(obj.maps.contains_key(".rodata.boo"));

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Data,
                ".data",
                b"map data",
                None
            )),
            Ok(())
        );
        assert!(obj.maps.contains_key(".data"));

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Data,
                ".data.boo",
                b"map data",
                None
            )),
            Ok(())
        );
        assert!(obj.maps.contains_key(".data.boo"));
    }

    #[test]
    fn test_parse_section_kprobe() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "kprobe/foo",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("foo"),
            Some(Program {
                section: ProgramSection::KProbe,
                ..
            })
        );
    }

    #[rstest]
    #[case::uprobe_plain(
        "uprobe/foo",
        ProgramSection::UProbe { sleepable: false, multi: false }
    )]
    #[case::uprobe_sleepable(
        "uprobe.s/foo",
        ProgramSection::UProbe { sleepable: true, multi: false }
    )]
    #[case::uprobe_multi(
        "uprobe.multi/foo",
        ProgramSection::UProbe { sleepable: false, multi: true }
    )]
    #[case::uprobe_multi_sleepable(
        "uprobe.multi.s/foo",
        ProgramSection::UProbe { sleepable: true, multi: true }
    )]
    #[case::uretprobe_plain(
        "uretprobe/foo",
        ProgramSection::URetProbe { sleepable: false, multi: false }
    )]
    #[case::uretprobe_sleepable(
        "uretprobe.s/foo",
        ProgramSection::URetProbe { sleepable: true, multi: false }
    )]
    #[case::uretprobe_multi(
        "uretprobe.multi/foo",
        ProgramSection::URetProbe { sleepable: false, multi: true }
    )]
    #[case::uretprobe_multi_sleepable(
        "uretprobe.multi.s/foo",
        ProgramSection::URetProbe { sleepable: true, multi: true }
    )]
    fn test_parse_section_user_probe(
        #[case] section: &str,
        #[case] expected_section: ProgramSection,
    ) {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                section,
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        let program = obj.programs.remove("foo").unwrap();
        assert_matches!((program.section, expected_section),
            (
                ProgramSection::UProbe {
                    sleepable: actual_sleepable,
                    multi: actual_multi,
                },
                ProgramSection::UProbe { sleepable, multi },
            )
            | (
                ProgramSection::URetProbe {
                    sleepable: actual_sleepable,
                    multi: actual_multi,
                },
                ProgramSection::URetProbe { sleepable, multi },
            ) => assert_eq!((actual_sleepable, actual_multi), (sleepable, multi))
        );
    }

    #[test]
    fn test_parse_section_trace_point() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);
        fake_sym(&mut obj, 1, 0, "bar", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "tracepoint/foo",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("foo"),
            Some(Program {
                section: ProgramSection::TracePoint,
                ..
            })
        );

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "tp/foo/bar",
                bytes_of(&fake_ins()),
                Some(1),
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("bar"),
            Some(Program {
                section: ProgramSection::TracePoint,
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_socket_filter() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "socket/foo",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("foo"),
            Some(Program {
                section: ProgramSection::SocketFilter,
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_xdp() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "xdp",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("foo"),
            Some(Program {
                section: ProgramSection::Xdp { frags: false, .. },
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_xdp_frags() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "xdp.frags",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("foo"),
            Some(Program {
                section: ProgramSection::Xdp { frags: true, .. },
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_sk_reuseport() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "sk_reuseport",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("foo"),
            Some(Program {
                section: ProgramSection::SkReuseport {
                    attach_type: SkReuseportAttachType::Select,
                },
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_sk_reuseport_migrate() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "sk_reuseport/migrate",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("foo"),
            Some(Program {
                section: ProgramSection::SkReuseport {
                    attach_type: SkReuseportAttachType::SelectOrMigrate,
                },
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_raw_tp() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);
        fake_sym(&mut obj, 1, 0, "bar", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "raw_tp/foo",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("foo"),
            Some(Program {
                section: ProgramSection::RawTracePoint,
                ..
            })
        );

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "raw_tracepoint/bar",
                bytes_of(&fake_ins()),
                Some(1)
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("bar"),
            Some(Program {
                section: ProgramSection::RawTracePoint,
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_lsm() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "lsm/foo",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("foo"),
            Some(Program {
                section: ProgramSection::Lsm { sleepable: false },
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_lsm_sleepable() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "lsm.s/foo",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("foo"),
            Some(Program {
                section: ProgramSection::Lsm {
                    sleepable: true,
                    ..
                },
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_lsm_cgroup() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "lsm_cgroup/foo",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("foo"),
            Some(Program {
                section: ProgramSection::LsmCgroup,
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_btf_tracepoint() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "tp_btf/foo",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("foo"),
            Some(Program {
                section: ProgramSection::BtfTracePoint,
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_skskb_unnamed() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "stream_parser", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "sk_skb/stream_parser",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("stream_parser"),
            Some(Program {
                section: ProgramSection::SkSkbStream {
                    kind: SkSkbKind::StreamParser
                },
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_skskb_named() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "my_parser", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "sk_skb/stream_parser/my_parser",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("my_parser"),
            Some(Program {
                section: ProgramSection::SkSkbStream {
                    kind: SkSkbKind::StreamParser
                },
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_fentry() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "fentry/foo",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("foo"),
            Some(Program {
                section: ProgramSection::FEntry { .. },
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_fentry_sleepable() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "fentry.s/foo",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("foo"),
            Some(Program {
                section: ProgramSection::FEntry {
                    sleepable: true,
                    ..
                },
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_fexit() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "fexit/foo",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("foo"),
            Some(Program {
                section: ProgramSection::FExit { .. },
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_fexit_sleepable() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "fexit.s/foo",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("foo"),
            Some(Program {
                section: ProgramSection::FExit {
                    sleepable: true,
                    ..
                },
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_cgroup_skb_ingress_unnamed() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "ingress", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "cgroup_skb/ingress",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("ingress"),
            Some(Program {
                section: ProgramSection::CgroupSkb {
                    attach_type: Some(CgroupSkbAttachType::Ingress),
                },
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_cgroup_skb_ingress_named() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "cgroup_skb/ingress/foo",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("foo"),
            Some(Program {
                section: ProgramSection::CgroupSkb {
                    attach_type: Some(CgroupSkbAttachType::Ingress),
                },
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_cgroup_skb_no_direction_unnamed() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "skb", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "cgroup/skb",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("skb"),
            Some(Program {
                section: ProgramSection::CgroupSkb { attach_type: None },
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_cgroup_skb_no_direction_named() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "cgroup/skb/foo",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("foo"),
            Some(Program {
                section: ProgramSection::CgroupSkb { attach_type: None },
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_sock_addr_named() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "cgroup/connect4/foo",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("foo"),
            Some(Program {
                section: ProgramSection::CgroupSockAddr {
                    attach_type: CgroupSockAddrAttachType::Connect4,
                    ..
                },
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_sock_addr_unnamed() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "connect4", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "cgroup/connect4",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("connect4"),
            Some(Program {
                section: ProgramSection::CgroupSockAddr {
                    attach_type: CgroupSockAddrAttachType::Connect4,
                    ..
                },
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_sockopt_named() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "foo", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "cgroup/getsockopt/foo",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("foo"),
            Some(Program {
                section: ProgramSection::CgroupSockopt {
                    attach_type: CgroupSockoptAttachType::Get,
                    ..
                },
                ..
            })
        );
    }

    #[test]
    fn test_parse_section_sockopt_unnamed() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "getsockopt", FAKE_INS_LEN);

        assert_matches!(
            obj.parse_section(fake_section(
                EbpfSectionKind::Program,
                "cgroup/getsockopt",
                bytes_of(&fake_ins()),
                None
            )),
            Ok(())
        );
        assert_matches!(
            obj.programs.get("getsockopt"),
            Some(Program {
                section: ProgramSection::CgroupSockopt {
                    attach_type: CgroupSockoptAttachType::Get,
                    ..
                },
                ..
            })
        );
    }

    #[rstest]
    #[case::whole_map(&[0, 0, 0], 0, &[1, 2, 3], &[1, 2, 3])]
    #[case::nonzero_offset(&[0, 0, 0], 1, &[7], &[0, 7, 0])]
    #[case::section_offset(b"[old]", 1, b"new", b"[new]")]
    fn test_patch_map_data(
        #[case] initial: &[u8],
        #[case] address: u64,
        #[case] test_data: &[u8],
        #[case] expected: &[u8],
    ) {
        let mut obj = fake_obj();
        let section = fake_section(EbpfSectionKind::Rodata, ".rodata", initial, Some(1));
        let symbol = Symbol {
            index: 2,
            section_index: Some(section.index.0),
            name: Some("my_config".to_owned()),
            address,
            size: test_data.len() as u64,
            is_definition: true,
            kind: SymbolKind::Data,
            is_weak: false,
        };
        obj.symbol_table.insert(symbol.index, symbol);
        obj.parse_section(section).unwrap();

        obj.patch_map_data(&HashMap::from([
            ("my_config", (test_data, true)),
            ("optional_variable", (test_data, false)),
        ]))
        .unwrap();

        assert_eq!(expected, obj.maps[".rodata"].data());
    }

    #[rstest]
    #[case::first_only(true, false)]
    #[case::second_only(false, true)]
    #[case::both(true, true)]
    fn test_patch_map_data_struct_ops(#[case] patch_first: bool, #[case] patch_second: bool) {
        use crate::btf::{Var, VarLinkage};

        let mut obj = fake_obj();
        let mut btf = Btf::new();
        let name = btf.add_string("my_ops");
        let struct_id = btf.add_type(BtfType::Struct(Struct::new(name, vec![], 16)));
        for (index, address, name) in [(1, 0, "first_ops"), (2, 16, "second_ops")] {
            let name_offset = btf.add_string(name);
            btf.add_type(BtfType::Var(Var::new(
                name_offset,
                struct_id,
                VarLinkage::Global,
            )));
            obj.symbol_table.insert(
                index,
                Symbol {
                    index,
                    section_index: Some(5),
                    name: Some(name.to_string()),
                    address,
                    size: 16,
                    is_definition: true,
                    kind: SymbolKind::Data,
                    is_weak: false,
                },
            );
        }
        obj.symbols_by_section.insert(SectionIndex(5), vec![1, 2]);
        obj.btf = Some(btf);
        let data = [
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
            2, 2, 2,
        ];
        let section = fake_section(EbpfSectionKind::StructOps, ".struct_ops", &data, Some(5));
        obj.parse_struct_ops_section(&section).unwrap();
        assert_matches!(&obj.maps["first_ops"], Map::StructOps(map) => {
            assert_eq!(map.symbol_index, 1);
            assert_eq!(map.data, [1; 16]);
        });
        assert_matches!(&obj.maps["second_ops"], Map::StructOps(map) => {
            assert_eq!(map.symbol_index, 2);
            assert_eq!(map.data, [2; 16]);
        });

        let first = [3; 16];
        let second = [4; 16];
        let mut globals = HashMap::new();
        if patch_first {
            globals.insert("first_ops", (first.as_slice(), true));
        }
        if patch_second {
            globals.insert("second_ops", (second.as_slice(), true));
        }
        // The second symbol's ELF offset is 16, but each map owns only its
        // initializer's 16 bytes. Selecting a map by section cannot work here.
        obj.patch_map_data(&globals).unwrap();
        assert_eq!(
            obj.maps["first_ops"].data(),
            if patch_first { &first } else { &[1; 16] }
        );
        assert_eq!(
            obj.maps["second_ops"].data(),
            if patch_second { &second } else { &[2; 16] }
        );
    }

    #[test]
    fn test_parse_btf_map_section() {
        let mut obj = fake_obj();
        fake_sym(&mut obj, 0, 0, "map_1", 0);
        fake_sym(&mut obj, 0, 0, "map_2", 0);
        // generated from:
        // objcopy --dump-section .BTF=test.btf ./target/bpfel-unknown-none/debug/multimap-btf.bpf.o
        // hexdump -v  -e '7/1 "0x%02X, " 1/1  " 0x%02X,\n"' test.btf
        let data: &[u8] = cfg_select! {
            target_endian = "little" => &[
                0x9F, 0xEB, 0x01, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0x01,
                0x00, 0x00, 0xF0, 0x01, 0x00, 0x00, 0xCC, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x02, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x01, 0x04, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x04, 0x00,
                0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
                0x04, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x02, 0x06, 0x00, 0x00, 0x00, 0x19, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08,
                0x07, 0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x04, 0x00,
                0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
                0x09, 0x00, 0x00, 0x00, 0x2C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x0A, 0x00,
                0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x00, 0x00,
                0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x0C, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00,
                0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x04, 0x00, 0x00, 0x04, 0x20, 0x00, 0x00, 0x00, 0x45, 0x00, 0x00, 0x00,
                0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4A, 0x00, 0x00, 0x00, 0x05, 0x00,
                0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x4E, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00,
                0x80, 0x00, 0x00, 0x00, 0x54, 0x00, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x00, 0xC0, 0x00,
                0x00, 0x00, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0E, 0x0D, 0x00, 0x00, 0x00,
                0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x04, 0x20, 0x00,
                0x00, 0x00, 0x45, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x4A, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x4E, 0x00,
                0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x54, 0x00, 0x00, 0x00,
                0x0B, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x66, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x0E, 0x0F, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
                0x00, 0x0D, 0x02, 0x00, 0x00, 0x00, 0x6C, 0x00, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00,
                0x70, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x0C, 0x12, 0x00, 0x00, 0x00, 0xB0, 0x01,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x01,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00,
                0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xB5, 0x01, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x0E, 0x15, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xBE, 0x01,
                0x00, 0x00, 0x02, 0x00, 0x00, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x0E, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0xC4, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x0F,
                0x00, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00,
                0x00, 0x00, 0x00, 0x69, 0x6E, 0x74, 0x00, 0x5F, 0x5F, 0x41, 0x52, 0x52, 0x41, 0x59,
                0x5F, 0x53, 0x49, 0x5A, 0x45, 0x5F, 0x54, 0x59, 0x50, 0x45, 0x5F, 0x5F, 0x00, 0x5F,
                0x5F, 0x75, 0x33, 0x32, 0x00, 0x75, 0x6E, 0x73, 0x69, 0x67, 0x6E, 0x65, 0x64, 0x20,
                0x69, 0x6E, 0x74, 0x00, 0x5F, 0x5F, 0x75, 0x36, 0x34, 0x00, 0x75, 0x6E, 0x73, 0x69,
                0x67, 0x6E, 0x65, 0x64, 0x20, 0x6C, 0x6F, 0x6E, 0x67, 0x20, 0x6C, 0x6F, 0x6E, 0x67,
                0x00, 0x74, 0x79, 0x70, 0x65, 0x00, 0x6B, 0x65, 0x79, 0x00, 0x76, 0x61, 0x6C, 0x75,
                0x65, 0x00, 0x6D, 0x61, 0x78, 0x5F, 0x65, 0x6E, 0x74, 0x72, 0x69, 0x65, 0x73, 0x00,
                0x6D, 0x61, 0x70, 0x5F, 0x31, 0x00, 0x6D, 0x61, 0x70, 0x5F, 0x32, 0x00, 0x63, 0x74,
                0x78, 0x00, 0x62, 0x70, 0x66, 0x5F, 0x70, 0x72, 0x6F, 0x67, 0x00, 0x74, 0x72, 0x61,
                0x63, 0x65, 0x70, 0x6F, 0x69, 0x6E, 0x74, 0x00, 0x2F, 0x76, 0x61, 0x72, 0x2F, 0x68,
                0x6F, 0x6D, 0x65, 0x2F, 0x64, 0x61, 0x76, 0x65, 0x2F, 0x64, 0x65, 0x76, 0x2F, 0x61,
                0x79, 0x61, 0x2D, 0x72, 0x73, 0x2F, 0x61, 0x79, 0x61, 0x2F, 0x74, 0x65, 0x73, 0x74,
                0x2F, 0x69, 0x6E, 0x74, 0x65, 0x67, 0x72, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x2D, 0x65,
                0x62, 0x70, 0x66, 0x2F, 0x73, 0x72, 0x63, 0x2F, 0x62, 0x70, 0x66, 0x2F, 0x6D, 0x75,
                0x6C, 0x74, 0x69, 0x6D, 0x61, 0x70, 0x2D, 0x62, 0x74, 0x66, 0x2E, 0x62, 0x70, 0x66,
                0x2E, 0x63, 0x00, 0x69, 0x6E, 0x74, 0x20, 0x62, 0x70, 0x66, 0x5F, 0x70, 0x72, 0x6F,
                0x67, 0x28, 0x76, 0x6F, 0x69, 0x64, 0x20, 0x2A, 0x63, 0x74, 0x78, 0x29, 0x00, 0x09,
                0x5F, 0x5F, 0x75, 0x33, 0x32, 0x20, 0x6B, 0x65, 0x79, 0x20, 0x3D, 0x20, 0x30, 0x3B,
                0x00, 0x09, 0x5F, 0x5F, 0x75, 0x36, 0x34, 0x20, 0x74, 0x77, 0x65, 0x6E, 0x74, 0x79,
                0x5F, 0x66, 0x6F, 0x75, 0x72, 0x20, 0x3D, 0x20, 0x32, 0x34, 0x3B, 0x00, 0x09, 0x5F,
                0x5F, 0x75, 0x36, 0x34, 0x20, 0x66, 0x6F, 0x72, 0x74, 0x79, 0x5F, 0x74, 0x77, 0x6F,
                0x20, 0x3D, 0x20, 0x34, 0x32, 0x3B, 0x00, 0x20, 0x20, 0x20, 0x20, 0x62, 0x70, 0x66,
                0x5F, 0x6D, 0x61, 0x70, 0x5F, 0x75, 0x70, 0x64, 0x61, 0x74, 0x65, 0x5F, 0x65, 0x6C,
                0x65, 0x6D, 0x28, 0x26, 0x6D, 0x61, 0x70, 0x5F, 0x31, 0x2C, 0x20, 0x26, 0x6B, 0x65,
                0x79, 0x2C, 0x20, 0x26, 0x74, 0x77, 0x65, 0x6E, 0x74, 0x79, 0x5F, 0x66, 0x6F, 0x75,
                0x72, 0x2C, 0x20, 0x42, 0x50, 0x46, 0x5F, 0x41, 0x4E, 0x59, 0x29, 0x3B, 0x00, 0x20,
                0x20, 0x20, 0x20, 0x62, 0x70, 0x66, 0x5F, 0x6D, 0x61, 0x70, 0x5F, 0x75, 0x70, 0x64,
                0x61, 0x74, 0x65, 0x5F, 0x65, 0x6C, 0x65, 0x6D, 0x28, 0x26, 0x6D, 0x61, 0x70, 0x5F,
                0x32, 0x2C, 0x20, 0x26, 0x6B, 0x65, 0x79, 0x2C, 0x20, 0x26, 0x66, 0x6F, 0x72, 0x74,
                0x79, 0x5F, 0x74, 0x77, 0x6F, 0x2C, 0x20, 0x42, 0x50, 0x46, 0x5F, 0x41, 0x4E, 0x59,
                0x29, 0x3B, 0x00, 0x09, 0x72, 0x65, 0x74, 0x75, 0x72, 0x6E, 0x20, 0x30, 0x3B, 0x00,
                0x63, 0x68, 0x61, 0x72, 0x00, 0x5F, 0x6C, 0x69, 0x63, 0x65, 0x6E, 0x73, 0x65, 0x00,
                0x2E, 0x6D, 0x61, 0x70, 0x73, 0x00, 0x6C, 0x69, 0x63, 0x65, 0x6E, 0x73, 0x65, 0x00,
            ],
            target_endian = "big" => &[
                0xEB, 0x9F, 0x01, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x01, 0xF0, 0x00, 0x00, 0x01, 0xF0, 0x00, 0x00, 0x01, 0xCC, 0x00, 0x00, 0x00, 0x00,
                0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x01, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00,
                0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
                0x00, 0x04, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x19, 0x08, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x1F, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x04, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x2C, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x0A, 0x00, 0x00, 0x00, 0x32, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08,
                0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
                0x00, 0x00, 0x04, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x45,
                0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4A, 0x00, 0x00,
                0x00, 0x05, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x4E, 0x00, 0x00, 0x00, 0x08,
                0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x54, 0x00, 0x00, 0x00, 0x0B, 0x00, 0x00,
                0x00, 0xC0, 0x00, 0x00, 0x00, 0x60, 0x0E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0D,
                0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x04, 0x00, 0x00,
                0x00, 0x20, 0x00, 0x00, 0x00, 0x45, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x4A, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00,
                0x00, 0x4E, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x54,
                0x00, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x66, 0x0E, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x0F, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0D, 0x00,
                0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x6C, 0x00, 0x00, 0x00, 0x11,
                0x00, 0x00, 0x00, 0x70, 0x0C, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x12, 0x00, 0x00,
                0x01, 0xB0, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x08,
                0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x14, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x01, 0xB5,
                0x0E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x15, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
                0x01, 0xBE, 0x0F, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0E,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x01, 0xC4, 0x0F, 0x00, 0x00, 0x01,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x04, 0x00, 0x69, 0x6E, 0x74, 0x00, 0x5F, 0x5F, 0x41, 0x52, 0x52, 0x41, 0x59,
                0x5F, 0x53, 0x49, 0x5A, 0x45, 0x5F, 0x54, 0x59, 0x50, 0x45, 0x5F, 0x5F, 0x00, 0x5F,
                0x5F, 0x75, 0x33, 0x32, 0x00, 0x75, 0x6E, 0x73, 0x69, 0x67, 0x6E, 0x65, 0x64, 0x20,
                0x69, 0x6E, 0x74, 0x00, 0x5F, 0x5F, 0x75, 0x36, 0x34, 0x00, 0x75, 0x6E, 0x73, 0x69,
                0x67, 0x6E, 0x65, 0x64, 0x20, 0x6C, 0x6F, 0x6E, 0x67, 0x20, 0x6C, 0x6F, 0x6E, 0x67,
                0x00, 0x74, 0x79, 0x70, 0x65, 0x00, 0x6B, 0x65, 0x79, 0x00, 0x76, 0x61, 0x6C, 0x75,
                0x65, 0x00, 0x6D, 0x61, 0x78, 0x5F, 0x65, 0x6E, 0x74, 0x72, 0x69, 0x65, 0x73, 0x00,
                0x6D, 0x61, 0x70, 0x5F, 0x31, 0x00, 0x6D, 0x61, 0x70, 0x5F, 0x32, 0x00, 0x63, 0x74,
                0x78, 0x00, 0x62, 0x70, 0x66, 0x5F, 0x70, 0x72, 0x6F, 0x67, 0x00, 0x74, 0x72, 0x61,
                0x63, 0x65, 0x70, 0x6F, 0x69, 0x6E, 0x74, 0x00, 0x2F, 0x76, 0x61, 0x72, 0x2F, 0x68,
                0x6F, 0x6D, 0x65, 0x2F, 0x64, 0x61, 0x76, 0x65, 0x2F, 0x64, 0x65, 0x76, 0x2F, 0x61,
                0x79, 0x61, 0x2D, 0x72, 0x73, 0x2F, 0x61, 0x79, 0x61, 0x2F, 0x74, 0x65, 0x73, 0x74,
                0x2F, 0x69, 0x6E, 0x74, 0x65, 0x67, 0x72, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x2D, 0x65,
                0x62, 0x70, 0x66, 0x2F, 0x73, 0x72, 0x63, 0x2F, 0x62, 0x70, 0x66, 0x2F, 0x6D, 0x75,
                0x6C, 0x74, 0x69, 0x6D, 0x61, 0x70, 0x2D, 0x62, 0x74, 0x66, 0x2E, 0x62, 0x70, 0x66,
                0x2E, 0x63, 0x00, 0x69, 0x6E, 0x74, 0x20, 0x62, 0x70, 0x66, 0x5F, 0x70, 0x72, 0x6F,
                0x67, 0x28, 0x76, 0x6F, 0x69, 0x64, 0x20, 0x2A, 0x63, 0x74, 0x78, 0x29, 0x00, 0x09,
                0x5F, 0x5F, 0x75, 0x33, 0x32, 0x20, 0x6B, 0x65, 0x79, 0x20, 0x3D, 0x20, 0x30, 0x3B,
                0x00, 0x09, 0x5F, 0x5F, 0x75, 0x36, 0x34, 0x20, 0x74, 0x77, 0x65, 0x6E, 0x74, 0x79,
                0x5F, 0x66, 0x6F, 0x75, 0x72, 0x20, 0x3D, 0x20, 0x32, 0x34, 0x3B, 0x00, 0x09, 0x5F,
                0x5F, 0x75, 0x36, 0x34, 0x20, 0x66, 0x6F, 0x72, 0x74, 0x79, 0x5F, 0x74, 0x77, 0x6F,
                0x20, 0x3D, 0x20, 0x34, 0x32, 0x3B, 0x00, 0x20, 0x20, 0x20, 0x20, 0x62, 0x70, 0x66,
                0x5F, 0x6D, 0x61, 0x70, 0x5F, 0x75, 0x70, 0x64, 0x61, 0x74, 0x65, 0x5F, 0x65, 0x6C,
                0x65, 0x6D, 0x28, 0x26, 0x6D, 0x61, 0x70, 0x5F, 0x31, 0x2C, 0x20, 0x26, 0x6B, 0x65,
                0x79, 0x2C, 0x20, 0x26, 0x74, 0x77, 0x65, 0x6E, 0x74, 0x79, 0x5F, 0x66, 0x6F, 0x75,
                0x72, 0x2C, 0x20, 0x42, 0x50, 0x46, 0x5F, 0x41, 0x4E, 0x59, 0x29, 0x3B, 0x00, 0x20,
                0x20, 0x20, 0x20, 0x62, 0x70, 0x66, 0x5F, 0x6D, 0x61, 0x70, 0x5F, 0x75, 0x70, 0x64,
                0x61, 0x74, 0x65, 0x5F, 0x65, 0x6C, 0x65, 0x6D, 0x28, 0x26, 0x6D, 0x61, 0x70, 0x5F,
                0x32, 0x2C, 0x20, 0x26, 0x6B, 0x65, 0x79, 0x2C, 0x20, 0x26, 0x66, 0x6F, 0x72, 0x74,
                0x79, 0x5F, 0x74, 0x77, 0x6F, 0x2C, 0x20, 0x42, 0x50, 0x46, 0x5F, 0x41, 0x4E, 0x59,
                0x29, 0x3B, 0x00, 0x09, 0x72, 0x65, 0x74, 0x75, 0x72, 0x6E, 0x20, 0x30, 0x3B, 0x00,
                0x63, 0x68, 0x61, 0x72, 0x00, 0x5F, 0x6C, 0x69, 0x63, 0x65, 0x6E, 0x73, 0x65, 0x00,
                0x2E, 0x6D, 0x61, 0x70, 0x73, 0x00, 0x6C, 0x69, 0x63, 0x65, 0x6E, 0x73, 0x65, 0x00,
            ],
        };

        let btf_section = fake_section(EbpfSectionKind::Btf, ".BTF", data, None);
        obj.parse_section(btf_section).unwrap();

        let map_section = fake_section(EbpfSectionKind::BtfMaps, ".maps", &[], None);
        obj.parse_section(map_section).unwrap();

        let map = &obj.maps["map_1"];
        assert_matches!(map, Map::Btf(m) => {
            assert_eq!(m.def.key_size, 4);
            assert_eq!(m.def.value_size, 8);
            assert_eq!(m.def.max_entries, 1);
        });
    }

    #[test]
    fn test_section_kind_struct_ops() {
        assert_eq!(
            EbpfSectionKind::from_name(".struct_ops"),
            EbpfSectionKind::StructOps
        );
        assert_eq!(
            EbpfSectionKind::from_name(".struct_ops.link"),
            EbpfSectionKind::StructOpsLink
        );
        // .struct_ops.link must be detected before .struct_ops
        assert_ne!(
            EbpfSectionKind::from_name(".struct_ops.link"),
            EbpfSectionKind::StructOps
        );
    }

    #[test]
    fn test_program_section_struct_ops() {
        assert_matches!(
            ProgramSection::from_str("struct_ops/enqueue"),
            Ok(ProgramSection::StructOps { sleepable: false })
        );
        assert_matches!(
            ProgramSection::from_str("struct_ops.s/init"),
            Ok(ProgramSection::StructOps { sleepable: true })
        );
        assert_matches!(
            ProgramSection::from_str("struct_ops"),
            Ok(ProgramSection::StructOps { sleepable: false })
        );
    }

    #[rstest]
    fn test_parse_struct_ops_section(
        #[values(Endianness::Little, Endianness::Big)] endianness: Endianness,
    ) {
        use crate::btf::{Btf, BtfType, DataSec, DataSecEntry, Struct, Var, VarLinkage};

        let mut obj = Object::new(endianness, c"GPL".into(), None);
        // Build a minimal BTF with a VAR pointing to a STRUCT
        let mut btf = Btf::new();

        let struct_name = btf.add_string("my_ops");
        let struct_type_id = btf.add_type(BtfType::Struct(Struct::new(struct_name, vec![], 16)));

        let var_name = btf.add_string("_my_ops");
        let var_type_id = btf.add_type(BtfType::Var(Var::new(
            var_name,
            struct_type_id,
            VarLinkage::Global,
        )));

        let sec_name = btf.add_string(".struct_ops.link");
        btf.add_type(BtfType::DataSec(DataSec::new(
            sec_name,
            vec![DataSecEntry {
                btf_type: var_type_id,
                offset: 0,
                size: 16,
            }],
            16,
        )));

        obj.btf = Some(btf);

        // Add a symbol for the section
        let section_index = 5;
        let sym_idx = 1;
        obj.symbol_table.insert(
            sym_idx,
            Symbol {
                index: sym_idx,
                section_index: Some(section_index),
                name: Some("_my_ops".to_string()),
                address: 0,
                size: 16,
                is_definition: true,
                is_weak: false,
                kind: SymbolKind::Data,
            },
        );
        obj.symbols_by_section
            .entry(SectionIndex(section_index))
            .or_default()
            .push(sym_idx);

        let data = vec![0u8; 16];
        let section = fake_section(
            EbpfSectionKind::StructOpsLink,
            ".struct_ops.link",
            &data,
            Some(section_index),
        );

        obj.parse_struct_ops_section(&section).unwrap();

        assert!(obj.maps.contains_key("_my_ops"));
        let map = &obj.maps["_my_ops"];
        assert_matches!(map, Map::StructOps(m) => {
            assert_eq!(m.struct_type_name, "my_ops");
            assert_eq!(m.struct_type_id, struct_type_id);
            assert_eq!(m.endianness, endianness);
            assert_matches!(m.btf.type_by_id(m.struct_type_id), Ok(BtfType::Struct(_)));
            assert!(m.auto_attach);
            assert_eq!(m.data.len(), 16);
        });
    }

    fn struct_ops_obj() -> (Object<'static>, u32) {
        use crate::btf::{Const, Typedef, Var, VarLinkage};

        let mut obj = fake_obj();
        let mut btf = Btf::new();
        let name = btf.add_string("my_ops");
        let struct_id = btf.add_type(BtfType::Struct(Struct::new(name, vec![], 16)));
        let name = btf.add_string("ops_alias");
        let alias = btf.add_type(BtfType::Typedef(Typedef::new(name, struct_id)));
        let qualified = btf.add_type(BtfType::Const(Const::new(alias)));
        let name = btf.add_string("_my_ops");
        btf.add_type(BtfType::Var(Var::new(name, qualified, VarLinkage::Global)));
        obj.btf = Some(btf);
        fake_sym(&mut obj, 5, 0, "_my_ops", 16);
        let symbol = obj.symbol_table.get_mut(&1).unwrap();
        symbol.kind = SymbolKind::Data;
        symbol.is_definition = true;
        (obj, struct_id)
    }

    #[test]
    fn test_parse_struct_ops_requires_btf() {
        let mut obj = fake_obj();
        let section = fake_section(EbpfSectionKind::StructOps, ".struct_ops", &[0; 16], Some(5));
        assert_matches!(
            obj.parse_struct_ops_section(&section),
            Err(ParseError::NoBTF)
        );
    }

    #[test]
    fn test_parse_struct_ops_resolves_qualified_typedef() {
        let (mut obj, struct_id) = struct_ops_obj();
        let section = fake_section(EbpfSectionKind::StructOps, ".struct_ops", &[1; 16], Some(5));
        obj.parse_struct_ops_section(&section).unwrap();
        assert_matches!(&obj.maps["_my_ops"], Map::StructOps(map) => {
            assert_eq!(map.struct_type_name, "my_ops");
            assert_eq!(map.struct_type_id, struct_id);
            assert_eq!(map.data, [1; 16]);
            assert!(!map.auto_attach);
        });
    }

    #[test]
    fn test_parse_struct_ops_rejects_missing_var() {
        let (mut obj, _) = struct_ops_obj();
        obj.btf = Some(Btf::new());
        let section = fake_section(EbpfSectionKind::StructOps, ".struct_ops", &[0; 16], Some(5));
        assert_matches!(
            obj.parse_struct_ops_section(&section),
            Err(ParseError::InvalidMapDefinition { .. })
        );
    }

    #[test]
    fn test_parse_struct_ops_scopes_var_by_datasec() {
        use crate::btf::{DataSec, Var, VarLinkage};

        let (mut obj, struct_id) = struct_ops_obj();
        let btf = obj.btf.as_mut().unwrap();
        let name = btf.add_string("_my_ops");
        // A different section has a same-name variable with the wrong type.
        btf.add_type(BtfType::Var(Var::new(name, 0, VarLinkage::Static)));
        let name = btf.add_string(".struct_ops");
        btf.add_type(BtfType::DataSec(DataSec::new(
            name,
            vec![DataSecEntry {
                btf_type: 4,
                offset: 0,
                size: 16,
            }],
            16,
        )));
        let section = fake_section(EbpfSectionKind::StructOps, ".struct_ops", &[0; 16], Some(5));
        obj.parse_struct_ops_section(&section).unwrap();
        assert_matches!(&obj.maps["_my_ops"], Map::StructOps(map) => {
            assert_eq!(map.struct_type_id, struct_id);
        });
    }

    #[test]
    fn test_parse_struct_ops_rejects_ambiguous_var() {
        use crate::btf::{Var, VarLinkage};

        let (mut obj, struct_id) = struct_ops_obj();
        let btf = obj.btf.as_mut().unwrap();
        let name = btf.add_string("_my_ops");
        btf.add_type(BtfType::Var(Var::new(name, struct_id, VarLinkage::Static)));
        let section = fake_section(EbpfSectionKind::StructOps, ".struct_ops", &[0; 16], Some(5));
        assert_matches!(
            obj.parse_struct_ops_section(&section),
            Err(ParseError::InvalidMapDefinition { .. })
        );
    }

    #[test]
    fn test_parse_struct_ops_rejects_address_before_section() {
        let (mut obj, _) = struct_ops_obj();
        let mut section =
            fake_section(EbpfSectionKind::StructOps, ".struct_ops", &[0; 16], Some(5));
        section.address = 1;
        assert_matches!(
            obj.parse_struct_ops_section(&section),
            Err(ParseError::InvalidSymbol { .. })
        );
    }

    #[test]
    fn test_parse_struct_ops_rejects_non_struct_var() {
        use crate::btf::{Ptr, Var, VarLinkage};

        let (mut obj, _) = struct_ops_obj();
        let mut btf = Btf::new();
        let pointer = btf.add_type(BtfType::Ptr(Ptr::new(0, 0)));
        let name = btf.add_string("_my_ops");
        btf.add_type(BtfType::Var(Var::new(name, pointer, VarLinkage::Global)));
        obj.btf = Some(btf);
        let section = fake_section(EbpfSectionKind::StructOps, ".struct_ops", &[0; 16], Some(5));
        assert_matches!(
            obj.parse_struct_ops_section(&section),
            Err(ParseError::BtfError(BtfError::UnexpectedBtfType { .. }))
        );
    }

    #[rstest]
    #[case(0, 17)]
    #[case(0, 0)]
    #[case(0, 8)]
    #[case(1, 16)]
    #[case(u64::MAX, 16)]
    #[case(1, u64::MAX)]
    fn test_parse_struct_ops_rejects_invalid_initializer(#[case] address: u64, #[case] size: u64) {
        let (mut obj, _) = struct_ops_obj();
        let symbol = obj.symbol_table.get_mut(&1).unwrap();
        symbol.address = address;
        symbol.size = size;
        let section = fake_section(EbpfSectionKind::StructOps, ".struct_ops", &[0; 16], Some(5));
        assert_matches!(
            obj.parse_struct_ops_section(&section),
            Err(ParseError::InvalidSymbol { .. })
        );
    }

    #[test]
    fn test_parse_struct_ops_preserves_initializer_relocations() {
        let (mut obj, _) = struct_ops_obj();
        // Two independent initializers share a section, with a nonzero ELF address.
        obj.symbol_table.get_mut(&1).unwrap().address = 0x1010;
        let mut second = obj.symbol_table[&1].clone();
        second.index = 2;
        second.name = Some("_second_ops".to_string());
        second.address = 0x1020;
        obj.symbol_table.insert(2, second);
        obj.symbols_by_section
            .get_mut(&SectionIndex(5))
            .unwrap()
            .push(2);
        let btf = obj.btf.as_mut().unwrap();
        let name = btf.add_string("_second_ops");
        btf.add_type(BtfType::Var(crate::btf::Var::new(
            name,
            1,
            crate::btf::VarLinkage::Global,
        )));
        fake_sym(&mut obj, 7, 0, "callback_one", 8);
        fake_sym(&mut obj, 7, 8, "callback_two", 8);
        obj.symbol_table.get_mut(&3).unwrap().is_definition = true;
        obj.symbol_table.get_mut(&4).unwrap().is_definition = true;
        let mut data = [42; 48];
        data[24..40].fill(0);
        let mut section = fake_section(EbpfSectionKind::StructOps, ".struct_ops", &data, Some(5));
        section.address = 0x1000;
        section.relocations = vec![
            Relocation {
                offset: 24,
                size: 64,
                symbol_index: 3,
            },
            Relocation {
                offset: 32,
                size: 64,
                symbol_index: 4,
            },
        ];
        obj.parse_struct_ops_section(&section).unwrap();
        assert_matches!(&obj.maps["_my_ops"], Map::StructOps(map) => {
            assert_eq!(map.data, data[16..32]);
            assert_eq!(map.relocations, BTreeMap::from([(8, "callback_one".to_string())]));
        });
        assert_matches!(&obj.maps["_second_ops"], Map::StructOps(map) => {
            assert_eq!(map.relocations, BTreeMap::from([(0, "callback_two".to_string())]));
        });
    }

    #[rstest]
    #[case(15, 64, 2)]
    #[case(0, 32, 2)]
    #[case(0, 64, 99)]
    #[case(0, 64, 1)]
    fn test_parse_struct_ops_rejects_invalid_relocations(
        #[case] offset: u64,
        #[case] size: u8,
        #[case] symbol_index: usize,
    ) {
        let (mut obj, _) = struct_ops_obj();
        fake_sym(&mut obj, 7, 0, "callback", 8);
        obj.symbol_table.get_mut(&2).unwrap().is_definition = true;
        let mut section =
            fake_section(EbpfSectionKind::StructOps, ".struct_ops", &[0; 16], Some(5));
        section.relocations.push(Relocation {
            offset,
            size,
            symbol_index,
        });
        assert_matches!(
            obj.parse_struct_ops_section(&section),
            Err(ParseError::InvalidSymbol { .. })
        );
    }

    #[test]
    fn test_parse_struct_ops_rejects_callback_addend() {
        let (mut obj, _) = struct_ops_obj();
        fake_sym(&mut obj, 7, 0, "callback", 8);
        obj.symbol_table.get_mut(&2).unwrap().is_definition = true;
        let mut data = [0; 16];
        data[0] = 1;
        let mut section = fake_section(EbpfSectionKind::StructOps, ".struct_ops", &data, Some(5));
        section.relocations.push(Relocation {
            offset: 0,
            size: 64,
            symbol_index: 2,
        });
        assert_matches!(
            obj.parse_struct_ops_section(&section),
            Err(ParseError::InvalidSymbol { .. })
        );
    }
}
