use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fmt, fs, io, iter,
    num::NonZeroU32,
    os::fd::{AsFd as _, AsRawFd as _},
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use aya_obj::{
    EbpfSectionKind, KsymsError, Object, ParseError, ProgramSection,
    btf::{Btf, BtfError, BtfKind, BtfRelocationError},
    generated::{BPF_F_SLEEPABLE, BPF_F_XDP_HAS_FRAGS, bpf_map_type},
    relocation::EbpfRelocationError,
};
use log::warn;
use thiserror::Error;

use crate::{
    kernel_features::{FEATURES, Feature},
    maps::{Map, MapData, MapError},
    programs::{
        BtfTracePoint, CgroupDevice, CgroupSkb, CgroupSock, CgroupSockAddr, CgroupSockopt,
        CgroupSysctl, Extension, FEntry, FExit, FlowDissector, Iter, KProbe, LircMode2, Lsm,
        LsmCgroup, PerfEvent, ProbeKind, Program, ProgramData, ProgramError, RawTracePoint,
        SchedClassifier, SkLookup, SkMsg, SkReuseport, SkSkb, SockOps, SocketFilter, StructOps,
        TracePoint, UProbe, Xdp, links::FdLink, struct_ops::StructOpsLink, uprobe::AttachMode,
    },
    sys::{
        LinkTarget, bpf_link_create, bpf_load_btf, bpf_map_update_elem_ptr,
        retry_with_verifier_logs,
    },
    util::{bytes_of, bytes_of_slice, nr_cpus, page_size},
};

/// Marker trait for types that can safely be converted to and from byte slices.
///
/// # Safety
///
/// Every sequence of initialized bytes of the appropriate size must represent
/// a valid value of the type. The type must not contain padding or uninitialized
/// bytes.
pub unsafe trait Pod: Copy + 'static {}

macro_rules! unsafe_impl_pod {
    ($($struct_name:ident),+ $(,)?) => {
        $(
            unsafe impl Pod for $struct_name { }
        )+
    }
}

unsafe_impl_pod!(i8, u8, i16, u16, i32, u32, i64, u64, u128, i128);

// It only makes sense that an array of POD types is itself POD
unsafe impl<T: Pod, const N: usize> Pod for [T; N] {}

pub use aya_obj::maps::{PinningType, bpf_map_def};

/// Builder style API for advanced loading of eBPF programs.
///
/// Loading eBPF code involves a few steps, including loading maps and applying
/// relocations. You can use `EbpfLoader` to customize some of the loading
/// options.
///
/// # Examples
///
/// ```no_run
/// use aya::EbpfLoader;
///
/// let bpf = EbpfLoader::new()
///     // load pinned maps from /sys/fs/bpf/my-program
///     .default_map_pin_directory("/sys/fs/bpf/my-program")
///     // finally load the code
///     .load_file("file.o")?;
/// # Ok::<(), aya::EbpfError>(())
/// ```
#[derive(Debug)]
pub struct EbpfLoader<'a> {
    btf: TargetBtf<'a>,
    default_map_pin_directory: Option<PathBuf>,
    globals: HashMap<&'a str, (&'a [u8], bool)>,
    // Max entries overrides the max_entries field of the map that matches the provided name
    // before the map is created.
    max_entries: HashMap<&'a str, u32>,
    // Map pin path overrides the pin path of the map that matches the provided name before
    // it is created.
    map_pin_path_by_name: HashMap<&'a str, Cow<'a, Path>>,

    extensions: HashSet<&'a str>,
    verifier_log_level: VerifierLogLevel,
    allow_unsupported_maps: bool,
}

#[derive(Debug)]
enum TargetBtf<'a> {
    System,
    Parsed(Cow<'a, Btf>),
    Source(BtfSource),
}

type BtfParser = dyn Fn(&[u8]) -> Result<Btf, BtfError>;
// Use `Fn` instead of `FnOnce`: when target BTF loading fails for an object with
// only weak typed ksyms, loading continues, so a reused loader must be able to
// retry the source.
type BtfSourceFn = dyn Fn(&BtfParser) -> Result<Btf, EbpfError>
    // Preserve `EbpfLoader`'s existing auto traits.
    + Send
    + Sync
    + std::panic::RefUnwindSafe
    + std::panic::UnwindSafe
    // Keep captured state independent of `EbpfLoader`'s borrowed configuration.
    + 'static;

struct BtfSource(Box<BtfSourceFn>);

impl fmt::Debug for BtfSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BtfSource").finish_non_exhaustive()
    }
}

/// Builder style API for advanced loading of eBPF programs.
#[deprecated(since = "0.13.0", note = "use `EbpfLoader` instead")]
pub type BpfLoader<'a> = EbpfLoader<'a>;

bitflags::bitflags! {
    /// Used to set the verifier log level flags in [EbpfLoader](EbpfLoader::verifier_log_level()).
    #[derive(Clone, Copy, Debug)]
    pub struct VerifierLogLevel: u32 {
        /// Sets no verifier logging.
        const DISABLE = 0;
        /// Enables debug verifier logging.
        const DEBUG = 1;
        /// Enables verbose verifier logging.
        const VERBOSE = 2 | Self::DEBUG.bits();
        /// Enables verifier stats.
        const STATS = 4;
    }
}

impl Default for VerifierLogLevel {
    fn default() -> Self {
        Self::DEBUG | Self::STATS
    }
}

impl<'a> EbpfLoader<'a> {
    /// Creates a new loader instance.
    pub fn new() -> Self {
        Self {
            btf: TargetBtf::System,
            default_map_pin_directory: None,
            globals: HashMap::new(),
            max_entries: HashMap::new(),
            map_pin_path_by_name: HashMap::new(),
            extensions: HashSet::new(),
            verifier_log_level: VerifierLogLevel::default(),
            allow_unsupported_maps: false,
        }
    }

    /// Sets the target [BTF](Btf) info.
    ///
    /// By default, the loader reads target `BTF` using [`Btf::from_sys_fs`] when
    /// the object contains CO-RE relocations or typed kernel symbols. Use this
    /// method to load `BTF` from a custom location.
    ///
    /// The parsed `BTF` can be shared across multiple loaders, avoiding repeated
    /// parsing. To lazily read and parse target `BTF`, use
    /// [`EbpfLoader::btf_source`].
    ///
    /// # Example
    ///
    /// ```no_run
    /// use aya::{EbpfLoader, Btf, Endianness};
    ///
    /// let bpf = EbpfLoader::new()
    ///     // load the BTF data from a custom location
    ///     .btf(&Btf::parse_file(
    ///         "/custom_btf_file",
    ///         Endianness::default(),
    ///     )?)
    ///     .load_file("file.o")?;
    ///
    /// # Ok::<(), aya::EbpfError>(())
    /// ```
    pub fn btf(&mut self, btf: &'a Btf) -> &mut Self {
        self.btf = TargetBtf::Parsed(Cow::Borrowed(btf));
        self
    }

    /// Sets a callback for lazily loading the target [BTF](Btf) info.
    ///
    /// The callback is called only when the object contains CO-RE relocations or
    /// typed kernel symbols. It receives a parser configured for the object's
    /// endianness, allowing BTF to be parsed from a borrowed byte slice. Once
    /// parsed, the target `BTF` is cached and reused by this loader. To share one
    /// parsed value across multiple loaders, use [`EbpfLoader::btf`] instead.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use std::fs;
    ///
    /// use aya::{EbpfError, EbpfLoader};
    ///
    /// let bpf = EbpfLoader::new()
    ///     .btf_source(|parse| {
    ///         let data =
    ///             fs::read("/custom_btf_file").map_err(EbpfError::BtfSourceError)?;
    ///         Ok(parse(&data)?)
    ///     })
    ///     .load_file("file.o")?;
    ///
    /// # Ok::<(), aya::EbpfError>(())
    /// ```
    pub fn btf_source<F>(&mut self, source: F) -> &mut Self
    where
        F: Fn(&BtfParser) -> Result<Btf, EbpfError>
            + Send
            + Sync
            + std::panic::RefUnwindSafe
            + std::panic::UnwindSafe
            + 'static,
    {
        self.btf = TargetBtf::Source(BtfSource(Box::new(source)));
        self
    }

    /// Allows programs containing unsupported maps to be loaded.
    ///
    /// By default programs containing unsupported maps will fail to load. This
    /// method can be used to configure the loader so that unsupported maps will
    /// be loaded, but won't be accessible from userspace. Can be useful when
    /// using unsupported maps that are only accessed from eBPF code and don't
    /// require any userspace interaction.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use aya::EbpfLoader;
    ///
    /// let bpf = EbpfLoader::new()
    ///     .allow_unsupported_maps()
    ///     .load_file("file.o")?;
    /// # Ok::<(), aya::EbpfError>(())
    /// ```
    ///
    pub const fn allow_unsupported_maps(&mut self) -> &mut Self {
        self.allow_unsupported_maps = true;
        self
    }

    /// Sets the base directory path for pinned maps.
    ///
    /// Pinned maps will be loaded from `path/MAP_NAME`.
    /// The caller is responsible for ensuring the directory exists.
    ///
    /// Note that if a path is provided for a specific map via [`EbpfLoader::map_pin_path`],
    /// it will take precedence over this path.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use aya::EbpfLoader;
    ///
    /// let bpf = EbpfLoader::new()
    ///     .default_map_pin_directory("/sys/fs/bpf/my-program")
    ///     .load_file("file.o")?;
    /// # Ok::<(), aya::EbpfError>(())
    /// ```
    ///
    pub fn default_map_pin_directory<P: AsRef<Path>>(&mut self, path: P) -> &mut Self {
        self.default_map_pin_directory = Some(path.as_ref().to_owned());
        self
    }

    /// Override the value of a global variable.
    ///
    /// If the `must_exist` argument is `true`, [`EbpfLoader::load`] will fail with [`ParseError::SymbolNotFound`] if the loaded object code does not contain the variable.
    ///
    /// From Rust eBPF, a global variable can be defined using `Global` - please refer to the `aya-ebpf` documentation.
    ///
    /// The type of a global variable must be `Pod` (plain old data), for instance `u8`, `u32` and
    /// all other primitive types. You may use custom types as well, but you must ensure that those
    /// types are `#[repr(C)]` and only contain other `Pod` types.
    ///
    /// The type used here and in the eBPF must be the same (or have a compatible layout).
    ///
    /// From C eBPF, you would annotate a global variable as `volatile const`.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use aya::EbpfLoader;
    ///
    /// let bpf = EbpfLoader::new()
    ///     .override_global("VERSION", &2, true)
    ///     .override_global("PIDS", &[1234u16, 5678], true)
    ///     .load_file("file.o")?;
    /// # Ok::<(), aya::EbpfError>(())
    /// ```
    ///
    pub fn override_global<T: Into<GlobalData<'a>>>(
        &mut self,
        name: &'a str,
        value: T,
        must_exist: bool,
    ) -> &mut Self {
        self.globals.insert(name, (value.into().bytes, must_exist));
        self
    }

    /// Override the value of a global variable.
    #[deprecated(since = "0.13.2", note = "please use `override_global` instead")]
    pub fn set_global<T: Into<GlobalData<'a>>>(
        &mut self,
        name: &'a str,
        value: T,
        must_exist: bool,
    ) -> &mut Self {
        self.override_global(name, value, must_exist)
    }

    /// Set the `max_entries` for specified map.
    ///
    /// Overwrite the value of `max_entries` of the map that matches
    /// the provided name before the map is created.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use aya::EbpfLoader;
    ///
    /// let bpf = EbpfLoader::new()
    ///     .map_max_entries("map", 64)
    ///     .load_file("file.o")?;
    /// # Ok::<(), aya::EbpfError>(())
    /// ```
    ///
    pub fn map_max_entries(&mut self, name: &'a str, size: u32) -> &mut Self {
        self.max_entries.insert(name, size);
        self
    }

    /// Set the `max_entries` for specified map.
    #[deprecated(since = "0.13.2", note = "please use `map_max_entries` instead")]
    pub fn set_max_entries(&mut self, name: &'a str, size: u32) -> &mut Self {
        self.map_max_entries(name, size)
    }

    /// Set the pin path for the map that matches the provided name.
    ///
    /// Note that this is an absolute path to the pinned map; it is not a prefix
    /// to be combined with the map name, and it is not relative to the
    /// configured base directory for pinned maps.
    ///
    /// Each call to this function with the same name overwrites the path to the
    /// pinned map; last one wins.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use std::path::Path;
    ///
    /// # let mut loader = aya::EbpfLoader::new();
    /// # let pin_path = Path::new("/sys/fs/bpf/my-pinned-map");
    /// let bpf = loader
    ///     .map_pin_path("map", pin_path)
    ///     .load_file("file.o")?;
    /// # Ok::<(), aya::EbpfError>(())
    /// ```
    ///
    pub fn map_pin_path<P: Into<Cow<'a, Path>>>(&mut self, name: &'a str, path: P) -> &mut Self {
        self.map_pin_path_by_name.insert(name, path.into());
        self
    }

    /// Treat the provided program as an [`Extension`]
    ///
    /// When attempting to load the program with the provided `name`
    /// the program type is forced to be ] [`Extension`] and is not
    /// inferred from the ELF section name.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use aya::EbpfLoader;
    ///
    /// let bpf = EbpfLoader::new()
    ///     .extension("myfunc")
    ///     .load_file("file.o")?;
    /// # Ok::<(), aya::EbpfError>(())
    /// ```
    ///
    pub fn extension(&mut self, name: &'a str) -> &mut Self {
        self.extensions.insert(name);
        self
    }

    /// Sets BPF verifier log level.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use aya::{EbpfLoader, VerifierLogLevel};
    ///
    /// let bpf = EbpfLoader::new()
    ///     .verifier_log_level(VerifierLogLevel::VERBOSE | VerifierLogLevel::STATS)
    ///     .load_file("file.o")?;
    /// # Ok::<(), aya::EbpfError>(())
    /// ```
    ///
    pub const fn verifier_log_level(&mut self, level: VerifierLogLevel) -> &mut Self {
        self.verifier_log_level = level;
        self
    }

    /// Loads eBPF bytecode from a file.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use aya::EbpfLoader;
    ///
    /// let bpf = EbpfLoader::new().load_file("file.o")?;
    /// # Ok::<(), aya::EbpfError>(())
    /// ```
    pub fn load_file<P: AsRef<Path>>(&mut self, path: P) -> Result<Ebpf, EbpfError> {
        let path = path.as_ref();
        self.load(&fs::read(path).map_err(|error| EbpfError::FileError {
            path: path.to_owned(),
            error,
        })?)
    }

    /// Loads eBPF bytecode from a buffer.
    ///
    /// The buffer needs to be 4-bytes aligned. If you are bundling the bytecode statically
    /// into your binary, it is recommended that you do so using
    /// [`include_bytes_aligned`](crate::include_bytes_aligned).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use aya::EbpfLoader;
    /// use std::fs;
    ///
    /// let data = fs::read("file.o").unwrap();
    /// let bpf = EbpfLoader::new().load(&data)?;
    /// # Ok::<(), aya::EbpfError>(())
    /// ```
    pub fn load(&mut self, data: &[u8]) -> Result<Ebpf, EbpfError> {
        let Self {
            btf,
            default_map_pin_directory,
            globals,
            max_entries,
            extensions,
            verifier_log_level,
            allow_unsupported_maps,
            map_pin_path_by_name,
        } = self;
        let obj = Object::parse(data)?;
        // Keep Ebpf and its programs independent of the input buffer's lifetime.
        // Borrowing their licenses would avoid these copies but would add lifetime
        // parameters to Ebpf and each public program type.
        let mut obj = obj.into_owned();
        obj.patch_map_data(globals.clone())?;

        let btf_fd = if let Some(btf) = obj.fixup_and_sanitize_btf(|| {
            FEATURES
                .btf()
                .map(|features| move |feature| features.is_supported(feature))
        })? {
            match load_btf(btf.to_bytes(), *verifier_log_level) {
                Ok(btf_fd) => Some(Arc::new(btf_fd)),
                // Only report an error here if the BTF is truly needed, otherwise proceed without.
                Err(err) => {
                    for program in obj.programs.values() {
                        match program.section {
                            ProgramSection::Extension
                            | ProgramSection::FEntry { sleepable: _ }
                            | ProgramSection::FExit { sleepable: _ }
                            | ProgramSection::Lsm { sleepable: _ }
                            | ProgramSection::LsmCgroup
                            | ProgramSection::BtfTracePoint
                            | ProgramSection::Iter { sleepable: _ }
                            | ProgramSection::StructOps { sleepable: _ } => {
                                return Err(EbpfError::BtfError(err));
                            }
                            ProgramSection::KRetProbe
                            | ProgramSection::KProbe
                            | ProgramSection::UProbe {
                                sleepable: _,
                                multi: _,
                            }
                            | ProgramSection::URetProbe {
                                sleepable: _,
                                multi: _,
                            }
                            | ProgramSection::TracePoint
                            | ProgramSection::SocketFilter
                            | ProgramSection::Xdp {
                                frags: _,
                                attach_type: _,
                            }
                            | ProgramSection::SkMsg
                            | ProgramSection::SkSkbStream { kind: _ }
                            | ProgramSection::SockOps
                            | ProgramSection::SchedClassifier
                            | ProgramSection::CgroupSkb { attach_type: _ }
                            | ProgramSection::CgroupSockAddr { attach_type: _ }
                            | ProgramSection::CgroupSysctl
                            | ProgramSection::CgroupSockopt { attach_type: _ }
                            | ProgramSection::LircMode2
                            | ProgramSection::PerfEvent
                            | ProgramSection::RawTracePoint
                            | ProgramSection::SkLookup
                            | ProgramSection::SkReuseport { attach_type: _ }
                            | ProgramSection::FlowDissector
                            | ProgramSection::CgroupSock { attach_type: _ }
                            | ProgramSection::CgroupDevice => {}
                        }
                    }

                    if obj.has_btf_relocations() {
                        return Err(EbpfError::BtfError(err));
                    }

                    warn!("object BTF couldn't be loaded in the kernel: {err}");

                    None
                }
            }
        } else {
            None
        };

        // Struct ops initializers need target BTF even when they have no callbacks.
        let has_struct_ops = obj
            .maps
            .values()
            .any(|map| matches!(map, aya_obj::Map::StructOps(_)))
            || obj
                .programs
                .values()
                .any(|p| matches!(p.section, ProgramSection::StructOps { .. }));
        if has_struct_ops || obj.has_btf_relocations() || obj.has_typed_ksyms() {
            let endianness = obj.endianness;
            let target_btf: Result<Cow<'_, Btf>, EbpfError> = match btf {
                TargetBtf::System => Btf::from_sys_fs().map(Cow::Owned).map_err(EbpfError::from),
                TargetBtf::Parsed(btf) => Ok(Cow::Borrowed(btf)),
                TargetBtf::Source(BtfSource(source)) => {
                    source(&move |data| Btf::parse(data, endianness)).map(Cow::Owned)
                }
            };

            match target_btf {
                Ok(target_btf) => {
                    let result = obj
                        .relocate_btf(&target_btf)
                        .map_err(EbpfError::from)
                        .and_then(|()| {
                            obj.resolve_externs(Some(&target_btf))
                                .map_err(EbpfError::from)
                        });

                    if let Cow::Owned(target_btf) = target_btf {
                        *btf = TargetBtf::Parsed(Cow::Owned(target_btf));
                    }

                    result?;
                }
                Err(err) => {
                    // CO-RE relocations and strong typed ksyms cannot be resolved without target
                    // BTF, so preserve the original loading error.
                    if has_struct_ops || obj.has_btf_relocations() || obj.has_strong_typed_ksyms() {
                        return Err(err);
                    }

                    // Unresolved weak typed ksyms are allowed and handled during extern relocation.
                    warn!("target BTF is unavailable; weak typed ksyms will be unresolved: {err}");
                    obj.resolve_externs(None)?;
                }
            }
        } else {
            obj.resolve_externs(None)?;
        }

        const fn is_map_of_maps(map_type: bpf_map_type) -> bool {
            matches!(
                map_type,
                bpf_map_type::BPF_MAP_TYPE_ARRAY_OF_MAPS | bpf_map_type::BPF_MAP_TYPE_HASH_OF_MAPS
            )
        }

        // The kernel requires inner_map_fd when creating map-of-maps, so inner
        // maps must be created first. Partition into regular maps and map-of-maps.
        let mut regular_maps: Vec<(String, aya_obj::Map, bpf_map_type)> = Vec::new();
        let mut maps_of_maps: Vec<(String, aya_obj::Map, bpf_map_type)> = Vec::new();

        let mut struct_ops_maps = HashMap::new();
        for (name, map_obj) in obj.maps.drain() {
            if matches!(map_obj, aya_obj::Map::StructOps(_)) {
                struct_ops_maps.insert(name, map_obj);
                continue;
            }
            if matches!(
                map_obj.section_kind(),
                EbpfSectionKind::Bss | EbpfSectionKind::Data | EbpfSectionKind::Rodata
            ) && !FEATURES.is_supported(Feature::BpfGlobalData)
            {
                continue;
            }
            let map_type = map_obj.map_type().try_into().map_err(MapError::from)?;
            if is_map_of_maps(map_type) {
                &mut maps_of_maps
            } else {
                &mut regular_maps
            }
            .push((name, map_obj, map_type));
        }

        let mut maps: HashMap<String, MapData> = HashMap::new();

        // Regular maps first, so they're available as inner maps below.
        for (name, mut map_obj, map_type) in regular_maps.into_iter().chain(maps_of_maps) {
            let num_cpus = || {
                nr_cpus().map_err(|(path, error)| EbpfError::FileError {
                    path: PathBuf::from(path),
                    error,
                })
            };
            let max_entries_val = max_entries_override(
                map_type,
                max_entries.get(name.as_str()).copied(),
                || map_obj.max_entries(),
                num_cpus,
                || page_size() as u32,
            )?;
            if let Some(max_entries_val) = max_entries_val {
                map_obj.set_max_entries(max_entries_val)
            }
            let btf_fd = btf_fd.as_deref().map(|fd| fd.as_fd());

            // Defer inner map creation to avoid a BPF_MAP_CREATE when the outer map is already pinned.
            let mut inner_map = if is_map_of_maps(map_type) {
                let map_obj = map_obj.inner().ok_or_else(|| {
                    EbpfError::MapError(MapError::MissingInnerMapDefinition {
                        outer_name: name.clone(),
                    })
                })?;
                let map_type = map_obj.map_type().try_into().map_err(MapError::from)?;
                Some((map_obj, map_type))
            } else {
                None
            };
            for (map_obj, map_type) in
                iter::once((&mut map_obj, map_type)).chain(inner_map.as_mut().map(|(m, t)| (m, *t)))
            {
                if let Some(value_size) = value_size_override(map_type, map_obj.value_size()) {
                    map_obj.set_value_size(value_size);
                }
            }
            let inner_map_obj = inner_map.map(|(m, _)| m);
            let mut map = if let Some(pin_path) = map_pin_path_by_name.get(name.as_str()) {
                MapData::create_pinned_by_name(pin_path, map_obj, &name, btf_fd, inner_map_obj)?
            } else {
                match map_obj.pinning() {
                    PinningType::None => {
                        let btf_inner_map;
                        let inner_map_fd = if let Some(inner_map_obj) = inner_map_obj {
                            btf_inner_map =
                                MapData::create(inner_map_obj, &format!("{name}.inner"), btf_fd)?;
                            Some(btf_inner_map.fd().as_fd())
                        } else {
                            None
                        };
                        MapData::create_with_inner_map_fd(map_obj, &name, btf_fd, inner_map_fd)?
                    }
                    PinningType::ByName => {
                        // pin maps in /sys/fs/bpf by default to align with libbpf
                        // behavior https://github.com/libbpf/libbpf/blob/1728e3e4b/src/libbpf.c#L2161.
                        let path = default_map_pin_directory
                            .as_deref()
                            .unwrap_or_else(|| Path::new("/sys/fs/bpf"));
                        let name_path = Path::new(&name);
                        let Some(Component::Normal(component)) = name_path.components().next()
                        else {
                            return Err(MapError::InvalidName { name }.into());
                        };
                        // Components normalizes some separators. Require the
                        // component to account for the entire original name.
                        if component != name_path.as_os_str() {
                            return Err(MapError::InvalidName { name }.into());
                        }
                        let path = path.join(component);

                        MapData::create_pinned_by_name(path, map_obj, &name, btf_fd, inner_map_obj)?
                    }
                }
            };
            map.finalize()?;
            maps.insert(name, map);
        }

        let text_sections = obj
            .functions
            .keys()
            .map(|(section_index, _)| *section_index)
            .collect();

        obj.relocate_maps(
            maps.iter()
                .map(|(s, data)| (s.as_str(), data.fd().as_fd().as_raw_fd(), data.obj())),
            &text_sections,
        )?;

        obj.relocate_externs()?;

        obj.relocate_calls(&text_sections)?;
        obj.sanitize_functions(|| FEATURES.is_supported(Feature::BpfProbeReadKernel));

        let programs = obj
            .programs
            .drain()
            .map(|(name, prog_obj)| {
                let function_obj = obj.functions[&prog_obj.function_key()].clone();

                let prog_name = FEATURES
                    .is_supported(Feature::BpfName)
                    .then(|| name.clone().into());
                let section = prog_obj.section.clone();
                let obj = (prog_obj, function_obj);

                let btf_fd = btf_fd.as_ref().map(Arc::clone);
                let program = if extensions.contains(name.as_str()) {
                    Program::Extension(Extension {
                        data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                    })
                } else {
                    match &section {
                        ProgramSection::KProbe => Program::KProbe(KProbe {
                            data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                            kind: ProbeKind::Entry,
                        }),
                        ProgramSection::KRetProbe => Program::KProbe(KProbe {
                            data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                            kind: ProbeKind::Return,
                        }),
                        ProgramSection::UProbe { sleepable, multi } => {
                            let mut data =
                                ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level);
                            if *sleepable {
                                data.flags = BPF_F_SLEEPABLE;
                            }
                            Program::UProbe(UProbe {
                                data,
                                kind: ProbeKind::Entry,
                                attach_mode: if *multi {
                                    AttachMode::Multi
                                } else {
                                    AttachMode::Single
                                },
                            })
                        }
                        ProgramSection::URetProbe { sleepable, multi } => {
                            let mut data =
                                ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level);
                            if *sleepable {
                                data.flags = BPF_F_SLEEPABLE;
                            }
                            Program::UProbe(UProbe {
                                data,
                                kind: ProbeKind::Return,
                                attach_mode: if *multi {
                                    AttachMode::Multi
                                } else {
                                    AttachMode::Single
                                },
                            })
                        }
                        ProgramSection::TracePoint => Program::TracePoint(TracePoint {
                            data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                        }),
                        ProgramSection::SocketFilter => Program::SocketFilter(SocketFilter {
                            data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                        }),
                        ProgramSection::Xdp {
                            frags, attach_type, ..
                        } => {
                            let mut data =
                                ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level);
                            if *frags {
                                data.flags = BPF_F_XDP_HAS_FRAGS;
                            }
                            Program::Xdp(Xdp {
                                data,
                                attach_type: *attach_type,
                            })
                        }
                        ProgramSection::SkMsg => Program::SkMsg(SkMsg {
                            data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                        }),
                        ProgramSection::CgroupSysctl => Program::CgroupSysctl(CgroupSysctl {
                            data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                        }),
                        ProgramSection::CgroupSockopt { attach_type, .. } => {
                            Program::CgroupSockopt(CgroupSockopt {
                                data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                                attach_type: *attach_type,
                            })
                        }
                        ProgramSection::SkSkbStream { kind } => Program::SkSkb(SkSkb {
                            data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                            kind: *kind,
                        }),
                        ProgramSection::SockOps => Program::SockOps(SockOps {
                            data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                        }),
                        ProgramSection::SchedClassifier => {
                            Program::SchedClassifier(SchedClassifier {
                                data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                            })
                        }
                        ProgramSection::CgroupSkb { attach_type } => {
                            Program::CgroupSkb(CgroupSkb {
                                data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                                attach_type: *attach_type,
                            })
                        }
                        ProgramSection::CgroupSockAddr { attach_type, .. } => {
                            Program::CgroupSockAddr(CgroupSockAddr {
                                data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                                attach_type: *attach_type,
                            })
                        }
                        ProgramSection::LircMode2 => Program::LircMode2(LircMode2 {
                            data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                        }),
                        ProgramSection::PerfEvent => Program::PerfEvent(PerfEvent {
                            data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                        }),
                        ProgramSection::RawTracePoint => Program::RawTracePoint(RawTracePoint {
                            data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                        }),
                        ProgramSection::Lsm { sleepable } => {
                            let mut data =
                                ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level);
                            if *sleepable {
                                data.flags = BPF_F_SLEEPABLE;
                            }
                            Program::Lsm(Lsm { data })
                        }
                        ProgramSection::LsmCgroup => Program::LsmCgroup(LsmCgroup {
                            data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                        }),
                        ProgramSection::BtfTracePoint => Program::BtfTracePoint(BtfTracePoint {
                            data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                        }),
                        ProgramSection::FEntry { sleepable } => {
                            let mut data =
                                ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level);
                            if *sleepable {
                                data.flags = BPF_F_SLEEPABLE;
                            }
                            Program::FEntry(FEntry { data })
                        }
                        ProgramSection::FExit { sleepable } => {
                            let mut data =
                                ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level);
                            if *sleepable {
                                data.flags = BPF_F_SLEEPABLE;
                            }
                            Program::FExit(FExit { data })
                        }
                        ProgramSection::FlowDissector => Program::FlowDissector(FlowDissector {
                            data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                        }),
                        ProgramSection::Extension => Program::Extension(Extension {
                            data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                        }),
                        ProgramSection::SkLookup => Program::SkLookup(SkLookup {
                            data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                        }),
                        ProgramSection::SkReuseport { attach_type } => {
                            Program::SkReuseport(SkReuseport {
                                data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                                attach_type: *attach_type,
                            })
                        }
                        ProgramSection::CgroupSock { attach_type, .. } => {
                            Program::CgroupSock(CgroupSock {
                                data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                                attach_type: *attach_type,
                            })
                        }
                        ProgramSection::CgroupDevice => Program::CgroupDevice(CgroupDevice {
                            data: ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level),
                        }),
                        ProgramSection::Iter { sleepable } => {
                            let mut data =
                                ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level);
                            if *sleepable {
                                data.flags = BPF_F_SLEEPABLE;
                            }
                            Program::Iter(Iter { data })
                        }
                        ProgramSection::StructOps { sleepable } => {
                            let mut data =
                                ProgramData::new(prog_name, obj, btf_fd, *verifier_log_level);
                            if *sleepable {
                                data.flags = BPF_F_SLEEPABLE;
                            }
                            Program::StructOps(StructOps {
                                data,
                                binding: None,
                            })
                        }
                    }
                };
                (name, program)
            })
            .collect();
        let maps = maps
            .drain()
            .map(|data| parse_map(data, *allow_unsupported_maps))
            .collect::<Result<HashMap<String, Map>, EbpfError>>()?;

        Ok(Ebpf {
            maps,
            programs,
            struct_ops_maps,
            btf_fd,
            kernel_btf: if has_struct_ops {
                match btf {
                    TargetBtf::Parsed(btf) => Some(btf.as_ref().clone()),
                    _ => None,
                }
            } else {
                None
            },
        })
    }
}

fn parse_map(
    data: (String, MapData),
    allow_unsupported_maps: bool,
) -> Result<(String, Map), EbpfError> {
    let (name, map) = data;
    let map_type = bpf_map_type::try_from(map.obj().map_type()).map_err(MapError::from)?;
    let map = match map_type {
        bpf_map_type::BPF_MAP_TYPE_ARRAY => Map::Array(map),
        bpf_map_type::BPF_MAP_TYPE_PERCPU_ARRAY => Map::PerCpuArray(map),
        bpf_map_type::BPF_MAP_TYPE_PROG_ARRAY => Map::ProgramArray(map),
        bpf_map_type::BPF_MAP_TYPE_CGROUP_ARRAY => Map::CgroupArray(map),
        bpf_map_type::BPF_MAP_TYPE_CGROUP_STORAGE_DEPRECATED => Map::CgroupStorage(map),
        bpf_map_type::BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE_DEPRECATED => {
            Map::PerCpuCgroupStorage(map)
        }
        bpf_map_type::BPF_MAP_TYPE_HASH => Map::HashMap(map),
        bpf_map_type::BPF_MAP_TYPE_LRU_HASH => Map::LruHashMap(map),
        bpf_map_type::BPF_MAP_TYPE_PERCPU_HASH => Map::PerCpuHashMap(map),
        bpf_map_type::BPF_MAP_TYPE_LRU_PERCPU_HASH => Map::PerCpuLruHashMap(map),
        bpf_map_type::BPF_MAP_TYPE_PERF_EVENT_ARRAY => Map::PerfEventArray(map),
        bpf_map_type::BPF_MAP_TYPE_REUSEPORT_SOCKARRAY => Map::ReusePortSockArray(map),
        bpf_map_type::BPF_MAP_TYPE_RINGBUF => Map::RingBuf(map),
        bpf_map_type::BPF_MAP_TYPE_SOCKHASH => Map::SockHash(map),
        bpf_map_type::BPF_MAP_TYPE_SOCKMAP => Map::SockMap(map),
        bpf_map_type::BPF_MAP_TYPE_BLOOM_FILTER => Map::BloomFilter(map),
        bpf_map_type::BPF_MAP_TYPE_LPM_TRIE => Map::LpmTrie(map),
        bpf_map_type::BPF_MAP_TYPE_STACK => Map::Stack(map),
        bpf_map_type::BPF_MAP_TYPE_STACK_TRACE => Map::StackTraceMap(map),
        bpf_map_type::BPF_MAP_TYPE_QUEUE => Map::Queue(map),
        bpf_map_type::BPF_MAP_TYPE_CPUMAP => Map::CpuMap(map),
        bpf_map_type::BPF_MAP_TYPE_DEVMAP => Map::DevMap(map),
        bpf_map_type::BPF_MAP_TYPE_DEVMAP_HASH => Map::DevMapHash(map),
        bpf_map_type::BPF_MAP_TYPE_XSKMAP => Map::XskMap(map),
        bpf_map_type::BPF_MAP_TYPE_SK_STORAGE => Map::SkStorage(map),
        bpf_map_type::BPF_MAP_TYPE_INODE_STORAGE => Map::InodeStorage(map),
        bpf_map_type::BPF_MAP_TYPE_CGRP_STORAGE => Map::CgrpStorage(map),
        bpf_map_type::BPF_MAP_TYPE_ARRAY_OF_MAPS => Map::ArrayOfMaps(map),
        bpf_map_type::BPF_MAP_TYPE_HASH_OF_MAPS => Map::HashOfMaps(map),
        m_type => {
            if allow_unsupported_maps {
                Map::Unsupported(map)
            } else {
                return Err(EbpfError::MapError(MapError::Unsupported {
                    name,
                    map_type: m_type,
                }));
            }
        }
    };

    Ok((name, map))
}

/// Computes the value which should be used to override the `max_entries` value of the map
/// based on the user-provided override and the rules for that map type.
fn max_entries_override(
    map_type: bpf_map_type,
    user_override: Option<u32>,
    current_value: impl Fn() -> u32,
    num_cpus: impl FnOnce() -> Result<NonZeroU32, EbpfError>,
    page_size: impl Fn() -> u32,
) -> Result<Option<u32>, EbpfError> {
    let max_entries = || user_override.unwrap_or_else(&current_value);
    Ok(match map_type {
        bpf_map_type::BPF_MAP_TYPE_PERF_EVENT_ARRAY if max_entries() == 0 => {
            let num_cpus = num_cpus()?;
            Some(num_cpus.get())
        }
        bpf_map_type::BPF_MAP_TYPE_RINGBUF => Some(adjust_to_page_size(max_entries(), page_size()))
            .filter(|adjusted| *adjusted != max_entries())
            .or(user_override),
        _ => user_override,
    })
}

/// Computes the value which should be used to override the `value_size` value of the map
/// based on the rules for that map type.
///
/// For `DEVMAP`, `DEVMAP_HASH`, and `CPUMAP`, the ELF may declare either a 4-byte
/// or 8-byte value. The 8-byte layout carries a chained-program fd; the
/// 4-byte layout does not. When the kernel lacks the feature that enables
/// chained programs (`DevMapProgId` / `CpuMapProgId`), an 8-byte declaration
/// must be shrunk to 4 bytes so that map creation succeeds on older kernels.
/// A 4-byte declaration is kept as-is so that the explicit user intent is
/// preserved and the kernel enforces the correct layout at verification time.
fn value_size_override(map_type: bpf_map_type, value_size: u32) -> Option<u32> {
    let feature = match map_type {
        bpf_map_type::BPF_MAP_TYPE_CPUMAP => Feature::CpuMapProgId,
        bpf_map_type::BPF_MAP_TYPE_DEVMAP | bpf_map_type::BPF_MAP_TYPE_DEVMAP_HASH => {
            Feature::DevMapProgId
        }
        bpf_map_type::BPF_MAP_TYPE_RINGBUF => return Some(0),
        _ => return None,
    };
    // Only downgrade 8→4 when the kernel doesn't support the wider layout.
    // Leave explicit 4-byte declarations unchanged.
    (value_size == 8 && !FEATURES.is_supported(feature)).then_some(4)
}

// Adjusts the byte size of a RingBuf map to match a power-of-two multiple of the page size.
//
// This mirrors the logic used by libbpf.
// See https://github.com/libbpf/libbpf/blob/ec6f716ed/src/libbpf.c#L2461-L2463
const fn adjust_to_page_size(byte_size: u32, page_size: u32) -> u32 {
    // If the byte_size is zero, return zero and let the verifier reject the map
    // when it is loaded. This is the behavior of libbpf.
    if byte_size == 0 {
        return 0;
    }
    // TODO: Replace with primitive method when int_roundings (https://github.com/rust-lang/rust/issues/88581)
    // is stabilized.
    const fn div_ceil(n: u32, rhs: u32) -> u32 {
        let d = n / rhs;
        let r = n % rhs;
        if r > 0 && rhs > 0 { d + 1 } else { d }
    }
    let pages_needed = div_ceil(byte_size, page_size);
    page_size * pages_needed.next_power_of_two()
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, collections::HashMap, num::NonZeroU32};

    use aya_obj::{
        generated::{bpf_cmd, bpf_map_type, bpf_map_type::*, bpf_prog_type},
        maps::{StructOpsProgram, StructOpsValue},
    };
    use rstest::rstest;

    use super::{
        Btf, BtfSource, Ebpf, EbpfError, EbpfLoader, Program, ProgramData, ProgramError,
        ProgramSection, StructOps, TargetBtf,
    };
    use crate::{
        VerifierLogLevel,
        sys::{Syscall, override_syscall},
    };

    const PAGE_SIZE: u32 = 4096;
    const NUM_CPUS: NonZeroU32 = NonZeroU32::new(4).unwrap();

    thread_local! {
        static STRUCT_OPS_LOADS: Cell<usize> = const { Cell::new(0) };
    }

    fn struct_ops_program() -> StructOps {
        StructOps {
            data: ProgramData::new(
                Some("scx_init".into()),
                (
                    aya_obj::Program {
                        license: c"GPL".into(),
                        kernel_version: Some(0),
                        section: ProgramSection::StructOps { sleepable: false },
                        section_index: 1,
                        address: 0,
                    },
                    aya_obj::Function {
                        address: 0,
                        name: "scx_init".into(),
                        section_index: object::SectionIndex(1),
                        section_offset: 0,
                        instructions: Vec::new(),
                        func_info: Default::default(),
                        line_info: Default::default(),
                        func_info_rec_size: 0,
                        line_info_rec_size: 0,
                    },
                ),
                None,
                VerifierLogLevel::DISABLE,
            ),
            binding: None,
        }
    }

    fn struct_ops_ebpf() -> Ebpf {
        Ebpf {
            maps: HashMap::new(),
            programs: HashMap::from([
                ("scx_init".into(), Program::StructOps(struct_ops_program())),
                ("init".into(), Program::StructOps(struct_ops_program())),
            ]),
            struct_ops_maps: HashMap::new(),
            btf_fd: None,
            kernel_btf: None,
        }
    }

    fn callback_value(member_index: u32) -> StructOpsValue {
        StructOpsValue {
            data: vec![0xff; 8 + size_of::<u64>() + 1],
            programs: vec![StructOpsProgram {
                name: "scx_init".into(),
                member_index,
                offset: 8,
                size: size_of::<u64>(),
            }],
        }
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "matches the syscall override signature"
    )]
    fn mock_struct_ops_load(call: Syscall<'_>) -> crate::sys::SysResult {
        match call {
            Syscall::Ebpf {
                cmd: bpf_cmd::BPF_PROG_LOAD,
                attr,
            } => {
                let load = unsafe { &attr.__bindgen_anon_3 };
                assert_eq!(
                    load.prog_type,
                    bpf_prog_type::BPF_PROG_TYPE_STRUCT_OPS as u32
                );
                assert_eq!(load.attach_btf_id, 42);
                // This member index is not a bpf_attach_type discriminant.
                assert_eq!(load.expected_attach_type, u32::MAX);
                STRUCT_OPS_LOADS.set(STRUCT_OPS_LOADS.get() + 1);
                Ok(crate::MockableFd::mock_signed_fd().into())
            }
            unexpected => panic!("unexpected syscall: {unexpected:?}"),
        }
    }

    #[test]
    fn struct_ops_uses_initializer_symbols_and_reuses_loaded_callbacks() {
        override_syscall(mock_struct_ops_load);
        STRUCT_OPS_LOADS.set(0);
        let mut ebpf = struct_ops_ebpf();
        let mut value = callback_value(u32::MAX);
        ebpf.load_struct_ops_programs(&mut value, 42).unwrap();
        let pointer_size = size_of::<u64>();
        assert_eq!(
            &value.data[8..8 + pointer_size],
            &u64::from(crate::MockableFd::mock_unsigned_fd()).to_ne_bytes()
        );
        assert_eq!(&value.data[..8], &[0xff; 8]);
        assert_eq!(value.data[8 + pointer_size], 0xff);
        assert!(matches!(
            ebpf.programs["init"].fd(),
            Err(ProgramError::NotLoaded)
        ));
        // Retrying after a map or link failure, or attaching another map, must
        // not load the same callback a second time.
        ebpf.load_struct_ops_programs(&mut value, 42).unwrap();
        assert_eq!(STRUCT_OPS_LOADS.get(), 1);
    }

    #[test]
    fn struct_ops_encodes_fds_at_kernel_pointer_width() {
        override_syscall(mock_struct_ops_load);
        STRUCT_OPS_LOADS.set(0);
        let mut ebpf = struct_ops_ebpf();
        for size in [4, 8] {
            let mut value = StructOpsValue {
                data: vec![0xff; 8 + size + 1],
                programs: vec![StructOpsProgram {
                    name: "scx_init".into(),
                    member_index: u32::MAX,
                    offset: 8,
                    size,
                }],
            };
            ebpf.load_struct_ops_programs(&mut value, 42).unwrap();
            let fd = crate::MockableFd::mock_unsigned_fd();
            let expected = if size == 4 {
                fd.to_ne_bytes().to_vec()
            } else {
                u64::from(fd).to_ne_bytes().to_vec()
            };
            assert_eq!(&value.data[8..8 + size], expected);
            assert_eq!(&value.data[..8], &[0xff; 8]);
            assert_eq!(value.data[8 + size], 0xff);
        }
        assert_eq!(STRUCT_OPS_LOADS.get(), 1);
    }

    #[test]
    fn struct_ops_rejects_invalid_callback_slots_before_loading() {
        override_syscall(|call| panic!("must validate before loading: {call:?}"));
        let mut ebpf = struct_ops_ebpf();
        for (offset, size) in [(0, 0), (0, 3), (0, 16), (12, 8), (usize::MAX, 4)] {
            let mut value = StructOpsValue {
                data: vec![0; 16],
                programs: vec![StructOpsProgram {
                    name: "scx_init".into(),
                    member_index: u32::MAX,
                    offset,
                    size,
                }],
            };
            assert!(matches!(
                ebpf.load_struct_ops_programs(&mut value, 42),
                Err(EbpfError::StructOpsError(_))
            ));
        }
    }

    #[test]
    fn struct_ops_reuses_manual_load_without_mutating_binding_on_failed_reload() {
        override_syscall(mock_struct_ops_load);
        STRUCT_OPS_LOADS.set(0);
        let mut ebpf = struct_ops_ebpf();
        let Program::StructOps(program) = ebpf.programs.get_mut("scx_init").unwrap() else {
            panic!("expected struct ops")
        };
        program.load(42, u32::MAX).unwrap();
        assert!(matches!(
            program.load(43, 0),
            Err(ProgramError::AlreadyLoaded)
        ));
        assert_eq!(program.binding, Some((42, u32::MAX)));
        assert_eq!(program.data.attach_btf_id, Some(42));
        ebpf.load_struct_ops_programs(&mut callback_value(u32::MAX), 42)
            .unwrap();
        assert_eq!(STRUCT_OPS_LOADS.get(), 1);
        ebpf.load_struct_ops_programs(&mut callback_value(u32::MAX), 43)
            .unwrap_err();
        ebpf.load_struct_ops_programs(&mut callback_value(0), 42)
            .unwrap_err();
        assert_eq!(STRUCT_OPS_LOADS.get(), 1);
    }

    #[test]
    fn struct_ops_preflights_missing_or_conflicting_callbacks() {
        override_syscall(|call| panic!("must validate before loading: {call:?}"));
        let mut ebpf = struct_ops_ebpf();
        let mut value = callback_value(0);
        value.programs.push(StructOpsProgram {
            name: "missing".into(),
            member_index: 1,
            offset: 0,
            size: size_of::<u64>(),
        });
        ebpf.load_struct_ops_programs(&mut value, 42).unwrap_err();
        value.programs[1].name = "scx_init".into();
        ebpf.load_struct_ops_programs(&mut value, 42).unwrap_err();
        assert!(matches!(
            ebpf.programs["scx_init"].fd(),
            Err(ProgramError::NotLoaded)
        ));
    }

    #[test]
    fn struct_ops_records_binding_only_after_successful_load() {
        override_syscall(|call| match call {
            Syscall::Ebpf {
                cmd: bpf_cmd::BPF_PROG_LOAD,
                ..
            } => Err((-1, std::io::Error::from_raw_os_error(libc::EINVAL))),
            unexpected => panic!("unexpected syscall: {unexpected:?}"),
        });
        let mut ebpf = struct_ops_ebpf();
        ebpf.load_struct_ops_programs(&mut callback_value(0), 41)
            .unwrap_err();
        let Program::StructOps(program) = &ebpf.programs["scx_init"] else {
            panic!("expected struct ops")
        };
        assert_eq!(program.binding, None);
        assert!(program.data.fd.is_none());
        override_syscall(mock_struct_ops_load);
        ebpf.load_struct_ops_programs(&mut callback_value(u32::MAX), 42)
            .unwrap();
    }

    #[test]
    fn test_adjust_to_page_size() {
        use super::adjust_to_page_size;
        for (exp, input) in [
            (0, 0),
            (4096, 1),
            (4096, 4095),
            (4096, 4096),
            (8192, 4097),
            (8192, 8192),
            (16384, 8193),
        ] {
            assert_eq!(exp, adjust_to_page_size(input, PAGE_SIZE));
        }
    }

    #[test]
    fn test_max_entries_override() {
        use super::max_entries_override;
        for (map_type, user_override, current_value, exp) in [
            (BPF_MAP_TYPE_RINGBUF, Some(1), 1, Some(PAGE_SIZE)),
            (BPF_MAP_TYPE_RINGBUF, None, 1, Some(PAGE_SIZE)),
            (BPF_MAP_TYPE_RINGBUF, None, PAGE_SIZE, None),
            (BPF_MAP_TYPE_PERF_EVENT_ARRAY, None, 1, None),
            (BPF_MAP_TYPE_PERF_EVENT_ARRAY, Some(42), 1, Some(42)),
            (
                BPF_MAP_TYPE_PERF_EVENT_ARRAY,
                Some(0),
                1,
                Some(NUM_CPUS.get()),
            ),
            (BPF_MAP_TYPE_PERF_EVENT_ARRAY, None, 0, Some(NUM_CPUS.get())),
            (BPF_MAP_TYPE_PERF_EVENT_ARRAY, None, 42, None),
            (BPF_MAP_TYPE_ARRAY, None, 1, None),
            (BPF_MAP_TYPE_ARRAY, Some(2), 1, Some(2)),
        ] {
            assert_eq!(
                exp,
                max_entries_override(
                    map_type,
                    user_override,
                    || current_value,
                    || Ok(NUM_CPUS),
                    || PAGE_SIZE,
                )
                .unwrap()
            );
        }
    }

    #[rstest]
    fn test_lru_max_entries_without_cpu_count(
        #[values(BPF_MAP_TYPE_LRU_HASH, BPF_MAP_TYPE_LRU_PERCPU_HASH)] map_type: bpf_map_type,
        #[values(None, Some(7))] user_override: Option<u32>,
    ) {
        assert_eq!(
            super::max_entries_override(
                map_type,
                user_override,
                || 5,
                || panic!("map creation must not require the CPU count"),
                || PAGE_SIZE,
            )
            .unwrap(),
            user_override,
        );
    }

    #[test]
    fn test_btf_source_can_parse_borrowed_subslice() {
        let mut loader = EbpfLoader::new();
        loader.btf_source(|parse| {
            // This models an mmap opened by the callback: its backing storage
            // can be dropped once the borrowed subslice has been parsed.
            let data = [0, 1, 2, 3];
            Ok(parse(&data[1..3])?)
        });

        let TargetBtf::Source(BtfSource(source)) = &loader.btf else {
            panic!("expected a BTF source");
        };
        source(&|data| {
            assert_eq!(data, [1, 2]);
            Ok(Btf::new())
        })
        .unwrap();
    }

    fn no_callback_struct_ops_fixture() -> (Vec<u8>, Btf) {
        use object::{
            Architecture, BinaryFormat, Endianness, SectionKind, SymbolFlags, SymbolKind,
            SymbolScope,
            write::{Object, Symbol, SymbolSection},
        };

        // The Struct constructor is private to aya-obj. Encode the
        // immutable BTF records directly, including a kernel wrapper with data
        // at a nonzero offset. There are deliberately no function types or
        // program sections in this object.
        const STRINGS: &[u8] =
            b"\0test_ops\0bpf_struct_ops_test_ops\0data\0_ops\0.struct_ops\0long int\0";
        let records: [u32; 23] = [
            1,
            4 << 24,
            8, // 1: struct test_ops
            10,
            (4 << 24) | 1,
            16,
            34,
            1,
            64, // 2: wrapper, data at byte 8
            39,
            14 << 24,
            1,
            1, // 3: global _ops variable
            44,
            (15 << 24) | 1,
            8,
            3,
            0,
            8, // 4: .struct_ops datasec
            56,
            1 << 24,
            8,
            (1 << 24) | 64, // 5: signed long int
        ];
        let type_len = u32::try_from(size_of_val(&records)).unwrap();
        let mut bytes = 0xeb9fu16.to_ne_bytes().to_vec();
        bytes.extend_from_slice(&[1, 0]);
        for word in [24, 0, type_len, type_len, STRINGS.len() as u32] {
            bytes.extend_from_slice(&word.to_ne_bytes());
        }
        for word in &records {
            bytes.extend_from_slice(&word.to_ne_bytes());
        }
        bytes.extend_from_slice(STRINGS);
        let endianness = if cfg!(target_endian = "little") {
            Endianness::Little
        } else {
            Endianness::Big
        };
        let btf = Btf::parse(&bytes, endianness).unwrap();

        let mut object = Object::new(BinaryFormat::Elf, Architecture::Bpf, endianness);
        let section = object.add_section(Vec::new(), b".struct_ops".to_vec(), SectionKind::Data);
        object.append_section_data(section, &[0; 8], 8);
        object.add_symbol(Symbol {
            name: b"_ops".to_vec(),
            value: 0,
            size: 8,
            kind: SymbolKind::Data,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Section(section),
            flags: SymbolFlags::None,
        });
        let section = object.add_section(Vec::new(), b".BTF".to_vec(), SectionKind::Debug);
        object.append_section_data(section, &bytes, 4);
        (object.write().unwrap(), btf)
    }

    #[test]
    fn struct_ops_without_callbacks_retains_explicit_target_btf() {
        // Loading probes BTF support, but this fixture needs no program BTF FD.
        override_syscall(|_| Err((-1, std::io::Error::from_raw_os_error(libc::EINVAL))));
        let (object, target) = no_callback_struct_ops_fixture();
        let mut ebpf = EbpfLoader::new().btf(&target).load(&object).unwrap();
        assert!(ebpf.programs.is_empty());
        assert!(ebpf.struct_ops_maps.contains_key("_ops"));
        assert!(
            ebpf.kernel_btf.is_some(),
            "initializer-only objects still need target BTF"
        );

        override_syscall(|call| match call {
            Syscall::Ebpf {
                cmd: bpf_cmd::BPF_MAP_CREATE | bpf_cmd::BPF_LINK_CREATE,
                ..
            } => Ok(crate::MockableFd::mock_signed_fd().into()),
            Syscall::Ebpf {
                cmd: bpf_cmd::BPF_MAP_UPDATE_ELEM,
                ..
            } => Ok(0),
            unexpected => panic!("initializer-only attach must not load a program: {unexpected:?}"),
        });
        let _link = ebpf.attach_struct_ops("_ops").unwrap();
        assert!(ebpf.programs.is_empty());
    }
}

impl Default for EbpfLoader<'_> {
    fn default() -> Self {
        EbpfLoader::new()
    }
}

/// The main entry point into the library, used to work with eBPF programs and maps.
#[derive(Debug)]
pub struct Ebpf {
    maps: HashMap<String, Map>,
    programs: HashMap<String, Program>,
    struct_ops_maps: HashMap<String, aya_obj::Map>,
    btf_fd: Option<Arc<crate::MockableFd>>,
    kernel_btf: Option<Btf>,
}

/// The main entry point into the library, used to work with eBPF programs and maps.
#[deprecated(since = "0.13.0", note = "use `Ebpf` instead")]
pub type Bpf = Ebpf;

impl Ebpf {
    /// Loads eBPF bytecode from a file.
    ///
    /// Parses the given object code file and initializes the [maps](crate::maps) defined in it. If
    /// the kernel supports [BTF](Btf) debug info, it is automatically loaded from
    /// `/sys/kernel/btf/vmlinux`.
    ///
    /// For more loading options, see [`EbpfLoader`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use aya::Ebpf;
    ///
    /// let bpf = Ebpf::load_file("file.o")?;
    /// # Ok::<(), aya::EbpfError>(())
    /// ```
    pub fn load_file<P: AsRef<Path>>(path: P) -> Result<Self, EbpfError> {
        EbpfLoader::new().load_file(path)
    }

    /// Loads eBPF bytecode from a buffer.
    ///
    /// Parses the object code contained in `data` and initializes the
    /// [maps](crate::maps) defined in it. If the kernel supports [BTF](Btf)
    /// debug info, it is automatically loaded from `/sys/kernel/btf/vmlinux`.
    ///
    /// The buffer needs to be 4-bytes aligned. If you are bundling the bytecode statically
    /// into your binary, it is recommended that you do so using
    /// [`include_bytes_aligned`](crate::include_bytes_aligned).
    ///
    /// For more loading options, see [`EbpfLoader`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use aya::{Ebpf, Btf};
    /// use std::fs;
    ///
    /// let data = fs::read("file.o").unwrap();
    /// // load the BTF data from /sys/kernel/btf/vmlinux
    /// let bpf = Ebpf::load(&data)?;
    /// # Ok::<(), aya::EbpfError>(())
    /// ```
    pub fn load(data: &[u8]) -> Result<Self, EbpfError> {
        EbpfLoader::new().load(data)
    }

    /// Returns a reference to the map with the given name.
    ///
    /// The returned type is mostly opaque. In order to do anything useful with it you need to
    /// convert it to a [typed map](crate::maps).
    ///
    /// For more details and examples on maps and their usage, see the [maps module
    /// documentation][crate::maps].
    pub fn map(&self, name: &str) -> Option<&Map> {
        self.maps.get(name)
    }

    /// Returns a mutable reference to the map with the given name.
    ///
    /// The returned type is mostly opaque. In order to do anything useful with it you need to
    /// convert it to a [typed map](crate::maps).
    ///
    /// For more details and examples on maps and their usage, see the [maps module
    /// documentation][crate::maps].
    pub fn map_mut(&mut self, name: &str) -> Option<&mut Map> {
        self.maps.get_mut(name)
    }

    /// Takes ownership of a map with the given name.
    ///
    /// Use this when borrowing with [`map`](crate::Ebpf::map) or [`map_mut`](crate::Ebpf::map_mut)
    /// is not possible (eg when using the map from an async task). The returned
    /// map will be closed on `Drop`, therefore the caller is responsible for
    /// managing its lifetime.
    ///
    /// The returned type is mostly opaque. In order to do anything useful with it you need to
    /// convert it to a [typed map](crate::maps).
    ///
    /// For more details and examples on maps and their usage, see the [maps module
    /// documentation][crate::maps].
    pub fn take_map(&mut self, name: &str) -> Option<Map> {
        self.maps.remove(name)
    }

    /// An iterator over all the maps.
    ///
    /// # Examples
    /// ```no_run
    /// # let mut bpf = aya::Ebpf::load(&[])?;
    /// for (name, map) in bpf.maps() {
    ///     println!(
    ///         "found map `{}`",
    ///         name,
    ///     );
    /// }
    /// # Ok::<(), aya::EbpfError>(())
    /// ```
    pub fn maps(&self) -> impl Iterator<Item = (&str, &Map)> {
        self.maps.iter().map(|(name, map)| (name.as_str(), map))
    }

    /// A mutable iterator over all the maps.
    ///
    /// # Examples
    /// ```no_run
    /// # use std::path::Path;
    /// # #[derive(thiserror::Error, Debug)]
    /// # enum Error {
    /// #     #[error(transparent)]
    /// #     Ebpf(#[from] aya::EbpfError),
    /// #     #[error(transparent)]
    /// #     Pin(#[from] aya::pin::PinError)
    /// # }
    /// # let mut bpf = aya::Ebpf::load(&[])?;
    /// # let pin_path = Path::new("/tmp/pin_path");
    /// for (_, map) in bpf.maps_mut() {
    ///     map.pin(pin_path)?;
    /// }
    /// # Ok::<(), Error>(())
    /// ```
    pub fn maps_mut(&mut self) -> impl Iterator<Item = (&str, &mut Map)> {
        self.maps.iter_mut().map(|(name, map)| (name.as_str(), map))
    }

    /// Attempts to get mutable references to `N` maps at once.
    ///
    /// Returns an array of length `N` with the results of each query, in the same order
    /// as the requested map names. For soundness, at most one mutable reference will be
    /// returned to any map. `None` will be used if a map with the given name is missing.
    ///
    /// This method performs a check to ensure that there are no duplicate map names,
    /// which currently has a time-complexity of *O(n²)*. Be careful when passing a large
    /// number of names.
    ///
    /// # Panics
    ///
    /// Panics if any names are duplicated.
    ///
    /// # Examples
    /// ```no_run
    /// # let mut bpf = aya::Ebpf::load(&[])?;
    /// match bpf.maps_disjoint_mut(["MAP1", "MAP2"]) {
    ///     [Some(m1), Some(m2)] => println!("Got MAP1 and MAP2"),
    ///     [Some(m1), None] => println!("Got only MAP1"),
    ///     [None, Some(m2)] => println!("Got only MAP2"),
    ///     [None, None] => println!("No maps"),
    /// }
    /// # Ok::<(), aya::EbpfError>(())
    /// ```
    pub fn maps_disjoint_mut<const N: usize>(&mut self, names: [&str; N]) -> [Option<&mut Map>; N] {
        self.maps.get_disjoint_mut(names)
    }

    /// Returns a reference to the program with the given name.
    ///
    /// You can use this to inspect a program and its properties. To load and attach a program, use
    /// [`program_mut`](Self::program_mut) instead.
    ///
    /// For more details on programs and their usage, see the [programs module
    /// documentation](crate::programs).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # let bpf = aya::Ebpf::load(&[])?;
    /// let program = bpf.program("SSL_read").unwrap();
    /// println!("program SSL_read is of type {:?}", program.prog_type());
    /// # Ok::<(), aya::EbpfError>(())
    /// ```
    pub fn program(&self, name: &str) -> Option<&Program> {
        self.programs.get(name)
    }

    /// Returns a mutable reference to the program with the given name.
    ///
    /// Used to get a program before loading and attaching it. For more details on programs and
    /// their usage, see the [programs module documentation](crate::programs).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # let mut bpf = aya::Ebpf::load(&[])?;
    /// use aya::programs::{uprobe::UProbeScope, UProbe};
    ///
    /// let program: &mut UProbe = bpf.program_mut("SSL_read").unwrap().try_into()?;
    /// program.load()?;
    /// program.attach(["SSL_read"], "libssl", UProbeScope::AllProcesses)?;
    /// # Ok::<(), aya::EbpfError>(())
    /// ```
    pub fn program_mut(&mut self, name: &str) -> Option<&mut Program> {
        self.programs.get_mut(name)
    }

    /// Removes the program with the given name and returns ownership to the caller.
    ///
    /// Use this when the program needs to outlive a borrow of this [`Ebpf`],
    /// for example when moving it into an async task. Keep any maps the program
    /// references alive until the program is loaded.
    pub fn take_program(&mut self, name: &str) -> Option<Program> {
        self.programs.remove(name)
    }

    /// An iterator over all the programs.
    ///
    /// # Examples
    /// ```no_run
    /// # let bpf = aya::Ebpf::load(&[])?;
    /// for (name, program) in bpf.programs() {
    ///     println!(
    ///         "found program `{}` of type `{:?}`",
    ///         name,
    ///         program.prog_type()
    ///     );
    /// }
    /// # Ok::<(), aya::EbpfError>(())
    /// ```
    pub fn programs(&self) -> impl Iterator<Item = (&str, &Program)> {
        self.programs.iter().map(|(s, p)| (s.as_str(), p))
    }

    /// An iterator mutably referencing all of the programs.
    ///
    /// # Examples
    /// ```no_run
    /// # use std::path::Path;
    /// # #[derive(thiserror::Error, Debug)]
    /// # enum Error {
    /// #     #[error(transparent)]
    /// #     Ebpf(#[from] aya::EbpfError),
    /// #     #[error(transparent)]
    /// #     Pin(#[from] aya::pin::PinError)
    /// # }
    /// # let mut bpf = aya::Ebpf::load(&[])?;
    /// # let pin_path = Path::new("/tmp/pin_path");
    /// for (_, program) in bpf.programs_mut() {
    ///     program.pin(pin_path)?;
    /// }
    /// # Ok::<(), Error>(())
    /// ```
    pub fn programs_mut(&mut self) -> impl Iterator<Item = (&str, &mut Program)> {
        self.programs.iter_mut().map(|(s, p)| (s.as_str(), p))
    }

    /// Attaches a `struct_ops` map, loading its associated programs and creating
    /// a BPF link.
    ///
    /// This method handles the complete `struct_ops` lifecycle:
    /// 1. Loads each `struct_ops` program referenced by the map
    /// 2. Creates the `struct_ops` BPF map with program FDs
    /// 3. Attaches the map via `BPF_LINK_CREATE`
    ///
    /// The `map_name` should match the symbol name from the `.struct_ops` or
    /// `.struct_ops.link` ELF section (e.g., `"_scx_ops"`).
    ///
    /// Returns a [`StructOpsLink`] that keeps the `struct_ops` attached. Dropping
    /// the link detaches the `struct_ops`.
    ///
    /// # Minimum kernel version
    ///
    /// This method requires Linux 6.4 or later for link-based struct ops attachment.
    pub fn attach_struct_ops(&mut self, map_name: &str) -> Result<StructOpsLink, EbpfError> {
        use aya_obj::generated::{bpf_attach_type, bpf_attr};

        let struct_ops_obj =
            self.struct_ops_maps
                .get(map_name)
                .ok_or_else(|| EbpfError::StructOpsMapNotFound {
                    name: map_name.to_owned(),
                })?;

        let aya_obj::Map::StructOps(struct_ops_obj) = struct_ops_obj else {
            return Err(EbpfError::StructOpsMapNotFound {
                name: map_name.to_owned(),
            });
        };

        let kernel_btf = self.kernel_btf.as_ref().ok_or(EbpfError::NoBTF)?;
        let struct_type_name = &struct_ops_obj.struct_type_name;

        // Look up inner struct and wrapper struct in vmlinux BTF
        let vmlinux_type_id = kernel_btf
            .id_by_type_name_kind(struct_type_name, BtfKind::Struct)
            .map_err(EbpfError::BtfError)?;

        let wrapper_name = format!("bpf_struct_ops_{struct_type_name}");
        let vmlinux_value_type_id = kernel_btf
            .id_by_type_name_kind(&wrapper_name, BtfKind::Struct)
            .map_err(|e| {
                EbpfError::StructOpsError(format!(
                    "wrapper struct `{wrapper_name}` not found in vmlinux BTF: {e}"
                ))
            })?;

        // The object's layout can differ from vmlinux. Translate initialized
        // members by name, and retain only callbacks referenced by this map.
        let mut value = struct_ops_obj
            .relocate(kernel_btf, vmlinux_type_id, vmlinux_value_type_id)
            .map_err(|error| EbpfError::StructOpsError(error.to_string()))?;
        self.load_struct_ops_programs(&mut value, vmlinux_type_id)?;

        // Create the struct_ops BPF map
        let c_name = std::ffi::CString::new(map_name)
            .map_err(|e| EbpfError::StructOpsError(format!("invalid map name: {e}")))?;
        let map_fd = {
            let mut attr = unsafe { std::mem::zeroed::<bpf_attr>() };
            let u = unsafe { &mut attr.__bindgen_anon_1 };
            u.map_type = bpf_map_type::BPF_MAP_TYPE_STRUCT_OPS as u32;
            u.key_size = 4;
            u.value_size = value.data.len() as u32;
            u.max_entries = 1;
            u.map_flags = aya_obj::generated::BPF_F_LINK;
            u.btf_vmlinux_value_type_id = vmlinux_value_type_id;
            if let Some(btf_fd) = &self.btf_fd {
                u.btf_fd = btf_fd.as_fd().as_raw_fd() as u32;
            }
            let name_bytes = c_name.to_bytes();
            let len = name_bytes.len().min(u.map_name.len() - 1);
            u.map_name[..len].copy_from_slice(unsafe {
                std::mem::transmute::<&[u8], &[std::ffi::c_char]>(&name_bytes[..len])
            });
            crate::sys::bpf_map_create(&mut attr).map_err(|io_error| {
                EbpfError::StructOpsError(format!("failed to create struct_ops map: {io_error}"))
            })?
        };

        // Populate the map value
        bpf_map_update_elem_ptr(map_fd.as_fd(), &0u32, value.data.as_mut_ptr(), 0).map_err(
            |io_error| {
                EbpfError::StructOpsError(format!("failed to update struct_ops map: {io_error}"))
            },
        )?;

        // Attach via BPF_LINK_CREATE (map fd goes in prog_fd position)
        let link_fd = bpf_link_create(
            map_fd.as_fd(),
            LinkTarget::None,
            bpf_attach_type::BPF_STRUCT_OPS,
            0,
            None,
        )
        .map_err(|io_error| {
            EbpfError::StructOpsError(format!("failed to attach struct_ops: {io_error}"))
        })?;

        Ok(StructOpsLink::wrap(FdLink::new(link_fd)))
    }

    /// Loads only callbacks referenced by the initializer and writes their FDs
    /// at the translated kernel member offsets.
    fn load_struct_ops_programs(
        &mut self,
        value: &mut aya_obj::maps::StructOpsValue,
        vmlinux_type_id: u32,
    ) -> Result<(), EbpfError> {
        let mut bindings = HashMap::new();
        // Validate every binding before loading any programs. A program FD is
        // verified against one struct/member pair, not just a function prototype.
        for callback in &value.programs {
            if !matches!(callback.size, 4 | 8)
                || callback
                    .offset
                    .checked_add(callback.size)
                    .is_none_or(|end| end > value.data.len())
            {
                return Err(EbpfError::StructOpsError(format!(
                    "invalid struct ops callback slot for `{}`",
                    callback.name
                )));
            }
            let Some(Program::StructOps(program)) = self.programs.get(&callback.name) else {
                return Err(EbpfError::StructOpsError(format!(
                    "initializer callback `{}` is not a struct ops program",
                    callback.name
                )));
            };
            let binding = (vmlinux_type_id, callback.member_index);
            if bindings
                .insert(&callback.name, binding)
                .is_some_and(|old| old != binding)
                || (program.data.fd.is_some() && program.binding != Some(binding))
            {
                return Err(EbpfError::StructOpsError(format!(
                    "struct ops callback `{}` is bound to a different struct or member",
                    callback.name
                )));
            }
        }
        for callback in &value.programs {
            let Some(Program::StructOps(program)) = self.programs.get_mut(&callback.name) else {
                return Err(EbpfError::StructOpsError(format!(
                    "initializer callback `{}` is not a struct ops program",
                    callback.name
                )));
            };
            if program.data.fd.is_none() {
                program.load(vmlinux_type_id, callback.member_index)?;
            }
            let fd = program.fd()?.as_fd().as_raw_fd() as u32;
            let slot = &mut value.data[callback.offset..callback.offset + callback.size];
            if callback.size == 4 {
                slot.copy_from_slice(&fd.to_ne_bytes());
            } else {
                slot.copy_from_slice(&u64::from(fd).to_ne_bytes());
            }
        }
        Ok(())
    }
}

/// The error type returned by [`Ebpf::load_file`] and [`Ebpf::load`].
#[derive(Debug, Error)]
pub enum EbpfError {
    /// Error loading file
    #[error("error loading {path}")]
    FileError {
        /// The file path
        path: PathBuf,
        #[source]
        /// The original [`io::Error`]
        error: io::Error,
    },

    /// Error reading target BTF
    #[error("error reading BTF source")]
    BtfSourceError(#[source] io::Error),

    /// Unexpected pinning type
    #[error("unexpected pinning type {name}")]
    UnexpectedPinningType {
        /// The value encountered
        name: u32,
    },

    /// Error parsing BPF object
    #[error("error parsing BPF object: {0}")]
    ParseError(#[from] ParseError),

    /// Error parsing BTF object
    #[error("BTF error: {0}")]
    BtfError(#[from] BtfError),

    /// Error performing relocations
    #[error("error relocating function")]
    RelocationError(#[from] EbpfRelocationError),

    /// Error performing relocations
    #[error("error relocating section")]
    BtfRelocationError(#[from] BtfRelocationError),

    /// Error resolving extern kernel symbols.
    #[error("kernel symbol error: {0}")]
    KsymsError(#[from] KsymsError),

    /// No BTF parsed for object
    #[error("no BTF parsed for object")]
    NoBTF,

    #[error("map error: {0}")]
    /// A map error
    MapError(#[from] MapError),

    #[error("program error: {0}")]
    /// A program error
    ProgramError(#[from] ProgramError),

    /// Struct ops map not found
    #[error("struct_ops map `{name}` not found")]
    StructOpsMapNotFound {
        /// The map name
        name: String,
    },

    /// Struct ops error
    #[error("struct_ops error: {0}")]
    StructOpsError(String),
}

/// The error type returned by [`Bpf::load_file`] and [`Bpf::load`].
#[deprecated(since = "0.13.0", note = "use `EbpfError` instead")]
pub type BpfError = EbpfError;

fn load_btf(
    raw_btf: Vec<u8>,
    verifier_log_level: VerifierLogLevel,
) -> Result<crate::MockableFd, BtfError> {
    let (ret, verifier_log) = retry_with_verifier_logs(10, |logger| {
        bpf_load_btf(raw_btf.as_slice(), logger, verifier_log_level)
    });
    ret.map_err(|io_error| BtfError::LoadError {
        io_error,
        verifier_log,
    })
}

/// Global data that can be exported to eBPF programs before they are loaded.
///
/// Valid global data includes `Pod` types and slices of `Pod` types. See also
/// [`EbpfLoader::override_global`].
pub struct GlobalData<'a> {
    bytes: &'a [u8],
}

impl<'a, T: Pod> From<&'a [T]> for GlobalData<'a> {
    fn from(s: &'a [T]) -> Self {
        GlobalData {
            bytes: bytes_of_slice(s),
        }
    }
}

impl<'a, T: Pod> From<&'a T> for GlobalData<'a> {
    fn from(v: &'a T) -> Self {
        GlobalData {
            // Safety: v is Pod
            bytes: bytes_of(v),
        }
    }
}
