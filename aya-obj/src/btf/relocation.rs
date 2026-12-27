use std::{
    borrow::{Cow, ToOwned as _},
    collections::{BTreeMap, hash_map::Entry},
    fmt, format, iter,
    num::{NonZeroU32, NonZeroU64, ParseIntError, TryFromIntError},
    ptr,
    string::ToString as _,
};

use log::warn;
use object::SectionIndex;

use crate::{
    Function, Object,
    btf::{
        Array, Btf, BtfArray, BtfError, BtfKind, BtfType, MAX_SPEC_LEN, Member, Type, Variant,
        fields_are_compatible, flavorless_name, types_are_compatible,
    },
    generated::{
        BPF_ALU, BPF_ALU64, BPF_B, BPF_CALL, BPF_DW, BPF_H, BPF_JMP, BPF_LD, BPF_LDX, BPF_ST,
        BPF_STX, BPF_W, BPF_X, bpf_core_relo, bpf_core_relo_kind, bpf_insn,
    },
    util::{HashMap, HashSet},
};

/// The error type returned by [`Object::relocate_btf`].
#[derive(thiserror::Error, Debug)]
#[error("error relocating `{section}`")]
pub struct BtfRelocationError {
    /// The function name
    pub section: String,
    #[source]
    /// The original error
    error: RelocationError,
}

/// Relocation failures
#[derive(thiserror::Error, Debug)]
enum RelocationError {
    /// Section not found
    #[error("section not found")]
    SectionNotFound,

    /// Function not found
    #[error("function not found")]
    FunctionNotFound,

    /// Invalid relocation access string
    #[error("invalid relocation access string {access_str}")]
    InvalidAccessString {
        /// The access string
        access_str: String,
    },

    /// There is no name to find the target type by
    #[error("relocation of the anonymous type `<{type_kind:?} #{type_id}>` is not supported")]
    AnonymousType {
        /// The type kind
        type_kind: BtfKind,
        /// The type id
        type_id: u32,
    },

    /// Two candidate target types give different results
    #[error(
        "error relocating {type_name}, the candidate target types {} and {} disagree on the relocation",
        candidates[0], candidates[1]
    )]
    ConflictingCandidates {
        /// The type name
        type_name: String,
        /// The names and ids of the candidates
        candidates: [String; 2],
    },

    /// Invalid access string
    #[error(
        "invalid access string `{spec}` at `{access_path}`: {error} (index {index}, length {len})"
    )]
    InvalidAccessIndex {
        /// The path to the indexed container
        access_path: String,
        /// The access string
        spec: String,
        /// The index
        index: u32,
        /// The number of elements in the indexed container
        len: usize,
        /// The error message
        error: &'static str,
    },

    /// Relocation not valid for type
    #[error(
        "relocation #{relocation_number} of kind `{relocation_kind}` not valid for type `{type_kind}`: {error}"
    )]
    InvalidRelocationKindForType {
        /// The relocation number
        relocation_number: usize,
        /// The relocation kind
        relocation_kind: String,
        /// The type kind
        type_kind: String,
        /// The error message
        error: &'static str,
    },

    /// Invalid instruction referenced by relocation
    #[error(
        "instruction #{index} referenced by relocation #{relocation_number} is invalid: {error}"
    )]
    InvalidInstruction {
        /// The relocation number
        relocation_number: usize,
        /// The instruction index
        index: usize,
        /// The error message
        error: Cow<'static, str>,
    },

    #[error("invalid field `{path}` in the {side} type: {error}")]
    InvalidField {
        /// The path to the field in the local type
        path: String,
        side: Side,
        error: FieldError,
    },

    /// BTF error
    #[error("invalid BTF")]
    BtfError(#[from] BtfError),
}

#[derive(Clone, Copy, Debug)]
enum Side {
    Local,
    Target,
}

impl fmt::Display for Side {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Local => "local",
            Self::Target => "target",
        })
    }
}

#[derive(thiserror::Error, Debug)]
enum FieldError {
    #[error("it is nested too deeply")]
    TooDeep,

    #[error("its offset overflows 64 bits")]
    OffsetOverflow,

    #[error("it isn't a bitfield, but starts within a byte")]
    Unaligned,

    #[error("its type `{0:?}` has no size")]
    Unsized(BtfKind),

    #[error("it doesn't fit into 64 bits")]
    TooWide,

    #[error("an array element has no sign or shifts")]
    ArrayElement,

    #[error(
        "its size changes from {local} to {target} bytes, but the instruction accesses {actual}"
    )]
    UnexpectedAccess {
        local: u64,
        target: u64,
        actual: u64,
    },

    #[error("it is at byte {local}, but the instruction accesses byte {actual}")]
    UnexpectedOffset { local: u64, actual: i16 },

    #[error("no instruction accesses {0} bytes")]
    InvalidAccessSize(u64),

    #[error(transparent)]
    Btf(#[from] BtfError),
}

#[derive(Copy, Clone, Debug)]
enum RelocationKind {
    // The only kind that doesn't look at the target.
    TypeIdLocal,
    Type(TypeKind),
    Variant(VariantKind),
    Field(FieldKind),
}

#[derive(Copy, Clone, Debug)]
enum TypeKind {
    IdTarget,
    Exists,
    Size,
}

#[derive(Copy, Clone, Debug)]
enum VariantKind {
    Exists,
    Value,
}

#[derive(Copy, Clone, Debug)]
enum FieldKind {
    ByteOffset,
    ByteSize,
    Exists,
    Signed,
    LShift64,
    RShift64,
}

impl TryFrom<u32> for RelocationKind {
    type Error = BtfError;

    fn try_from(v: u32) -> Result<Self, Self::Error> {
        Ok(match v {
            bpf_core_relo_kind::BPF_CORE_FIELD_BYTE_OFFSET => Self::Field(FieldKind::ByteOffset),
            bpf_core_relo_kind::BPF_CORE_FIELD_BYTE_SIZE => Self::Field(FieldKind::ByteSize),
            bpf_core_relo_kind::BPF_CORE_FIELD_EXISTS => Self::Field(FieldKind::Exists),
            bpf_core_relo_kind::BPF_CORE_FIELD_SIGNED => Self::Field(FieldKind::Signed),
            bpf_core_relo_kind::BPF_CORE_FIELD_LSHIFT_U64 => Self::Field(FieldKind::LShift64),
            bpf_core_relo_kind::BPF_CORE_FIELD_RSHIFT_U64 => Self::Field(FieldKind::RShift64),
            bpf_core_relo_kind::BPF_CORE_TYPE_ID_LOCAL => Self::TypeIdLocal,
            bpf_core_relo_kind::BPF_CORE_TYPE_ID_TARGET => Self::Type(TypeKind::IdTarget),
            bpf_core_relo_kind::BPF_CORE_TYPE_EXISTS => Self::Type(TypeKind::Exists),
            bpf_core_relo_kind::BPF_CORE_TYPE_SIZE => Self::Type(TypeKind::Size),
            bpf_core_relo_kind::BPF_CORE_ENUMVAL_EXISTS => Self::Variant(VariantKind::Exists),
            bpf_core_relo_kind::BPF_CORE_ENUMVAL_VALUE => Self::Variant(VariantKind::Value),
            kind => return Err(BtfError::InvalidRelocationKind { kind }),
        })
    }
}

#[derive(Debug, Copy, Clone)]
pub(crate) struct Relocation {
    kind: RelocationKind,
    ins_offset: usize,
    type_id: u32,
    access_str_offset: u32,
    number: usize,
}

impl Relocation {
    pub(crate) unsafe fn parse(data: &[u8], number: usize) -> Result<Self, BtfError> {
        if size_of::<bpf_core_relo>() > data.len() {
            return Err(BtfError::InvalidRelocationInfo);
        }

        let rel = unsafe { ptr::read_unaligned::<bpf_core_relo>(data.as_ptr().cast()) };

        Ok(Self {
            kind: rel.kind.try_into()?,
            ins_offset: rel.insn_off as usize,
            type_id: rel.type_id,
            access_str_offset: rel.access_str_off,
            number,
        })
    }
}

impl Object<'_> {
    /// Relocates programs inside this object file with loaded BTF info.
    pub fn relocate_btf(&mut self, target_btf: &Btf) -> Result<(), BtfRelocationError> {
        let (Some(local_btf), Some(btf_ext)) = (&self.btf, &self.btf_ext) else {
            return Ok(());
        };

        let mut targets = TargetCandidates::new(target_btf);
        for (sec_name_off, relos) in btf_ext.relocations() {
            let section_name =
                local_btf
                    .string_at(*sec_name_off)
                    .map_err(|e| BtfRelocationError {
                        section: format!("section@{sec_name_off}"),
                        error: RelocationError::BtfError(e),
                    })?;

            let (section_index, _) = self
                .section_infos
                .get(&section_name.to_string())
                .ok_or_else(|| BtfRelocationError {
                    section: section_name.to_string(),
                    error: RelocationError::SectionNotFound,
                })?;

            match relocate_btf_functions(
                *section_index,
                &mut self.functions,
                relos,
                local_btf,
                &mut targets,
            ) {
                Ok(()) => {}
                Err(error) => {
                    return Err(BtfRelocationError {
                        section: section_name.to_string(),
                        error,
                    });
                }
            }
        }

        Ok(())
    }
}

/// Finds the instruction at an offset in a section. Returns its index in its function, the
/// instruction, and the ones after it.
fn locate(
    functions: &mut BTreeMap<(usize, u64), Function>,
    SectionIndex(section_index): SectionIndex,
    ins_offset: usize,
) -> Option<(usize, &mut bpf_insn, &mut [bpf_insn])> {
    // Functions are keyed by address, instructions are located by their offset in the section.
    let (&(_, first_address), first) = functions
        .range((section_index, 0)..=(section_index, u64::MAX))
        .next()?;
    let section_address = first_address.checked_sub(first.section_offset as u64)?;
    let address = section_address.checked_add(ins_offset as u64)?;
    functions
        .range_mut((section_index, 0)..=(section_index, address))
        .rev()
        .find_map(|(_, function)| {
            let offset = ins_offset.checked_sub(function.section_offset)?;
            if !offset.is_multiple_of(size_of::<bpf_insn>()) {
                return None;
            }
            let index = offset / size_of::<bpf_insn>();
            let instructions = function.instructions.get_mut(index..)?;
            let (ins, rest) = instructions.split_first_mut()?;
            Some((index, ins, rest))
        })
}

fn relocate_btf_functions(
    section_index: SectionIndex,
    functions: &mut BTreeMap<(usize, u64), Function>,
    relos: &[Relocation],
    local_btf: &Btf,
    targets: &mut TargetCandidates<'_>,
) -> Result<(), RelocationError> {
    for rel in relos {
        let Relocation {
            kind,
            ins_offset,
            type_id,
            access_str_offset,
            number,
        } = *rel;
        let (index, ins, rest) = locate(functions, section_index, ins_offset)
            .ok_or(RelocationError::FunctionNotFound)?;
        let invalid_instruction = |error| RelocationError::InvalidInstruction {
            relocation_number: number,
            index,
            error,
        };
        let mut site = Site::parse(ins, rest).map_err(invalid_instruction)?;

        let local = local_btf.get(type_id)?;
        let access_str = &*local_btf.string_at(access_str_offset)?;

        let value = match kind {
            RelocationKind::TypeIdLocal => {
                check_type_access(access_str)?;
                Some(u64::from(type_id))
            }
            RelocationKind::Type(kind) => {
                check_type_access(access_str)?;
                let value = relocate_type(kind, local, targets)?;
                Some(value)
            }
            RelocationKind::Variant(kind) => {
                relocate_variant(rel, kind, local, access_str, targets)?
            }
            RelocationKind::Field(kind) => {
                if let (Site::Memory(ins), FieldKind::ByteOffset) = (&mut site, kind) {
                    let actual = MemoryAccess::new(**ins);
                    let operand = relocate_access(rel, actual, local, access_str, targets)?;
                    write_operand(ins, operand).map_err(invalid_instruction)?;
                    continue;
                }
                relocate_field(rel, kind, local, access_str, targets)?
            }
        };

        site.write(number, index, value)
            .map_err(invalid_instruction)?;
    }

    Ok(())
}

/// Resolves a relocation for every candidate. The results must be equal, else the relocation is
/// ambiguous. Returns `None` if no candidate matches. Otherwise only the ones that match remain, so
/// that all relocations of a local type use the same target types.
fn agree<'target, T: PartialEq>(
    local: Type<'_>,
    candidates: &mut Vec<Type<'target>>,
    resolve: impl Fn(Type<'target>) -> Result<Option<T>, RelocationError>,
) -> Result<Option<T>, RelocationError> {
    let mut agreed = None;
    // The candidates before this index matched. Nothing moves until one does.
    let mut matched = 0;
    let mut index = 0;
    while let Some(candidate) = candidates.get(index).copied() {
        index += 1;
        let Some(result) = resolve(candidate)? else {
            continue;
        };
        match &agreed {
            None => agreed = Some((candidate, result)),
            Some((first, agreed)) => {
                if *agreed != result {
                    let type_name = local.name()?;
                    let describe = |ty: Type<'_>| -> Result<_, BtfError> {
                        let name = ty.name()?;
                        Ok(format!("`{name}` [{}]", ty.id()))
                    };
                    let first = describe(*first)?;
                    let second = describe(candidate)?;
                    return Err(RelocationError::ConflictingCandidates {
                        type_name: type_name.into_owned(),
                        candidates: [first, second],
                    });
                }
            }
        }
        candidates[matched] = candidate;
        matched += 1;
    }
    let Some((_first, result)) = agreed else {
        return Ok(None);
    };
    candidates.truncate(matched);
    Ok(Some(result))
}

fn invalid_access_string(access_str: &str) -> RelocationError {
    RelocationError::InvalidAccessString {
        access_str: access_str.to_owned(),
    }
}

// Types and enums have a single index.
fn parse_index(access_str: &str) -> Result<u32, RelocationError> {
    access_str
        .parse()
        .map_err(|ParseIntError { .. }| invalid_access_string(access_str))
}

fn parse_path(access_str: &str) -> Result<Vec<u32>, RelocationError> {
    access_str
        .split(':')
        .map(str::parse)
        .collect::<Result<_, _>>()
        .map_err(|ParseIntError { .. }| invalid_access_string(access_str))
}

// Types have no parts to access.
fn check_type_access(access_str: &str) -> Result<(), RelocationError> {
    let index = parse_index(access_str)?;
    if index != 0 {
        return Err(invalid_access_string(access_str));
    }
    Ok(())
}

/// Returns 0 if the target doesn't have the type.
fn relocate_type(
    kind: TypeKind,
    local: Type<'_>,
    targets: &mut TargetCandidates<'_>,
) -> Result<u64, RelocationError> {
    let candidates = targets.find(local)?;
    let value = agree(local, candidates, |target| {
        let compatible = types_are_compatible(local, target)?;
        if !compatible {
            return Ok(None);
        }
        let value = match kind {
            TypeKind::IdTarget => u64::from(target.id()),
            TypeKind::Exists => 1,
            TypeKind::Size => {
                let size = target.btf().type_size(target.id())?;
                size as u64
            }
        };
        Ok(Some(value))
    })?;
    Ok(value.unwrap_or(0))
}

/// Returns `None` if the target doesn't have the variant whose value is needed.
fn relocate_variant(
    rel: &Relocation,
    kind: VariantKind,
    local: Type<'_>,
    access_str: &str,
    targets: &mut TargetCandidates<'_>,
) -> Result<Option<u64>, RelocationError> {
    let index = parse_index(access_str)?;
    let resolved = local.resolve()?;
    let btf = resolved.btf();
    let ty = resolved.ty();
    let mut variants =
        ty.variants()
            .ok_or_else(|| RelocationError::InvalidRelocationKindForType {
                relocation_number: rel.number,
                relocation_kind: format!("{:?}", rel.kind),
                type_kind: format!("{:?}", ty.kind()),
                error: "enum relocation on non-enum type",
            })?;
    let len = variants.len();
    let Variant {
        name_offset,
        value: _,
    } = variants
        .nth(index as usize)
        .ok_or_else(|| RelocationError::InvalidAccessIndex {
            access_path: type_label(resolved),
            spec: access_str.to_owned(),
            index,
            len,
            error: "tried to access nonexistent enum variant",
        })?;
    let local_name = btf.string_at(name_offset)?;

    let candidates = targets.find(local)?;
    let value = agree(local, candidates, |target| {
        let target = target.resolve()?;
        let btf = target.btf();
        let ty = target.ty();
        let Some(variants) = ty.variants() else {
            return Ok(None);
        };
        for Variant { name_offset, value } in variants {
            let target_name = btf.string_at(name_offset)?;
            if flavorless_name(&local_name) == flavorless_name(&target_name) {
                return Ok(Some(match kind {
                    VariantKind::Exists => 1,
                    VariantKind::Value => value,
                }));
            }
        }
        Ok(None)
    })?;
    Ok(match kind {
        VariantKind::Exists => Some(value.unwrap_or(0)),
        VariantKind::Value => value,
    })
}

/// Returns `None` if the target doesn't have the field, unless that is the question.
fn relocate_field(
    rel: &Relocation,
    kind: FieldKind,
    local: Type<'_>,
    access_str: &str,
    targets: &mut TargetCandidates<'_>,
) -> Result<Option<u64>, RelocationError> {
    let path = FieldPath::parse(rel, local, access_str)?;
    let candidates = targets.find(local)?;
    let value = path.agree(local, candidates, |field| field.value(kind))?;
    Ok(match value {
        Some(value) => Some(value),
        None => match kind {
            FieldKind::Exists => Some(0),
            FieldKind::ByteOffset
            | FieldKind::ByteSize
            | FieldKind::Signed
            | FieldKind::LShift64
            | FieldKind::RShift64 => None,
        },
    })
}

/// Relocates a load or store. Returns `None` if the target doesn't have the field, or if the
/// instruction can't access it.
fn relocate_access(
    rel: &Relocation,
    actual: MemoryAccess,
    local: Type<'_>,
    access_str: &str,
    targets: &mut TargetCandidates<'_>,
) -> Result<Option<Operand>, RelocationError> {
    let path = FieldPath::parse(rel, local, access_str)?;
    let access = Access::new(actual, path.field).map_err(|error| path.error(Side::Local, error))?;
    let candidates = targets.find(local)?;
    let operand = path.agree(local, candidates, |field| {
        Operand::new(actual, &access, field)
    })?;
    Ok(match operand {
        None => None,
        Some(Ok(operand)) => Some(operand),
        Some(Err(refusal)) => {
            warn!(
                "poisoning a {}-byte access to `{path}`, because {refusal}",
                actual.bytes
            );
            None
        }
    })
}

type CandidatesByName<'a> = HashMap<Cow<'a, str>, Vec<Type<'a>>>;

fn index_candidates(target_btf: &Btf, kind: BtfKind) -> Result<CandidatesByName<'_>, BtfError> {
    let mut names = CandidatesByName::new();
    for ty in target_btf.iter_types() {
        if ty.ty().relocation_kind() != kind {
            continue;
        }
        let name = ty.name()?;
        if name.is_empty() {
            continue;
        }
        let key = match name {
            Cow::Borrowed(name) => Cow::Borrowed(flavorless_name(name)),
            Cow::Owned(name) => Cow::Owned(flavorless_name(&name).to_owned()),
        };
        names.entry(key).or_default().push(ty);
    }
    Ok(names)
}

/// The types of the target, indexed when they are first needed.
struct TargetCandidates<'target> {
    btf: &'target Btf,
    by_name: HashMap<u32, CandidatesByName<'target>>,
    by_local_type: HashMap<u32, Vec<Type<'target>>>,
}

impl<'target> TargetCandidates<'target> {
    fn new(btf: &'target Btf) -> Self {
        Self {
            btf,
            by_name: HashMap::new(),
            by_local_type: HashMap::new(),
        }
    }

    /// Finds the types with the kind and name of the local type. Changes to the result apply to later
    /// calls.
    fn find(&mut self, local: Type<'_>) -> Result<&mut Vec<Type<'target>>, RelocationError> {
        let Self {
            btf,
            by_name,
            by_local_type,
        } = self;
        let entry = match by_local_type.entry(local.id()) {
            Entry::Occupied(entry) => return Ok(entry.into_mut()),
            Entry::Vacant(entry) => entry,
        };
        let local_name = local.name()?;
        let local_name = flavorless_name(&local_name);
        // Like libbpf. Anonymous types have nothing in common:
        // https://github.com/torvalds/linux/blob/e02705d32/tools/lib/bpf/relo_core.c#L1367-L1372
        if local_name.is_empty() {
            return Err(RelocationError::AnonymousType {
                type_kind: local.ty().kind(),
                type_id: local.id(),
            });
        }
        let kind = local.ty().relocation_kind();
        let names = match by_name.entry(kind as u32) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let index = index_candidates(btf, kind)?;
                entry.insert(index)
            }
        };
        let candidates = names.get(local_name).cloned().unwrap_or_default();
        Ok(entry.insert(candidates))
    }
}

#[derive(Clone, Copy, Debug)]
struct BitRange {
    start: u64,
    end: u64,
}

/// A field, reached from a root type.
#[derive(Clone, Copy, Debug)]
struct Field<'a> {
    /// The type, without modifiers and typedefs.
    ty: Type<'a>,
    /// The offset from the start of the root.
    bit_offset: u64,
    /// The innermost array element that contains the field. The root is one as well.
    record: BitRange,
    /// The number of steps from the root, including anonymous members.
    depth: usize,
    place: Place,
}

/// What contains a field.
#[derive(Clone, Copy, Debug)]
enum Place {
    /// An array, or the pointer to the root.
    Element,
    /// A struct or union.
    Member { trailing: bool },
    /// A struct or union, in a part of its type's bits.
    Bitfield { width: NonZeroU32 },
}

impl Place {
    /// Returns whether an array of `len` elements in this place has the one at `index`.
    const fn array_contains(self, len: u32, index: u32) -> bool {
        // The real length of a flexible array member is only known at runtime. A zero-length array
        // that isn't the last member has no elements.
        let is_flexible = len == 0
            && match self {
                Self::Member { trailing } => trailing,
                Self::Element | Self::Bitfield { width: _ } => false,
            };
        is_flexible || index < len
    }
}

enum Element<'a> {
    Found(Field<'a>),
    OutOfBounds { len: u32 },
    NotAnArray,
}

struct InnermostElement<'a> {
    field: Field<'a>,
    /// The bytes in the whole array, if this is one and its length is known.
    array_bytes: Option<u64>,
}

/// A load that contains a field.
struct Load {
    /// The offset in bytes.
    offset: u64,
    bytes: u64,
    /// The position of the field in the load, in bits.
    shift: u64,
}

impl<'a> Field<'a> {
    fn root(root: Type<'a>, index: u32) -> Result<Self, FieldError> {
        let btf = root.btf();
        let id = root.id();
        let pointer = Self {
            ty: root,
            bit_offset: 0,
            record: BitRange { start: 0, end: 0 },
            depth: 0,
            place: Place::Element,
        };
        let size = btf.type_size(id)?;
        pointer.child(id, index, size as u64 * 8, Place::Element)
    }

    /// Returns the field after `count` items of `bits` bits. This is the only way to nest fields.
    fn child(self, type_id: u32, count: u32, bits: u64, place: Place) -> Result<Self, FieldError> {
        let Self {
            ty,
            bit_offset,
            record,
            depth,
            place: _,
        } = self;
        let btf = ty.btf();
        if depth == MAX_SPEC_LEN {
            return Err(FieldError::TooDeep);
        }
        let bit_offset = bits
            .checked_mul(count.into())
            .and_then(|bits| bits.checked_add(bit_offset))
            .ok_or(FieldError::OffsetOverflow)?;
        let record = match place {
            Place::Element => {
                let end = bit_offset
                    .checked_add(bits)
                    .ok_or(FieldError::OffsetOverflow)?;
                BitRange {
                    start: bit_offset,
                    end,
                }
            }
            Place::Member { trailing: _ } | Place::Bitfield { width: _ } => record,
        };
        let ty = btf.get(type_id)?;
        let ty = ty.resolve()?;
        Ok(Self {
            ty,
            bit_offset,
            record,
            depth: depth + 1,
            place,
        })
    }

    fn member(self, member: Member) -> Result<Self, FieldError> {
        let Member {
            name_offset: _,
            type_id,
            bit_offset,
            bit_width,
            trailing,
        } = member;
        let place = match bit_width {
            Some(width) => Place::Bitfield { width },
            None => Place::Member { trailing },
        };
        self.child(type_id, 1, bit_offset.into(), place)
    }

    fn element(self, index: u32) -> Result<Element<'a>, FieldError> {
        let Self {
            ty,
            bit_offset: _,
            record: _,
            depth: _,
            place,
        } = self;
        let btf = ty.btf();
        let ty = ty.ty();
        let BtfType::Array(Array { array, .. }) = ty else {
            return Ok(Element::NotAnArray);
        };
        let BtfArray {
            element_type,
            index_type: _,
            len,
        } = *array;
        if !place.array_contains(len, index) {
            return Ok(Element::OutOfBounds { len });
        }
        let size = btf.type_size(element_type)?;
        let element = self.child(element_type, index, size as u64 * 8, Place::Element)?;
        Ok(Element::Found(element))
    }

    /// Returns the first element of an array, recursively, or the field if it isn't one. The element
    /// can be out of bounds.
    fn innermost_element(mut self) -> Result<InnermostElement<'a>, FieldError> {
        let array_bytes = match self.ty.ty() {
            BtfType::Array(Array { array, .. }) => {
                // An index in an empty array is only valid if the array is flexible.
                let is_flexible = array.len == 0 && self.place.array_contains(array.len, 0);
                (!is_flexible)
                    .then(|| self.value(FieldKind::ByteSize))
                    .transpose()?
            }
            _ => None,
        };
        while let BtfType::Array(Array { array, .. }) = self.ty.ty() {
            let size = self.ty.btf().type_size(array.element_type)?;
            self = self.child(array.element_type, 0, size as u64 * 8, Place::Element)?;
        }
        Ok(InnermostElement {
            field: self,
            array_bytes,
        })
    }

    /// Finds the member with the name, also in anonymous members. Returns `None` if there is none
    /// with a type that is compatible with the local one.
    ///
    /// `searched` holds the types that were already searched without success. Malformed BTF can repeat
    /// an anonymous type on each level, and searching it every time would take exponential time.
    fn find_member(
        self,
        name: &str,
        local: Type<'_>,
        searched: &mut HashSet<u32>,
    ) -> Result<Option<Self>, FieldError> {
        let Self {
            ty,
            bit_offset: _,
            record: _,
            depth: _,
            place: _,
        } = self;
        let btf = ty.btf();
        let id = ty.id();
        let ty = ty.ty();
        let Some(members) = ty.members() else {
            return Ok(None);
        };
        for member in members {
            let member_name = btf.string_at(member.name_offset)?;
            if member_name.is_empty() {
                let anonymous = self.member(member)?;
                if searched.contains(&anonymous.ty.id()) {
                    continue;
                }
                let found = anonymous.find_member(name, local, searched)?;
                if found.is_some() {
                    return Ok(found);
                }
            } else if member_name == name {
                let field = self.member(member)?;
                let compatible = fields_are_compatible(local, field.ty)?;
                return Ok(compatible.then_some(field));
            }
        }
        let _new: bool = searched.insert(id);
        Ok(None)
    }

    /// The load that contains the field. For a bitfield, this is the smallest aligned one that is at
    /// least as large as its type, which can be another one than the compiler's. Returns `None` if
    /// it would need more than 64 bits.
    fn load(self) -> Result<Option<Load>, FieldError> {
        let Self {
            ty,
            bit_offset,
            record: _,
            depth: _,
            place,
        } = self;
        let btf = ty.btf();
        let id = ty.id();
        let ty = ty.ty();
        let width = match place {
            Place::Element | Place::Member { trailing: _ } => {
                if !bit_offset.is_multiple_of(8) {
                    return Err(FieldError::Unaligned);
                }
                let size = btf.type_size(id)?;
                return Ok(Some(Load {
                    offset: bit_offset / 8,
                    bytes: size as u64,
                    shift: 0,
                }));
            }
            Place::Bitfield { width } => NonZeroU64::from(width).get(),
        };
        let size = ty
            .size()
            .filter(|size| *size != 0)
            .ok_or_else(|| FieldError::Unsized(ty.kind()))?;
        let load = iter::successors(Some(u64::from(size)), |bytes| {
            (*bytes < 8).then_some(bytes * 2)
        })
        .find_map(|bytes| {
            let shift = bit_offset % (bytes * 8);
            (shift + width <= bytes * 8).then_some(Load {
                offset: (bit_offset - shift) / 8,
                bytes,
                shift,
            })
        });
        Ok(load)
    }

    /// The number of bits, if the field isn't an array element.
    fn width(self) -> Result<u64, FieldError> {
        let Self {
            ty,
            bit_offset: _,
            record: _,
            depth: _,
            place,
        } = self;
        let btf = ty.btf();
        let id = ty.id();
        match place {
            Place::Element => Err(FieldError::ArrayElement),
            Place::Member { trailing: _ } => {
                let size = btf.type_size(id)?;
                Ok(size as u64 * 8)
            }
            Place::Bitfield { width } => Ok(width.get().into()),
        }
    }

    fn value(self, kind: FieldKind) -> Result<u64, FieldError> {
        let load = || {
            let load = self.load()?;
            load.ok_or(FieldError::TooWide)
        };
        match kind {
            FieldKind::Exists => Ok(1),
            FieldKind::ByteOffset => {
                let Load {
                    offset,
                    bytes: _,
                    shift: _,
                } = load()?;
                Ok(offset)
            }
            FieldKind::ByteSize => {
                let Load {
                    offset: _,
                    bytes,
                    shift: _,
                } = load()?;
                Ok(bytes)
            }
            FieldKind::Signed => match self.place {
                Place::Element => Err(FieldError::ArrayElement),
                Place::Member { trailing: _ } | Place::Bitfield { width: _ } => {
                    Ok(self.ty.ty().is_signed().into())
                }
            },
            // The shifts move the field to the top of a 64-bit register, and then to the bottom.
            FieldKind::LShift64 => {
                let width = self.width()?;
                let load = load()?;
                // The bits of the register up to the end of the field.
                let end = if cfg!(target_endian = "little") {
                    load.shift + width
                } else {
                    load.bytes * 8 - load.shift
                };
                64u64.checked_sub(end).ok_or(FieldError::TooWide)
            }
            FieldKind::RShift64 => {
                let width = self.width()?;
                64u64.checked_sub(width).ok_or(FieldError::TooWide)
            }
        }
    }
}

/// A step on the way to a field. Anonymous members are not steps, since they can move.
#[derive(Debug)]
enum Step<'a> {
    Element(u32),
    Member { name: Cow<'a, str>, ty: Type<'a> },
}

/// The path to a field in the local type.
#[derive(Debug)]
struct FieldPath<'a> {
    root: Type<'a>,
    /// The index of the root, if the program accesses an array of them.
    index: u32,
    steps: Vec<Step<'a>>,
    field: Field<'a>,
}

impl<'a> FieldPath<'a> {
    fn parse(rel: &Relocation, root: Type<'a>, access_str: &str) -> Result<Self, RelocationError> {
        let access = parse_path(access_str)?;
        let [index, indexes @ ..] = &*access else {
            return Err(invalid_access_string(access_str));
        };
        let root = root.resolve()?;
        let field = Field::root(root, *index).map_err(|error| RelocationError::InvalidField {
            path: type_label(root),
            side: Side::Local,
            error,
        })?;
        let mut path = Self {
            root,
            index: *index,
            steps: Vec::new(),
            field,
        };
        let mut indexes = indexes.iter().copied().peekable();
        while let Some(index) = indexes.next() {
            let invalid_index = |len, error| RelocationError::InvalidAccessIndex {
                access_path: path.to_string(),
                spec: access_str.to_owned(),
                index,
                len,
                error,
            };
            let btf = path.field.ty.btf();
            let ty = path.field.ty.ty();
            if let Some(mut members) = ty.members() {
                let len = members.len();
                let member = members
                    .nth(index as usize)
                    .ok_or_else(|| invalid_index(len, "out of bounds struct or union access"))?;
                let field = path.field.member(member);
                path.field = field.map_err(|error| path.error(Side::Local, error))?;
                let name = btf.string_at(member.name_offset)?;
                if !name.is_empty() {
                    let ty = path.field.ty;
                    path.steps.push(Step::Member { name, ty });
                } else if indexes.peek().is_none() {
                    // There is no name to look for in the target.
                    return Err(invalid_access_string(access_str));
                }
            } else {
                let element = path.field.element(index);
                let element = element.map_err(|error| path.error(Side::Local, error))?;
                path.field = match element {
                    Element::Found(field) => field,
                    Element::OutOfBounds { len } => {
                        return Err(invalid_index(len as usize, "array index out of bounds"));
                    }
                    Element::NotAnArray => {
                        return Err(RelocationError::InvalidRelocationKindForType {
                            relocation_number: rel.number,
                            relocation_kind: format!("{:?}", rel.kind),
                            type_kind: format!("{:?}", ty.kind()),
                            error: "field relocation on a type that doesn't have fields",
                        });
                    }
                };
                path.steps.push(Step::Element(index));
            }
        }
        Ok(path)
    }

    /// Finds the field in a target type.
    fn find<'target>(&self, root: Type<'target>) -> Result<Option<Field<'target>>, FieldError> {
        let Self {
            root: _,
            index,
            steps,
            field: _,
        } = self;
        let root = root.resolve()?;
        let mut field = Field::root(root, *index)?;
        for step in steps {
            field = match step {
                Step::Element(index) => {
                    let element = field.element(*index)?;
                    match element {
                        Element::Found(field) => field,
                        Element::OutOfBounds { len: _ } | Element::NotAnArray => return Ok(None),
                    }
                }
                Step::Member { name, ty } => {
                    let member = field.find_member(name, *ty, &mut HashSet::new())?;
                    let Some(member) = member else {
                        return Ok(None);
                    };
                    member
                }
            };
        }
        Ok(Some(field))
    }

    /// Resolves a relocation of the field for every candidate that has it, as [`agree`] does. The
    /// field must also have the same offset in all of them.
    fn agree<'target, T: PartialEq>(
        &self,
        local: Type<'_>,
        candidates: &mut Vec<Type<'target>>,
        resolve: impl Fn(Field<'target>) -> Result<T, FieldError>,
    ) -> Result<Option<T>, RelocationError> {
        let result = agree(local, candidates, |ty| {
            let result = self.find(ty).and_then(|field| {
                let Some(field) = field else {
                    return Ok(None);
                };
                let result = resolve(field)?;
                Ok(Some((field.bit_offset, result)))
            });
            result.map_err(|error| self.error(Side::Target, error))
        })?;
        Ok(result.map(|(_bit_offset, result)| result))
    }

    fn error(&self, side: Side, error: FieldError) -> RelocationError {
        RelocationError::InvalidField {
            path: self.to_string(),
            side,
            error,
        }
    }
}

impl fmt::Display for FieldPath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            root,
            index,
            steps,
            field: _,
        } = self;
        f.write_str(&type_label(*root))?;
        if *index != 0 {
            write!(f, "[{index}]")?;
        }
        for step in steps {
            match step {
                Step::Element(index) => write!(f, "[{index}]")?,
                Step::Member { name, ty: _ } => write!(f, ".{name}")?,
            }
        }
        Ok(())
    }
}

/// The name of a type for an error.
fn type_label(ty: Type<'_>) -> String {
    ty.btf()
        .err_type_name(ty.ty())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| format!("<{:?} #{}>", ty.ty().kind(), ty.id()))
}

/// What a load or store accesses in the local type.
enum Access<'a> {
    Bitfield {
        bit_offset: u64,
        width: NonZeroU32,
    },
    /// A field with its type and the bytes in it or, if it is an array, in an element.
    Ordinary {
        ty: Type<'a>,
        size: u64,
        /// The bytes in the whole field.
        field_bytes: u64,
    },
}

impl<'a> Access<'a> {
    /// Fails if the `actual` access isn't one to the field.
    fn new(actual: MemoryAccess, local: Field<'a>) -> Result<Self, FieldError> {
        match local.place {
            // Clang chooses which bytes to access.
            Place::Bitfield { width } => Ok(Self::Bitfield {
                bit_offset: local.bit_offset,
                width,
            }),
            Place::Element | Place::Member { trailing: _ } => {
                let offset = local.value(FieldKind::ByteOffset)?;
                if u64::try_from(actual.offset) != Ok(offset) {
                    return Err(FieldError::UnexpectedOffset {
                        local: offset,
                        actual: actual.offset,
                    });
                }
                // Like libbpf [1], assume that an access to an array is to one of its elements. Clang
                // emits the same relocation for `*p->array` and for a copy of the array's first bytes.
                //
                // [1]: https://github.com/torvalds/linux/commit/06096d19e
                let InnermostElement {
                    field,
                    array_bytes: _,
                } = local.innermost_element()?;
                let size = field.value(FieldKind::ByteSize)?;
                let field_bytes = local.value(FieldKind::ByteSize)?;
                Ok(Self::Ordinary {
                    ty: local.ty,
                    size,
                    field_bytes,
                })
            }
        }
    }
}

/// Why an instruction can't access the target's field. The program may never execute it.
#[derive(Clone, Copy)]
enum Refusal {
    Bitfield,
    Resized,
    ResizedElements,
    PastArray,
}

/// The reason is only for the log: the instruction is poisoned in any case. Target types that lead to
/// different reasons don't conflict.
impl PartialEq for Refusal {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bitfield => {
                "no offset is known to be right for the target's field; if the verifier rejects the \
                 program, use `BPF_CORE_READ_BITFIELD` or `BPF_CORE_WRITE_BITFIELD`"
            }
            Self::Resized => {
                "the target's field has another size, and only pointers and unsigned integers can be \
                 converted; if the verifier rejects the program, check `bpf_core_field_size` first"
            }
            Self::ResizedElements => {
                "the elements of the target's array have another size, and an access to a whole array \
                 can't be converted; if the verifier rejects the program, check \
                 `bpf_core_field_size` of an element first"
            }
            Self::PastArray => "it would reach past the end of the target's array",
        })
    }
}

/// The new operand of a load or store.
#[derive(PartialEq, Eq)]
struct Operand {
    offset: u64,
    /// The size bits of the opcode, if they change.
    size: Option<u32>,
}

impl Operand {
    /// Replaces the `actual` access.
    fn new(
        actual: MemoryAccess,
        local: &Access<'_>,
        target: Field<'_>,
    ) -> Result<Result<Self, Refusal>, FieldError> {
        let (local, local_size, local_bytes) = match (local, target.place) {
            (
                Access::Bitfield {
                    bit_offset,
                    width: local_width,
                },
                Place::Bitfield { width },
            ) => {
                if *local_width != width {
                    return Ok(Err(Refusal::Bitfield));
                }
                let offset = bitfield_access_offset(actual, *bit_offset, width, target)?;
                return Ok(offset
                    .map(|offset| Self { offset, size: None })
                    .ok_or(Refusal::Bitfield));
            }
            (
                Access::Bitfield {
                    bit_offset: _,
                    width: _,
                },
                Place::Element | Place::Member { trailing: _ },
            )
            | (
                Access::Ordinary {
                    ty: _,
                    size: _,
                    field_bytes: _,
                },
                Place::Bitfield { width: _ },
            ) => {
                return Ok(Err(Refusal::Bitfield));
            }
            (
                Access::Ordinary {
                    ty,
                    size,
                    field_bytes,
                },
                Place::Element | Place::Member { trailing: _ },
            ) => (*ty, *size, *field_bytes),
        };
        let offset = target.value(FieldKind::ByteOffset)?;
        let InnermostElement {
            field: target_element,
            array_bytes,
        } = target.innermost_element()?;
        // Bytes past the end of the local field don't count, since the program already expects to access
        // what follows. For example, structs have arrays of length 0 as markers.
        let accessed = actual.bytes.min(local_bytes);
        if array_bytes.is_some_and(|bytes| accessed > bytes) {
            return Ok(Err(Refusal::PastArray));
        }
        let target_size = target_element.value(FieldKind::ByteSize)?;
        if local_size == target_size {
            return Ok(Ok(Self { offset, size: None }));
        }
        // Not for a whole array, like libbpf: Clang only relocates the first of several accesses to it.
        // The others would keep the size and the distance of the local elements.
        match (local.ty(), target.ty.ty()) {
            (BtfType::Ptr(_), BtfType::Ptr(_)) => {}
            (BtfType::Int(local), BtfType::Int(target))
                if !local.is_signed() && !target.is_signed() => {}
            (BtfType::Array(_), _) => return Ok(Err(Refusal::ResizedElements)),
            _ => return Ok(Err(Refusal::Resized)),
        }
        if actual.bytes != local_size {
            return Err(FieldError::UnexpectedAccess {
                local: local_size,
                target: target_size,
                actual: actual.bytes,
            });
        }
        let size = match target_size {
            8 => BPF_DW,
            4 => BPF_W,
            2 => BPF_H,
            1 => BPF_B,
            size => return Err(FieldError::InvalidAccessSize(size)),
        };
        Ok(Ok(Self {
            offset,
            size: Some(size),
        }))
    }
}

/// The offset at which an access has the target's bitfield at the position that the program expects.
/// Returns `None` if there is none, or if the program could need another one.
fn bitfield_access_offset(
    actual: MemoryAccess,
    local_bit_offset: u64,
    width: NonZeroU32,
    target: Field<'_>,
) -> Result<Option<u64>, FieldError> {
    let MemoryAccess {
        offset: _,
        bytes: access_bytes,
        is_store,
    } = actual;
    // Clang aligns its accesses, unless the program is compiled with the feature
    // `allows-misaligned-mem-access`:
    // https://github.com/llvm/llvm-project/blob/e8a36eee7/llvm/lib/Target/BPF/BPFISelLowering.cpp#L221-L226
    let access_bits = access_bytes * 8;
    let position = local_bit_offset % access_bits;
    let offset = target
        .bit_offset
        .checked_sub(position)
        .filter(|bits| bits.is_multiple_of(8))
        // A store also writes back the bits around the field. Outside of the record, that could undo
        // another write.
        .filter(|bits| {
            let BitRange { start, end } = target.record;
            !is_store
                || *bits >= start
                    && bits
                        .checked_add(access_bits)
                        .is_some_and(|access_end| access_end <= end)
        })
        .map(|bits| bits / 8);
    let load = target.load()?;
    Ok(offset.filter(|offset| match load {
        Some(Load {
            offset: load_offset,
            bytes,
            shift: _,
        }) => {
            // A program that also relocates the shifts needs the offset of this load, and accesses
            // as many bytes. If the field doesn't fit into the access, Clang has split it, and the
            // other parts can get the offset of this load from other instructions.
            let is_independent =
                access_bytes != bytes && position + u64::from(width.get()) <= access_bits;
            is_independent || *offset == load_offset
        }
        // The program can't relocate the shifts.
        None => true,
    }))
}

/// What a load or store does.
#[derive(Clone, Copy)]
struct MemoryAccess {
    offset: i16,
    bytes: u64,
    is_store: bool,
}

impl MemoryAccess {
    fn new(ins: bpf_insn) -> Self {
        let code = u32::from(ins.code);
        Self {
            offset: ins.off,
            bytes: match (code & BPF_B != 0, code & BPF_H != 0) {
                (false, false) => 4,
                (false, true) => 2,
                (true, false) => 1,
                (true, true) => 8,
            },
            is_store: code & 0x07 != BPF_LDX,
        }
    }
}

/// Changes a load or store, or poisons it if there is no operand.
fn write_operand(ins: &mut bpf_insn, operand: Option<Operand>) -> Result<(), Cow<'static, str>> {
    let Some(Operand { offset, size }) = operand else {
        poison_insn(ins);
        return Ok(());
    };
    ins.off = offset.try_into().map_err(|TryFromIntError { .. }| {
        format!("value `{offset}` overflows 16 bits offset field")
    })?;
    if let Some(size) = size {
        ins.code = ins.code & !(BPF_DW as u8) | size as u8;
    }
    Ok(())
}

fn poison_insn(ins: &mut bpf_insn) {
    ins.code = (BPF_JMP | BPF_CALL) as u8;
    ins.set_dst_reg(0);
    ins.set_src_reg(0);
    ins.off = 0;
    ins.imm = 0xBAD2310;
}

/// An instruction, by the part that a relocation changes.
enum Site<'a> {
    /// The offset of a load or store, and perhaps its size.
    Memory(&'a mut bpf_insn),
    /// The 32-bit immediate of an ALU instruction.
    Immediate(&'a mut bpf_insn),
    /// Both halves of a 64-bit immediate load.
    Wide(&'a mut bpf_insn, &'a mut bpf_insn),
}

impl<'a> Site<'a> {
    fn parse(ins: &'a mut bpf_insn, rest: &'a mut [bpf_insn]) -> Result<Self, Cow<'static, str>> {
        let code = u32::from(ins.code);
        match code & 0x07 {
            BPF_LDX | BPF_ST | BPF_STX => Ok(Self::Memory(ins)),
            BPF_ALU | BPF_ALU64 if code & BPF_X == 0 => Ok(Self::Immediate(ins)),
            BPF_LD if code == BPF_LD | BPF_DW => {
                let next = rest
                    .first_mut()
                    .ok_or("the program ends in the middle of the instruction")?;
                let first = (ins.src_reg(), ins.off);
                let second = (next.code, next.dst_reg(), next.src_reg(), next.off);
                if first != (0, 0) || second != (0, 0, 0, 0) {
                    return Err("the 64-bit immediate load isn't a plain one".into());
                }
                Ok(Self::Wide(ins, next))
            }
            _ => Err(format!("opcode {code:#x} has nothing to relocate").into()),
        }
    }

    /// Writes a value, or poisons the instruction if there is none or if it can't produce the value.
    fn write(
        self,
        relocation_number: usize,
        index: usize,
        value: Option<u64>,
    ) -> Result<(), Cow<'static, str>> {
        match self {
            Self::Memory(ins) => {
                write_operand(ins, value.map(|offset| Operand { offset, size: None }))?;
            }
            Self::Immediate(ins) => {
                let imm = value.and_then(|value| {
                    let imm = alu_immediate(ins.code, value);
                    if imm.is_none() {
                        warn!(
                            "poisoning instruction #{index} of relocation #{relocation_number}, \
                             because the value {value:#x} doesn't fit into its 32-bit immediate"
                        );
                    }
                    imm
                });
                if let Some(imm) = imm {
                    ins.imm = imm;
                } else {
                    poison_insn(ins);
                }
            }
            Self::Wide(ins, next) => {
                if let Some(value) = value {
                    ins.imm = value as i32;
                    next.imm = (value >> 32) as i32;
                } else {
                    poison_insn(ins);
                    poison_insn(next);
                }
            }
        }
        Ok(())
    }
}

/// The immediate that an ALU instruction extends to the value, if there is one.
fn alu_immediate(code: u8, value: u64) -> Option<i32> {
    let imm = value as i32;
    let extended = if u32::from(code) & 0x07 == BPF_ALU64 {
        i64::from(imm) as u64
    } else {
        u64::from(imm as u32)
    };
    (extended == value).then_some(imm)
}

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;
    use rstest::rstest;

    use super::*;
    use crate::{
        btf::{BtfEnum, BtfEnum64, BtfMember, Enum, Enum64, Int, IntEncoding, Ptr, Struct, Union},
        generated::{BPF_MEM, bpf_core_relo_kind::*},
    };

    const POISON: (u32, i16, i32) = (BPF_JMP | BPF_CALL, 0, 0xBAD2310);
    const LD_IMM64: u32 = BPF_LD | BPF_DW;

    // One member of a record: its name, type, offset in bits, and width if it is a bitfield.
    struct TestMember(&'static str, u32, u32, u32);

    fn add_int(btf: &mut Btf, size: u32, encoding: IntEncoding) -> u32 {
        btf.add_type(BtfType::Int(Int::new(0, size, encoding, 0)))
    }

    fn members<const N: usize>(btf: &mut Btf, members: [TestMember; N]) -> Vec<BtfMember> {
        members
            .map(
                |TestMember(name, btf_type, bit_offset, bit_width)| BtfMember {
                    name_offset: if name.is_empty() {
                        0
                    } else {
                        btf.add_string(name)
                    },
                    btf_type,
                    offset: (bit_width << 24) | bit_offset,
                },
            )
            .into()
    }

    fn add_struct<const N: usize>(
        btf: &mut Btf,
        name: &str,
        size: u32,
        fields: [TestMember; N],
    ) -> u32 {
        let has_bitfields = fields
            .iter()
            .any(|TestMember(_, _, _, bit_width)| *bit_width != 0);
        let members = members(btf, fields);
        let name = btf.add_string(name);
        let ty = Struct::new(name, members, size);
        btf.add_type(BtfType::Struct(if has_bitfields {
            ty.with_bitfields()
        } else {
            ty
        }))
    }

    // Adds `struct record` with an unsigned integer of `base_size` bytes, a bitfield if `bit_width`
    // is not 0.
    fn add_record(btf: &mut Btf, base_size: u32, bit_offset: u32, bit_width: u32) -> u32 {
        let base = add_int(btf, base_size, IntEncoding::None);
        add_struct(
            btf,
            "record",
            16,
            [TestMember("field", base, bit_offset, bit_width)],
        )
    }

    fn function(section_offset: usize, instructions: Vec<bpf_insn>) -> Function {
        Function {
            address: 0,
            name: "program".to_owned(),
            section_index: SectionIndex(0),
            section_offset,
            instructions,
            func_info: Default::default(),
            line_info: Default::default(),
            func_info_rec_size: 0,
            line_info_rec_size: 0,
        }
    }

    // Applies one relocation to the first of the instructions, which are given by their opcodes.
    // Returns the opcode, offset and immediate of each.
    fn relocate<const N: usize>(
        local_btf: Btf,
        target_btf: &Btf,
        kind: u32,
        type_id: u32,
        access: &str,
        codes: [u32; N],
    ) -> Result<[(u32, i16, i32); N], RelocationError> {
        let instructions = codes.map(|code| (code, 0));
        relocate_at(local_btf, target_btf, kind, type_id, access, instructions)
    }

    // Like `relocate`, for instructions with the given offsets.
    fn relocate_at<const N: usize>(
        mut local_btf: Btf,
        target_btf: &Btf,
        kind: u32,
        type_id: u32,
        access: &str,
        instructions: [(u32, i16); N],
    ) -> Result<[(u32, i16, i32); N], RelocationError> {
        let access_str_offset = local_btf.add_string(access);
        let instructions = instructions.map(|(code, off)| bpf_insn {
            code: code as u8,
            _bitfield_1: bpf_insn::new_bitfield_1(0, 0),
            off,
            imm: 0,
        });
        let relocation = Relocation {
            kind: kind.try_into().unwrap(),
            ins_offset: 0,
            type_id,
            access_str_offset,
            number: 7,
        };
        let mut functions = BTreeMap::from([((0, 0), function(0, instructions.into()))]);
        relocate_btf_functions(
            SectionIndex(0),
            &mut functions,
            &[relocation],
            &local_btf,
            &mut TargetCandidates::new(target_btf),
        )?;
        let function = functions.remove(&(0, 0)).unwrap();
        let instructions: [_; N] = function.instructions.try_into().unwrap();
        Ok(instructions.map(
            |bpf_insn {
                 code,
                 _bitfield_1: _,
                 off,
                 imm,
             }| (u32::from(code), off, imm),
        ))
    }

    #[rstest]
    #[case::load(BPF_LDX | BPF_MEM)]
    #[case::store(BPF_STX | BPF_MEM)]
    #[case::store_immediate(BPF_ST | BPF_MEM)]
    fn field_access(#[case] code: u32) {
        let relocate = |offset| {
            let mut target_btf = Btf::new();
            let _type_id = add_record(&mut target_btf, 8, 64, 0);
            let mut local_btf = Btf::new();
            let type_id = add_record(&mut local_btf, 4, 32, 0);
            relocate_at(
                local_btf,
                &target_btf,
                BPF_CORE_FIELD_BYTE_OFFSET,
                type_id,
                "0:0",
                [(code | BPF_W, offset)],
            )
        };
        assert_eq!(relocate(4).unwrap(), [(code | BPF_DW, 8, 0)]);
        for offset in [0, -4] {
            assert_eq!(
                relocate(offset).unwrap_err().to_string(),
                format!(
                    "invalid field `record.field` in the local type: it is at byte 4, but the instruction accesses byte {offset}"
                )
            );
        }
    }

    #[test]
    fn resized_signed_field() {
        let mut target_btf = Btf::new();
        let base = add_int(&mut target_btf, 8, IntEncoding::Signed);
        let _type_id = add_struct(
            &mut target_btf,
            "record",
            16,
            [TestMember("field", base, 0, 0)],
        );
        let relocate = |kind, code| {
            let mut local_btf = Btf::new();
            let type_id = add_record(&mut local_btf, 4, 0, 0);
            relocate(local_btf, &target_btf, kind, type_id, "0:0", [code]).unwrap()
        };
        assert_eq!(
            relocate(BPF_CORE_FIELD_BYTE_OFFSET, BPF_LDX | BPF_MEM | BPF_W),
            [POISON]
        );
        // The program can check the size to avoid the access.
        assert_eq!(
            relocate(BPF_CORE_FIELD_BYTE_SIZE, BPF_ALU64),
            [(BPF_ALU64, 0, 8)]
        );
    }

    #[rstest]
    #[case::offset(BPF_CORE_FIELD_BYTE_OFFSET, 4)]
    #[case::size(BPF_CORE_FIELD_BYTE_SIZE, 8)]
    #[case::exists(BPF_CORE_FIELD_EXISTS, 1)]
    #[case::signed(BPF_CORE_FIELD_SIGNED, 1)]
    #[case::right_shift(BPF_CORE_FIELD_RSHIFT_U64, 0)]
    fn field_query(#[case] kind: u32, #[case] expected: i32) {
        let mut target_btf = Btf::new();
        let base = add_int(&mut target_btf, 8, IntEncoding::Signed);
        let _type_id = add_struct(
            &mut target_btf,
            "record",
            16,
            [TestMember("field", base, 32, 0)],
        );
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 4, 0, 0);
        let instructions =
            relocate(local_btf, &target_btf, kind, type_id, "0:0", [BPF_ALU64]).unwrap();
        assert_eq!(instructions, [(BPF_ALU64, 0, expected)]);
    }

    // `int field[4][2]` became `target_size field[target_len][2]`.
    #[rstest]
    #[case::same_element(4, 5, (BPF_LDX | BPF_MEM | BPF_W, 8, 0))]
    #[case::larger_element(8, 5, POISON)]
    #[case::larger_element_in_same_size(8, 2, POISON)]
    fn resized_array(
        #[case] target_size: u32,
        #[case] target_len: u32,
        #[case] expected: (u32, i16, i32),
    ) {
        let add_array = |btf: &mut Btf, element_size, bit_offset, len| {
            let element = add_int(btf, element_size, IntEncoding::None);
            let row = btf.add_type(BtfType::Array(Array::new(0, element, element, 2)));
            let array = btf.add_type(BtfType::Array(Array::new(0, row, element, len)));
            add_struct(
                btf,
                "record",
                88,
                [TestMember("field", array, bit_offset, 0)],
            )
        };
        let mut target_btf = Btf::new();
        let _type_id = add_array(&mut target_btf, target_size, 64, target_len);
        let mut local_btf = Btf::new();
        let type_id = add_array(&mut local_btf, 4, 0, 4);
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            "0:0",
            [BPF_LDX | BPF_MEM | BPF_W],
        )
        .unwrap();
        assert_eq!(instructions, [expected]);
    }

    // `int field[local_len]` became `int field[target_len]`, before another member. The local type may
    // not declare that one.
    #[rstest]
    #[case::element_removed(2, 0, POISON)]
    #[case::marker(0, 0, (BPF_LDX | BPF_MEM | BPF_W, 8, 0))]
    #[case::marker_grew(0, 2, (BPF_LDX | BPF_MEM | BPF_W, 8, 0))]
    fn first_element_of_inner_array(
        #[case] local_len: u32,
        #[case] target_len: u32,
        #[case] expected: (u32, i16, i32),
        #[values(false, true)] local_has_last: bool,
    ) {
        let add_array = |btf: &mut Btf, bit_offset, len, has_last| {
            let int = add_int(btf, 4, IntEncoding::None);
            let array = btf.add_type(BtfType::Array(Array::new(0, int, int, len)));
            let field = TestMember("field", array, bit_offset, 0);
            if has_last {
                let last = TestMember("last", int, 128, 0);
                add_struct(btf, "record", 32, [field, last])
            } else {
                add_struct(btf, "record", 32, [field])
            }
        };
        let mut target_btf = Btf::new();
        let _type_id = add_array(&mut target_btf, 64, target_len, true);
        let mut local_btf = Btf::new();
        let type_id = add_array(&mut local_btf, 0, local_len, local_has_last);
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            "0:0",
            [BPF_LDX | BPF_MEM | BPF_W],
        )
        .unwrap();
        assert_eq!(instructions, [expected]);
    }

    // `int field[local_len]` became `int field[target_len]`. No member follows it, so a length of 0 is a
    // flexible array.
    #[rstest]
    #[case::one_element(BPF_W, 2, 1, true)]
    #[case::two_elements(BPF_DW, 2, 1, false)]
    #[case::two_elements_in_same_array(BPF_DW, 2, 2, true)]
    #[case::two_elements_in_flexible_array(BPF_DW, 2, 0, true)]
    #[case::past_local_array(BPF_DW, 1, 1, true)]
    fn access_to_shortened_array(
        #[case] size: u32,
        #[case] local_len: u32,
        #[case] target_len: u32,
        #[case] fits: bool,
        #[values(BPF_LDX, BPF_STX)] class: u32,
    ) {
        let add_array = |btf: &mut Btf, bit_offset, len| {
            let int = add_int(btf, 4, IntEncoding::None);
            let array = btf.add_type(BtfType::Array(Array::new(0, int, int, len)));
            let field = TestMember("field", array, bit_offset, 0);
            add_struct(btf, "record", 32, [field])
        };
        let mut target_btf = Btf::new();
        let _type_id = add_array(&mut target_btf, 64, target_len);
        let mut local_btf = Btf::new();
        let type_id = add_array(&mut local_btf, 0, local_len);
        let code = class | BPF_MEM | size;
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            "0:0",
            [code],
        )
        .unwrap();
        assert_eq!(instructions, [if fits { (code, 8, 0) } else { POISON }]);
    }

    // They have the same offset, but need loads of different sizes.
    #[test]
    fn candidates_with_different_sizes() {
        let mut target_btf = Btf::new();
        let _type_id = add_record(&mut target_btf, 4, 0, 0);
        let _type_id = add_record(&mut target_btf, 8, 0, 0);
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 4, 0, 0);
        let error = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            "0:0",
            [BPF_LDX | BPF_MEM | BPF_W],
        )
        .unwrap_err();
        assert_matches!(error, RelocationError::ConflictingCandidates { type_name, candidates } => {
            assert_eq!(type_name, "record");
            assert_eq!(candidates, ["`record` [2]", "`record` [4]"]);
        });
    }

    // One has a bitfield and the other a signed integer of another size, so the reasons differ.
    #[rstest]
    fn candidates_that_both_refuse(#[values(false, true)] reversed: bool) {
        let mut fields = [(4, 4), (8, 0)];
        if reversed {
            fields.reverse();
        }
        let mut target_btf = Btf::new();
        for (size, width) in fields {
            let base = add_int(&mut target_btf, size, IntEncoding::Signed);
            let _type_id = add_struct(
                &mut target_btf,
                "record",
                size,
                [TestMember("field", base, 0, width)],
            );
        }
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 4, 0, 0);
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            "0:0",
            [BPF_LDX | BPF_MEM | BPF_W],
        )
        .unwrap();
        assert_eq!(instructions, [POISON]);
    }

    #[test]
    fn resized_field_with_other_access() {
        let mut target_btf = Btf::new();
        let _type_id = add_record(&mut target_btf, 8, 0, 0);
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 4, 0, 0);
        let error = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            "0:0",
            [BPF_LDX | BPF_MEM | BPF_B],
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid field `record.field` in the target type: its size changes from 4 to 8 bytes, but the instruction accesses 1"
        );
    }

    #[rstest]
    #[case::register_operand([BPF_ALU64 | BPF_X], "opcode 0xf has nothing to relocate")]
    #[case::absolute_load([BPF_LD | BPF_W], "opcode 0x0 has nothing to relocate")]
    #[case::jump([BPF_JMP | BPF_CALL], "opcode 0x85 has nothing to relocate")]
    #[case::half_load([LD_IMM64], "the program ends in the middle of the instruction")]
    #[case::two_loads([LD_IMM64, LD_IMM64], "the 64-bit immediate load isn't a plain one")]
    fn invalid_instruction<const N: usize>(#[case] codes: [u32; N], #[case] expected: &str) {
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 4, 0, 0);
        let error = relocate(
            local_btf,
            &Btf::new(),
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            "0:0",
            codes,
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("instruction #0 referenced by relocation #7 is invalid: {expected}")
        );
    }

    // An access to a bitfield keeps its size, and has the field at the same position. The fields are
    // the size of the type in bytes, the offset in bits, and the width.
    #[rstest]
    #[case::unmoved(BPF_B, (4, 112, 1), (4, 112, 1), Some(14))]
    #[case::unmoved_in_larger_unit(BPF_B, (4, 40, 4), (4, 40, 4), Some(5))]
    #[case::moved_by_bytes(BPF_B, (1, 0, 4), (4, 8, 4), Some(1))]
    #[case::moved_by_unit(BPF_W, (4, 4, 4), (4, 36, 4), Some(4))]
    #[case::moved_within_unit(BPF_W, (4, 4, 4), (4, 12, 4), None)]
    #[case::moved_by_bits(BPF_B, (1, 0, 4), (1, 4, 4), None)]
    #[case::moved_before_start(BPF_W, (4, 8, 4), (4, 0, 4), None)]
    #[case::resized(BPF_B, (1, 0, 4), (1, 0, 5), None)]
    #[case::became_ordinary(BPF_W, (4, 0, 5), (4, 32, 0), None)]
    #[case::was_ordinary(BPF_W, (4, 32, 0), (4, 0, 5), None)]
    // No aligned 64-bit load contains the target's field.
    #[case::moved_out_of_unit(BPF_W, (4, 32, 17), (4, 48, 17), Some(6))]
    // The loads of a macro without the barrier, one for each size.
    #[case::unused_size(BPF_B, (4, 10, 8), (4, 10, 8), None)]
    #[case::used_size(BPF_W, (4, 10, 8), (4, 10, 8), Some(0))]
    fn bitfield_access(
        #[case] size: u32,
        #[case] (local_size, local_offset, local_width): (u32, u32, u32),
        #[case] (target_size, target_offset, target_width): (u32, u32, u32),
        #[case] expected: Option<i16>,
        #[values(BPF_LDX, BPF_STX)] class: u32,
    ) {
        let mut target_btf = Btf::new();
        let _type_id = add_record(&mut target_btf, target_size, target_offset, target_width);
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, local_size, local_offset, local_width);
        let code = class | BPF_MEM | size;
        // Only the offset of an ordinary field is checked.
        let offset = if local_width == 0 {
            local_offset / 8
        } else {
            0
        };
        let instructions = relocate_at(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            "0:0",
            [(code, offset as i16)],
        )
        .unwrap();
        let expected = expected.map_or(POISON, |offset| (code, offset, 0));
        assert_eq!(instructions, [expected]);
    }

    // The store would end after the last bit that can be counted.
    #[test]
    fn bitfield_store_overflow() {
        let mut target_btf = Btf::new();
        let int = add_int(&mut target_btf, 4, IntEncoding::None);
        let mut nested = add_struct(&mut target_btf, "", 4, [TestMember("field", int, 8, 4)]);
        for _ in 0..8 {
            nested = add_struct(
                &mut target_btf,
                "",
                4,
                [TestMember("", nested, 0xffff_fff8, 0)],
            );
        }
        let _type_id = add_struct(
            &mut target_btf,
            "record",
            0x1fff_ffff,
            [TestMember("", nested, 0xffff_fff8, 0)],
        );
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 4, 8, 4);
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            "4294967295:0",
            [BPF_STX | BPF_MEM | BPF_DW],
        )
        .unwrap();
        assert_eq!(instructions, [POISON]);
    }

    // An array of records that start with `unsigned int : local_offset, field : 4` became one of records
    // that start with `unsigned char field : 4`. A word at the same position relative to the field is
    // partly in another record.
    #[rstest]
    #[case::past_end(0, 1, 2)]
    #[case::before_start(8, 4, 7)]
    fn bitfield_access_outside_record(
        #[case] local_offset: u32,
        #[case] target_record_size: u32,
        #[case] target_word: i16,
        #[values(BPF_LDX, BPF_STX, BPF_ST)] class: u32,
    ) {
        let add_array = |btf: &mut Btf, record_size, base_size, bit_offset| {
            let base = add_int(btf, base_size, IntEncoding::None);
            let member = TestMember("field", base, bit_offset, 4);
            let element = add_struct(btf, "", record_size, [member]);
            let array = btf.add_type(BtfType::Array(Array::new(0, element, base, 0)));
            add_struct(btf, "record", 0, [TestMember("elements", array, 0, 0)])
        };
        let code = class | BPF_MEM | BPF_W;
        let relocate = |record_size, base_size, bit_offset| {
            let mut target_btf = Btf::new();
            let _type_id = add_array(&mut target_btf, record_size, base_size, bit_offset);
            let mut local_btf = Btf::new();
            let type_id = add_array(&mut local_btf, 4, 4, local_offset);
            relocate(
                local_btf,
                &target_btf,
                BPF_CORE_FIELD_BYTE_OFFSET,
                type_id,
                "0:0:2:0",
                [code],
            )
            .unwrap()
        };
        assert_eq!(relocate(4, 4, local_offset), [(code, 8, 0)]);
        let expected = if class == BPF_LDX {
            (code, target_word, 0)
        } else {
            POISON
        };
        assert_eq!(relocate(target_record_size, 1, 0), [expected]);
    }

    // The records have 16 bytes.
    #[rstest]
    #[case::field("2:0", 2 * 16 + 8)]
    #[case::record("2", 2 * 16)]
    fn root_index(#[case] access: &str, #[case] expected: i32) {
        let mut target_btf = Btf::new();
        let _type_id = add_record(&mut target_btf, 4, 64, 0);
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 4, 0, 0);
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            access,
            [BPF_ALU64],
        )
        .unwrap();
        assert_eq!(instructions, [(BPF_ALU64, 0, expected)]);
    }

    #[test]
    fn root_index_of_bitfield() {
        let mut target_btf = Btf::new();
        let _type_id = add_record(&mut target_btf, 4, 32, 32);
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 4, 32, 32);
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            "1:0",
            [BPF_ALU64],
        )
        .unwrap();
        assert_eq!(instructions, [(BPF_ALU64, 0, 16 + 4)]);
    }

    // `int field[3]` became `long field[target_len]`.
    #[rstest]
    #[case::present("0:0:2", 8, 3, (BPF_LDX | BPF_MEM | BPF_DW, 3 * 8, 0))]
    #[case::too_short("0:0:2", 8, 2, POISON)]
    // A zero-length array is only flexible if it is the last member.
    #[case::zero_length("0:0:0", 0, 0, POISON)]
    fn array_access(
        #[case] access: &str,
        #[case] offset: i16,
        #[case] target_len: u32,
        #[case] expected: (u32, i16, i32),
    ) {
        let add_array = |btf: &mut Btf, element_size, bit_offset, len| {
            let element = add_int(btf, element_size, IntEncoding::None);
            let array = btf.add_type(BtfType::Array(Array::new(0, element, element, len)));
            add_struct(
                btf,
                "record",
                64,
                [
                    TestMember("field", array, bit_offset, 0),
                    TestMember("last", element, 256, 0),
                ],
            )
        };
        let mut target_btf = Btf::new();
        let _type_id = add_array(&mut target_btf, 8, 64, target_len);
        let mut local_btf = Btf::new();
        let type_id = add_array(&mut local_btf, 4, 0, 3);
        let instructions = relocate_at(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            access,
            [(BPF_LDX | BPF_MEM | BPF_W, offset)],
        )
        .unwrap();
        assert_eq!(instructions, [expected]);
    }

    #[test]
    fn flexible_array_in_union() {
        let add_union = |btf: &mut Btf| {
            let int = add_int(btf, 4, IntEncoding::None);
            let array = btf.add_type(BtfType::Array(Array::new(0, int, int, 0)));
            let members = members(
                btf,
                [
                    TestMember("other", int, 0, 0),
                    TestMember("field", array, 0, 0),
                ],
            );
            let name = btf.add_string("record");
            btf.add_type(BtfType::Union(Union::new(name, 4, members, None)))
        };
        let mut target_btf = Btf::new();
        let _type_id = add_union(&mut target_btf);
        let mut local_btf = Btf::new();
        let type_id = add_union(&mut local_btf);
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            "0:1:2",
            [BPF_ALU64],
        )
        .unwrap();
        assert_eq!(instructions, [(BPF_ALU64, 0, 8)]);
    }

    // A field can move into and out of anonymous structs.
    #[rstest]
    #[case::into(false, "0:0", 8 + 4)]
    #[case::out_of(true, "0:0:0", 0)]
    fn moved_across_anonymous_struct(
        #[case] local_is_nested: bool,
        #[case] access: &str,
        #[case] expected: i32,
    ) {
        let add_nested = |btf: &mut Btf| {
            let int = add_int(btf, 4, IntEncoding::None);
            let anonymous = add_struct(btf, "", 8, [TestMember("field", int, 32, 0)]);
            add_struct(btf, "record", 16, [TestMember("", anonymous, 64, 0)])
        };
        let mut nested_btf = Btf::new();
        let nested_id = add_nested(&mut nested_btf);
        let mut flat_btf = Btf::new();
        let flat_id = add_record(&mut flat_btf, 4, 0, 0);
        let (local_btf, type_id, target_btf) = if local_is_nested {
            (nested_btf, nested_id, flat_btf)
        } else {
            (flat_btf, flat_id, nested_btf)
        };
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            access,
            [BPF_ALU64],
        )
        .unwrap();
        assert_eq!(instructions, [(BPF_ALU64, 0, expected)]);
    }

    // The relocations of `BPF_CORE_READ_BITFIELD`, for 3 bits at bit 38.
    #[rstest]
    #[case::offset(BPF_CORE_FIELD_BYTE_OFFSET, 4)]
    #[case::size(BPF_CORE_FIELD_BYTE_SIZE, 2)]
    #[case::left_shift(BPF_CORE_FIELD_LSHIFT_U64, cfg_select! {
        target_endian = "little" => 64 - 9,
        target_endian = "big" => 48 + 6,
    })]
    #[case::right_shift(BPF_CORE_FIELD_RSHIFT_U64, 61)]
    fn bitfield_query(#[case] kind: u32, #[case] expected: i32) {
        let mut target_btf = Btf::new();
        let _type_id = add_record(&mut target_btf, 1, 38, 3);
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 4, 0, 5);
        let instructions =
            relocate(local_btf, &target_btf, kind, type_id, "0:0", [BPF_ALU64]).unwrap();
        assert_eq!(instructions, [(BPF_ALU64, 0, expected)]);
    }

    #[rstest]
    #[case::array_element("0:0:2", 8 + 2 * 4)]
    #[case::anonymous_struct("0:1:0", 24)]
    #[case::flexible_array("0:1:1:5", 24 + 8 + 5 * 4)]
    fn nested_field(#[case] access: &str, #[case] expected: i32) {
        let add_nested = |btf: &mut Btf, bit_offset| {
            let int = add_int(btf, 4, IntEncoding::None);
            let pointer = btf.add_type(BtfType::Ptr(Ptr::new(0, int)));
            let array = btf.add_type(BtfType::Array(Array::new(0, int, int, 3)));
            let flexible = btf.add_type(BtfType::Array(Array::new(0, int, int, 0)));
            let anonymous = add_struct(
                btf,
                "",
                8,
                [
                    TestMember("pointer", pointer, 0, 0),
                    TestMember("flexible", flexible, 64, 0),
                ],
            );
            add_struct(
                btf,
                "record",
                64,
                [
                    TestMember("array", array, bit_offset, 0),
                    TestMember("", anonymous, bit_offset + 128, 0),
                ],
            )
        };
        let mut target_btf = Btf::new();
        let _type_id = add_nested(&mut target_btf, 64);
        let mut local_btf = Btf::new();
        let type_id = add_nested(&mut local_btf, 0);
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            access,
            [BPF_ALU64],
        )
        .unwrap();
        assert_eq!(instructions, [(BPF_ALU64, 0, expected)]);
    }

    #[rstest]
    #[case::local_id(BPF_CORE_TYPE_ID_LOCAL, 2)]
    #[case::target_id(BPF_CORE_TYPE_ID_TARGET, 4)]
    #[case::exists(BPF_CORE_TYPE_EXISTS, 1)]
    #[case::size(BPF_CORE_TYPE_SIZE, 16)]
    fn type_query(#[case] kind: u32, #[case] expected: i32) {
        let mut target_btf = Btf::new();
        let _type_id = add_struct(&mut target_btf, "other", 8, []);
        let _type_id = add_int(&mut target_btf, 1, IntEncoding::None);
        let _type_id = add_record(&mut target_btf, 8, 0, 0);
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 4, 0, 0);
        let instructions =
            relocate(local_btf, &target_btf, kind, type_id, "0", [LD_IMM64, 0]).unwrap();
        assert_eq!(instructions, [(LD_IMM64, 0, expected), (0, 0, 0)]);
    }

    fn add_enum(btf: &mut Btf, signed: bool, variants: [(&str, u32); 2]) -> u32 {
        let variants = variants.map(|(name, value)| BtfEnum::new(btf.add_string(name), value));
        let name = btf.add_string("choice");
        btf.add_type(BtfType::Enum(Enum::new(name, signed, variants.into())))
    }

    fn add_enum64(btf: &mut Btf, signed: bool, variants: [(&str, u64); 2]) -> u32 {
        let variants = variants.map(|(name, value)| BtfEnum64::new(btf.add_string(name), value));
        let name = btf.add_string("choice");
        btf.add_type(BtfType::Enum64(Enum64::new(name, signed, variants.into())))
    }

    #[derive(Clone, Copy)]
    enum TestEnum {
        Enum32,
        Enum64,
        Sanitized,
    }

    impl TestEnum {
        fn add(self, btf: &mut Btf, signed: bool, variants: [(&str, u32); 2]) -> u32 {
            match self {
                Self::Enum32 => add_enum(btf, signed, variants),
                Self::Enum64 | Self::Sanitized => {
                    let variants = variants.map(|(name, value)| (name, value.into()));
                    add_enum64(btf, signed, variants)
                }
            }
        }

        fn is_wide(self) -> bool {
            match self {
                Self::Enum32 => false,
                Self::Enum64 | Self::Sanitized => true,
            }
        }

        fn sanitize(self, btf: &mut Btf) {
            match self {
                Self::Enum32 | Self::Enum64 => {}
                // Kernels before 6.0 don't support ENUM64, so it is replaced before loading.
                Self::Sanitized => {
                    btf.fixup_and_sanitize(&HashMap::new(), &HashMap::new(), |_feature| false)
                        .unwrap();
                    assert!(!btf.types().any(|ty| matches!(ty, BtfType::Enum64(_))));
                }
            }
        }
    }

    #[rstest]
    #[case::unsigned(false, 0)]
    #[case::signed(true, -1)]
    fn enum_value(
        #[case] signed: bool,
        #[case] high: i32,
        #[values(TestEnum::Enum32, TestEnum::Enum64, TestEnum::Sanitized)] local: TestEnum,
    ) {
        let mut target_btf = Btf::new();
        let _type_id = add_enum(&mut target_btf, signed, [("a", 1), ("b", u32::MAX - 1)]);
        let mut local_btf = Btf::new();
        let type_id = local.add(&mut local_btf, signed, [("b", 7), ("c", 8)]);
        local.sanitize(&mut local_btf);
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_ENUMVAL_VALUE,
            type_id,
            "0",
            [LD_IMM64, 0],
        )
        .unwrap();
        assert_eq!(instructions, [(LD_IMM64, 0, -2), (0, 0, high)]);
    }

    #[rstest]
    fn enum_exists(
        #[values(TestEnum::Enum32, TestEnum::Enum64, TestEnum::Sanitized)] local: TestEnum,
        #[values(TestEnum::Enum32, TestEnum::Enum64)] target: TestEnum,
    ) {
        let mut target_btf = Btf::new();
        let _type_id = target.add(&mut target_btf, false, [("a", 1), ("b", 2)]);
        let mut local_btf = Btf::new();
        let type_id = local.add(&mut local_btf, false, [("b", 7), ("c", 8)]);
        local.sanitize(&mut local_btf);
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_TYPE_EXISTS,
            type_id,
            "0",
            [BPF_ALU64],
        )
        .unwrap();
        assert_eq!(instructions, [(BPF_ALU64, 0, 1)]);
    }

    // An enum has no fields, also if it was replaced with a union.
    #[rstest]
    fn field_of_enum(#[values(TestEnum::Enum64, TestEnum::Sanitized)] local: TestEnum) {
        let mut local_btf = Btf::new();
        let type_id = local.add(&mut local_btf, false, [("a", 1), ("b", 2)]);
        local.sanitize(&mut local_btf);
        let error = relocate(
            local_btf,
            &Btf::new(),
            BPF_CORE_FIELD_EXISTS,
            type_id,
            "0:0",
            [BPF_ALU64],
        )
        .unwrap_err();
        assert_matches!(error, RelocationError::InvalidRelocationKindForType { error, .. } => {
            assert_eq!(error, "field relocation on a type that doesn't have fields");
        });
    }

    // Another member with the type of the field moves it. A load can't change its size.
    #[rstest]
    fn enum_field(
        #[values(TestEnum::Enum32, TestEnum::Enum64, TestEnum::Sanitized)] local: TestEnum,
        #[values(TestEnum::Enum32, TestEnum::Enum64)] target: TestEnum,
        #[values(false, true)] is_load: bool,
    ) {
        let mut target_btf = Btf::new();
        let field = target.add(&mut target_btf, false, [("a", 1), ("b", 2)]);
        let _type_id = add_struct(
            &mut target_btf,
            "record",
            16,
            [
                TestMember("other", field, 0, 0),
                TestMember("field", field, 64, 0),
            ],
        );
        let mut local_btf = Btf::new();
        let field = local.add(&mut local_btf, false, [("a", 1), ("b", 2)]);
        let type_id = add_struct(
            &mut local_btf,
            "record",
            8,
            [TestMember("field", field, 0, 0)],
        );
        local.sanitize(&mut local_btf);
        let code = match (is_load, local.is_wide()) {
            (false, _) => BPF_ALU64,
            (true, false) => BPF_LDX | BPF_MEM | BPF_W,
            (true, true) => BPF_LDX | BPF_MEM | BPF_DW,
        };
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            "0:0",
            [code],
        )
        .unwrap();
        let expected = if !is_load {
            (code, 0, 8)
        } else if local.is_wide() == target.is_wide() {
            (code, 8, 0)
        } else {
            POISON
        };
        assert_eq!(instructions, [expected]);
    }

    #[rstest]
    #[case::present("0", [(LD_IMM64, 0, 2), (0, 0, 3)])]
    #[case::missing("1", [POISON, POISON])]
    fn enum64_value(
        #[case] access: &str,
        #[case] expected: [(u32, i16, i32); 2],
        #[values(TestEnum::Enum32, TestEnum::Enum64, TestEnum::Sanitized)] local: TestEnum,
    ) {
        let mut target_btf = Btf::new();
        let _type_id = add_enum64(&mut target_btf, false, [("a", 1), ("b", (3 << 32) | 2)]);
        let mut local_btf = Btf::new();
        let type_id = local.add(&mut local_btf, false, [("b", 7), ("c", 8)]);
        local.sanitize(&mut local_btf);
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_ENUMVAL_VALUE,
            type_id,
            access,
            [LD_IMM64, 0],
        )
        .unwrap();
        assert_eq!(instructions, expected);
    }

    // Only a 64-bit load has a 64-bit immediate. The others extend theirs with zeros or the sign.
    #[rstest]
    #[case::zero_extended(BPF_ALU, 0x8000_0000, [(BPF_ALU, 0, i32::MIN), (0, 0, 0)])]
    #[case::not_sign_extended(BPF_ALU64, 0x8000_0000, [POISON, (0, 0, 0)])]
    #[case::sign_extended(BPF_ALU64, u64::MAX, [(BPF_ALU64, 0, -1), (0, 0, 0)])]
    #[case::not_zero_extended(BPF_ALU, u64::MAX, [POISON, (0, 0, 0)])]
    #[case::too_wide(BPF_ALU, 1 << 32, [POISON, (0, 0, 0)])]
    #[case::too_wide_signed(BPF_ALU64, 1 << 32, [POISON, (0, 0, 0)])]
    #[case::high_bit(LD_IMM64, 0x8000_0000, [(LD_IMM64, 0, i32::MIN), (0, 0, 0)])]
    #[case::wide(LD_IMM64, 1 << 32, [(LD_IMM64, 0, 0), (0, 0, 1)])]
    fn extended_immediate(
        #[case] code: u32,
        #[case] value: u64,
        #[case] expected: [(u32, i16, i32); 2],
    ) {
        let mut target_btf = Btf::new();
        let _type_id = add_enum64(&mut target_btf, false, [("a", value), ("b", 0)]);
        let mut local_btf = Btf::new();
        let type_id = add_enum64(&mut local_btf, false, [("a", 1), ("b", 0)]);
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_ENUMVAL_VALUE,
            type_id,
            "0",
            [code, 0],
        )
        .unwrap();
        assert_eq!(instructions, expected);
    }

    #[rstest]
    #[case::present("0", 1)]
    #[case::missing("1", 0)]
    fn enum_variant_exists(
        #[case] access: &str,
        #[case] expected: i32,
        #[values(TestEnum::Enum32, TestEnum::Enum64, TestEnum::Sanitized)] local: TestEnum,
        #[values(TestEnum::Enum32, TestEnum::Enum64)] target: TestEnum,
    ) {
        let mut target_btf = Btf::new();
        let _type_id = target.add(&mut target_btf, false, [("a", 1), ("b", 2)]);
        let mut local_btf = Btf::new();
        let type_id = local.add(&mut local_btf, false, [("b", 7), ("c", 8)]);
        local.sanitize(&mut local_btf);
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_ENUMVAL_EXISTS,
            type_id,
            access,
            [BPF_ALU64],
        )
        .unwrap();
        assert_eq!(instructions, [(BPF_ALU64, 0, expected)]);
    }

    // The target doesn't have the type.
    #[test]
    fn missing_target() {
        let relocate = |kind, codes: [u32; 2]| {
            let mut local_btf = Btf::new();
            let type_id = add_record(&mut local_btf, 4, 0, 0);
            relocate(local_btf, &Btf::new(), kind, type_id, "0:0", codes).unwrap()
        };
        let other = (BPF_ALU64, 0, 0);
        assert_eq!(
            relocate(
                BPF_CORE_FIELD_BYTE_OFFSET,
                [BPF_LDX | BPF_MEM | BPF_W, BPF_ALU64]
            ),
            [POISON, other],
        );
        assert_eq!(
            relocate(BPF_CORE_FIELD_BYTE_OFFSET, [LD_IMM64, 0]),
            [POISON, POISON],
        );
        assert_eq!(
            relocate(BPF_CORE_FIELD_EXISTS, [BPF_ALU64, BPF_ALU64]),
            [other, other],
        );
    }

    #[rstest]
    #[case::exists(BPF_CORE_TYPE_EXISTS)]
    #[case::id(BPF_CORE_TYPE_ID_TARGET)]
    #[case::size(BPF_CORE_TYPE_SIZE)]
    fn missing_type(#[case] kind: u32) {
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 4, 0, 0);
        let instructions =
            relocate(local_btf, &Btf::new(), kind, type_id, "0", [BPF_ALU64]).unwrap();
        assert_eq!(instructions, [(BPF_ALU64, 0, 0)]);
    }

    // No 64-bit load contains the field with 48 bits.
    #[rstest]
    #[case::first([(8, 48), (4, 8)])]
    #[case::second([(4, 8), (8, 48)])]
    fn invalid_candidate(#[case] fields: [(u32, u32); 2]) {
        let mut target_btf = Btf::new();
        for (base_size, bit_width) in fields {
            let _type_id = add_record(&mut target_btf, base_size, 24, bit_width);
        }
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 4, 24, 8);
        let error = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_SIZE,
            type_id,
            "0:0",
            [BPF_ALU64],
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid field `record.field` in the target type: it doesn't fit into 64 bits"
        );
    }

    #[rstest]
    #[case::unaligned(
        (4, 33, 0),
        BPF_CORE_FIELD_BYTE_OFFSET,
        "it isn't a bitfield, but starts within a byte"
    )]
    #[case::unsized_bitfield((0, 0, 4), BPF_CORE_FIELD_BYTE_SIZE, "its type `Int` has no size")]
    #[case::wide_left_shift(
        (16, 0, 0),
        BPF_CORE_FIELD_LSHIFT_U64,
        "it doesn't fit into 64 bits"
    )]
    #[case::wide_right_shift(
        (16, 0, 0),
        BPF_CORE_FIELD_RSHIFT_U64,
        "it doesn't fit into 64 bits"
    )]
    fn invalid_target_field(
        #[case] (base_size, bit_offset, bit_width): (u32, u32, u32),
        #[case] kind: u32,
        #[case] expected: &str,
    ) {
        let mut target_btf = Btf::new();
        let _type_id = add_record(&mut target_btf, base_size, bit_offset, bit_width);
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 4, 0, 4);
        let error =
            relocate(local_btf, &target_btf, kind, type_id, "0:0", [BPF_ALU64]).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("invalid field `record.field` in the target type: {expected}")
        );
    }

    #[test]
    fn invalid_local_field() {
        let mut target_btf = Btf::new();
        let _type_id = add_record(&mut target_btf, 4, 0, 0);
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 4, 33, 0);
        let error = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            "0:0",
            [BPF_LDX | BPF_MEM | BPF_W],
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid field `record.field` in the local type: it isn't a bitfield, but starts within a byte"
        );
    }

    #[test]
    fn field_offset_overflow() {
        let mut local_btf = Btf::new();
        let type_id = add_struct(&mut local_btf, "record", u32::MAX, []);
        let error = relocate(
            local_btf,
            &Btf::new(),
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            &u32::MAX.to_string(),
            [BPF_ALU64],
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid field `record` in the local type: its offset overflows 64 bits"
        );
    }

    #[test]
    fn sign_of_array_element() {
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 4, 0, 0);
        let target_btf = local_btf.clone();
        let error = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_SIGNED,
            type_id,
            "0",
            [BPF_ALU64],
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid field `record` in the target type: an array element has no sign or shifts"
        );
    }

    // Without the types that were already searched, this would search 2^40 members.
    #[test]
    fn repeated_anonymous_members() {
        let mut target_btf = Btf::new();
        let mut inner = add_struct(&mut target_btf, "", 0, []);
        for _ in 0..40 {
            inner = add_struct(
                &mut target_btf,
                "",
                0,
                [TestMember("", inner, 0, 0), TestMember("", inner, 0, 0)],
            );
        }
        let _type_id = add_struct(&mut target_btf, "record", 0, [TestMember("", inner, 0, 0)]);
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 4, 0, 0);
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_EXISTS,
            type_id,
            "0:0",
            [BPF_ALU64],
        )
        .unwrap();
        assert_eq!(instructions, [(BPF_ALU64, 0, 0)]);
    }

    // The target's `struct record` contains itself.
    #[test]
    fn recursive_anonymous_member() {
        let mut target_btf = Btf::new();
        let type_id = target_btf.types().count() as u32;
        assert_eq!(
            add_struct(
                &mut target_btf,
                "record",
                16,
                [TestMember("", type_id, 0, 0)]
            ),
            type_id
        );
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 4, 0, 0);
        let error = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_EXISTS,
            type_id,
            "0:0",
            [BPF_ALU64],
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid field `record.field` in the target type: it is nested too deeply"
        );
    }

    #[test]
    fn access_to_anonymous_member() {
        let mut local_btf = Btf::new();
        let int = add_int(&mut local_btf, 4, IntEncoding::None);
        let anonymous = add_struct(&mut local_btf, "", 4, [TestMember("field", int, 0, 0)]);
        let type_id = add_struct(
            &mut local_btf,
            "record",
            4,
            [TestMember("", anonymous, 0, 0)],
        );
        let error = relocate(
            local_btf,
            &Btf::new(),
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            "0:0",
            [BPF_ALU64],
        )
        .unwrap_err();
        assert_matches!(
            error,
            RelocationError::InvalidAccessString { access_str } => assert_eq!(access_str, "0:0")
        );
    }

    #[test]
    fn several_types() {
        let mut target_btf = Btf::new();
        for _ in 0..2 {
            let _type_id = add_record(&mut target_btf, 4, 0, 0);
        }
        let relocate = |kind| {
            let mut local_btf = Btf::new();
            let type_id = add_record(&mut local_btf, 4, 0, 0);
            relocate(local_btf, &target_btf, kind, type_id, "0", [BPF_ALU64])
        };
        assert_eq!(relocate(BPF_CORE_TYPE_EXISTS).unwrap(), [(BPF_ALU64, 0, 1)]);
        assert_matches!(
            relocate(BPF_CORE_TYPE_ID_TARGET).unwrap_err(),
            RelocationError::ConflictingCandidates { .. }
        );
    }

    #[test]
    fn several_enums() {
        let mut target_btf = Btf::new();
        for value in [1, 2] {
            let _type_id = add_enum(&mut target_btf, false, [("a", 0), ("b", value)]);
        }
        let relocate = |kind| {
            let mut local_btf = Btf::new();
            let type_id = add_enum(&mut local_btf, false, [("a", 0), ("b", 0)]);
            relocate(local_btf, &target_btf, kind, type_id, "1", [BPF_ALU64])
        };
        assert_eq!(
            relocate(BPF_CORE_ENUMVAL_EXISTS).unwrap(),
            [(BPF_ALU64, 0, 1)]
        );
        assert_matches!(
            relocate(BPF_CORE_ENUMVAL_VALUE).unwrap_err(),
            RelocationError::ConflictingCandidates { .. }
        );
    }

    #[test]
    fn offset_too_large() {
        let mut target_btf = Btf::new();
        let _type_id = add_record(&mut target_btf, 4, 32768 * 8, 0);
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 4, 0, 0);
        let error = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            "0:0",
            [BPF_LDX | BPF_MEM | BPF_W],
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "instruction #0 referenced by relocation #7 is invalid: value `32768` overflows 16 bits offset field"
        );
    }

    // The offset of a member has 24 bits if the struct has bitfields, else 32.
    #[test]
    fn large_offset() {
        let mut target_btf = Btf::new();
        let int = add_int(&mut target_btf, 4, IntEncoding::None);
        let _type_id = add_struct(
            &mut target_btf,
            "record",
            1 << 22,
            [TestMember("field", int, 1 << 24, 0)],
        );
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 4, 0, 0);
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            "0:0",
            [BPF_ALU64],
        )
        .unwrap();
        assert_eq!(instructions, [(BPF_ALU64, 0, 1 << 21)]);
    }

    #[rstest]
    #[case::same_offset([32, 32], Some(4))]
    #[case::different_offsets([32, 64], None)]
    fn several_candidates(#[case] bit_offsets: [u32; 2], #[case] expected: Option<i16>) {
        let mut target_btf = Btf::new();
        for bit_offset in bit_offsets {
            let _type_id = add_record(&mut target_btf, 4, bit_offset, 0);
        }
        let mut local_btf = Btf::new();
        let base = add_int(&mut local_btf, 4, IntEncoding::None);
        let type_id = add_struct(
            &mut local_btf,
            "record___flavor",
            16,
            [TestMember("field", base, 0, 0)],
        );
        let code = BPF_LDX | BPF_MEM | BPF_W;
        let result = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            "0:0",
            [code],
        );
        match expected {
            Some(offset) => assert_eq!(result.unwrap(), [(code, offset, 0)]),
            None => assert_matches!(
                result.unwrap_err(),
                RelocationError::ConflictingCandidates { .. }
            ),
        }
    }

    #[rstest]
    fn anonymous_root(
        #[values(
            BPF_CORE_FIELD_EXISTS,
            BPF_CORE_FIELD_BYTE_OFFSET,
            BPF_CORE_TYPE_EXISTS,
            BPF_CORE_TYPE_ID_TARGET
        )]
        kind: bpf_core_relo_kind::Type,
    ) {
        let [(target_btf, _target_id), (local_btf, type_id)] = [(); 2].map(|()| {
            let mut btf = Btf::new();
            let int = add_int(&mut btf, 4, IntEncoding::None);
            let type_id = add_struct(&mut btf, "", 4, [TestMember("field", int, 0, 0)]);
            (btf, type_id)
        });
        let access = match kind {
            BPF_CORE_FIELD_EXISTS | BPF_CORE_FIELD_BYTE_OFFSET => "0:0",
            _ => "0",
        };
        let error =
            relocate(local_btf, &target_btf, kind, type_id, access, [BPF_ALU64]).unwrap_err();
        assert_matches!(
            error,
            RelocationError::AnonymousType { type_kind: BtfKind::Struct, type_id: id } if id == type_id
        );
    }

    // No type has both fields. A type without the first one can't be the type of the second one.
    #[rstest]
    fn candidates_without_earlier_field(
        #[values(["first", "second"], ["second", "first"])] targets: [&'static str; 2],
    ) {
        let mut target_btf = Btf::new();
        for name in targets {
            let int = add_int(&mut target_btf, 4, IntEncoding::None);
            let _type_id = add_struct(&mut target_btf, "record", 4, [TestMember(name, int, 0, 0)]);
        }
        let mut local_btf = Btf::new();
        let int = add_int(&mut local_btf, 4, IntEncoding::None);
        let type_id = add_struct(
            &mut local_btf,
            "record",
            12,
            ["missing", "first", "second"].map(|name| TestMember(name, int, 0, 0)),
        );
        let relocations = ["0:0", "0:1", "0:2"].map(|access| Relocation {
            kind: BPF_CORE_FIELD_EXISTS.try_into().unwrap(),
            ins_offset: 0,
            type_id,
            access_str_offset: local_btf.add_string(access),
            number: 7,
        });
        let ins = bpf_insn {
            code: BPF_ALU64 as u8,
            _bitfield_1: bpf_insn::new_bitfield_1(0, 0),
            off: 0,
            imm: 0,
        };
        let mut targets = TargetCandidates::new(&target_btf);
        let exists = relocations.map(|relocation| {
            let mut functions = BTreeMap::from([((0, 0), function(0, vec![ins]))]);
            relocate_btf_functions(
                SectionIndex(0),
                &mut functions,
                &[relocation],
                &local_btf,
                &mut targets,
            )
            .unwrap();
            functions[&(0, 0)].instructions[0].imm
        });
        assert_eq!(exists, [0, 1, 0]);
    }

    #[rstest]
    #[case::first(16, Some((0, 0)))]
    #[case::last(24, Some((1, 1)))]
    #[case::unaligned(20, None)]
    #[case::before(8, None)]
    #[case::after(32, None)]
    #[case::unaligned_function(100, Some((0, 10)))]
    // Rounded down, this is the first instruction of the unaligned function.
    #[case::before_unaligned_function(96, None)]
    fn locate_instruction(#[case] ins_offset: usize, #[case] expected: Option<(usize, i32)>) {
        let ins = |imm| bpf_insn {
            code: 0,
            _bitfield_1: bpf_insn::new_bitfield_1(0, 0),
            off: 0,
            imm,
        };
        let mut functions = BTreeMap::from([
            ((1, 1016), function(16, vec![ins(0), ins(1)])),
            ((1, 1100), function(100, vec![ins(10)])),
            ((2, 0), function(0, vec![ins(20); 100])),
        ]);
        let found = locate(&mut functions, SectionIndex(1), ins_offset);
        assert_eq!(found.map(|(index, ins, _rest)| (index, ins.imm)), expected);
    }
}
