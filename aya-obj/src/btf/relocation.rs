use std::{
    borrow::{Cow, ToOwned as _},
    collections::{BTreeMap, hash_map::Entry},
    format,
    num::{ParseIntError, TryFromIntError},
    ptr,
    string::ToString as _,
};

use object::SectionIndex;

use crate::{
    Function, Object,
    btf::{
        Array, Btf, BtfError, BtfKind, BtfType, MAX_SPEC_LEN, Member, Type, Union, Variant,
        fields_are_compatible, flavorless_name, types_are_compatible,
    },
    generated::{
        BPF_ALU, BPF_ALU64, BPF_B, BPF_CALL, BPF_DW, BPF_H, BPF_JMP, BPF_LD, BPF_LDX, BPF_ST,
        BPF_STX, BPF_W, BPF_X, bpf_core_relo, bpf_core_relo_kind, bpf_insn,
    },
    util::HashMap,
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

    /// Maximum nesting level reached evaluating candidate type
    #[error("maximum nesting level reached evaluating candidate type `{}`", err_type_name(.type_name))]
    MaximumNestingLevelReached {
        /// The type name
        type_name: Option<String>,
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
        index: usize,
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

    #[error("relocation #{relocation_number} can't change the access to a field: {error}")]
    InvalidAccess {
        relocation_number: usize,
        error: Cow<'static, str>,
    },

    /// BTF error
    #[error("invalid BTF")]
    BtfError(#[from] BtfError),
}

#[expect(clippy::ref_option, reason = "more ergonomic here")]
fn err_type_name(name: &Option<String>) -> &str {
    name.as_deref().unwrap_or("[unknown name]")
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
                    let size = access_size(u32::from(ins.code));
                    let operand = relocate_access(rel, size, local, access_str, targets)?;
                    write_operand(ins, operand).map_err(invalid_instruction)?;
                    continue;
                }
                relocate_field(rel, kind, local, access_str, targets)?
            }
        };

        site.write(value).map_err(invalid_instruction)?;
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
fn parse_index(access_str: &str) -> Result<usize, RelocationError> {
    access_str
        .parse()
        .map_err(|ParseIntError { .. }| invalid_access_string(access_str))
}

fn parse_path(access_str: &str) -> Result<Vec<usize>, RelocationError> {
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
        .nth(index)
        .ok_or_else(|| RelocationError::InvalidAccessIndex {
            access_path: access_path(resolved, []),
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
    let local_spec = AccessSpec::new(local, access_str, rel)?;
    let _local_value = local_spec.value(rel, kind)?;
    let candidates = targets.find(local)?;
    let result = agree(local, candidates, |candidate| {
        let Some(spec) = match_candidate(&local_spec, candidate)? else {
            return Ok(None);
        };
        let FieldValue { value, access: _ } = spec.value(rel, kind)?;
        Ok(Some((spec.bit_offset, value)))
    })?;
    Ok(match result {
        Some((_bit_offset, value)) => Some(value),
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

/// Relocates a load or store of `size` bytes. Returns `None` if the target doesn't have the field.
fn relocate_access(
    rel: &Relocation,
    size: u32,
    local: Type<'_>,
    access_str: &str,
    targets: &mut TargetCandidates<'_>,
) -> Result<Option<Operand>, RelocationError> {
    let local_spec = AccessSpec::new(local, access_str, rel)?;
    let local_value = local_spec.value(rel, FieldKind::ByteOffset)?;
    let candidates = targets.find(local)?;
    let result = agree(local, candidates, |candidate| {
        let Some(spec) = match_candidate(&local_spec, candidate)? else {
            return Ok(None);
        };
        let target_value = spec.value(rel, FieldKind::ByteOffset)?;
        let operand = Operand::new(size, &local_value, &target_value).map_err(|error| {
            RelocationError::InvalidAccess {
                relocation_number: rel.number,
                error,
            }
        })?;
        Ok(Some((spec.bit_offset, operand)))
    })?;
    Ok(result.map(|(_bit_offset, operand)| operand))
}

// Whether an array access may go past the declared element count.
const fn is_flex_array(array_len: u32, parent: &Accessor<'_>) -> bool {
    // A zero-length array is a flexible array member, whose real length is only known at runtime,
    // when it is the last field of its parent; anywhere else it holds no elements at all.
    array_len == 0
        && match parent {
            Accessor::Element { ty: _, index: _ } => false,
            Accessor::Member { name: _, member } => member.trailing,
        }
}

type CandidatesByName<'a> = HashMap<Cow<'a, str>, Vec<Type<'a>>>;

fn index_candidates(target_btf: &Btf, kind: BtfKind) -> Result<CandidatesByName<'_>, BtfError> {
    let mut names = CandidatesByName::new();
    for ty in target_btf.iter_types() {
        if ty.ty().kind() != kind {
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
        let mut candidates = Vec::new();
        let local_name = local.name()?;
        let local_name = flavorless_name(&local_name);
        let local_kind = local.ty().kind();
        // Like libbpf. Anonymous types have nothing in common:
        // https://github.com/torvalds/linux/blob/e02705d32/tools/lib/bpf/relo_core.c#L1367-L1372
        if local_name.is_empty() {
            return Err(RelocationError::AnonymousType {
                type_kind: local_kind,
                type_id: local.id(),
            });
        }

        // When we downgrade an ENUM64 to a UNION we still want to match the enum
        // definition recorded in the target BTF. If the sanitized type has a
        // fallback, allow ENUM64 candidates through the kind check.
        //
        // Note that we do not sanitize the target BTF so the kinds will not
        // naturally match!
        let allow_enum_match = matches!(
            local.ty(),
            BtfType::Union(Union {
                enum64_fallback: Some(_),
                ..
            })
        );

        let enum_kind = allow_enum_match.then_some(BtfKind::Enum64);
        for kind in std::iter::once(local_kind).chain(enum_kind) {
            let names = match by_name.entry(kind as u32) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    let index = index_candidates(btf, kind)?;
                    entry.insert(index)
                }
            };
            if let Some(matches) = names.get(local_name) {
                candidates.extend(matches.iter().copied());
            }
        }
        if allow_enum_match {
            candidates.sort_unstable_by_key(|ty| ty.id());
        }

        Ok(entry.insert(candidates))
    }
}

fn match_candidate<'target>(
    local_spec: &AccessSpec<'_>,
    ty: Type<'target>,
) -> Result<Option<AccessSpec<'target>>, RelocationError> {
    let mut target_spec = AccessSpec {
        root: ty,
        depth: 0,
        accessors: Vec::new(),
        bit_offset: 0,
    };

    let mut target = ty;
    for accessor in &local_spec.accessors {
        let index = match accessor {
            Accessor::Member { name, member } => {
                let found = match_member(
                    local_spec.root.btf(),
                    name,
                    member,
                    target,
                    &mut target_spec,
                )?;
                let Some(found) = found else {
                    return Ok(None);
                };
                target = found;
                continue;
            }
            Accessor::Element { ty: _, index } => *index,
        };

        target = target.resolve()?;
        // The root has no parent; subsequent unnamed accessors index arrays.
        if let Some(parent) = target_spec.accessors.last() {
            let BtfType::Array(Array { array, .. }) = target.ty() else {
                return Ok(None);
            };
            if !is_flex_array(array.len, parent) && index >= array.len as usize {
                return Ok(None);
            }
            target = target.btf().get(array.element_type)?;
            target = target.resolve()?;
        }

        if target_spec.depth == MAX_SPEC_LEN {
            let name = ty.name()?;
            return Err(RelocationError::MaximumNestingLevelReached {
                type_name: Some(name.into_owned()),
            });
        }

        let size = target.btf().type_size(target.id())?;
        target_spec.bit_offset += index * size * 8;
        target_spec.depth += 1;
        target_spec
            .accessors
            .push(Accessor::Element { ty: target, index });
    }
    Ok(Some(target_spec))
}

/// Finds the member with the name of the local one, if the types are compatible. Returns its type.
fn match_member<'target>(
    local_btf: &Btf,
    local_name: &str,
    local_member: &Member,
    target: Type<'target>,
    target_spec: &mut AccessSpec<'target>,
) -> Result<Option<Type<'target>>, RelocationError> {
    let target = target.resolve()?;
    let btf = target.btf();
    let ty = target.ty();
    let Some(members) = ty.members() else {
        // not a fields type, no match
        return Ok(None);
    };

    for member in members {
        if target_spec.depth == MAX_SPEC_LEN {
            let btf = target_spec.root.btf();
            let ty = target_spec.root.ty();
            return Err(RelocationError::MaximumNestingLevelReached {
                type_name: btf.err_type_name(ty),
            });
        }

        let Member {
            name_offset,
            type_id,
            bit_offset,
            bit_width: _,
            trailing: _,
        } = member;
        let name = btf.string_at(name_offset)?;

        if name.is_empty() {
            let target = btf.get(type_id)?;
            let found = match_member(local_btf, local_name, local_member, target, target_spec)?;
            if found.is_some() {
                target_spec.bit_offset += bit_offset as usize;
                target_spec.depth += 1;
                return Ok(found);
            }
        } else if local_name == name {
            let local = local_btf.get(local_member.type_id)?;
            let target = btf.get(type_id)?;
            let compatible = fields_are_compatible(local, target)?;
            if !compatible {
                return Ok(None);
            }
            target_spec.bit_offset += bit_offset as usize;
            target_spec.depth += 1;
            target_spec
                .accessors
                .push(Accessor::Member { name, member });
            return Ok(Some(target));
        }
    }

    Ok(None)
}

/// A field, reached from a root type.
#[derive(Debug)]
struct AccessSpec<'a> {
    root: Type<'a>,
    /// The number of steps, including anonymous members.
    depth: usize,
    accessors: Vec<Accessor<'a>>,
    bit_offset: usize,
}

impl<'a> AccessSpec<'a> {
    fn new(root: Type<'a>, spec: &str, relocation: &Relocation) -> Result<Self, RelocationError> {
        let parts = parse_path(spec)?;
        let resolved_root = root.resolve()?;
        let btf = resolved_root.btf();
        let mut type_id = resolved_root.id();

        let [index, path @ ..] = &*parts else {
            return Err(invalid_access_string(spec));
        };
        // Keep the current accessor separate so array accesses always have a parent.
        let mut accessor = Accessor::Element {
            ty: resolved_root,
            index: *index,
        };
        let mut accessors = Vec::new();
        let size = btf.type_size(type_id)?;
        let mut bit_offset = index * size * 8;
        for index in path.iter().copied() {
            let parent = btf.get(type_id)?;
            let parent = parent.resolve()?;
            let invalid_index =
                |accessors: &[_], accessor, len, error| RelocationError::InvalidAccessIndex {
                    access_path: access_path(resolved_root, accessors.iter().chain([accessor])),
                    spec: spec.to_owned(),
                    index,
                    len,
                    error,
                };

            let next_accessor = if let Some(mut members) = parent.ty().members() {
                let len = members.len();
                let member = members.nth(index).ok_or_else(|| {
                    invalid_index(
                        &accessors,
                        &accessor,
                        len,
                        "out of bounds struct or union access",
                    )
                })?;
                bit_offset += member.bit_offset as usize;
                type_id = member.type_id;
                let name = btf.string_at(member.name_offset)?;
                if name.is_empty() {
                    continue;
                }
                Accessor::Member { name, member }
            } else if let BtfType::Array(Array { array, .. }) = parent.ty() {
                let len = array.len as usize;
                if !is_flex_array(array.len, &accessor) && index >= len {
                    return Err(invalid_index(
                        &accessors,
                        &accessor,
                        len,
                        "array index out of bounds",
                    ));
                }
                let ty = btf.get(array.element_type)?;
                let ty = ty.resolve()?;
                type_id = ty.id();
                let size = btf.type_size(type_id)?;
                bit_offset += index * size * 8;
                Accessor::Element { ty, index }
            } else {
                return Err(RelocationError::InvalidRelocationKindForType {
                    relocation_number: relocation.number,
                    relocation_kind: format!("{:?}", relocation.kind),
                    type_kind: format!("{:?}", parent.ty().kind()),
                    error: "field relocation on a type that doesn't have fields",
                });
            };
            accessors.push(accessor);
            accessor = next_accessor;
        }
        accessors.push(accessor);

        Ok(Self {
            root,
            depth: parts.len(),
            accessors,
            bit_offset,
        })
    }

    fn value(&self, rel: &Relocation, kind: FieldKind) -> Result<FieldValue<'a>, RelocationError> {
        let Self {
            root,
            depth: _,
            accessors,
            bit_offset,
        } = self;
        let btf = root.btf();
        if matches!(kind, FieldKind::Exists) {
            return Ok(FieldValue::constant(1));
        }
        let member = match accessors.last().unwrap() {
            Accessor::Member { name: _, member } => member,
            Accessor::Element { ty, index: _ } => {
                let size = btf.type_size(ty.id())?;
                return match kind {
                    FieldKind::ByteOffset => Ok(FieldValue {
                        value: (bit_offset / 8) as u64,
                        access: Some(Access {
                            ty: *ty,
                            size: size as u32,
                        }),
                    }),
                    FieldKind::ByteSize => Ok(FieldValue::constant(size as u64)),
                    FieldKind::Exists
                    | FieldKind::Signed
                    | FieldKind::LShift64
                    | FieldKind::RShift64 => Err(RelocationError::InvalidRelocationKindForType {
                        relocation_number: rel.number,
                        relocation_kind: format!("{:?}", rel.kind),
                        type_kind: format!("{:?}", ty.ty().kind()),
                        error: "invalid relocation kind for array type",
                    }),
                };
            }
        };
        let Member {
            name_offset: _,
            type_id,
            bit_offset: _,
            bit_width,
            trailing: _,
        } = member;

        let bit_off = *bit_offset as u32;
        let member_ty = btf.get(*type_id)?;
        let member_ty = member_ty.resolve()?;

        let mut byte_size;
        let mut byte_off;
        let bit_size;
        if let Some(bit_width) = bit_width {
            bit_size = bit_width.get();
            // find out the smallest int size to load the bitfield
            byte_size = member_ty.ty().size().unwrap();
            byte_off = bit_off / 8 / byte_size * byte_size;
            while bit_off + bit_size - byte_off * 8 > byte_size * 8 {
                if byte_size >= 8 {
                    // the bitfield is larger than 8 bytes!?
                    return Err(BtfError::InvalidTypeInfo.into());
                }
                byte_size *= 2;
                byte_off = bit_off / 8 / byte_size * byte_size;
            }
        } else {
            byte_size = btf.type_size(member_ty.id())? as u32;
            bit_size = byte_size * 8;
            byte_off = bit_off / 8;
        }

        Ok(match kind {
            FieldKind::ByteOffset => FieldValue {
                value: u64::from(byte_off),
                access: bit_width.is_none().then_some(Access {
                    ty: member_ty,
                    size: byte_size,
                }),
            },
            FieldKind::ByteSize => FieldValue::constant(u64::from(byte_size)),
            FieldKind::Exists => FieldValue::constant(1),
            FieldKind::Signed => FieldValue::constant(u64::from(member_ty.ty().is_signed())),
            FieldKind::LShift64 => FieldValue::constant(cfg_select! {
                target_endian = "little" => 64 - u64::from(bit_off + bit_size - byte_off * 8),
                target_endian = "big" => u64::from((8 - byte_size) * 8 + (bit_off - byte_off * 8)),
            }),
            FieldKind::RShift64 => FieldValue::constant(64 - u64::from(bit_size)),
        })
    }
}

/// A step on the way to a field. Anonymous members are not steps, since they can move.
#[derive(Debug)]
enum Accessor<'a> {
    /// An element of an array, or of the root.
    Element {
        ty: Type<'a>,
        index: usize,
    },
    Member {
        name: Cow<'a, str>,
        member: Member,
    },
}

fn access_path<'a>(
    root: Type<'_>,
    accessors: impl IntoIterator<Item = &'a Accessor<'a>>,
) -> String {
    let mut path = root
        .btf()
        .err_type_name(root.ty())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| format!("<{:?} #{}>", root.ty().kind(), root.id()));
    for (position, accessor) in accessors.into_iter().enumerate() {
        match accessor {
            Accessor::Member { name, member: _ } => {
                path.push('.');
                path.push_str(name);
            }
            Accessor::Element { ty: _, index } => {
                if position != 0 || *index != 0 {
                    path.push('[');
                    path.push_str(&index.to_string());
                    path.push(']');
                }
            }
        }
    }
    path
}

/// The load or store of a field.
#[derive(Debug)]
struct Access<'a> {
    ty: Type<'a>,
    size: u32,
}

#[derive(Debug)]
struct FieldValue<'a> {
    value: u64,
    /// `None` if this isn't an offset, or if it is the offset of a bitfield.
    access: Option<Access<'a>>,
}

impl FieldValue<'_> {
    const fn constant(value: u64) -> Self {
        Self {
            value,
            access: None,
        }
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
    fn new(
        size: u32,
        local: &FieldValue<'_>,
        target: &FieldValue<'_>,
    ) -> Result<Self, Cow<'static, str>> {
        let FieldValue {
            value: _,
            access: local_access,
        } = local;
        let FieldValue {
            value: offset,
            access: target_access,
        } = target;
        let offset = *offset;
        let (local, target) = match (local_access, target_access) {
            (Some(local), Some(target)) => (local, target),
            (None, None) => return Ok(Self { offset, size: None }),
            (Some(_), None) | (None, Some(_)) => {
                return Err("it is a bitfield in only one of the local and target types".into());
            }
        };
        let Access {
            ty: local_type,
            size: local_size,
        } = local;
        let Access {
            ty: target_type,
            size: target_size,
        } = target;
        if local_size == target_size {
            return Ok(Self { offset, size: None });
        }
        match (local_type.ty(), target_type.ty()) {
            (BtfType::Ptr(_), BtfType::Ptr(_)) => {}
            (BtfType::Int(local), BtfType::Int(target))
                if !local.is_signed() && !target.is_signed() => {}
            _ => {
                return Err(format!(
                    "original type {} has size {} but target type {} has size {}",
                    err_type_name(&local_type.btf().err_type_name(local_type.ty())),
                    local_size,
                    err_type_name(&target_type.btf().err_type_name(target_type.ty())),
                    target_size,
                )
                .into());
            }
        }
        if size != *local_size {
            return Err(format!(
                "its size changes from {local_size} to {target_size} bytes, but the instruction accesses {size}"
            )
            .into());
        }
        let size = match target_size {
            8 => BPF_DW,
            4 => BPF_W,
            2 => BPF_H,
            1 => BPF_B,
            size => return Err(format!("invalid target size {size}").into()),
        };
        Ok(Self {
            offset,
            size: Some(size),
        })
    }
}

/// The number of bytes that a load or store accesses.
const fn access_size(code: u32) -> u32 {
    match (code & BPF_B != 0, code & BPF_H != 0) {
        (false, false) => 4,
        (false, true) => 2,
        (true, false) => 1,
        (true, true) => 8,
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

    /// Writes a value, or poisons the instruction if there is none.
    fn write(self, value: Option<u64>) -> Result<(), Cow<'static, str>> {
        match self {
            Self::Memory(ins) => {
                write_operand(ins, value.map(|offset| Operand { offset, size: None }))?;
            }
            Self::Immediate(ins) => {
                if let Some(value) = value {
                    ins.imm = value as i32;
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

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;
    use rstest::rstest;

    use super::*;
    use crate::{
        btf::{BtfEnum, BtfEnum64, BtfMember, Enum, Enum64, Int, IntEncoding, Ptr, Struct},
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
        mut local_btf: Btf,
        target_btf: &Btf,
        kind: u32,
        type_id: u32,
        access: &str,
        codes: [u32; N],
    ) -> Result<[(u32, i16, i32); N], RelocationError> {
        let access_str_offset = local_btf.add_string(access);
        let instructions = codes.map(|code| bpf_insn {
            code: code as u8,
            _bitfield_1: bpf_insn::new_bitfield_1(0, 0),
            off: 0,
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
        let mut target_btf = Btf::new();
        let _type_id = add_record(&mut target_btf, 8, 64, 0);
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 4, 32, 0);
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            "0:0",
            [code | BPF_W],
        )
        .unwrap();
        assert_eq!(instructions, [(code | BPF_DW, 8, 0)]);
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
            "relocation #7 can't change the access to a field: original type  has size 4 but target type  has size 8"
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
            "relocation #7 can't change the access to a field: its size changes from 4 to 8 bytes, but the instruction accesses 1"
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

    // The width of the access doesn't change.
    #[rstest]
    #[case::load(BPF_LDX | BPF_MEM | BPF_B)]
    #[case::store(BPF_STX | BPF_MEM | BPF_B)]
    fn bitfield_access(#[case] code: u32) {
        let mut target_btf = Btf::new();
        let _type_id = add_record(&mut target_btf, 4, 40, 4);
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 1, 0, 4);
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            "0:0",
            [code],
        )
        .unwrap();
        assert_eq!(instructions, [(code, 4, 0)]);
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
    #[case::present("0:0:2", 3, (BPF_LDX | BPF_MEM | BPF_DW, 3 * 8, 0))]
    #[case::too_short("0:0:2", 2, POISON)]
    // A zero-length array is only flexible if it is the last member.
    #[case::zero_length("0:0:0", 0, POISON)]
    fn array_access(
        #[case] access: &str,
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
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            type_id,
            access,
            [BPF_LDX | BPF_MEM | BPF_W],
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

    #[rstest]
    #[case::unsigned(false, 0)]
    #[case::signed(true, -1)]
    fn enum_value(#[case] signed: bool, #[case] high: i32) {
        let mut target_btf = Btf::new();
        let _type_id = add_enum(&mut target_btf, signed, [("a", 1), ("b", u32::MAX - 1)]);
        let mut local_btf = Btf::new();
        let type_id = add_enum(&mut local_btf, signed, [("b", 7), ("c", 8)]);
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

    #[test]
    fn enum64_value() {
        let mut target_btf = Btf::new();
        let _type_id = add_enum64(&mut target_btf, false, [("a", 1), ("b", (3 << 32) | 2)]);
        let mut local_btf = Btf::new();
        let type_id = add_enum64(&mut local_btf, false, [("b", 7), ("c", 8)]);
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_ENUMVAL_VALUE,
            type_id,
            "0",
            [LD_IMM64, 0],
        )
        .unwrap();
        assert_eq!(instructions, [(LD_IMM64, 0, 2), (0, 0, 3)]);
    }

    #[rstest]
    #[case::present("0", 1)]
    #[case::missing("1", 0)]
    fn enum_variant_exists(#[case] access: &str, #[case] expected: i32) {
        let mut target_btf = Btf::new();
        let _type_id = add_enum(&mut target_btf, false, [("a", 1), ("b", 2)]);
        let mut local_btf = Btf::new();
        let type_id = add_enum(&mut local_btf, false, [("b", 7), ("c", 8)]);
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

    // Kernels before 6.0 don't support ENUM64, so it is replaced before loading.
    #[rstest]
    #[case::value(BPF_CORE_ENUMVAL_VALUE, "0", [(LD_IMM64, 0, 2), (0, 0, 3)])]
    #[case::missing_value(BPF_CORE_ENUMVAL_VALUE, "1", [POISON, POISON])]
    #[case::exists(BPF_CORE_ENUMVAL_EXISTS, "0", [(LD_IMM64, 0, 1), (0, 0, 0)])]
    #[case::missing(BPF_CORE_ENUMVAL_EXISTS, "1", [(LD_IMM64, 0, 0), (0, 0, 0)])]
    fn sanitized_enum64(
        #[case] kind: u32,
        #[case] access: &str,
        #[case] expected: [(u32, i16, i32); 2],
    ) {
        let mut target_btf = Btf::new();
        let _type_id = add_enum64(&mut target_btf, false, [("a", 1), ("b", (3 << 32) | 2)]);
        let mut local_btf = Btf::new();
        let type_id = add_enum64(&mut local_btf, false, [("b", 7), ("c", 8)]);
        local_btf
            .fixup_and_sanitize(&HashMap::new(), &HashMap::new(), |_feature| false)
            .unwrap();
        assert_matches!(local_btf.type_by_id(type_id).unwrap(), BtfType::Union(_));
        let instructions =
            relocate(local_btf, &target_btf, kind, type_id, access, [LD_IMM64, 0]).unwrap();
        assert_eq!(instructions, expected);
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
        assert_matches!(error, RelocationError::BtfError(BtfError::InvalidTypeInfo));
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

    // The offset of a bitfield can't be used to access an ordinary field.
    #[test]
    fn bitfield_became_ordinary() {
        let relocate = |code| {
            let mut target_btf = Btf::new();
            let _type_id = add_record(&mut target_btf, 4, 32, 0);
            let mut local_btf = Btf::new();
            let type_id = add_record(&mut local_btf, 4, 0, 5);
            relocate(
                local_btf,
                &target_btf,
                BPF_CORE_FIELD_BYTE_OFFSET,
                type_id,
                "0:0",
                [code],
            )
        };
        assert_eq!(relocate(BPF_ALU64).unwrap(), [(BPF_ALU64, 0, 4)]);
        assert_eq!(
            relocate(BPF_LDX | BPF_MEM | BPF_W).unwrap_err().to_string(),
            "relocation #7 can't change the access to a field: it is a bitfield in only one of the local and target types"
        );
    }
}
