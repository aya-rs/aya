use std::{
    borrow::{Cow, ToOwned as _},
    collections::{BTreeMap, hash_map::Entry},
    format,
    num::ParseIntError,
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
        BPF_ALU, BPF_ALU64, BPF_B, BPF_CALL, BPF_DW, BPF_H, BPF_JMP, BPF_K, BPF_LD, BPF_LDX,
        BPF_ST, BPF_STX, BPF_W, bpf_core_relo, bpf_core_relo_kind, bpf_insn,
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

    #[error(
        "applying relocation `{kind:?}` missing target BTF info for type `{type_id}` at instruction #{ins_index}"
    )]
    MissingTargetDefinition {
        kind: RelocationKind,
        type_id: u32,
        ins_index: usize,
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
            number: _,
        } = *rel;
        let (ins_index, ins, rest) = locate(functions, section_index, ins_offset)
            .ok_or(RelocationError::FunctionNotFound)?;

        let local = local_btf.get(type_id)?;
        let access_str = &*local_btf.string_at(access_str_offset)?;

        let relocated = match kind {
            RelocationKind::TypeIdLocal => {
                check_type_access(access_str)?;
                Some(Relocated::constant(u64::from(type_id)))
            }
            RelocationKind::Type(kind) => {
                check_type_access(access_str)?;
                let value = relocate_type(rel, kind, local, targets)?;
                Some(Relocated::constant(value))
            }
            RelocationKind::Variant(kind) => {
                let value = relocate_variant(rel, kind, local, access_str, targets)?;
                value.map(Relocated::constant)
            }
            RelocationKind::Field(kind) => relocate_field(rel, kind, local, access_str, targets)?,
        };

        apply(rel, relocated, ins_index, ins, rest)?;
    }

    Ok(())
}

/// The result of a relocation.
struct Relocated<'local, 'target> {
    local_access: Option<Access<'local>>,
    target: FieldValue<'target>,
}

impl Relocated<'_, '_> {
    const fn constant(value: u64) -> Self {
        Self {
            local_access: None,
            target: FieldValue::constant(value),
        }
    }
}

/// Resolves a relocation for every candidate. The results must be the `same`, else the relocation is
/// ambiguous. Returns `None` if no candidate matches. Otherwise only the ones that match remain, so
/// that all relocations of a local type use the same target types.
fn agree<'target, T>(
    local: Type<'_>,
    candidates: &mut Vec<Type<'target>>,
    resolve: impl Fn(Type<'target>) -> Result<Option<T>, RelocationError>,
    same: impl Fn(&T, &T) -> bool,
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
                if !same(agreed, &result) {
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

fn relocate_type(
    rel: &Relocation,
    kind: TypeKind,
    local: Type<'_>,
    targets: &mut TargetCandidates<'_>,
) -> Result<u64, RelocationError> {
    let candidates = targets.find(local)?;
    let value = agree(
        local,
        candidates,
        |target| {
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
        },
        |first, other| first == other,
    )?;
    match kind {
        TypeKind::Exists => Ok(value.unwrap_or(0)),
        TypeKind::IdTarget | TypeKind::Size => value.ok_or_else(|| {
            let Relocation {
                kind,
                ins_offset,
                type_id,
                access_str_offset: _,
                number: _,
            } = rel;
            RelocationError::MissingTargetDefinition {
                kind: *kind,
                type_id: *type_id,
                ins_index: ins_offset / size_of::<bpf_insn>(),
            }
        }),
    }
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
    let value = agree(
        local,
        candidates,
        |target| {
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
        },
        |first, other| first == other,
    )?;
    Ok(match kind {
        VariantKind::Exists => Some(value.unwrap_or(0)),
        VariantKind::Value => value,
    })
}

/// Returns `None` if the target doesn't have the field, unless that is the question.
fn relocate_field<'local, 'target>(
    rel: &Relocation,
    kind: FieldKind,
    local: Type<'local>,
    access_str: &str,
    targets: &mut TargetCandidates<'target>,
) -> Result<Option<Relocated<'local, 'target>>, RelocationError> {
    let local_spec = AccessSpec::new(local, access_str, rel)?;
    let local_value = local_spec.value(rel, kind)?;
    let candidates = targets.find(local)?;
    let target = agree(
        local,
        candidates,
        |candidate| {
            let Some(spec) = match_candidate(&local_spec, candidate)? else {
                return Ok(None);
            };
            // TODO(https://github.com/aya-rs/aya/pull/1931): Return the error, it doesn't mean that
            // the field is missing.
            let value = spec.value(rel, kind).ok();
            Ok(Some((spec.bit_offset, value)))
        },
        |(first_offset, first), (other_offset, other)| {
            first_offset == other_offset
                && match (first, other) {
                    (Some(first), Some(other)) => first.value == other.value,
                    (None, _) | (_, None) => true,
                }
        },
    )?;
    let Some((_bit_offset, target_value)) = target else {
        return Ok(match kind {
            FieldKind::Exists => Some(Relocated::constant(0)),
            FieldKind::ByteOffset
            | FieldKind::ByteSize
            | FieldKind::Signed
            | FieldKind::LShift64
            | FieldKind::RShift64 => None,
        });
    };
    let FieldValue {
        value: _,
        access: local_access,
    } = local_value;
    Ok(target_value.map(|target| Relocated {
        local_access,
        target,
    }))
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
        let mut bit_offset = index * size;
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

fn poison_insn(ins: &mut bpf_insn) {
    ins.code = (BPF_JMP | BPF_CALL) as u8;
    ins.set_dst_reg(0);
    ins.set_src_reg(0);
    ins.off = 0;
    ins.imm = 0xBAD2310;
}

/// Writes a relocated value to an instruction, or poisons it if there is none.
fn apply(
    rel: &Relocation,
    relocated: Option<Relocated<'_, '_>>,
    ins_index: usize,
    ins: &mut bpf_insn,
    rest: &mut [bpf_insn],
) -> Result<(), RelocationError> {
    // The second half of a 64-bit load.
    let next = rest
        .first_mut()
        .ok_or_else(|| RelocationError::InvalidInstruction {
            relocation_number: rel.number,
            index: ins_index,
            error: "the program ends in the middle of the instruction".into(),
        });

    let Some(Relocated {
        local_access,
        target:
            FieldValue {
                value: target_value,
                access: target_access,
            },
    }) = relocated
    else {
        let is_ld_imm64 = ins.code == (BPF_LD | BPF_DW) as u8;

        poison_insn(ins);

        if is_ld_imm64 {
            let next = next?;
            poison_insn(next);
        }

        return Ok(());
    };

    let class = u32::from(ins.code & 0x07);

    match class {
        BPF_ALU | BPF_ALU64 => {
            let src_reg = ins.src_reg();
            if src_reg != BPF_K as u8 {
                return Err(RelocationError::InvalidInstruction {
                    relocation_number: rel.number,
                    index: ins_index,
                    error: format!("invalid src_reg={src_reg:x} expected {BPF_K:x}").into(),
                });
            }

            ins.imm = target_value as i32;
        }
        BPF_LDX | BPF_ST | BPF_STX => {
            if target_value > i16::MAX as u64 {
                return Err(RelocationError::InvalidInstruction {
                    relocation_number: rel.number,
                    index: ins_index,
                    error: format!("value `{target_value}` overflows 16 bits offset field").into(),
                });
            }

            ins.off = target_value as i16;

            let (local, target) = match (local_access, target_access) {
                (Some(local), Some(target)) => (local, target),
                (None, None) => return Ok(()),
                (Some(_), None) | (None, Some(_)) => {
                    return Err(RelocationError::InvalidInstruction {
                        relocation_number: rel.number,
                        index: ins_index,
                        error: "the field is a bitfield in only one of the local and target types"
                            .into(),
                    });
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
            if local_size != target_size {
                match (local_type.ty(), target_type.ty()) {
                    (BtfType::Ptr(_), BtfType::Ptr(_)) => {}
                    (BtfType::Int(local), BtfType::Int(target))
                        if !local.is_signed() && !target.is_signed() => {}
                    _ => {
                        return Err(RelocationError::InvalidInstruction {
                            relocation_number: rel.number,
                            index: ins_index,
                            error: format!(
                                "original type {} has size {} but target type {} has size {}",
                                err_type_name(&local_type.btf().err_type_name(local_type.ty())),
                                local_size,
                                err_type_name(&target_type.btf().err_type_name(target_type.ty())),
                                target_size,
                            )
                            .into(),
                        });
                    }
                }

                let size = match target_size {
                    8 => BPF_DW,
                    4 => BPF_W,
                    2 => BPF_H,
                    1 => BPF_B,
                    size => {
                        return Err(RelocationError::InvalidInstruction {
                            relocation_number: rel.number,
                            index: ins_index,
                            error: format!("invalid target size {size}").into(),
                        });
                    }
                } as u8;
                ins.code = ins.code & 0xE0 | size | ins.code & 0x07;
            }
        }
        BPF_LD => {
            ins.imm = target_value as i32;
            let next = next?;
            next.imm = (target_value >> 32) as i32;
        }
        class => {
            return Err(RelocationError::InvalidInstruction {
                relocation_number: rel.number,
                index: ins_index,
                error: format!("invalid instruction class {class:x}").into(),
            });
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;
    use rstest::rstest;

    use super::*;
    use crate::{
        btf::{BtfEnum, BtfEnum64, BtfMember, Enum, Enum64, Int, IntEncoding, Ptr, Struct},
        generated::{BPF_MEM, bpf_core_relo_kind::*},
        relocation::INS_SIZE,
    };

    // The opcodes of instructions to relocate.
    const LOAD_U32: u32 = BPF_LDX | BPF_MEM | BPF_W;
    const LOAD_U64: u32 = BPF_LDX | BPF_MEM | BPF_DW;
    const ADD_IMMEDIATE: u32 = BPF_ALU64;
    // This takes two instructions. The opcode of the second one is 0.
    const LOAD_IMMEDIATE: [u32; 2] = [BPF_LD | BPF_DW, 0];

    // Access strings. The first index is into an array of the type, as for a pointer in C. The others
    // are of members and array elements.
    const WHOLE_TYPE: &str = "0";
    const FIRST_MEMBER: &str = "0:0";
    // Of an enum, there is only the index of the variant.
    const FIRST_VARIANT: &str = "0";
    const SECOND_VARIANT: &str = "1";

    const RELOCATION_NUMBER: usize = 7;
    /// The immediate of every instruction before the relocation. No relocation results in this value,
    /// so that tests notice if it isn't replaced.
    const STALE_IMMEDIATE: i32 = -99;

    /// The bits in a byte, for the offsets of members.
    const BYTE: u32 = 8;

    #[derive(Debug, PartialEq, Eq)]
    struct TestInstruction {
        code: u32,
        offset: i16,
        immediate: i32,
    }

    const POISON: TestInstruction = TestInstruction {
        code: BPF_JMP | BPF_CALL,
        offset: 0,
        immediate: 0xBAD2310,
    };

    fn with_offset(code: u32, offset: u32) -> TestInstruction {
        TestInstruction {
            code,
            offset: offset.try_into().unwrap(),
            immediate: STALE_IMMEDIATE,
        }
    }

    fn unchanged(code: u32) -> TestInstruction {
        with_offset(code, 0)
    }

    fn with_immediate(code: u32, immediate: i32) -> TestInstruction {
        TestInstruction {
            code,
            offset: 0,
            immediate,
        }
    }

    fn add_int(btf: &mut Btf, size: u32, encoding: IntEncoding) -> u32 {
        btf.add_type(BtfType::Int(Int::new(0, size, encoding, 0)))
    }

    fn add_u32(btf: &mut Btf) -> u32 {
        add_int(btf, 4, IntEncoding::None)
    }

    fn add_array(btf: &mut Btf, element_type: u32, len: u32) -> u32 {
        btf.add_type(BtfType::Array(Array::new(
            0,
            element_type,
            element_type,
            len,
        )))
    }

    struct TestMember {
        name: &'static str,
        type_id: u32,
        bit_offset: u32,
        /// Only for a bitfield.
        bit_width: Option<u32>,
    }

    fn members<const N: usize>(btf: &mut Btf, members: [TestMember; N]) -> Vec<BtfMember> {
        members
            .map(
                |TestMember {
                     name,
                     type_id,
                     bit_offset,
                     bit_width,
                 }| BtfMember {
                    name_offset: if name.is_empty() {
                        0
                    } else {
                        btf.add_string(name)
                    },
                    btf_type: type_id,
                    offset: (bit_width.unwrap_or(0) << 24) | bit_offset,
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
        let has_bitfields = fields.iter().any(
            |TestMember {
                 name: _,
                 type_id: _,
                 bit_offset: _,
                 bit_width,
             }| bit_width.is_some(),
        );
        let members = members(btf, fields);
        let name = btf.add_string(name);
        let ty = Struct::new(name, members, size);
        btf.add_type(BtfType::Struct(if has_bitfields {
            ty.with_bitfields()
        } else {
            ty
        }))
    }

    /// The BTF of a program or kernel, and the type in it that the test is about.
    struct TestBtf {
        btf: Btf,
        type_id: u32,
    }

    impl TestBtf {
        fn new(add_type: impl FnOnce(&mut Btf) -> u32) -> Self {
            let mut btf = Btf::new();
            let type_id = add_type(&mut btf);
            Self { btf, type_id }
        }
    }

    /// A struct named `record` whose only member is `field`, an integer.
    struct Record {
        size: u32,
        int_size: u32,
        encoding: IntEncoding,
        bit_offset: u32,
        /// Only for a bitfield.
        bit_width: Option<u32>,
    }

    /// `struct record { u32 field; }`, with padding. Tests only mention what differs from this.
    const RECORD: Record = Record {
        size: 16,
        int_size: 4,
        encoding: IntEncoding::None,
        bit_offset: 0,
        bit_width: None,
    };

    impl Record {
        fn add(self, btf: &mut Btf) -> u32 {
            let Self {
                size,
                int_size,
                encoding,
                bit_offset,
                bit_width,
            } = self;
            let type_id = add_int(btf, int_size, encoding);
            let field = TestMember {
                name: "field",
                type_id,
                bit_offset,
                bit_width,
            };
            add_struct(btf, "record", size, [field])
        }

        fn btf(self) -> TestBtf {
            TestBtf::new(|btf| self.add(btf))
        }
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

    /// Applies a relocation to the first of the instructions, which are given by their opcodes.
    fn relocate<const N: usize>(
        local: TestBtf,
        target_btf: &Btf,
        kind: u32,
        access: &str,
        codes: [u32; N],
    ) -> Result<[TestInstruction; N], RelocationError> {
        let TestBtf {
            btf: mut local_btf,
            type_id,
        } = local;
        let access_str_offset = local_btf.add_string(access);
        let instructions = codes.map(|code| bpf_insn {
            code: code as u8,
            _bitfield_1: bpf_insn::new_bitfield_1(0, 0),
            off: 0,
            imm: STALE_IMMEDIATE,
        });
        let relocation = Relocation {
            kind: kind.try_into().unwrap(),
            ins_offset: 0,
            type_id,
            access_str_offset,
            number: RELOCATION_NUMBER,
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
             }| TestInstruction {
                code: code.into(),
                offset: off,
                immediate: imm,
            },
        ))
    }

    /// Returns the value that a relocation gives to an immediate.
    fn query(
        local: TestBtf,
        target_btf: &Btf,
        kind: u32,
        access: &str,
    ) -> Result<u32, RelocationError> {
        let [
            TestInstruction {
                code,
                offset,
                immediate,
            },
        ] = relocate(local, target_btf, kind, access, [ADD_IMMEDIATE])?;
        assert_eq!((code, offset), (ADD_IMMEDIATE, 0));
        Ok(immediate.cast_unsigned())
    }

    /// Like `query`, but for a 64-bit immediate.
    fn query_u64(
        local: TestBtf,
        target_btf: &Btf,
        kind: u32,
        access: &str,
    ) -> Result<u64, RelocationError> {
        let instructions = relocate(local, target_btf, kind, access, LOAD_IMMEDIATE)?;
        let [(low_code, low), (high_code, high)] = instructions.map(
            |TestInstruction {
                 code,
                 offset,
                 immediate,
             }| {
                assert_eq!(offset, 0);
                (code, u64::from(immediate.cast_unsigned()))
            },
        );
        assert_eq!([low_code, high_code], LOAD_IMMEDIATE);
        Ok((high << 32) | low)
    }

    #[rstest]
    #[case::load(BPF_LDX | BPF_MEM)]
    #[case::store(BPF_STX | BPF_MEM)]
    #[case::store_immediate(BPF_ST | BPF_MEM)]
    fn field_access(#[case] code: u32) {
        let local = Record {
            int_size: 4,
            bit_offset: 4 * BYTE,
            ..RECORD
        };
        let target = Record {
            int_size: 8,
            bit_offset: 8 * BYTE,
            ..RECORD
        };
        let instructions = relocate(
            local.btf(),
            &target.btf().btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            FIRST_MEMBER,
            [code | BPF_W],
        )
        .unwrap();
        assert_eq!(instructions, [with_offset(code | BPF_DW, 8)]);
    }

    #[test]
    fn resized_signed_field() {
        let target = Record {
            int_size: 8,
            encoding: IntEncoding::Signed,
            ..RECORD
        };
        let error = relocate(
            RECORD.btf(),
            &target.btf().btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            FIRST_MEMBER,
            [LOAD_U32],
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "instruction #0 referenced by relocation #{RELOCATION_NUMBER} is invalid: \
                 original type  has size 4 but target type  has size 8"
            )
        );
    }

    #[rstest]
    #[case::offset(BPF_CORE_FIELD_BYTE_OFFSET, 4)]
    #[case::size(BPF_CORE_FIELD_BYTE_SIZE, 8)]
    #[case::exists(BPF_CORE_FIELD_EXISTS, 1)]
    #[case::signed(BPF_CORE_FIELD_SIGNED, 1)]
    // The field already fills 64 bits.
    #[case::right_shift(BPF_CORE_FIELD_RSHIFT_U64, 0)]
    fn field_query(#[case] kind: u32, #[case] expected: u32) {
        let target = Record {
            int_size: 8,
            encoding: IntEncoding::Signed,
            bit_offset: 4 * BYTE,
            ..RECORD
        };
        let value = query(RECORD.btf(), &target.btf().btf, kind, FIRST_MEMBER).unwrap();
        assert_eq!(value, expected);
    }

    // The width of the access doesn't change.
    #[rstest]
    #[case::load(BPF_LDX | BPF_MEM | BPF_B)]
    #[case::store(BPF_STX | BPF_MEM | BPF_B)]
    fn bitfield_access(#[case] code: u32) {
        let local = Record {
            int_size: 1,
            bit_width: Some(4),
            ..RECORD
        };
        // This is in the second `u32`, which starts at byte 4.
        let target = Record {
            int_size: 4,
            bit_offset: 5 * BYTE,
            bit_width: Some(4),
            ..RECORD
        };
        let instructions = relocate(
            local.btf(),
            &target.btf().btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            FIRST_MEMBER,
            [code],
        )
        .unwrap();
        assert_eq!(instructions, [with_offset(code, 4)]);
    }

    #[rstest]
    #[case::field("2:0", 2 * RECORD.size + 8)]
    #[case::record("2", 2 * RECORD.size)]
    fn root_index(#[case] access: &str, #[case] expected: u32) {
        let target = Record {
            bit_offset: 8 * BYTE,
            ..RECORD
        };
        let offset = query(
            RECORD.btf(),
            &target.btf().btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            access,
        )
        .unwrap();
        assert_eq!(offset, expected);
    }

    // `u32 field[3]` became `u64 field[target_len]`, at byte 8.
    #[rstest]
    #[case::present("0:0:2", 3, with_offset(LOAD_U64, 8 + 2 * 8))]
    #[case::too_short("0:0:2", 2, POISON)]
    // A zero-length array is only flexible if it is the last member.
    #[case::zero_length("0:0:0", 0, POISON)]
    fn array_access(
        #[case] access: &str,
        #[case] target_len: u32,
        #[case] expected: TestInstruction,
    ) {
        let add_record = |btf: &mut Btf, element_size, byte_offset, len| {
            let element = add_int(btf, element_size, IntEncoding::None);
            let array = add_array(btf, element, len);
            add_struct(
                btf,
                "record",
                64,
                [
                    TestMember {
                        name: "field",
                        type_id: array,
                        bit_offset: byte_offset * BYTE,
                        bit_width: None,
                    },
                    TestMember {
                        name: "last",
                        type_id: element,
                        bit_offset: 32 * BYTE,
                        bit_width: None,
                    },
                ],
            )
        };
        let local = TestBtf::new(|btf| add_record(btf, 4, 0, 3));
        let target = TestBtf::new(|btf| add_record(btf, 8, 8, target_len));
        let instructions = relocate(
            local,
            &target.btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            access,
            [LOAD_U32],
        )
        .unwrap();
        assert_eq!(instructions, [expected]);
    }

    // A field can move into and out of anonymous structs.
    #[rstest]
    #[case::into(false, FIRST_MEMBER, 8 + 4)]
    #[case::out_of(true, "0:0:0", 0)]
    fn moved_across_anonymous_struct(
        #[case] local_is_nested: bool,
        #[case] access: &str,
        #[case] expected: u32,
    ) {
        let flat = RECORD.btf();
        // The field is at byte 4 of the anonymous struct, which is at byte 8.
        let nested = TestBtf::new(|btf| {
            let field = TestMember {
                name: "field",
                type_id: add_u32(btf),
                bit_offset: 4 * BYTE,
                bit_width: None,
            };
            let anonymous = TestMember {
                name: "",
                type_id: add_struct(btf, "", 8, [field]),
                bit_offset: 8 * BYTE,
                bit_width: None,
            };
            add_struct(btf, "record", 16, [anonymous])
        });
        let (local, target) = if local_is_nested {
            (nested, flat)
        } else {
            (flat, nested)
        };
        let offset = query(local, &target.btf, BPF_CORE_FIELD_BYTE_OFFSET, access).unwrap();
        assert_eq!(offset, expected);
    }

    // `BPF_CORE_READ_BITFIELD` loads the bytes that contain the bitfield, and shifts the other bits
    // out of a 64-bit register: first the ones above the field, then the ones below.
    const BITFIELD_OFFSET: u32 = 38;
    const BITFIELD_WIDTH: u32 = 3;
    const BITFIELD_LOAD_OFFSET: u32 = 4;
    const BITFIELD_LOAD_SIZE: u32 = 2;
    const BITS_BEFORE_FIELD: u32 = BITFIELD_OFFSET - BITFIELD_LOAD_OFFSET * BYTE;

    #[rstest]
    #[case::offset(BPF_CORE_FIELD_BYTE_OFFSET, BITFIELD_LOAD_OFFSET)]
    #[case::size(BPF_CORE_FIELD_BYTE_SIZE, BITFIELD_LOAD_SIZE)]
    #[case::left_shift(BPF_CORE_FIELD_LSHIFT_U64, cfg_select! {
        target_endian = "little" => u64::BITS - (BITS_BEFORE_FIELD + BITFIELD_WIDTH),
        target_endian = "big" => u64::BITS - BITFIELD_LOAD_SIZE * BYTE + BITS_BEFORE_FIELD,
    })]
    #[case::right_shift(BPF_CORE_FIELD_RSHIFT_U64, u64::BITS - BITFIELD_WIDTH)]
    fn bitfield_query(#[case] kind: u32, #[case] expected: u32) {
        let local = Record {
            bit_width: Some(5),
            ..RECORD
        };
        // A `u8` doesn't contain the whole field, so the load has 2 bytes.
        let target = Record {
            int_size: 1,
            bit_offset: BITFIELD_OFFSET,
            bit_width: Some(BITFIELD_WIDTH),
            ..RECORD
        };
        let value = query(local.btf(), &target.btf().btf, kind, FIRST_MEMBER).unwrap();
        assert_eq!(value, expected);
    }

    // struct record {
    //     u32 array[3];
    //     struct {
    //         u32 *pointer;
    //         u32 flexible[];
    //     }; // 16 bytes after `array`
    // };
    #[rstest]
    #[case::array_element("0:0:2", 2 * 4)]
    #[case::anonymous_struct("0:1:0", 16)]
    #[case::flexible_array("0:1:1:5", 16 + 8 + 5 * 4)]
    fn nested_field(#[case] access: &str, #[case] expected_after_array: u32) {
        let add_record = |btf: &mut Btf, array_offset| {
            let int = add_u32(btf);
            let pointer = TestMember {
                name: "pointer",
                type_id: btf.add_type(BtfType::Ptr(Ptr::new(0, int))),
                bit_offset: 0,
                bit_width: None,
            };
            let flexible = TestMember {
                name: "flexible",
                type_id: add_array(btf, int, 0),
                bit_offset: 8 * BYTE,
                bit_width: None,
            };
            let array = TestMember {
                name: "array",
                type_id: add_array(btf, int, 3),
                bit_offset: array_offset * BYTE,
                bit_width: None,
            };
            let anonymous = TestMember {
                name: "",
                type_id: add_struct(btf, "", 8, [pointer, flexible]),
                bit_offset: (array_offset + 16) * BYTE,
                bit_width: None,
            };
            add_struct(btf, "record", 64, [array, anonymous])
        };
        let target_array_offset = 8;
        let local = TestBtf::new(|btf| add_record(btf, 0));
        let target = TestBtf::new(|btf| add_record(btf, target_array_offset));
        let offset = query(local, &target.btf, BPF_CORE_FIELD_BYTE_OFFSET, access).unwrap();
        assert_eq!(offset, target_array_offset + expected_after_array);
    }

    #[test]
    fn type_query() {
        let (local_size, target_size) = (16, 24);
        let target = TestBtf::new(|btf| {
            // The ids differ because of this type.
            let _type_id = add_u32(btf);
            Record {
                size: target_size,
                ..RECORD
            }
            .add(btf)
        });
        let local = || {
            Record {
                size: local_size,
                ..RECORD
            }
            .btf()
        };
        let local_id = local().type_id;
        assert_ne!(local_id, target.type_id);
        for (kind, expected) in [
            (BPF_CORE_TYPE_ID_LOCAL, local_id),
            (BPF_CORE_TYPE_ID_TARGET, target.type_id),
            (BPF_CORE_TYPE_EXISTS, 1),
            (BPF_CORE_TYPE_SIZE, target_size),
        ] {
            let value = query_u64(local(), &target.btf, kind, WHOLE_TYPE).unwrap();
            assert_eq!(value, expected.into(), "relocation kind {kind}");
        }
    }

    fn enum_btf(signed: bool, variants: [(&str, u32); 2]) -> TestBtf {
        TestBtf::new(|btf| add_enum(btf, signed, variants))
    }

    fn add_enum(btf: &mut Btf, signed: bool, variants: [(&str, u32); 2]) -> u32 {
        let variants = variants.map(|(name, value)| BtfEnum::new(btf.add_string(name), value));
        let name = btf.add_string("choice");
        btf.add_type(BtfType::Enum(Enum::new(name, signed, variants.into())))
    }

    fn enum64_btf(variants: [(&str, u64); 2]) -> TestBtf {
        TestBtf::new(|btf| {
            let variants =
                variants.map(|(name, value)| BtfEnum64::new(btf.add_string(name), value));
            let name = btf.add_string("choice");
            btf.add_type(BtfType::Enum64(Enum64::new(name, false, variants.into())))
        })
    }

    // The local enums have these variants. Their values don't matter.
    const LOCAL_VARIANTS: [(&str, u32); 2] = [("changed", 7), ("removed", 8)];
    const LOCAL_VARIANTS_U64: [(&str, u64); 2] = [("changed", 7), ("removed", 8)];
    // It needs both halves of an immediate.
    const LARGE_VALUE: u64 = (3 << 32) | 2;

    #[rstest]
    #[case::unsigned(false, u64::from(u32::MAX - 1))]
    #[case::signed(true, (-2i64).cast_unsigned())]
    fn enum_value(#[case] signed: bool, #[case] expected: u64) {
        let target = enum_btf(signed, [("other", 1), ("changed", u32::MAX - 1)]);
        let value = query_u64(
            enum_btf(signed, LOCAL_VARIANTS),
            &target.btf,
            BPF_CORE_ENUMVAL_VALUE,
            FIRST_VARIANT,
        )
        .unwrap();
        assert_eq!(value, expected);
    }

    #[test]
    fn enum64_value() {
        let target = enum64_btf([("other", 1), ("changed", LARGE_VALUE)]);
        let value = query_u64(
            enum64_btf(LOCAL_VARIANTS_U64),
            &target.btf,
            BPF_CORE_ENUMVAL_VALUE,
            FIRST_VARIANT,
        )
        .unwrap();
        assert_eq!(value, LARGE_VALUE);
    }

    #[rstest]
    #[case::present(FIRST_VARIANT, 1)]
    #[case::missing(SECOND_VARIANT, 0)]
    fn enum_variant_exists(#[case] access: &str, #[case] expected: u32) {
        let target = enum_btf(false, [("other", 1), ("changed", 2)]);
        let exists = query(
            enum_btf(false, LOCAL_VARIANTS),
            &target.btf,
            BPF_CORE_ENUMVAL_EXISTS,
            access,
        )
        .unwrap();
        assert_eq!(exists, expected);
    }

    // The target doesn't have the type.
    #[test]
    fn missing_target() {
        let relocate =
            |kind, codes| relocate(RECORD.btf(), &Btf::new(), kind, FIRST_MEMBER, codes).unwrap();
        assert_eq!(
            relocate(BPF_CORE_FIELD_BYTE_OFFSET, [LOAD_U32, ADD_IMMEDIATE]),
            [POISON, unchanged(ADD_IMMEDIATE)],
        );
        assert_eq!(
            relocate(BPF_CORE_FIELD_BYTE_OFFSET, LOAD_IMMEDIATE),
            [POISON, POISON],
        );
        assert_eq!(
            relocate(BPF_CORE_FIELD_EXISTS, [ADD_IMMEDIATE, ADD_IMMEDIATE]),
            [with_immediate(ADD_IMMEDIATE, 0), unchanged(ADD_IMMEDIATE)],
        );
    }

    #[test]
    fn missing_type() {
        let query = |kind| query(RECORD.btf(), &Btf::new(), kind, WHOLE_TYPE);
        assert_eq!(query(BPF_CORE_TYPE_EXISTS).unwrap(), 0);
        for kind in [BPF_CORE_TYPE_ID_TARGET, BPF_CORE_TYPE_SIZE] {
            assert_matches!(
                query(kind).unwrap_err(),
                RelocationError::MissingTargetDefinition { .. }
            );
        }
    }

    // Kernels before 6.0 don't support ENUM64, so it is replaced before loading.
    fn sanitized_enum64_btf() -> TestBtf {
        let mut local = enum64_btf(LOCAL_VARIANTS_U64);
        local
            .btf
            .fixup_and_sanitize(&HashMap::new(), &HashMap::new(), |_feature| false)
            .unwrap();
        assert_matches!(
            local.btf.type_by_id(local.type_id).unwrap(),
            BtfType::Union(_)
        );
        local
    }

    #[rstest]
    #[case::value(BPF_CORE_ENUMVAL_VALUE, FIRST_VARIANT, LARGE_VALUE)]
    #[case::exists(BPF_CORE_ENUMVAL_EXISTS, FIRST_VARIANT, 1)]
    #[case::missing(BPF_CORE_ENUMVAL_EXISTS, SECOND_VARIANT, 0)]
    fn sanitized_enum64(#[case] kind: u32, #[case] access: &str, #[case] expected: u64) {
        let target = enum64_btf([("other", 1), ("changed", LARGE_VALUE)]);
        let value = query_u64(sanitized_enum64_btf(), &target.btf, kind, access).unwrap();
        assert_eq!(value, expected);
    }

    #[test]
    fn missing_value_of_sanitized_enum64() {
        let target = enum64_btf([("other", 1), ("changed", LARGE_VALUE)]);
        let instructions = relocate(
            sanitized_enum64_btf(),
            &target.btf,
            BPF_CORE_ENUMVAL_VALUE,
            SECOND_VARIANT,
            LOAD_IMMEDIATE,
        )
        .unwrap();
        assert_eq!(instructions, [POISON, POISON]);
    }

    const BITFIELD_IN_ONE_LOAD: Record = Record {
        int_size: 4,
        bit_offset: 24,
        bit_width: Some(8),
        ..RECORD
    };
    // It ends at bit 72, so no 64-bit load contains it, and its size is unknown.
    const BITFIELD_IN_TWO_LOADS: Record = Record {
        int_size: 8,
        bit_offset: 24,
        bit_width: Some(48),
        ..RECORD
    };

    #[rstest]
    #[case::first(BITFIELD_IN_ONE_LOAD, BITFIELD_IN_TWO_LOADS, Some(4))]
    #[case::second(BITFIELD_IN_TWO_LOADS, BITFIELD_IN_ONE_LOAD, None)]
    #[case::both(BITFIELD_IN_TWO_LOADS, BITFIELD_IN_TWO_LOADS, None)]
    fn candidate_without_value(
        #[case] first: Record,
        #[case] second: Record,
        #[case] expected: Option<i32>,
    ) {
        let mut target_btf = Btf::new();
        for record in [first, second] {
            let _type_id = record.add(&mut target_btf);
        }
        let instructions = relocate(
            BITFIELD_IN_ONE_LOAD.btf(),
            &target_btf,
            BPF_CORE_FIELD_BYTE_SIZE,
            FIRST_MEMBER,
            [ADD_IMMEDIATE],
        )
        .unwrap();
        let expected =
            expected.map_or(POISON, |immediate| with_immediate(ADD_IMMEDIATE, immediate));
        assert_eq!(instructions, [expected]);
    }

    #[test]
    fn several_types() {
        let mut target_btf = Btf::new();
        for _ in 0..2 {
            let _type_id = RECORD.add(&mut target_btf);
        }
        let query = |kind| query(RECORD.btf(), &target_btf, kind, WHOLE_TYPE);
        assert_eq!(query(BPF_CORE_TYPE_EXISTS).unwrap(), 1);
        assert_matches!(
            query(BPF_CORE_TYPE_ID_TARGET).unwrap_err(),
            RelocationError::ConflictingCandidates { .. }
        );
    }

    #[test]
    fn several_enums() {
        let mut target_btf = Btf::new();
        for value in [1, 2] {
            let _type_id = add_enum(&mut target_btf, false, [("other", 0), ("changed", value)]);
        }
        let query = |kind| {
            let local = enum_btf(false, LOCAL_VARIANTS);
            query(local, &target_btf, kind, FIRST_VARIANT)
        };
        assert_eq!(query(BPF_CORE_ENUMVAL_EXISTS).unwrap(), 1);
        assert_matches!(
            query(BPF_CORE_ENUMVAL_VALUE).unwrap_err(),
            RelocationError::ConflictingCandidates { .. }
        );
    }

    #[test]
    fn offset_too_large() {
        let offset = i16::MAX.cast_unsigned() + 1;
        let target = Record {
            bit_offset: u32::from(offset) * BYTE,
            ..RECORD
        };
        let error = relocate(
            RECORD.btf(),
            &target.btf().btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            FIRST_MEMBER,
            [LOAD_U32],
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "instruction #0 referenced by relocation #{RELOCATION_NUMBER} is invalid: \
                 value `{offset}` overflows 16 bits offset field"
            )
        );
    }

    // The offset of a member has 24 bits if the struct has bitfields, else 32.
    #[test]
    fn large_offset() {
        let bit_offset = 1 << 24;
        let target = Record {
            size: bit_offset / BYTE + 4,
            bit_offset,
            ..RECORD
        };
        let offset = query(
            RECORD.btf(),
            &target.btf().btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            FIRST_MEMBER,
        )
        .unwrap();
        assert_eq!(offset, bit_offset / BYTE);
    }

    #[rstest]
    #[case::same_offset([4, 4], Some(4))]
    #[case::different_offsets([4, 8], None)]
    fn several_candidates(#[case] byte_offsets: [u32; 2], #[case] expected: Option<u32>) {
        let mut target_btf = Btf::new();
        for byte_offset in byte_offsets {
            let _type_id = Record {
                bit_offset: byte_offset * BYTE,
                ..RECORD
            }
            .add(&mut target_btf);
        }
        let local = TestBtf::new(|btf| {
            let field = TestMember {
                name: "field",
                type_id: add_u32(btf),
                bit_offset: 0,
                bit_width: None,
            };
            add_struct(btf, "record___flavor", 16, [field])
        });
        let result = relocate(
            local,
            &target_btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            FIRST_MEMBER,
            [LOAD_U32],
        );
        match expected {
            Some(offset) => assert_eq!(result.unwrap(), [with_offset(LOAD_U32, offset)]),
            None => assert_matches!(
                result.unwrap_err(),
                RelocationError::ConflictingCandidates { .. }
            ),
        }
    }

    // Section 1 has two functions, whose instructions have an immediate that identifies them.
    const TWO_INSTRUCTIONS: usize = 16;
    const UNALIGNED: usize = 100;

    #[rstest]
    #[case::first(TWO_INSTRUCTIONS, Some((0, 1)))]
    #[case::last(TWO_INSTRUCTIONS + INS_SIZE, Some((1, 2)))]
    #[case::between(TWO_INSTRUCTIONS + INS_SIZE / 2, None)]
    #[case::before(TWO_INSTRUCTIONS - INS_SIZE, None)]
    #[case::after(TWO_INSTRUCTIONS + 2 * INS_SIZE, None)]
    #[case::unaligned_function(UNALIGNED, Some((0, 3)))]
    // Rounded down, this is the first instruction of the unaligned function.
    #[case::before_unaligned_function(UNALIGNED - INS_SIZE / 2, None)]
    fn locate_instruction(#[case] ins_offset: usize, #[case] expected: Option<(usize, i32)>) {
        let ins = |imm| bpf_insn {
            code: 0,
            _bitfield_1: bpf_insn::new_bitfield_1(0, 0),
            off: 0,
            imm,
        };
        // The keys are the section and the address, which isn't the offset in the section.
        let address = |section_offset| 1000 + section_offset as u64;
        let mut functions = BTreeMap::from([
            (
                (1, address(TWO_INSTRUCTIONS)),
                function(TWO_INSTRUCTIONS, vec![ins(1), ins(2)]),
            ),
            ((1, address(UNALIGNED)), function(UNALIGNED, vec![ins(3)])),
            ((2, 0), function(0, vec![ins(4); 100])),
        ]);
        let found = locate(&mut functions, SectionIndex(1), ins_offset);
        assert_eq!(found.map(|(index, ins, _rest)| (index, ins.imm)), expected);
    }

    // The offset of a bitfield can't be used to access an ordinary field.
    #[test]
    fn bitfield_became_ordinary() {
        let target = Record {
            bit_offset: 4 * BYTE,
            ..RECORD
        }
        .btf();
        let local = || {
            Record {
                bit_width: Some(5),
                ..RECORD
            }
            .btf()
        };
        let kind = BPF_CORE_FIELD_BYTE_OFFSET;
        assert_eq!(query(local(), &target.btf, kind, FIRST_MEMBER).unwrap(), 4);
        assert_eq!(
            relocate(local(), &target.btf, kind, FIRST_MEMBER, [LOAD_U32])
                .unwrap_err()
                .to_string(),
            format!(
                "instruction #0 referenced by relocation #{RELOCATION_NUMBER} is invalid: \
                 the field is a bitfield in only one of the local and target types"
            )
        );
    }

    // union record {
    //     u32 other;
    //     u32 field[];
    // };
    #[test]
    fn flexible_array_in_union() {
        let add_union = |btf: &mut Btf| {
            let int = add_u32(btf);
            let array = add_array(btf, int, 0);
            let members = members(
                btf,
                [("other", int), ("field", array)].map(|(name, type_id)| TestMember {
                    name,
                    type_id,
                    bit_offset: 0,
                    bit_width: None,
                }),
            );
            let name = btf.add_string("record");
            btf.add_type(BtfType::Union(Union::new(name, 4, members, None)))
        };
        let offset = query(
            TestBtf::new(add_union),
            &TestBtf::new(add_union).btf,
            BPF_CORE_FIELD_BYTE_OFFSET,
            "0:1:2",
        )
        .unwrap();
        assert_eq!(offset, 2 * 4);
    }

    // No type has both fields. A type without the first one can't be the type of the second one.
    #[rstest]
    fn candidates_without_earlier_field(
        #[values(["first", "second"], ["second", "first"])] targets: [&'static str; 2],
    ) {
        let add_record = |btf: &mut Btf, name| {
            let field = TestMember {
                name,
                type_id: add_u32(btf),
                bit_offset: 0,
                bit_width: None,
            };
            add_struct(btf, "record", 4, [field])
        };
        let mut target_btf = Btf::new();
        for name in targets {
            let _type_id = add_record(&mut target_btf, name);
        }
        let TestBtf {
            btf: mut local_btf,
            type_id,
        } = TestBtf::new(|btf| {
            let int = add_u32(btf);
            let fields =
                [("missing", 0), ("first", 4), ("second", 8)].map(|(name, offset)| TestMember {
                    name,
                    type_id: int,
                    bit_offset: offset * BYTE,
                    bit_width: None,
                });
            add_struct(btf, "record", 12, fields)
        });
        // The relocations share the candidates, so this can't use `query`.
        let relocations = ["0:0", "0:1", "0:2"].map(|access| Relocation {
            kind: BPF_CORE_FIELD_EXISTS.try_into().unwrap(),
            ins_offset: 0,
            type_id,
            access_str_offset: local_btf.add_string(access),
            number: RELOCATION_NUMBER,
        });
        let ins = bpf_insn {
            code: ADD_IMMEDIATE as u8,
            _bitfield_1: bpf_insn::new_bitfield_1(0, 0),
            off: 0,
            imm: STALE_IMMEDIATE,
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
        let [missing, first, second] = exists;
        assert_eq!(missing, 0);
        assert_eq!(first, 1);
        assert_eq!(second, 0);
    }

    #[rstest]
    #[case::field_exists(BPF_CORE_FIELD_EXISTS, FIRST_MEMBER)]
    #[case::field_offset(BPF_CORE_FIELD_BYTE_OFFSET, FIRST_MEMBER)]
    #[case::type_exists(BPF_CORE_TYPE_EXISTS, WHOLE_TYPE)]
    #[case::type_id(BPF_CORE_TYPE_ID_TARGET, WHOLE_TYPE)]
    fn anonymous_root(#[case] kind: u32, #[case] access: &str) {
        let add_anonymous = |btf: &mut Btf| {
            let field = TestMember {
                name: "field",
                type_id: add_u32(btf),
                bit_offset: 0,
                bit_width: None,
            };
            add_struct(btf, "", 4, [field])
        };
        let local = TestBtf::new(add_anonymous);
        let local_id = local.type_id;
        let target = TestBtf::new(add_anonymous);
        assert_matches!(
            query(local, &target.btf, kind, access).unwrap_err(),
            RelocationError::AnonymousType { type_kind: BtfKind::Struct, type_id } if type_id == local_id
        );
    }
}
