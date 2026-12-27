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
        Array, Btf, BtfError, BtfKind, BtfMember, BtfType, IntEncoding, MAX_SPEC_LEN, Struct, Type,
        Union, Variant, fields_are_compatible, flavorless_name, types_are_compatible,
    },
    generated::{
        BPF_ALU, BPF_ALU64, BPF_B, BPF_CALL, BPF_DW, BPF_H, BPF_JMP, BPF_K, BPF_LD, BPF_LDX,
        BPF_ST, BPF_STX, BPF_W, BTF_INT_SIGNED, bpf_core_relo, bpf_core_relo_kind, bpf_insn,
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

    /// Multiple candidate target types found with different memory layouts
    #[error(
        "error relocating {type_name}, multiple candidate target types found with different memory layouts: {candidates:?}"
    )]
    ConflictingCandidates {
        /// The type name
        type_name: String,
        /// The candidates
        candidates: Vec<String>,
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
/// ambiguous. Returns `None` if no candidate matches.
fn agree<'target, T>(
    local: Type<'_>,
    candidates: &[Type<'target>],
    resolve: impl Fn(Type<'target>) -> Result<Option<T>, RelocationError>,
    same: impl Fn(&T, &T) -> bool,
) -> Result<Option<T>, RelocationError> {
    let mut agreed = None;
    let mut conflicts = Vec::new();
    for candidate in candidates.iter().copied() {
        let Some(result) = resolve(candidate)? else {
            continue;
        };
        match &agreed {
            None => agreed = Some(result),
            Some(agreed) => {
                if !same(agreed, &result) {
                    let name = candidate.name()?;
                    conflicts.push(name.into_owned());
                }
            }
        }
    }
    if !conflicts.is_empty() {
        let type_name = local.name()?;
        return Err(RelocationError::ConflictingCandidates {
            type_name: type_name.into_owned(),
            candidates: conflicts,
        });
    }
    Ok(agreed)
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
fn is_flex_array(btf: &Btf, array_len: u32, parent: &Accessor) -> Result<bool, BtfError> {
    // A zero-length array is a flexible array member, whose real length is only known at runtime,
    // when it is the last field of its parent struct; anywhere else it holds no elements at all.
    if array_len != 0 {
        return Ok(false);
    }
    let Accessor {
        type_id,
        index,
        name: _,
    } = parent;
    let parent_ty = btf.type_by_id(*type_id)?;
    Ok(match parent_ty {
        BtfType::Struct(s) => *index == s.members.len() - 1,
        _ => false,
    })
}

type CandidatesByName<'a> = HashMap<Cow<'a, str>, Vec<Type<'a>>>;

fn index_candidates(target_btf: &Btf, kind: BtfKind) -> Result<CandidatesByName<'_>, BtfError> {
    let mut names = CandidatesByName::new();
    for ty in target_btf.iter_types() {
        if ty.ty().kind() != kind {
            continue;
        }
        let name = ty.name()?;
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

    /// Finds the types with the kind and name of the local type.
    fn find(&mut self, local: Type<'_>) -> Result<&[Type<'target>], BtfError> {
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
    let btf = ty.btf();
    let type_id = ty.id();
    let mut target_spec = AccessSpec {
        root: ty,
        depth: 0,
        accessors: Vec::new(),
        bit_offset: 0,
    };

    let mut target_id = type_id;
    for accessor in &local_spec.accessors {
        target_id = btf.resolve_type(target_id)?;

        if accessor.name.is_some() {
            if let Some(next_id) = match_member(
                local_spec.root.btf(),
                accessor,
                btf,
                target_id,
                &mut target_spec,
            )? {
                target_id = next_id;
            } else {
                return Ok(None);
            }
        } else {
            // The root has no parent; subsequent unnamed accessors index arrays.
            if let Some(parent) = target_spec.accessors.last() {
                let target_ty = btf.type_by_id(target_id)?;
                let BtfType::Array(Array { array, .. }) = target_ty else {
                    return Ok(None);
                };

                let is_flex = is_flex_array(btf, array.len, parent)?;
                if !is_flex && accessor.index >= array.len as usize {
                    return Ok(None);
                }
                target_id = btf.resolve_type(array.element_type)?;
            }

            if target_spec.depth == MAX_SPEC_LEN {
                let name = ty.name()?;
                return Err(RelocationError::MaximumNestingLevelReached {
                    type_name: Some(name.into_owned()),
                });
            }

            target_spec.depth += 1;
            target_spec.accessors.push(Accessor {
                index: accessor.index,
                type_id: target_id,
                name: None,
            });
            target_spec.bit_offset += accessor.index * btf.type_size(target_id)? * 8;
        }
    }
    Ok(Some(target_spec))
}

fn match_member<'target>(
    local_btf: &Btf,
    local_accessor: &Accessor,
    target_btf: &'target Btf,
    target_id: u32,
    target_spec: &mut AccessSpec<'target>,
) -> Result<Option<u32>, RelocationError> {
    let local_ty = local_btf.type_by_id(local_accessor.type_id)?;
    let local_member = match local_ty {
        // this won't panic, bounds are checked when local_spec is built in AccessSpec::new
        BtfType::Struct(s) => &s.members[local_accessor.index],
        BtfType::Union(u) => &u.members[local_accessor.index],
        #[expect(clippy::unreachable, reason = "accessors are validated upfront")]
        local_ty => unreachable!("unexpected type {:?}", local_ty),
    };

    let local_name = &*local_btf.string_at(local_member.name_offset)?;
    let target_id = target_btf.resolve_type(target_id)?;
    let target_ty = target_btf.type_by_id(target_id)?;

    let target_members: Vec<&BtfMember> = match target_ty.members() {
        Some(members) => members.collect(),
        // not a fields type, no match
        None => return Ok(None),
    };

    for (index, target_member) in target_members.iter().enumerate() {
        if target_spec.depth == MAX_SPEC_LEN {
            let btf = target_spec.root.btf();
            let ty = target_spec.root.ty();
            return Err(RelocationError::MaximumNestingLevelReached {
                type_name: btf.err_type_name(ty),
            });
        }

        // this will not panic as we've already established these are fields types
        let bit_offset = target_ty.member_bit_offset(target_member).unwrap();
        let target_name = &*target_btf.string_at(target_member.name_offset)?;

        if target_name.is_empty() {
            let ret = match_member(
                local_btf,
                local_accessor,
                target_btf,
                target_member.btf_type,
                target_spec,
            )?;
            if ret.is_some() {
                target_spec.bit_offset += bit_offset;
                target_spec.depth += 1;
                return Ok(ret);
            }
        } else if local_name == target_name {
            let local = local_btf.get(local_member.btf_type)?;
            let target = target_btf.get(target_member.btf_type)?;
            let compatible = fields_are_compatible(local, target)?;
            if compatible {
                target_spec.bit_offset += bit_offset;
                target_spec.depth += 1;
                target_spec.accessors.push(Accessor {
                    type_id: target_id,
                    index,
                    name: Some(target_name.to_owned()),
                });
                return Ok(Some(target_member.btf_type));
            }
            return Ok(None);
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
    accessors: Vec<Accessor>,
    bit_offset: usize,
}

impl<'a> AccessSpec<'a> {
    fn new(root: Type<'a>, spec: &str, relocation: &Relocation) -> Result<Self, RelocationError> {
        let parts = parse_path(spec)?;
        let resolved_root = root.resolve()?;
        let btf = resolved_root.btf();
        let mut type_id = resolved_root.id();

        // Keep the current accessor separate so array accesses always have a parent.
        let mut accessor = Accessor {
            type_id,
            index: parts[0],
            name: None,
        };
        let mut accessors = Vec::new();
        let size = btf.type_size(type_id)?;
        let mut bit_offset = accessor.index * size;
        for index in parts.iter().skip(1).copied() {
            type_id = btf.resolve_type(type_id)?;
            let ty = btf.type_by_id(type_id)?;

            let next_accessor = match ty {
                BtfType::Struct(Struct { members, .. }) | BtfType::Union(Union { members, .. }) => {
                    if index >= members.len() {
                        return Err(RelocationError::InvalidAccessIndex {
                            access_path: access_path(
                                resolved_root,
                                accessors.iter().chain([&accessor]),
                            ),
                            spec: spec.to_string(),
                            index,
                            len: members.len(),
                            error: "out of bounds struct or union access",
                        });
                    }

                    let member = &members[index];
                    bit_offset += ty.member_bit_offset(member).unwrap();

                    let next_accessor = if member.name_offset != 0 {
                        let name = btf.string_at(member.name_offset)?;
                        Some(Accessor {
                            type_id,
                            index,
                            name: Some(name.to_string()),
                        })
                    } else {
                        None
                    };

                    type_id = member.btf_type;
                    next_accessor
                }

                BtfType::Array(Array { array, .. }) => {
                    type_id = btf.resolve_type(array.element_type)?;
                    let is_flex = is_flex_array(btf, array.len, &accessor)?;
                    if !is_flex && index >= array.len as usize {
                        return Err(RelocationError::InvalidAccessIndex {
                            access_path: access_path(
                                resolved_root,
                                accessors.iter().chain([&accessor]),
                            ),
                            spec: spec.to_string(),
                            index,
                            len: array.len as usize,
                            error: "array index out of bounds",
                        });
                    }
                    let size = btf.type_size(type_id)?;
                    bit_offset += index * size * 8;
                    Some(Accessor {
                        type_id,
                        index,
                        name: None,
                    })
                }
                ty => {
                    return Err(RelocationError::InvalidRelocationKindForType {
                        relocation_number: relocation.number,
                        relocation_kind: format!("{:?}", relocation.kind),
                        type_kind: format!("{:?}", ty.kind()),
                        error: "field relocation on a type that doesn't have fields",
                    });
                }
            };
            if let Some(next_accessor) = next_accessor {
                accessors.push(accessor);
                accessor = next_accessor;
            }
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
        let accessor = accessors.last().unwrap();
        let ty = btf.type_by_id(accessor.type_id)?;
        if accessor.name.is_none() {
            // the last accessor is unnamed, meaning that this is an array access
            let size = btf.type_size(accessor.type_id)?;
            let element_ty = btf.get(accessor.type_id)?;
            return match kind {
                FieldKind::ByteOffset => Ok(FieldValue {
                    value: (bit_offset / 8) as u64,
                    access: Some(Access {
                        ty: element_ty,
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
                    type_kind: format!("{:?}", ty.kind()),
                    error: "invalid relocation kind for array type",
                }),
            };
        }

        let member = match ty {
            BtfType::Struct(t) => &t.members[accessor.index],
            BtfType::Union(t) => &t.members[accessor.index],
            _ => {
                return Err(RelocationError::InvalidRelocationKindForType {
                    relocation_number: rel.number,
                    relocation_kind: format!("{:?}", rel.kind),
                    type_kind: format!("{:?}", ty.kind()),
                    error: "field relocation on a type that doesn't have fields",
                });
            }
        };

        let bit_off = *bit_offset as u32;
        let member_ty = btf.get(member.btf_type)?;
        let member_ty = member_ty.resolve()?;

        let mut byte_size;
        let mut byte_off;
        let mut bit_size = ty.member_bit_field_size(member).unwrap() as u32;
        let is_bitfield = bit_size > 0;
        if is_bitfield {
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
                access: (!is_bitfield).then_some(Access {
                    ty: member_ty,
                    size: byte_size,
                }),
            },
            FieldKind::ByteSize => FieldValue::constant(u64::from(byte_size)),
            FieldKind::Exists => FieldValue::constant(1),
            FieldKind::Signed => FieldValue::constant(match member_ty.ty() {
                BtfType::Enum(en) => u64::from(en.is_signed()),
                BtfType::Enum64(en) => u64::from(en.is_signed()),
                BtfType::Int(i) => i.encoding() as u64 & IntEncoding::Signed as u64,
                _ => 0,
            }),
            FieldKind::LShift64 => FieldValue::constant(cfg_select! {
                target_endian = "little" => 64 - u64::from(bit_off + bit_size - byte_off * 8),
                target_endian = "big" => u64::from((8 - byte_size) * 8 + (bit_off - byte_off * 8)),
            }),
            FieldKind::RShift64 => FieldValue::constant(64 - u64::from(bit_size)),
        })
    }
}

#[derive(Debug)]
struct Accessor {
    type_id: u32,
    index: usize,
    name: Option<String>,
}

fn access_path<'a>(root: Type<'_>, accessors: impl IntoIterator<Item = &'a Accessor>) -> String {
    let mut path = root
        .btf()
        .err_type_name(root.ty())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| format!("<{:?} #{}>", root.ty().kind(), root.id()));
    for (position, accessor) in accessors.into_iter().enumerate() {
        let Accessor {
            type_id: _,
            index,
            name,
        } = accessor;
        match name {
            Some(name) => {
                path.push('.');
                path.push_str(name);
            }
            None => {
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
                let unsigned = |info: u32| ((info >> 24) & 0x0F) & BTF_INT_SIGNED == 0;
                match (local_type.ty(), target_type.ty()) {
                    (BtfType::Ptr(_), BtfType::Ptr(_)) => {}
                    (BtfType::Int(local), BtfType::Int(target))
                        if unsigned(local.data) && unsigned(target.data) => {}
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
        btf::{BtfEnum, BtfEnum64, Enum, Enum64, Int, Ptr},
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
            "instruction #0 referenced by relocation #7 is invalid: original type  has size 4 but target type  has size 8"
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

    // `int field[3]` became `long field[target_len]`.
    #[rstest]
    #[case::present("0:0:2", 3, (BPF_LDX | BPF_MEM | BPF_DW, 3 * 8, 0))]
    #[case::too_short("0:0:2", 2, POISON)]
    // A zero-length array is only flexible at the end of a struct.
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

    #[test]
    fn missing_type() {
        let relocate = |kind| {
            let mut local_btf = Btf::new();
            let type_id = add_record(&mut local_btf, 4, 0, 0);
            relocate(local_btf, &Btf::new(), kind, type_id, "0", [BPF_ALU64])
        };
        assert_eq!(relocate(BPF_CORE_TYPE_EXISTS).unwrap(), [(BPF_ALU64, 0, 0)]);
        for kind in [BPF_CORE_TYPE_ID_TARGET, BPF_CORE_TYPE_SIZE] {
            assert_matches!(
                relocate(kind).unwrap_err(),
                RelocationError::MissingTargetDefinition { .. }
            );
        }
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

    // No 64-bit load contains the second field, so its size is unknown.
    #[rstest]
    #[case::first((4, 8), (8, 48), (BPF_ALU64, 0, 4))]
    #[case::second((8, 48), (4, 8), POISON)]
    #[case::both((8, 48), (8, 48), POISON)]
    fn candidate_without_value(
        #[case] first: (u32, u32),
        #[case] second: (u32, u32),
        #[case] expected: (u32, i16, i32),
    ) {
        let mut target_btf = Btf::new();
        for (base_size, bit_width) in [first, second] {
            let _type_id = add_record(&mut target_btf, base_size, 24, bit_width);
        }
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 4, 24, 8);
        let instructions = relocate(
            local_btf,
            &target_btf,
            BPF_CORE_FIELD_BYTE_SIZE,
            type_id,
            "0:0",
            [BPF_ALU64],
        )
        .unwrap();
        assert_eq!(instructions, [expected]);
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
            "instruction #0 referenced by relocation #7 is invalid: the field is a bitfield in only one of the local and target types"
        );
    }
}
