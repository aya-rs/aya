use std::{
    borrow::{Cow, ToOwned as _},
    collections::{BTreeMap, hash_map::Entry},
    format,
    num::ParseIntError,
    ops::Bound::Included,
    ptr,
    string::ToString as _,
};

use object::SectionIndex;

use crate::{
    Function, Object,
    btf::{
        Array, Btf, BtfError, BtfKind, BtfMember, BtfType, IntEncoding, MAX_SPEC_LEN, Struct,
        Union, fields_are_compatible, types_are_compatible,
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
    /// I/O error
    #[error(transparent)]
    IOError(#[from] std::io::Error),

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

    /// Invalid instruction index referenced by relocation
    #[error(
        "invalid instruction index #{index} referenced by relocation #{relocation_number}, the program contains {num_instructions} instructions"
    )]
    InvalidInstructionIndex {
        /// The invalid instruction index
        index: usize,
        /// Number of instructions in the program
        num_instructions: usize,
        /// The relocation number
        relocation_number: usize,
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
#[repr(u32)]
enum RelocationKind {
    FieldByteOffset = bpf_core_relo_kind::BPF_CORE_FIELD_BYTE_OFFSET,
    FieldByteSize = bpf_core_relo_kind::BPF_CORE_FIELD_BYTE_SIZE,
    FieldExists = bpf_core_relo_kind::BPF_CORE_FIELD_EXISTS,
    FieldSigned = bpf_core_relo_kind::BPF_CORE_FIELD_SIGNED,
    FieldLShift64 = bpf_core_relo_kind::BPF_CORE_FIELD_LSHIFT_U64,
    FieldRShift64 = bpf_core_relo_kind::BPF_CORE_FIELD_RSHIFT_U64,
    TypeIdLocal = bpf_core_relo_kind::BPF_CORE_TYPE_ID_LOCAL,
    TypeIdTarget = bpf_core_relo_kind::BPF_CORE_TYPE_ID_TARGET,
    TypeExists = bpf_core_relo_kind::BPF_CORE_TYPE_EXISTS,
    TypeSize = bpf_core_relo_kind::BPF_CORE_TYPE_SIZE,
    EnumVariantExists = bpf_core_relo_kind::BPF_CORE_ENUMVAL_EXISTS,
    EnumVariantValue = bpf_core_relo_kind::BPF_CORE_ENUMVAL_VALUE,
}

impl TryFrom<u32> for RelocationKind {
    type Error = BtfError;

    fn try_from(v: u32) -> Result<Self, Self::Error> {
        Ok(match v {
            bpf_core_relo_kind::BPF_CORE_FIELD_BYTE_OFFSET => Self::FieldByteOffset,
            bpf_core_relo_kind::BPF_CORE_FIELD_BYTE_SIZE => Self::FieldByteSize,
            bpf_core_relo_kind::BPF_CORE_FIELD_EXISTS => Self::FieldExists,
            bpf_core_relo_kind::BPF_CORE_FIELD_SIGNED => Self::FieldSigned,
            bpf_core_relo_kind::BPF_CORE_FIELD_LSHIFT_U64 => Self::FieldLShift64,
            bpf_core_relo_kind::BPF_CORE_FIELD_RSHIFT_U64 => Self::FieldRShift64,
            bpf_core_relo_kind::BPF_CORE_TYPE_ID_LOCAL => Self::TypeIdLocal,
            bpf_core_relo_kind::BPF_CORE_TYPE_ID_TARGET => Self::TypeIdTarget,
            bpf_core_relo_kind::BPF_CORE_TYPE_EXISTS => Self::TypeExists,
            bpf_core_relo_kind::BPF_CORE_TYPE_SIZE => Self::TypeSize,
            bpf_core_relo_kind::BPF_CORE_ENUMVAL_EXISTS => Self::EnumVariantExists,
            bpf_core_relo_kind::BPF_CORE_ENUMVAL_VALUE => Self::EnumVariantValue,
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

        let mut kind_indexes = HashMap::new();
        let mut candidates_cache = HashMap::<u32, Vec<Candidate<'_>>>::new();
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
                target_btf,
                &mut kind_indexes,
                &mut candidates_cache,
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

fn is_relocation_inside_function(
    section_index: SectionIndex,
    func: &Function,
    rel: &Relocation,
) -> bool {
    if section_index.0 != func.section_index.0 {
        return false;
    }

    let ins_offset = rel.ins_offset / size_of::<bpf_insn>();
    let func_offset = func.section_offset / size_of::<bpf_insn>();
    let func_size = func.instructions.len();

    (func_offset..func_offset + func_size).contains(&ins_offset)
}

fn function_by_relocation<'a>(
    section_index: SectionIndex,
    functions: &'a mut BTreeMap<(usize, u64), Function>,
    rel: &Relocation,
) -> Option<&'a mut Function> {
    functions
        .range_mut((
            Included(&(section_index.0, 0)),
            Included(&(section_index.0, u64::MAX)),
        ))
        .map(|(_, func)| func)
        .find(|func| is_relocation_inside_function(section_index, func, rel))
}

fn relocate_btf_functions<'target>(
    section_index: SectionIndex,
    functions: &mut BTreeMap<(usize, u64), Function>,
    relos: &[Relocation],
    local_btf: &Btf,
    target_btf: &'target Btf,
    kind_indexes: &mut CandidateIndexes<'target>,
    candidates_cache: &mut HashMap<u32, Vec<Candidate<'target>>>,
) -> Result<(), RelocationError> {
    let mut last_function_opt: Option<&mut Function> = None;

    for rel in relos {
        let Relocation {
            kind,
            ins_offset,
            type_id,
            access_str_offset,
            number,
        } = *rel;
        let function = match last_function_opt.take() {
            Some(func) if is_relocation_inside_function(section_index, func, rel) => func,
            _ => function_by_relocation(section_index, functions, rel)
                .ok_or(RelocationError::FunctionNotFound)?,
        };

        let instructions = &mut function.instructions;
        let ins_index = (ins_offset - function.section_offset) / size_of::<bpf_insn>();
        if ins_index >= instructions.len() {
            return Err(RelocationError::InvalidInstructionIndex {
                index: ins_index,
                num_instructions: instructions.len(),
                relocation_number: number,
            });
        }

        let local_ty = local_btf.type_by_id(type_id)?;
        let local_name = &*local_btf.type_name(local_ty)?;
        let access_str = &*local_btf.string_at(access_str_offset)?;
        let local_spec = AccessSpec::new(local_btf, type_id, access_str, *rel)?;

        let matches = if matches!(kind, RelocationKind::TypeIdLocal) {
            // we don't need to look at target types to relocate this value
            Vec::new()
        } else {
            let candidates = match candidates_cache.entry(type_id) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    let candidates =
                        find_candidates(local_ty, local_name, target_btf, kind_indexes)?;
                    entry.insert(candidates)
                }
            };

            let mut matches = Vec::new();
            for candidate in candidates.iter() {
                let Candidate {
                    name,
                    btf: _,
                    type_id: _,
                } = candidate;
                if let Some(candidate_spec) = match_candidate(&local_spec, candidate)? {
                    let comp_rel =
                        ComputedRelocation::new(rel, &local_spec, Some(&candidate_spec))?;
                    matches.push((name.as_ref(), candidate_spec, comp_rel));
                }
            }

            matches
        };

        let comp_rel = if matches.is_empty() {
            // there are no candidate matches and therefore no target_spec. This might mean
            // that matching failed, or that the relocation can be applied looking at local
            // types only (eg with EnumVariantExists, FieldExists etc)
            ComputedRelocation::new(rel, &local_spec, None)?
        } else {
            let mut matches = matches.into_iter();
            let (_, target_spec, target_comp_rel) = matches.next().unwrap();

            // if there's more than one candidate, make sure that they all resolve to the
            // same value, else the relocation is ambiguous and can't be applied
            let conflicts = matches
                .filter_map(|(cand_name, cand_spec, cand_comp_rel)| {
                    if cand_spec.bit_offset != target_spec.bit_offset {
                        return Some(cand_name.to_string());
                    } else if let (Some(cand_comp_rel_target), Some(target_comp_rel_target)) = (
                        cand_comp_rel.target.as_ref(),
                        target_comp_rel.target.as_ref(),
                    ) && cand_comp_rel_target.value != target_comp_rel_target.value
                    {
                        return Some(cand_name.to_string());
                    }

                    None
                })
                .collect::<Vec<_>>();
            if !conflicts.is_empty() {
                return Err(RelocationError::ConflictingCandidates {
                    type_name: local_name.to_string(),
                    candidates: conflicts,
                });
            }
            target_comp_rel
        };

        comp_rel.apply(function, rel, local_btf, target_btf)?;

        last_function_opt = Some(function);
    }

    Ok(())
}

fn flavorless_name(name: &str) -> &str {
    name.split_once("___").map_or(name, |x| x.0)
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

type CandidatesByName<'a> = HashMap<Cow<'a, str>, Vec<Candidate<'a>>>;
type CandidateIndexes<'a> = HashMap<u32, CandidatesByName<'a>>;

fn index_candidates(target_btf: &Btf, kind: BtfKind) -> Result<CandidatesByName<'_>, BtfError> {
    let mut names = CandidatesByName::new();
    for (type_id, ty) in target_btf.types().enumerate() {
        if ty.kind() != kind {
            continue;
        }
        let name = target_btf.type_name(ty)?;
        let key = match &name {
            Cow::Borrowed(name) => Cow::Borrowed(flavorless_name(name)),
            Cow::Owned(name) => Cow::Owned(flavorless_name(name).to_owned()),
        };
        names.entry(key).or_default().push(Candidate {
            name,
            btf: target_btf,
            type_id: type_id as u32,
        });
    }
    Ok(names)
}

fn find_candidates<'target>(
    local_ty: &BtfType,
    local_name: &str,
    target_btf: &'target Btf,
    kind_indexes: &mut CandidateIndexes<'target>,
) -> Result<Vec<Candidate<'target>>, BtfError> {
    let mut candidates = Vec::new();
    let local_name = flavorless_name(local_name);
    let local_kind = local_ty.kind();

    // When we downgrade an ENUM64 to a UNION we still want to match the enum
    // definition recorded in the target BTF. If the sanitized type has a
    // fallback, allow ENUM64 candidates through the kind check.
    //
    // Note that we do not sanitize the target BTF so the kinds will not
    // naturally match!
    let allow_enum_match = matches!(
        local_ty,
        BtfType::Union(Union {
            enum64_fallback: Some(_),
            ..
        })
    );

    let enum_kind = allow_enum_match.then_some(BtfKind::Enum64);
    for kind in std::iter::once(local_kind).chain(enum_kind) {
        let names = match kind_indexes.entry(kind as u32) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let index = index_candidates(target_btf, kind)?;
                entry.insert(index)
            }
        };
        if let Some(matches) = names.get(local_name) {
            candidates.extend(matches.iter().cloned());
        }
    }
    if allow_enum_match {
        candidates.sort_unstable_by_key(
            |Candidate {
                 name: _,
                 btf: _,
                 type_id,
             }| *type_id,
        );
    }

    Ok(candidates)
}

fn match_candidate<'target>(
    local_spec: &AccessSpec<'_>,
    candidate: &'target Candidate<'_>,
) -> Result<Option<AccessSpec<'target>>, RelocationError> {
    let Candidate { name, btf, type_id } = candidate;
    let mut target_spec = AccessSpec {
        btf,
        root_type_id: *type_id,
        relocation: local_spec.relocation,
        parts: Vec::new(),
        accessors: Vec::new(),
        bit_offset: 0,
    };

    match local_spec.relocation.kind {
        RelocationKind::TypeIdLocal
        | RelocationKind::TypeIdTarget
        | RelocationKind::TypeExists
        | RelocationKind::TypeSize => {
            if types_are_compatible(local_spec.btf, local_spec.root_type_id, btf, *type_id)? {
                Ok(Some(target_spec))
            } else {
                Ok(None)
            }
        }
        RelocationKind::EnumVariantExists | RelocationKind::EnumVariantValue => {
            let target_id = btf.resolve_type(*type_id)?;

            let match_enum = |iterator: &mut dyn Iterator<Item = u32>| {
                // the first accessor is guaranteed to have a name by construction
                let local_variant_name = local_spec.accessors[0].name.as_ref().unwrap();

                for (index, name_offset) in iterator.enumerate() {
                    let target_variant_name = btf.string_at(name_offset)?;
                    if flavorless_name(local_variant_name) == flavorless_name(&target_variant_name)
                    {
                        target_spec.parts.push(index);
                        target_spec.accessors.push(Accessor {
                            index,
                            type_id: target_id,
                            name: None,
                        });
                        return Ok(Some(target_spec));
                    }
                }
                Ok(None)
            };

            match btf.type_by_id(target_id)? {
                BtfType::Enum(en) => {
                    match_enum(&mut en.variants.iter().map(|member| member.name_offset))
                }
                BtfType::Enum64(en) => {
                    match_enum(&mut en.variants.iter().map(|member| member.name_offset))
                }
                BtfType::Union(Union {
                    enum64_fallback: Some(fallback),
                    ..
                }) => {
                    // Local ENUM64 types become UNION types during sanitisation; the fallback retains
                    // their original variant names so we can line them up with target enums.
                    match_enum(&mut fallback.variants.iter().map(|variant| variant.name_offset))
                }
                _ => Ok(None),
            }
        }
        RelocationKind::FieldByteOffset
        | RelocationKind::FieldByteSize
        | RelocationKind::FieldExists
        | RelocationKind::FieldSigned
        | RelocationKind::FieldLShift64
        | RelocationKind::FieldRShift64 => {
            let mut target_id = *type_id;
            for accessor in &local_spec.accessors {
                target_id = btf.resolve_type(target_id)?;

                if accessor.name.is_some() {
                    if let Some(next_id) = match_member(
                        local_spec.btf,
                        local_spec,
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

                    if target_spec.parts.len() == MAX_SPEC_LEN {
                        return Err(RelocationError::MaximumNestingLevelReached {
                            type_name: Some(name.to_string()),
                        });
                    }

                    target_spec.parts.push(accessor.index);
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
    }
}

fn match_member<'target>(
    local_btf: &Btf,
    local_spec: &AccessSpec<'_>,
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
        if target_spec.parts.len() == MAX_SPEC_LEN {
            let root_ty = target_spec.btf.type_by_id(target_spec.root_type_id)?;
            return Err(RelocationError::MaximumNestingLevelReached {
                type_name: target_spec.btf.err_type_name(root_ty),
            });
        }

        // this will not panic as we've already established these are fields types
        let bit_offset = target_ty.member_bit_offset(target_member).unwrap();
        let target_name = &*target_btf.string_at(target_member.name_offset)?;

        if target_name.is_empty() {
            let ret = match_member(
                local_btf,
                local_spec,
                local_accessor,
                target_btf,
                target_member.btf_type,
                target_spec,
            )?;
            if ret.is_some() {
                target_spec.bit_offset += bit_offset;
                target_spec.parts.push(index);
                return Ok(ret);
            }
        } else if local_name == target_name {
            if fields_are_compatible(
                local_spec.btf,
                local_member.btf_type,
                target_btf,
                target_member.btf_type,
            )? {
                target_spec.bit_offset += bit_offset;
                target_spec.parts.push(index);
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

#[derive(Debug)]
struct AccessSpec<'a> {
    btf: &'a Btf,
    root_type_id: u32,
    parts: Vec<usize>,
    accessors: Vec<Accessor>,
    relocation: Relocation,
    bit_offset: usize,
}

impl<'a> AccessSpec<'a> {
    fn new(
        btf: &'a Btf,
        root_type_id: u32,
        spec: &str,
        relocation: Relocation,
    ) -> Result<Self, RelocationError> {
        let parts = spec
            .split(':')
            .map(str::parse::<usize>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(
                |ParseIntError { .. }| RelocationError::InvalidAccessString {
                    access_str: spec.to_string(),
                },
            )?;

        let mut type_id = btf.resolve_type(root_type_id)?;
        let ty = btf.type_by_id(type_id)?;
        let root = (type_id, ty);

        let spec = match relocation.kind {
            RelocationKind::TypeIdLocal
            | RelocationKind::TypeIdTarget
            | RelocationKind::TypeExists
            | RelocationKind::TypeSize => {
                if parts != [0] {
                    return Err(RelocationError::InvalidAccessString {
                        access_str: spec.to_string(),
                    });
                }
                AccessSpec {
                    btf,
                    root_type_id,
                    relocation,
                    parts,
                    accessors: Vec::new(),
                    bit_offset: 0,
                }
            }
            RelocationKind::EnumVariantExists | RelocationKind::EnumVariantValue => {
                let index = || match parts.as_slice() {
                    [index] => Ok(*index),
                    _ => Err(RelocationError::InvalidAccessString {
                        access_str: spec.to_string(),
                    }),
                };

                let (n_variants, name_offset, index) = match ty {
                    BtfType::Enum(en) => {
                        let index = index()?;
                        (
                            en.variants.len(),
                            en.variants.get(index).map(|v| v.name_offset),
                            index,
                        )
                    }
                    BtfType::Enum64(en) => {
                        let index = index()?;
                        (
                            en.variants.len(),
                            en.variants.get(index).map(|v| v.name_offset),
                            index,
                        )
                    }
                    BtfType::Union(Union {
                        enum64_fallback: Some(fallback),
                        ..
                    }) => {
                        let index = index()?;
                        (
                            fallback.variants.len(),
                            fallback.variants.get(index).map(|v| v.name_offset),
                            index,
                        )
                    }
                    _ => {
                        return Err(RelocationError::InvalidRelocationKindForType {
                            relocation_number: relocation.number,
                            relocation_kind: format!("{:?}", relocation.kind),
                            type_kind: format!("{:?}", ty.kind()),
                            error: "enum relocation on non-enum type",
                        });
                    }
                };
                let name_offset =
                    name_offset.ok_or_else(|| RelocationError::InvalidAccessIndex {
                        access_path: access_path(btf, root, []),
                        spec: spec.to_string(),
                        index,
                        len: n_variants,
                        error: "tried to access nonexistent enum variant",
                    })?;
                let name = btf.string_at(name_offset)?;
                let accessors = vec![Accessor {
                    type_id,
                    index,
                    name: Some(name.to_string()),
                }];

                AccessSpec {
                    btf,
                    root_type_id,
                    relocation,
                    parts,
                    accessors,
                    bit_offset: 0,
                }
            }

            RelocationKind::FieldByteOffset
            | RelocationKind::FieldByteSize
            | RelocationKind::FieldExists
            | RelocationKind::FieldSigned
            | RelocationKind::FieldLShift64
            | RelocationKind::FieldRShift64 => {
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
                        BtfType::Struct(Struct { members, .. })
                        | BtfType::Union(Union { members, .. }) => {
                            if index >= members.len() {
                                return Err(RelocationError::InvalidAccessIndex {
                                    access_path: access_path(
                                        btf,
                                        root,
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
                                        btf,
                                        root,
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
                        rel_kind => {
                            return Err(RelocationError::InvalidRelocationKindForType {
                                relocation_number: relocation.number,
                                relocation_kind: format!("{rel_kind:?}"),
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

                AccessSpec {
                    btf,
                    root_type_id,
                    parts,
                    accessors,
                    relocation,
                    bit_offset,
                }
            }
        };

        Ok(spec)
    }
}

#[derive(Debug)]
struct Accessor {
    type_id: u32,
    index: usize,
    name: Option<String>,
}

fn access_path<'a>(
    btf: &Btf,
    (type_id, ty): (u32, &BtfType),
    accessors: impl IntoIterator<Item = &'a Accessor>,
) -> String {
    let mut path = btf
        .err_type_name(ty)
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| format!("<{:?} #{type_id}>", ty.kind()));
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

#[derive(Clone, Debug)]
struct Candidate<'a> {
    name: Cow<'a, str>,
    btf: &'a Btf,
    type_id: u32,
}

#[derive(Debug)]
struct ComputedRelocation {
    local: ComputedRelocationValue,
    target: Option<ComputedRelocationValue>,
}

#[derive(Clone, Copy, Debug)]
struct ComputedRelocationValue {
    value: u64,
    size: u32,
    type_id: Option<u32>,
}

fn poison_insn(ins: &mut bpf_insn) {
    ins.code = (BPF_JMP | BPF_CALL) as u8;
    ins.set_dst_reg(0);
    ins.set_src_reg(0);
    ins.off = 0;
    ins.imm = 0xBAD2310;
}

impl ComputedRelocation {
    fn new(
        rel: &Relocation,
        local_spec: &AccessSpec<'_>,
        target_spec: Option<&AccessSpec<'_>>,
    ) -> Result<Self, RelocationError> {
        let ret = match rel.kind {
            RelocationKind::FieldByteOffset
            | RelocationKind::FieldByteSize
            | RelocationKind::FieldExists
            | RelocationKind::FieldSigned
            | RelocationKind::FieldLShift64
            | RelocationKind::FieldRShift64 => Self {
                local: Self::compute_field_relocation(rel, Some(local_spec))?,
                target: Self::compute_field_relocation(rel, target_spec).ok(),
            },
            RelocationKind::TypeIdLocal
            | RelocationKind::TypeIdTarget
            | RelocationKind::TypeExists
            | RelocationKind::TypeSize => Self {
                local: Self::compute_type_relocation(rel, local_spec, target_spec)?,
                target: Self::compute_type_relocation(rel, local_spec, target_spec).ok(),
            },
            RelocationKind::EnumVariantExists | RelocationKind::EnumVariantValue => Self {
                local: Self::compute_enum_relocation(rel, Some(local_spec))?,
                target: Self::compute_enum_relocation(rel, target_spec).ok(),
            },
        };

        Ok(ret)
    }

    fn apply(
        &self,
        function: &mut Function,
        rel: &Relocation,
        local_btf: &Btf,
        target_btf: &Btf,
    ) -> Result<(), RelocationError> {
        let instructions = &mut function.instructions;
        let num_instructions = instructions.len();
        let ins_index = (rel.ins_offset - function.section_offset) / size_of::<bpf_insn>();
        let ins =
            instructions
                .get_mut(ins_index)
                .ok_or(RelocationError::InvalidInstructionIndex {
                    index: rel.ins_offset,
                    num_instructions,
                    relocation_number: rel.number,
                })?;

        let Some(target) = self.target.as_ref() else {
            let is_ld_imm64 = ins.code == (BPF_LD | BPF_DW) as u8;

            poison_insn(ins);

            if is_ld_imm64 {
                let next_ins = instructions.get_mut(ins_index + 1).ok_or(
                    RelocationError::InvalidInstructionIndex {
                        index: (ins_index + 1) * size_of::<bpf_insn>(),
                        num_instructions,
                        relocation_number: rel.number,
                    },
                )?;

                poison_insn(next_ins);
            }

            return Ok(());
        };

        let class = u32::from(ins.code & 0x07);

        let target_value = target.value;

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
                        error: format!("value `{target_value}` overflows 16 bits offset field")
                            .into(),
                    });
                }

                ins.off = target_value as i16;

                if self.local.size != target.size {
                    let local_ty = local_btf.type_by_id(self.local.type_id.unwrap())?;
                    let target_ty = target_btf.type_by_id(target.type_id.unwrap())?;
                    let unsigned = |info: u32| ((info >> 24) & 0x0F) & BTF_INT_SIGNED == 0;
                    match (local_ty, target_ty) {
                        (BtfType::Ptr(_), BtfType::Ptr(_)) => {}
                        (BtfType::Int(local), BtfType::Int(target))
                            if unsigned(local.data) && unsigned(target.data) => {}
                        _ => {
                            return Err(RelocationError::InvalidInstruction {
                                relocation_number: rel.number,
                                index: ins_index,
                                error: format!(
                                    "original type {} has size {} but target type {} has size {}",
                                    err_type_name(&local_btf.err_type_name(local_ty)),
                                    self.local.size,
                                    err_type_name(&target_btf.err_type_name(target_ty)),
                                    target.size,
                                )
                                .into(),
                            });
                        }
                    }

                    let size = match target.size {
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
                let next_ins = instructions.get_mut(ins_index + 1).ok_or(
                    RelocationError::InvalidInstructionIndex {
                        index: ins_index + 1,
                        num_instructions,
                        relocation_number: rel.number,
                    },
                )?;

                next_ins.imm = (target_value >> 32) as i32;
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

    fn compute_enum_relocation(
        rel: &Relocation,
        spec: Option<&AccessSpec<'_>>,
    ) -> Result<ComputedRelocationValue, RelocationError> {
        let value = match (rel.kind, spec) {
            (RelocationKind::EnumVariantExists, spec) => u64::from(spec.is_some()),
            (RelocationKind::EnumVariantValue, Some(spec)) => {
                let accessor = &spec.accessors[0];
                match spec.btf.type_by_id(accessor.type_id)? {
                    BtfType::Enum(en) => {
                        let value = en.variants[accessor.index].value;
                        if en.is_signed() {
                            value as i32 as u64
                        } else {
                            u64::from(value)
                        }
                    }
                    BtfType::Enum64(en) => {
                        let variant = &en.variants[accessor.index];
                        (u64::from(variant.value_high) << 32) | u64::from(variant.value_low)
                    }
                    BtfType::Union(Union {
                        enum64_fallback: Some(fallback),
                        ..
                    }) => {
                        let variant = &fallback.variants[accessor.index];
                        if fallback.signed {
                            (variant.value as i64) as u64
                        } else {
                            variant.value
                        }
                    }
                    // candidate selection ensures that rel_kind == local_kind == target_kind
                    #[expect(clippy::unreachable, reason = "candidate selection enforces this")]
                    typ => unreachable!("unexpected type {typ:?}"),
                }
            }
            _ => {
                return Err(RelocationError::MissingTargetDefinition {
                    kind: rel.kind,
                    type_id: rel.type_id,
                    ins_index: rel.ins_offset / size_of::<bpf_insn>(),
                });
            }
        };

        Ok(ComputedRelocationValue {
            value,
            size: 0,
            type_id: None,
        })
    }

    fn compute_field_relocation(
        rel: &Relocation,
        spec: Option<&AccessSpec<'_>>,
    ) -> Result<ComputedRelocationValue, RelocationError> {
        if matches!(rel.kind, RelocationKind::FieldExists) {
            // this is the bpf_preserve_field_info(member_access, FIELD_EXISTENCE) case. If we
            // managed to build a spec, it means the field exists.
            return Ok(ComputedRelocationValue {
                value: u64::from(spec.is_some()),
                size: 0,
                type_id: None,
            });
        }

        let Some(spec) = spec else {
            return Err(RelocationError::MissingTargetDefinition {
                kind: rel.kind,
                type_id: rel.type_id,
                ins_index: rel.ins_offset / size_of::<bpf_insn>(),
            });
        };

        let accessor = spec.accessors.last().unwrap();
        if accessor.name.is_none() {
            // the last accessor is unnamed, meaning that this is an array access
            return match rel.kind {
                RelocationKind::FieldByteOffset => Ok(ComputedRelocationValue {
                    value: (spec.bit_offset / 8) as u64,
                    size: spec.btf.type_size(accessor.type_id)? as u32,
                    type_id: Some(accessor.type_id),
                }),
                RelocationKind::FieldByteSize => Ok(ComputedRelocationValue {
                    value: spec.btf.type_size(accessor.type_id)? as u64,
                    size: 0,
                    type_id: Some(accessor.type_id),
                }),
                rel_kind => {
                    let ty = spec.btf.type_by_id(accessor.type_id)?;
                    return Err(RelocationError::InvalidRelocationKindForType {
                        relocation_number: rel.number,
                        relocation_kind: format!("{rel_kind:?}"),
                        type_kind: format!("{:?}", ty.kind()),
                        error: "invalid relocation kind for array type",
                    });
                }
            };
        }

        let ty = spec.btf.type_by_id(accessor.type_id)?;
        let (ll_ty, member) = match ty {
            BtfType::Struct(t) => (ty, &t.members[accessor.index]),
            BtfType::Union(t) => (ty, &t.members[accessor.index]),
            _ => {
                return Err(RelocationError::InvalidRelocationKindForType {
                    relocation_number: rel.number,
                    relocation_kind: format!("{:?}", rel.kind),
                    type_kind: format!("{:?}", ty.kind()),
                    error: "field relocation on a type that doesn't have fields",
                });
            }
        };

        let bit_off = spec.bit_offset as u32;
        let member_type_id = spec.btf.resolve_type(member.btf_type)?;
        let member_ty = spec.btf.type_by_id(member_type_id)?;

        let mut byte_size;
        let mut byte_off;
        let mut bit_size = ll_ty.member_bit_field_size(member).unwrap() as u32;
        let is_bitfield = bit_size > 0;
        if is_bitfield {
            // find out the smallest int size to load the bitfield
            byte_size = member_ty.size().unwrap();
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
            byte_size = spec.btf.type_size(member_type_id)? as u32;
            bit_size = byte_size * 8;
            byte_off = spec.bit_offset as u32 / 8;
        }

        let mut value = ComputedRelocationValue {
            value: 0,
            size: 0,
            type_id: None,
        };

        match rel.kind {
            RelocationKind::FieldByteOffset => {
                value.value = u64::from(byte_off);
                if !is_bitfield {
                    value.size = byte_size;
                    value.type_id = Some(member_type_id);
                }
            }
            RelocationKind::FieldByteSize => {
                value.value = u64::from(byte_size);
            }
            RelocationKind::FieldSigned => match member_ty {
                BtfType::Enum(en) => value.value = u64::from(en.is_signed()),
                BtfType::Enum64(en) => value.value = u64::from(en.is_signed()),
                BtfType::Int(i) => value.value = i.encoding() as u64 & IntEncoding::Signed as u64,
                _ => (),
            },
            RelocationKind::FieldLShift64 => {
                value.value = cfg_select! {
                    target_endian = "little" => 64 - u64::from(bit_off + bit_size - byte_off * 8),
                    target_endian = "big" => {
                        u64::from((8 - byte_size) * 8 + (bit_off - byte_off * 8))
                    }
                }
            }
            RelocationKind::FieldRShift64 => {
                value.value = 64 - u64::from(bit_size);
            }
            kind @ (RelocationKind::FieldExists
            | RelocationKind::TypeIdLocal
            | RelocationKind::TypeIdTarget
            | RelocationKind::TypeExists
            | RelocationKind::TypeSize
            | RelocationKind::EnumVariantExists
            | RelocationKind::EnumVariantValue) => {
                #[expect(
                    clippy::unreachable,
                    reason = "unexpected relocation kinds indicate an internal bug"
                )]
                {
                    unreachable!("unexpected relocation kind {:?}", kind)
                }
            }
        }

        Ok(value)
    }

    fn compute_type_relocation(
        rel: &Relocation,
        local_spec: &AccessSpec<'_>,
        target_spec: Option<&AccessSpec<'_>>,
    ) -> Result<ComputedRelocationValue, RelocationError> {
        let value = match (rel.kind, target_spec) {
            (RelocationKind::TypeIdLocal, _) => u64::from(local_spec.root_type_id),
            (RelocationKind::TypeIdTarget, Some(target_spec)) => {
                u64::from(target_spec.root_type_id)
            }
            (RelocationKind::TypeExists, target_spec) => u64::from(target_spec.is_some()),
            (RelocationKind::TypeSize, Some(target_spec)) => {
                target_spec.btf.type_size(target_spec.root_type_id)? as u64
            }
            _ => {
                return Err(RelocationError::MissingTargetDefinition {
                    kind: rel.kind,
                    type_id: rel.type_id,
                    ins_index: rel.ins_offset / size_of::<bpf_insn>(),
                });
            }
        };

        Ok(ComputedRelocationValue {
            value,
            size: 0,
            type_id: None,
        })
    }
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
            target_btf,
            &mut CandidateIndexes::new(),
            &mut HashMap::new(),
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
    // A zero-length array is only flexible at the end of a struct.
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
}
