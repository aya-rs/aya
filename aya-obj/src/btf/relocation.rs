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
        let ins = instructions
            .get(ins_index)
            .ok_or(RelocationError::InvalidInstructionIndex {
                index: ins_index,
                num_instructions: instructions.len(),
                relocation_number: number,
            })?;
        let next = instructions.get(ins_index + 1);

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
                    let values =
                        RelocationValues::compute(rel, &local_spec, Some(&candidate_spec), *ins)?;
                    matches.push((name.as_ref(), candidate_spec, values));
                }
            }

            matches
        };

        let make_patch = |values: RelocationValues, scalar| {
            values.patch(rel, (local_btf, target_btf), *ins, next, ins_index, scalar)
        };
        let mut matches = matches.into_iter();
        let patch = if let Some((_, target_spec, values)) = matches.next() {
            let scalar = ScalarLayout::for_candidates(
                rel.kind,
                &values,
                matches.as_slice().iter().map(|(_, _, values)| values),
            );
            let target_patch = make_patch(values, scalar)?;
            let mut conflicts = Vec::new();
            for (name, spec, values) in matches {
                let patch = make_patch(values, scalar)?;
                if spec.bit_offset != target_spec.bit_offset || patch != target_patch {
                    conflicts.push(name.to_string());
                }
            }
            if !conflicts.is_empty() {
                return Err(RelocationError::ConflictingCandidates {
                    type_name: local_name.to_string(),
                    candidates: conflicts,
                });
            }
            target_patch
        } else {
            let values = RelocationValues::compute(rel, &local_spec, None, *ins)?;
            make_patch(values, ScalarLayout::Individual)?
        };

        patch.apply(instructions, ins_index, rel.number)?;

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
                    let size = btf.type_size(target_id)?;
                    let offset = element_bit_offset(accessor.index, size)?;
                    target_spec.bit_offset = target_spec
                        .bit_offset
                        .checked_add(offset)
                        .ok_or(BtfError::InvalidTypeInfo)?;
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
                target_spec.bit_offset = target_spec
                    .bit_offset
                    .checked_add(bit_offset as u64)
                    .ok_or(BtfError::InvalidTypeInfo)?;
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
                target_spec.bit_offset = target_spec
                    .bit_offset
                    .checked_add(bit_offset as u64)
                    .ok_or(BtfError::InvalidTypeInfo)?;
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
    bit_offset: u64,
}

fn element_bit_offset(index: usize, size: usize) -> Result<u64, BtfError> {
    (index as u64)
        .checked_mul(size as u64)
        .and_then(|bytes| bytes.checked_mul(8))
        .ok_or(BtfError::InvalidTypeInfo)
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
                let mut bit_offset = element_bit_offset(accessor.index, size)?;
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
                            let offset = ty
                                .member_bit_offset(member)
                                .ok_or(BtfError::InvalidTypeInfo)?;
                            bit_offset = bit_offset
                                .checked_add(offset as u64)
                                .ok_or(BtfError::InvalidTypeInfo)?;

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
                            let offset = element_bit_offset(index, size)?;
                            bit_offset = bit_offset
                                .checked_add(offset)
                                .ok_or(BtfError::InvalidTypeInfo)?;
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

#[derive(Clone, Copy, Debug)]
struct ComputedRelocationValue {
    value: u64,
    size: u32,
    type_id: Option<u32>,
    bitfield_span: Option<BitfieldSpan>,
}

#[derive(Clone, Copy, Debug)]
struct BitfieldSpan {
    bit_offset: u64,
    bit_width: u64,
    base_size: u32,
    record_start: u64,
    record_end: u64,
}

impl BitfieldSpan {
    const fn contains_bytes(self, start: u64, end: u64) -> bool {
        self.record_start <= start && end <= self.record_end
    }

    fn covers_field(self, start: u64, end: u64) -> bool {
        start <= self.bit_offset / 8
            && self
                .bit_offset
                .checked_add(self.bit_width)
                .is_some_and(|field_end| field_end.div_ceil(8) <= end)
    }

    // Unrelocated shifts require the same bit width and bit position
    // relative to the starting address, even when that address moves.
    fn translate(self, target: Self, address: u64) -> Option<u64> {
        if self.bit_width != target.bit_width || self.bit_offset % 8 != target.bit_offset % 8 {
            return None;
        }
        let delta = i128::from(target.bit_offset / 8) - i128::from(self.bit_offset / 8);
        u64::try_from(i128::from(address) + delta).ok()
    }

    fn compiler_extent(self) -> (u64, u64) {
        // LLVM caps the record alignment at eight for scalar extraction.
        // Wide metadata may describe the entire declared storage unit.
        let member_byte = self.bit_offset / 8 - self.record_start;
        let word_start = self.record_start + member_byte / 8 * 8;
        let word_end = word_start + 8;
        if self.covers_field(word_start, word_end) {
            (word_start, word_end.min(self.record_end))
        } else {
            (self.record_start, self.record_end)
        }
    }

    fn property(self, kind: RelocationKind, (size, offset): (u32, u64)) -> Option<u64> {
        match kind {
            RelocationKind::FieldByteOffset => Some(offset),
            RelocationKind::FieldByteSize => Some(u64::from(size)),
            RelocationKind::FieldLShift64 => {
                if !size.is_power_of_two() {
                    return None;
                }
                field_left_shift(self.bit_offset, self.bit_width, size, offset)
            }
            _ => None,
        }
    }

    fn window(self, size: u32) -> Option<(u32, u64)> {
        let member_byte = self.bit_offset / 8 - self.record_start;
        let bytes = u64::from(size);
        let start = self.record_start + member_byte / bytes * bytes;
        let end = start.checked_add(bytes)?;
        (end <= self.record_end && self.covers_field(start, end)).then_some((size, start))
    }

    // BTF omits the record alignment LLVM used when choosing storage.
    // Select the same in-bounds window for each matching target flavor.
    fn storage(self, others: impl Clone + Iterator<Item = Self>) -> Result<(u32, u64), BtfError> {
        let base_size = others
            .clone()
            .fold(self.base_size, |size, field| size.min(field.base_size));
        let window = |size| {
            let layout = self.window(size)?;
            others
                .clone()
                .all(|field| field.window(size) == Some(layout))
                .then_some(layout)
        };
        let widths = [1, 2, 4, 8];
        let layout = widths
            .into_iter()
            .filter(|&size| size >= base_size)
            .chain(widths.into_iter().rev().filter(|&size| size < base_size))
            .find_map(window);
        if let Some(layout) = layout.or_else(|| window(base_size)) {
            return Ok(layout);
        }
        // A packed field can have no aligned word covering it inside the
        // record. Its occupied bytes still define a metadata offset and size.
        let start = self.bit_offset / 8;
        let end = self
            .bit_offset
            .checked_add(self.bit_width)
            .ok_or(BtfError::InvalidTypeInfo)?
            .div_ceil(8);
        let size = u32::try_from(end - start)
            .map_err(|std::num::TryFromIntError { .. }| BtfError::InvalidTypeInfo)?;
        Ok((size, start))
    }
}

const fn field_left_shift(bit_offset: u64, bit_width: u64, size: u32, offset: u64) -> Option<u64> {
    if size > 8 || bit_width > 64 {
        return None;
    }
    let within = bit_offset - offset * 8;
    cfg_select! {
        target_endian = "little" => 64u64.checked_sub(within + bit_width),
        target_endian = "big" => Some((8 - size) as u64 * 8 + within),
    }
}

#[derive(Clone, Copy)]
enum ScalarLayout {
    Individual,
    Compiler,
    Common(Option<u64>),
}

impl ScalarLayout {
    fn for_candidates<'a>(
        kind: RelocationKind,
        first: &RelocationValues,
        candidates: impl Clone + Iterator<Item = &'a RelocationValues>,
    ) -> Self {
        let Some(field) = first.target.and_then(|target| target.bitfield_span) else {
            return Self::Individual;
        };
        let spans = candidates.map(|candidate| {
            let target = candidate.target?;
            target.bitfield_span
        });
        if !spans.clone().all(|span| {
            span.is_some_and(|span| {
                span.bit_offset == field.bit_offset && span.bit_width == field.bit_width
            })
        }) {
            return Self::Individual;
        }
        let others = spans.flatten();
        if let Some(local) = first.local.bitfield_span
            && local.bit_offset == field.bit_offset
            && local.bit_width == field.bit_width
        {
            let (start, end) = local.compiler_extent();
            if field.contains_bytes(start, end)
                && others.clone().all(|other| other.contains_bytes(start, end))
            {
                return Self::Compiler;
            }
        }
        if others.clone().next().is_none() {
            return Self::Individual;
        }
        let value = field
            .storage(others)
            .ok()
            .and_then(|storage| field.property(kind, storage));
        Self::Common(value)
    }
}

impl ComputedRelocationValue {
    fn access_span(self) -> Option<BitfieldSpan> {
        self.bitfield_span.or_else(|| {
            let size = u64::from(self.size);
            Some(BitfieldSpan {
                bit_offset: self.value.checked_mul(8)?,
                bit_width: size * 8,
                base_size: self.size,
                record_start: self.value,
                record_end: self.value.checked_add(size)?,
            })
        })
    }
    // A fixed load can move only by whole bytes: its unrelocated extraction
    // instructions still expect the bits at the same position in the load.
    fn fixed_field_offset(&self, target: &Self, ins: bpf_insn) -> Option<u64> {
        let local = self.access_span()?;
        let target = target.access_span()?;
        let old_start = u64::try_from(ins.off).ok()?;
        let new_start = local.translate(target, old_start)?;
        let size = match u32::from(ins.code) & 0x18 {
            BPF_B => 1,
            BPF_H => 2,
            BPF_W => 4,
            BPF_DW => 8,
            _ => return None,
        };
        if !local.contains_bytes(old_start, old_start + size)
            || !target.contains_bytes(new_start, new_start.checked_add(size)?)
        {
            return None;
        }
        // Clang can split a packed field across several instructions and
        // relocate only the first. The others retain their original offsets.
        if !local.covers_field(old_start, old_start + size)
            && (local.bit_offset != target.bit_offset
                || !target.contains_bytes(local.record_start, local.record_end))
        {
            return None;
        }
        Some(new_start)
    }
}

fn poison_insn(ins: &mut bpf_insn) {
    ins.code = (BPF_JMP | BPF_CALL) as u8;
    ins.set_dst_reg(0);
    ins.set_src_reg(0);
    ins.off = 0;
    ins.imm = 0xBAD2310;
}

#[derive(Debug, PartialEq, Eq)]
enum InstructionPatch {
    Poison,
    Immediate(i32),
    Immediate64(u64),
    Memory { offset: i16, code: u8 },
}

impl InstructionPatch {
    fn apply(
        self,
        instructions: &mut [bpf_insn],
        index: usize,
        relocation_number: usize,
    ) -> Result<(), RelocationError> {
        let num_instructions = instructions.len();
        // The relocation lookup has already checked the first instruction.
        let (ins, following) = instructions
            .get_mut(index..)
            .and_then(<[_]>::split_first_mut)
            .ok_or(RelocationError::InvalidInstructionIndex {
                index,
                num_instructions,
                relocation_number,
            })?;
        let next = following
            .first_mut()
            .ok_or(RelocationError::InvalidInstructionIndex {
                index: index + 1,
                num_instructions,
                relocation_number,
            });
        match self {
            Self::Poison => {
                if ins.code == (BPF_LD | BPF_DW) as u8 {
                    let next = next?;
                    poison_insn(next);
                }
                poison_insn(ins);
            }
            Self::Immediate(value) => ins.imm = value,
            Self::Immediate64(value) => {
                let next = next?;
                ins.imm = value as i32;
                next.imm = (value >> 32) as i32;
            }
            Self::Memory { offset, code } => {
                ins.off = offset;
                ins.code = code;
            }
        }
        Ok(())
    }
}

struct RelocationValues {
    local: ComputedRelocationValue,
    target: Option<ComputedRelocationValue>,
}

impl RelocationValues {
    fn compute(
        rel: &Relocation,
        local_spec: &AccessSpec<'_>,
        target_spec: Option<&AccessSpec<'_>>,
        ins: bpf_insn,
    ) -> Result<Self, RelocationError> {
        let class = u32::from(ins.code & 0x07);
        let direct = matches!(rel.kind, RelocationKind::FieldByteOffset)
            && matches!(class, BPF_LDX | BPF_ST | BPF_STX);
        let (local, target) = match rel.kind {
            RelocationKind::FieldByteOffset
            | RelocationKind::FieldByteSize
            | RelocationKind::FieldExists
            | RelocationKind::FieldSigned
            | RelocationKind::FieldLShift64
            | RelocationKind::FieldRShift64 => {
                let local = ComputedRelocationValue::compute_field_relocation(
                    rel,
                    Some(local_spec),
                    direct,
                )?;
                let target =
                    ComputedRelocationValue::compute_field_relocation(rel, target_spec, direct)
                        .ok();
                (local, target)
            }
            RelocationKind::TypeIdLocal
            | RelocationKind::TypeIdTarget
            | RelocationKind::TypeExists
            | RelocationKind::TypeSize => {
                let value =
                    ComputedRelocationValue::compute_type_relocation(rel, local_spec, target_spec)?;
                (value, Some(value))
            }
            RelocationKind::EnumVariantExists | RelocationKind::EnumVariantValue => {
                let local =
                    ComputedRelocationValue::compute_enum_relocation(rel, Some(local_spec))?;
                let target =
                    ComputedRelocationValue::compute_enum_relocation(rel, target_spec).ok();
                (local, target)
            }
        };

        Ok(Self { local, target })
    }

    fn patch(
        self,
        rel: &Relocation,
        (local_btf, target_btf): (&Btf, &Btf),
        ins: bpf_insn,
        next: Option<&bpf_insn>,
        ins_index: usize,
        layout: ScalarLayout,
    ) -> Result<InstructionPatch, RelocationError> {
        let Self { local, target } = self;
        let Some(mut target) = target else {
            return Ok(InstructionPatch::Poison);
        };
        let class = u32::from(ins.code & 0x07);
        let direct = matches!(rel.kind, RelocationKind::FieldByteOffset)
            && matches!(class, BPF_LDX | BPF_ST | BPF_STX);
        if let ScalarLayout::Common(value) = layout
            && !direct
        {
            let Some(value) = value else {
                return Ok(InstructionPatch::Poison);
            };
            target.value = value;
        }
        let scalar = || {
            let low = u64::from(ins.imm as u32);
            let original = match (class, next) {
                (BPF_LD, Some(high)) => low | (u64::from(high.imm as u32) << 32),
                _ => low,
            };
            let value = if matches!(layout, ScalarLayout::Compiler) {
                original
            } else {
                target.value
            };
            if matches!(rel.kind, RelocationKind::FieldByteOffset)
                && (local.bitfield_span.is_some() || target.bitfield_span.is_some())
            {
                // LLVM emits FIELD_BYTE_OFFSET both for a query and for an
                // address hoisted out of a fixed extraction. Its later load
                // and shifts may have no relocations. Both interpretations
                // must put the field at the same position within that load.
                let fixed = local
                    .access_span()
                    .zip(target.access_span())
                    .and_then(|(source, destination)| source.translate(destination, original));
                if fixed != Some(value) {
                    return Err(RelocationError::InvalidInstruction {
                        index: ins_index,
                        relocation_number: rel.number,
                        error: "ambiguous bitfield byte offset: the target storage would change a fixed extraction".into(),
                    });
                }
            }
            Ok(value)
        };

        let patch = match class {
            BPF_ALU | BPF_ALU64 => {
                let src_reg = ins.src_reg();
                if src_reg != BPF_K as u8 {
                    return Err(RelocationError::InvalidInstruction {
                        relocation_number: rel.number,
                        index: ins_index,
                        error: format!("invalid src_reg={src_reg:x} expected {BPF_K:x}").into(),
                    });
                }

                let value = scalar()?;
                InstructionPatch::Immediate(value as i32)
            }
            BPF_LDX | BPF_ST | BPF_STX => {
                let fixed_bitfield =
                    direct && (local.bitfield_span.is_some() || target.bitfield_span.is_some());
                let offset = if fixed_bitfield {
                    local.fixed_field_offset(&target, ins).ok_or_else(|| {
                        RelocationError::InvalidInstruction {
                            relocation_number: rel.number,
                            index: ins_index,
                            error: "cannot preserve fixed-width bitfield access in target record"
                                .into(),
                        }
                    })?
                } else {
                    target.value
                };
                let offset =
                    i16::try_from(offset).map_err(|std::num::TryFromIntError { .. }| {
                        RelocationError::InvalidInstruction {
                            relocation_number: rel.number,
                            index: ins_index,
                            error: format!("value `{offset}` overflows 16 bits offset field")
                                .into(),
                        }
                    })?;
                let mut code = ins.code;
                if !fixed_bitfield && local.size != target.size {
                    let (Some(local_type), Some(target_type)) = (local.type_id, target.type_id)
                    else {
                        return Err(BtfError::InvalidTypeInfo.into());
                    };
                    let local_ty = local_btf.type_by_id(local_type)?;
                    let target_ty = target_btf.type_by_id(target_type)?;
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
                                    local.size,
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
                    code = code & 0xE0 | size | code & 0x07;
                }
                InstructionPatch::Memory { offset, code }
            }
            BPF_LD => {
                let value = scalar()?;
                InstructionPatch::Immediate64(value)
            }
            class => {
                return Err(RelocationError::InvalidInstruction {
                    relocation_number: rel.number,
                    index: ins_index,
                    error: format!("invalid instruction class {class:x}").into(),
                });
            }
        };

        Ok(patch)
    }
}

impl ComputedRelocationValue {
    fn compute_enum_relocation(
        rel: &Relocation,
        spec: Option<&AccessSpec<'_>>,
    ) -> Result<Self, RelocationError> {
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

        Ok(Self {
            value,
            size: 0,
            bitfield_span: None,
            type_id: None,
        })
    }

    fn compute_field_relocation(
        rel: &Relocation,
        spec: Option<&AccessSpec<'_>>,
        direct: bool,
    ) -> Result<Self, RelocationError> {
        let Relocation {
            kind,
            ins_offset,
            type_id,
            access_str_offset: _,
            number,
        } = *rel;
        if matches!(kind, RelocationKind::FieldExists) {
            // this is the bpf_preserve_field_info(member_access, FIELD_EXISTENCE) case. If we
            // managed to build a spec, it means the field exists.
            return Ok(Self {
                value: u64::from(spec.is_some()),
                size: 0,
                bitfield_span: None,
                type_id: None,
            });
        }

        let Some(spec) = spec else {
            return Err(RelocationError::MissingTargetDefinition {
                kind,
                type_id,
                ins_index: ins_offset / size_of::<bpf_insn>(),
            });
        };

        let AccessSpec {
            btf,
            root_type_id: _,
            parts: _,
            accessors,
            relocation: _,
            bit_offset,
        } = spec;
        let Some(Accessor {
            index,
            type_id,
            name,
        }) = accessors.last()
        else {
            return Err(BtfError::InvalidTypeInfo.into());
        };
        if name.is_none() {
            // the last accessor is unnamed, meaning that this is an array access
            return match kind {
                RelocationKind::FieldByteOffset => {
                    let size = btf.type_size(*type_id)?;
                    Ok(Self {
                        value: *bit_offset / 8,
                        size: size as u32,
                        bitfield_span: None,
                        type_id: Some(*type_id),
                    })
                }
                RelocationKind::FieldByteSize => {
                    let size = btf.type_size(*type_id)?;
                    Ok(Self {
                        value: size as u64,
                        size: 0,
                        bitfield_span: None,
                        type_id: Some(*type_id),
                    })
                }
                rel_kind => {
                    let ty = btf.type_by_id(*type_id)?;
                    return Err(RelocationError::InvalidRelocationKindForType {
                        relocation_number: number,
                        relocation_kind: format!("{rel_kind:?}"),
                        type_kind: format!("{:?}", ty.kind()),
                        error: "invalid relocation kind for array type",
                    });
                }
            };
        }

        let ty = btf.type_by_id(*type_id)?;
        let (ll_ty, member) = match ty {
            BtfType::Struct(t) => (ty, t.members.get(*index)),
            BtfType::Union(t) => (ty, t.members.get(*index)),
            _ => {
                return Err(RelocationError::InvalidRelocationKindForType {
                    relocation_number: number,
                    relocation_kind: format!("{kind:?}"),
                    type_kind: format!("{:?}", ty.kind()),
                    error: "field relocation on a type that doesn't have fields",
                });
            }
        };

        let member = member.ok_or(BtfError::InvalidTypeInfo)?;
        let BtfMember {
            name_offset: _,
            btf_type,
            offset: _,
        } = member;
        let member_type_id = btf.resolve_type(*btf_type)?;
        let member_ty = btf.type_by_id(member_type_id)?;

        if matches!(kind, RelocationKind::FieldSigned) {
            let value = match member_ty {
                BtfType::Enum(en) => u64::from(en.is_signed()),
                BtfType::Enum64(en) => u64::from(en.is_signed()),
                BtfType::Int(i) => i.encoding() as u64 & IntEncoding::Signed as u64,
                _ => 0,
            };
            return Ok(Self {
                value,
                size: 0,
                bitfield_span: None,
                type_id: None,
            });
        }

        let bit_off = *bit_offset;
        let bit_width = ll_ty
            .member_bit_field_size(member)
            .ok_or(BtfError::InvalidTypeInfo)? as u64;
        let bitfield_span = if bit_width == 0 {
            None
        } else {
            let base_size = member_ty
                .size()
                .filter(|size| *size != 0)
                .ok_or(BtfError::InvalidTypeInfo)?;
            let span = Self::bitfield_span(ll_ty, member, bit_off, bit_width, base_size)?;
            Some(span)
        };
        let field_size = || {
            let size = btf.type_size(member_type_id)?;
            u32::try_from(size)
                .map_err(|std::num::TryFromIntError { .. }| BtfError::InvalidTypeInfo)
        };
        let layout = || {
            if let Some(span) = bitfield_span {
                span.storage(std::iter::empty())
            } else {
                let size = field_size()?;
                Ok((size, bit_off / 8))
            }
        };

        let mut value = Self {
            value: 0,
            size: 0,
            bitfield_span,
            type_id: None,
        };
        value.value = match kind {
            RelocationKind::FieldByteOffset => {
                if direct && bitfield_span.is_some() {
                    bit_off / 8
                } else {
                    let (size, offset) = layout()?;
                    if bitfield_span.is_none() {
                        value.size = size;
                        value.type_id = Some(member_type_id);
                    }
                    offset
                }
            }
            RelocationKind::FieldByteSize => {
                let (size, _) = layout()?;
                u64::from(size)
            }
            RelocationKind::FieldLShift64 => {
                let (size, offset) = layout()?;
                let bits = if bitfield_span.is_some() {
                    bit_width
                } else {
                    u64::from(size) * 8
                };
                if bitfield_span.is_some() && !size.is_power_of_two() {
                    return Err(BtfError::InvalidTypeInfo.into());
                }
                field_left_shift(bit_off, bits, size, offset).ok_or(BtfError::InvalidTypeInfo)?
            }
            RelocationKind::FieldRShift64 => {
                value.bitfield_span = None;
                let bits = if bitfield_span.is_some() {
                    bit_width
                } else {
                    u64::from(field_size()?) * 8
                };
                64u64.checked_sub(bits).ok_or(BtfError::InvalidTypeInfo)?
            }
            kind @ (RelocationKind::FieldSigned
            | RelocationKind::FieldExists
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
                    unreachable!("unexpected relocation kind {kind:?}")
                }
            }
        };

        Ok(value)
    }

    fn bitfield_span(
        record: &BtfType,
        member: &BtfMember,
        bit_offset: u64,
        bit_width: u64,
        base_size: u32,
    ) -> Result<BitfieldSpan, BtfError> {
        let member_offset = record
            .member_bit_offset(member)
            .ok_or(BtfError::InvalidTypeInfo)?;
        let record_start = bit_offset
            .checked_sub(member_offset as u64)
            .ok_or(BtfError::InvalidTypeInfo)?
            / 8;
        let record_size = record.size().ok_or(BtfError::InvalidTypeInfo)?;
        let record_end = record_start + u64::from(record_size);
        let span = BitfieldSpan {
            bit_offset,
            bit_width,
            base_size,
            record_start,
            record_end,
        };
        if !span.covers_field(record_start, record_end) {
            return Err(BtfError::InvalidTypeInfo);
        }
        Ok(span)
    }

    fn compute_type_relocation(
        rel: &Relocation,
        local_spec: &AccessSpec<'_>,
        target_spec: Option<&AccessSpec<'_>>,
    ) -> Result<Self, RelocationError> {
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

        Ok(Self {
            value,
            size: 0,
            bitfield_span: None,
            type_id: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;
    use crate::{
        btf::Int,
        generated::{BPF_MEM, BPF_MOV},
    };

    #[rstest]
    #[case::size(RelocationKind::FieldByteSize, 8, 1)]
    #[case::shift(RelocationKind::FieldLShift64, 48, 56)]
    fn known_bitfield_layout_replaces_immediates(
        #[case] kind: RelocationKind,
        #[case] original: i32,
        #[case] relocated: i32,
    ) {
        let instruction = immediate(original);
        let target = (1, 2, 8, 8);
        let ins = relocate_field(kind, instruction, (16, 16, 8, 8), target).unwrap();
        assert_eq!(ins.imm, relocated);
    }

    #[test]
    fn ambiguous_offset_immediate() {
        let result = relocate_field(
            RelocationKind::FieldByteOffset,
            immediate(0),
            (16, 16, 8, 8),
            (1, 2, 8, 8),
        );
        assert!(
            matches!(result, Err(RelocationError::InvalidInstruction { .. })),
            "{result:?}"
        );
    }

    #[test]
    fn known_non_bitfield_offset_replaces_wide_bitfield_immediate() {
        let target = (1, 8, 32, 0);
        let ins = relocate_field(
            RelocationKind::FieldByteOffset,
            immediate(0),
            (16, 16, 0, 8),
            target,
        )
        .unwrap();
        assert_eq!(ins.imm, 4);
    }

    #[rstest]
    #[case::within_record((16, 16, 8, 8), (1, 2, 8, 8), BPF_H, true)]
    #[case::bitfield_to_integer((4, 4, 0, 8), (1, 1, 0, 0), BPF_B, true)]
    #[case::integer_to_bitfield((1, 1, 0, 0), (4, 4, 0, 8), BPF_B, true)]
    #[case::different_field_width((1, 1, 0, 0), (4, 4, 0, 7), BPF_B, false)]
    #[case::outside_record((16, 16, 8, 8), (1, 2, 8, 8), BPF_DW, false)]
    #[case::split_load((4, 2, 4, 12), (4, 2, 4, 12), BPF_B, true)]
    #[case::split_load_in_smaller_record((4, 3, 4, 12), (4, 2, 4, 12), BPF_B, false)]
    fn preserved_fixed_load_must_fit_target(
        #[case] local: (u32, u32, u32, u32),
        #[case] target: (u32, u32, u32, u32),
        #[case] width: u32,
        #[case] fits: bool,
    ) {
        let code = (BPF_LDX | BPF_MEM | width) as u8;
        let mut instruction = immediate(0);
        instruction.code = code;
        let result = relocate_field(RelocationKind::FieldByteOffset, instruction, local, target);
        if fits {
            let ins = result.unwrap();
            assert_eq!(ins.off, 0);
            assert_eq!(ins.code, code);
        } else {
            assert!(
                matches!(result, Err(RelocationError::InvalidInstruction { .. })),
                "{result:?}"
            );
        }
    }

    #[rstest]
    #[case::offset(RelocationKind::FieldByteOffset, 0, 0)]
    #[case::size(RelocationKind::FieldByteSize, 4, 1)]
    #[case::left_shift(RelocationKind::FieldLShift64, 56, 56)]
    #[case::right_shift(RelocationKind::FieldRShift64, 56, 56)]
    fn packed_target_uses_one_byte_storage(
        #[case] kind: RelocationKind,
        #[case] original: i32,
        #[case] expected: i32,
    ) {
        let ins = relocate_field(kind, immediate(original), (4, 4, 0, 8), (4, 1, 0, 8)).unwrap();
        assert_eq!(ins.imm, expected);
    }

    #[rstest]
    #[case::compiler_width(16, 4)]
    #[case::narrower_target(2, 2)]
    fn wide_base_storage_size(#[case] record_size: u32, #[case] expected: i32) {
        let ins = relocate_field(
            RelocationKind::FieldByteSize,
            immediate(4),
            (16, 16, 8, 8),
            (16, record_size, 8, 8),
        )
        .unwrap();
        assert_eq!(ins.imm, expected);
    }

    #[rstest]
    #[case::root_index(RelocationKind::FieldByteOffset, "1:0", (16, 16, 60, 8), Some(16))]
    #[case::offset(RelocationKind::FieldByteOffset, "0:0", (16, 16, 60, 8), Some(0))]
    #[case::size(RelocationKind::FieldByteSize, "0:0", (16, 16, 60, 8), Some(16))]
    #[case::packed_offset(RelocationKind::FieldByteOffset, "0:0", (16, 9, 0, 65), Some(0))]
    #[case::packed_size(RelocationKind::FieldByteSize, "0:0", (16, 9, 0, 65), Some(9))]
    #[case::zero_base(RelocationKind::FieldByteSize, "0:0", (0, 1, 0, 8), None)]
    #[case::wide_shift(RelocationKind::FieldRShift64, "0:0", (16, 16, 0, 65), None)]
    #[case::cross_word_shift(RelocationKind::FieldLShift64, "0:0", (16, 16, 60, 8), None)]
    fn field_relocation(
        #[case] kind: RelocationKind,
        #[case] path: &str,
        #[case] field: (u32, u32, u32, u32),
        #[case] expected: Option<u64>,
    ) {
        let mut btf = Btf::new();
        let type_id = add_field(&mut btf, "record", field);
        let rel = Relocation {
            kind,
            ins_offset: 0,
            type_id,
            access_str_offset: 0,
            number: 0,
        };
        let spec = AccessSpec::new(&btf, type_id, path, rel).unwrap();
        let result = ComputedRelocationValue::compute_field_relocation(&rel, Some(&spec), false);
        if let Some(expected) = expected {
            assert_eq!(result.unwrap().value, expected);
        } else {
            assert!(
                matches!(
                    result,
                    Err(RelocationError::BtfError(BtfError::InvalidTypeInfo))
                ),
                "{result:?}"
            );
        }
    }

    fn immediate(imm: i32) -> bpf_insn {
        bpf_insn {
            code: (BPF_ALU64 | BPF_MOV | BPF_K) as u8,
            _bitfield_1: bpf_insn::new_bitfield_1(0, 0),
            off: 0,
            imm,
        }
    }

    fn add_field(
        btf: &mut Btf,
        name: &str,
        (base_size, record_size, bit_offset, bit_width): (u32, u32, u32, u32),
    ) -> u32 {
        let member = btf.add_string("field");
        let record = btf.add_string(name);
        let base = btf.add_type(BtfType::Int(Int::new(0, base_size, IntEncoding::None, 0)));
        let record = Struct::new(
            record,
            vec![BtfMember {
                name_offset: member,
                btf_type: base,
                offset: (bit_width << 24) | bit_offset,
            }],
            record_size,
        )
        .with_bitfields();
        btf.add_type(BtfType::Struct(record))
    }

    #[rstest]
    #[case::smaller_first([(8, 8, 8, 8), (8, 16, 8, 8)], Some(2))]
    #[case::larger_first([(8, 16, 8, 8), (8, 8, 8, 8)], Some(2))]
    #[case::common_smaller_window([(8, 8, 8, 8), (4, 4, 8, 8)], Some(4))]
    #[case::different_offsets([(8, 16, 8, 8), (8, 16, 16, 8)], None)]
    fn resolve_bitfield_flavors(
        #[case] targets: [(u32, u32, u32, u32); 2],
        #[case] expected: Option<i32>,
    ) {
        let mut local = Btf::new();
        let type_id = add_field(&mut local, "record", (16, 16, 8, 8));
        let access_str_offset = local.add_string("0:0");
        let mut target = Btf::new();
        let [first, second] = targets;
        add_field(&mut target, "record", first);
        add_field(&mut target, "record___other", second);
        let function = Function {
            address: 0,
            name: "bitfield".into(),
            section_index: SectionIndex(0),
            section_offset: 0,
            instructions: vec![immediate(2)],
            func_info: Default::default(),
            line_info: Default::default(),
            func_info_rec_size: 0,
            line_info_rec_size: 0,
        };
        let mut functions = BTreeMap::from([((0, 0), function)]);
        let rel = Relocation {
            kind: RelocationKind::FieldByteSize,
            ins_offset: 0,
            type_id,
            access_str_offset,
            number: 0,
        };
        let result = relocate_btf_functions(
            SectionIndex(0),
            &mut functions,
            &[rel],
            &local,
            &target,
            &mut HashMap::new(),
            &mut HashMap::new(),
        );
        if let Some(expected) = expected {
            result.unwrap();
            assert_eq!(functions[&(0, 0)].instructions[0].imm, expected);
        } else {
            assert!(
                matches!(result, Err(RelocationError::ConflictingCandidates { .. })),
                "{result:?}"
            );
        }
    }

    fn relocate_field(
        kind: RelocationKind,
        ins: bpf_insn,
        local: (u32, u32, u32, u32),
        target: (u32, u32, u32, u32),
    ) -> Result<bpf_insn, RelocationError> {
        let mut local_btf = Btf::new();
        let local_id = add_field(&mut local_btf, "record", local);
        let mut target_btf = Btf::new();
        let target_id = add_field(&mut target_btf, "record", target);
        let rel = Relocation {
            kind,
            ins_offset: 0,
            type_id: local_id,
            access_str_offset: 0,
            number: 0,
        };
        let local_spec = AccessSpec::new(&local_btf, local_id, "0:0", rel)?;
        let target_spec = AccessSpec::new(&target_btf, target_id, "0:0", rel)?;
        let values = RelocationValues::compute(&rel, &local_spec, Some(&target_spec), ins)?;
        let layout = ScalarLayout::for_candidates(rel.kind, &values, std::iter::empty());
        let computed = values.patch(&rel, (&local_btf, &target_btf), ins, None, 0, layout)?;
        let mut instructions = [ins];
        computed.apply(&mut instructions, 0, rel.number)?;
        let [ins] = instructions;
        Ok(ins)
    }
}
