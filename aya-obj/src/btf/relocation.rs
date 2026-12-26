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

    /// Field offset doesn't fit in 64 bits
    #[error("the bit offset of the field in relocation #{relocation_number} overflows 64 bits")]
    FieldOffsetOverflow {
        /// The relocation number
        relocation_number: usize,
    },

    /// Bitfield whose type has no size
    #[error(
        "relocation #{relocation_number} refers to the bitfield `{field}`, whose type `{member_kind:?}` has no size"
    )]
    UnsizedBitfield {
        /// The relocation number
        relocation_number: usize,
        /// The path to the field
        field: String,
        /// The kind of the field's type
        member_kind: BtfKind,
    },

    /// Field that can't be extracted from a 64-bit register
    #[error(
        "relocation #{relocation_number} of kind `{kind:?}` can't extract `{field}`, {bit_size} bits at bit {bit_offset}, with a 64-bit load"
    )]
    FieldTooWide {
        /// The relocation number
        relocation_number: usize,
        /// The relocation kind
        kind: RelocationKind,
        /// The path to the field
        field: String,
        /// The offset of the field in bits
        bit_offset: u64,
        /// The size of the field in bits
        bit_size: u64,
    },

    /// Bitfield that moved out of reach of the compiled shifts
    #[error(
        "relocation #{relocation_number} can't move the access to `{field}` from {local} to {target}, use `BPF_CORE_READ_BITFIELD`"
    )]
    FixedShifts {
        /// The relocation number
        relocation_number: usize,
        /// The path to the field
        field: String,
        /// The bitfield in the local type
        local: Bitfield,
        /// The bitfield in the target type
        target: Bitfield,
    },

    /// Access to a bitfield whose shifts may or may not be relocated
    #[error(
        "relocation #{relocation_number} accesses the bitfield `{field}`, {local} locally and {target} in the target, but the program also relocates its size or shifts, so the right offset is unclear; only use `BPF_CORE_READ_BITFIELD` for this field"
    )]
    UnclearShifts {
        /// The relocation number
        relocation_number: usize,
        /// The path to the field
        field: String,
        /// The bitfield in the local type
        local: Bitfield,
        /// The bitfield in the target type
        target: Bitfield,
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

        let mut candidates = TargetCandidates::default();
        // A function in one section can extract what a function in another one loaded.
        let relocated_shifts = relocated_shifts(
            btf_ext
                .relocations()
                .iter()
                .flat_map(|(_sec_name_off, relos)| relos),
        );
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
                &relocated_shifts,
                local_btf,
                target_btf,
                &mut candidates,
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

// The fields that some code extracts with a relocated size or shifts.
fn relocated_shifts<'a>(relos: impl Iterator<Item = &'a Relocation>) -> HashSet<(u32, u32)> {
    relos
        .filter(|rel| {
            matches!(
                rel.kind,
                RelocationKind::FieldByteSize
                    | RelocationKind::FieldLShift64
                    | RelocationKind::FieldRShift64
            )
        })
        .map(|rel| (rel.type_id, rel.access_str_offset))
        .collect()
}

#[derive(Default)]
struct TargetCandidates<'target> {
    kind_indexes: CandidateIndexes<'target>,
    by_local_type: HashMap<u32, Vec<Candidate<'target>>>,
}

fn relocate_btf_functions<'target>(
    section_index: SectionIndex,
    functions: &mut BTreeMap<(usize, u64), Function>,
    relos: &[Relocation],
    relocated_shifts: &HashSet<(u32, u32)>,
    local_btf: &Btf,
    target_btf: &'target Btf,
    candidates: &mut TargetCandidates<'target>,
) -> Result<(), RelocationError> {
    let TargetCandidates {
        kind_indexes,
        by_local_type,
    } = candidates;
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

        let is_memory = is_memory_access(instructions[ins_index]);

        let local_ty = local_btf.type_by_id(type_id)?;
        let local_name = &*local_btf.type_name(local_ty)?;
        let access_str = &*local_btf.string_at(access_str_offset)?;
        let local_spec = AccessSpec::new(local_btf, type_id, access_str, *rel)?;

        let matches = if matches!(kind, RelocationKind::TypeIdLocal) {
            // we don't need to look at target types to relocate this value
            Vec::new()
        } else {
            let candidates = match by_local_type.entry(type_id) {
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

            // if there's more than one candidate, make sure that they all resolve to the same value
            // and, for a load or store, the same bytes, else the relocation is ambiguous and can't
            // be applied
            let conflicts = matches
                .filter_map(|(cand_name, cand_spec, cand_comp_rel)| {
                    if cand_spec.bit_offset != target_spec.bit_offset {
                        return Some(cand_name.to_string());
                    } else if let (Some(cand_comp_rel_target), Some(target_comp_rel_target)) = (
                        cand_comp_rel.target.as_ref(),
                        target_comp_rel.target.as_ref(),
                    ) && (cand_comp_rel_target.value != target_comp_rel_target.value
                        || is_memory
                            && !cand_comp_rel_target
                                .access
                                .same_bytes(target_comp_rel_target.access))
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

        let relocated_shifts = relocated_shifts.contains(&(type_id, access_str_offset));
        comp_rel.apply(function, rel, &local_spec, target_btf, relocated_shifts)?;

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
    let root = btf.type_by_id(*type_id)?;
    let mut target_spec = AccessSpec {
        btf,
        root_type_id: *type_id,
        root,
        relocation: local_spec.relocation,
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
            let mut depth = 0;
            for accessor in &local_spec.accessors {
                target_id = btf.resolve_type(target_id)?;

                if accessor.name.is_some() {
                    let matched = match_member(
                        local_spec.btf,
                        local_spec,
                        accessor,
                        btf,
                        target_id,
                        depth,
                        &mut target_spec,
                    )?;
                    let Some(matched) = matched else {
                        return Ok(None);
                    };
                    (target_id, depth) = matched;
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

                    if depth == MAX_SPEC_LEN {
                        return Err(RelocationError::MaximumNestingLevelReached {
                            type_name: Some(name.to_string()),
                        });
                    }

                    depth += 1;
                    target_spec.accessors.push(Accessor {
                        index: accessor.index,
                        type_id: target_id,
                        name: None,
                    });
                    let size = btf.type_size(target_id)?;
                    target_spec.bit_offset = advance(
                        target_spec.bit_offset,
                        accessor.index,
                        size as u64 * 8,
                        local_spec.relocation.number,
                    )?;
                }
            }
            Ok(Some(target_spec))
        }
    }
}

// Returns the type of the matching member, and `depth` plus the number of levels down to it.
fn match_member<'target>(
    local_btf: &Btf,
    local_spec: &AccessSpec<'_>,
    local_accessor: &Accessor,
    target_btf: &'target Btf,
    target_id: u32,
    depth: usize,
    target_spec: &mut AccessSpec<'target>,
) -> Result<Option<(u32, usize)>, RelocationError> {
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

    let Some(target_members) = target_ty.members() else {
        // not a fields type, no match
        return Ok(None);
    };
    // Check this on the way down, because a malformed type can contain itself.
    if depth == MAX_SPEC_LEN {
        return Err(RelocationError::MaximumNestingLevelReached {
            type_name: target_btf.err_type_name(target_spec.root),
        });
    }
    let depth = depth + 1;

    for (index, target_member) in target_members.enumerate() {
        let target_name = &*target_btf.string_at(target_member.name_offset)?;
        let matched = if target_name.is_empty() {
            match_member(
                local_btf,
                local_spec,
                local_accessor,
                target_btf,
                target_member.btf_type,
                depth,
                target_spec,
            )?
        } else if local_name == target_name {
            let compatible = fields_are_compatible(
                local_spec.btf,
                local_member.btf_type,
                target_btf,
                target_member.btf_type,
            )?;
            if !compatible {
                return Ok(None);
            }
            target_spec.accessors.push(Accessor {
                type_id: target_id,
                index,
                name: Some(target_name.to_owned()),
            });
            Some((target_member.btf_type, depth))
        } else {
            None
        };
        if matched.is_some() {
            // this will not panic as we've already established these are fields types
            let bit_offset = target_ty.member_bit_offset(target_member).unwrap();
            target_spec.bit_offset = advance(
                target_spec.bit_offset,
                1,
                bit_offset as u64,
                local_spec.relocation.number,
            )?;
            return Ok(matched);
        }
    }

    Ok(None)
}

#[derive(Debug)]
struct AccessSpec<'a> {
    btf: &'a Btf,
    root_type_id: u32,
    root: &'a BtfType,
    accessors: Vec<Accessor>,
    relocation: Relocation,
    bit_offset: u64,
}

// Moves `bit_offset` past `count` elements of `element_bits` bits.
fn advance(
    bit_offset: u64,
    count: usize,
    element_bits: u64,
    relocation_number: usize,
) -> Result<u64, RelocationError> {
    (count as u64)
        .checked_mul(element_bits)
        .and_then(|bits| bit_offset.checked_add(bits))
        .ok_or(RelocationError::FieldOffsetOverflow { relocation_number })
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
                    root: ty,
                    relocation,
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
                    root: ty,
                    relocation,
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
                let mut bit_offset =
                    advance(0, accessor.index, size as u64 * 8, relocation.number)?;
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
                            let offset = ty.member_bit_offset(member).unwrap();
                            bit_offset = advance(bit_offset, 1, offset as u64, relocation.number)?;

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
                            bit_offset =
                                advance(bit_offset, index, size as u64 * 8, relocation.number)?;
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
                    root: ty,
                    accessors,
                    relocation,
                    bit_offset,
                }
            }
        };

        Ok(spec)
    }

    fn path(&self) -> String {
        let Self {
            btf,
            root_type_id,
            root,
            accessors,
            relocation: _,
            bit_offset: _,
        } = self;
        access_path(btf, (*root_type_id, root), accessors)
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
    access: Access,
}

// What the instruction accesses, if the value is the offset of a field.
#[derive(Clone, Copy, Debug)]
enum Access {
    None,
    Field { size: u32, type_id: u32 },
    Bitfield(Bitfield),
}

#[derive(Clone, Copy, Debug)]
struct Bitfield {
    bit_offset: u64,
    bit_size: u64,
}

impl std::fmt::Display for Bitfield {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            bit_offset,
            bit_size,
        } = self;
        write!(f, "{bit_size} bits at bit {bit_offset}")
    }
}

impl Bitfield {
    // Moves the offset of an access to this field, so that the same shifts extract `target`. This
    // works if the field has the same size and moved by whole bytes, and if the access still doesn't
    // start before the record.
    fn move_access(self, target: Self, offset: i16) -> Option<i64> {
        if self.bit_size != target.bit_size {
            return None;
        }
        let bits = target.bit_offset.checked_signed_diff(self.bit_offset)?;
        if bits % 8 != 0 {
            return None;
        }
        let offset = i64::from(offset).checked_add(bits / 8)?;
        (offset >= 0).then_some(offset)
    }
}

impl Access {
    // Whether two accesses at the same offset cover the same bytes.
    const fn same_bytes(self, other: Self) -> bool {
        match (self, other) {
            (
                Self::Field { size, type_id: _ },
                Self::Field {
                    size: other_size,
                    type_id: _,
                },
            ) => size == other_size,
            (
                Self::Bitfield(Bitfield {
                    bit_offset,
                    bit_size,
                }),
                Self::Bitfield(Bitfield {
                    bit_offset: other_bit_offset,
                    bit_size: other_bit_size,
                }),
            ) => bit_offset == other_bit_offset && bit_size == other_bit_size,
            (Self::None, Self::None) => true,
            _ => false,
        }
    }
}

fn is_memory_access(ins: bpf_insn) -> bool {
    matches!(u32::from(ins.code & 0x07), BPF_LDX | BPF_ST | BPF_STX)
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
        let compute = |spec: &AccessSpec<'_>| match rel.kind {
            RelocationKind::FieldByteOffset
            | RelocationKind::FieldByteSize
            | RelocationKind::FieldExists
            | RelocationKind::FieldSigned
            | RelocationKind::FieldLShift64
            | RelocationKind::FieldRShift64 => Self::compute_field_relocation(rel, spec),
            RelocationKind::TypeIdLocal
            | RelocationKind::TypeIdTarget
            | RelocationKind::TypeExists
            | RelocationKind::TypeSize => Self::compute_type_relocation(rel, spec),
            RelocationKind::EnumVariantExists | RelocationKind::EnumVariantValue => {
                Self::compute_enum_relocation(rel, spec)
            }
        };
        let local = compute(local_spec)?;
        let target = match rel.kind {
            RelocationKind::TypeIdLocal => Some(local),
            RelocationKind::FieldExists
            | RelocationKind::TypeExists
            | RelocationKind::EnumVariantExists => Some(ComputedRelocationValue {
                value: u64::from(target_spec.is_some()),
                access: Access::None,
            }),
            // The program can check whether the target has the type, field or variant, so a missing
            // one only poisons the instruction.
            RelocationKind::FieldByteOffset
            | RelocationKind::FieldByteSize
            | RelocationKind::FieldSigned
            | RelocationKind::FieldLShift64
            | RelocationKind::FieldRShift64
            | RelocationKind::TypeIdTarget
            | RelocationKind::TypeSize
            | RelocationKind::EnumVariantValue => target_spec.map(compute).transpose()?,
        };

        Ok(Self { local, target })
    }

    fn apply(
        &self,
        function: &mut Function,
        rel: &Relocation,
        local_spec: &AccessSpec<'_>,
        target_btf: &Btf,
        relocated_shifts: bool,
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

                // For a bitfield, this is right for `BPF_CORE_READ_BITFIELD`, which relocates the
                // shifts too, and for a query of the offset. Clang can also compute the address of
                // an ordinary access like this, for example before a loop. Its relocation looks the
                // same but its shifts are fixed, so if the field moved, it reads the wrong bits, as
                // with libbpf. Detecting that requires finding the loads that use the address.
                ins.imm = target.value as i32;
            }
            BPF_LDX | BPF_ST | BPF_STX => {
                let overflow =
                    |value: &dyn std::fmt::Display| RelocationError::InvalidInstruction {
                        relocation_number: rel.number,
                        index: ins_index,
                        error: format!("value `{value}` overflows 16 bits offset field").into(),
                    };
                let target_offset = i64::try_from(target.value)
                    .map_err(|std::num::TryFromIntError { .. }| overflow(&target.value))?;
                let (offset, resized) = match (self.local.access, target.access) {
                    (
                        Access::Field {
                            size: local_size,
                            type_id: local_type_id,
                        },
                        Access::Field {
                            size: target_size,
                            type_id: target_type_id,
                        },
                    ) => {
                        let resized = (local_size != target_size).then_some((
                            local_size,
                            local_type_id,
                            target_size,
                            target_type_id,
                        ));
                        (target_offset, resized)
                    }
                    (Access::Field { .. }, Access::Bitfield(_))
                    | (Access::Bitfield(_), Access::Field { .. }) => {
                        return Err(RelocationError::InvalidInstruction {
                            relocation_number: rel.number,
                            index: ins_index,
                            error: format!(
                                "`{}` is a bitfield in only one of the local and target types",
                                local_spec.path()
                            )
                            .into(),
                        });
                    }
                    // In an ordinary access, the compiler fixed the shifts that extract the field, so
                    // libbpf's choice of the bytes to load doesn't apply. `self.local.value` may
                    // also differ from the offset in the instruction, because Clang picks the bytes
                    // by an alignment that BTF doesn't record.
                    //
                    // Code that relocates the shifts needs libbpf's choice, but its load looks the
                    // same if it doesn't have the barrier of `BPF_CORE_READ_BITFIELD`. If there may
                    // be such code, only accept an offset that is right for both.
                    (Access::Bitfield(local), Access::Bitfield(bitfield)) => {
                        let moved = local.move_access(bitfield, ins.off);
                        if relocated_shifts && moved != Some(target_offset) {
                            return Err(RelocationError::UnclearShifts {
                                relocation_number: rel.number,
                                field: local_spec.path(),
                                local,
                                target: bitfield,
                            });
                        }
                        let moved = moved.ok_or_else(|| RelocationError::FixedShifts {
                            relocation_number: rel.number,
                            field: local_spec.path(),
                            local,
                            target: bitfield,
                        })?;
                        (moved, None)
                    }
                    (Access::None, _) | (_, Access::None) => (target_offset, None),
                };
                ins.off = i16::try_from(offset)
                    .map_err(|std::num::TryFromIntError { .. }| overflow(&offset))?;
                if let Some((local_size, local_type_id, target_size, target_type_id)) = resized {
                    let local_ty = local_spec.btf.type_by_id(local_type_id)?;
                    let target_ty = target_btf.type_by_id(target_type_id)?;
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
                                    err_type_name(&local_spec.btf.err_type_name(local_ty)),
                                    local_size,
                                    err_type_name(&target_btf.err_type_name(target_ty)),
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
                ins.imm = target.value as i32;
                let next_ins = instructions.get_mut(ins_index + 1).ok_or(
                    RelocationError::InvalidInstructionIndex {
                        index: ins_index + 1,
                        num_instructions,
                        relocation_number: rel.number,
                    },
                )?;

                next_ins.imm = (target.value >> 32) as i32;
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
        spec: &AccessSpec<'_>,
    ) -> Result<ComputedRelocationValue, RelocationError> {
        let value = match rel.kind {
            RelocationKind::EnumVariantExists => 1,
            RelocationKind::EnumVariantValue => {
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
            kind => {
                #[expect(
                    clippy::unreachable,
                    reason = "unexpected relocation kinds indicate an internal bug"
                )]
                {
                    unreachable!("unexpected relocation kind {:?}", kind)
                }
            }
        };

        Ok(ComputedRelocationValue {
            value,
            access: Access::None,
        })
    }

    fn compute_field_relocation(
        rel: &Relocation,
        spec: &AccessSpec<'_>,
    ) -> Result<ComputedRelocationValue, RelocationError> {
        let Relocation {
            kind,
            ins_offset: _,
            type_id: _,
            access_str_offset: _,
            number,
        } = *rel;
        if matches!(kind, RelocationKind::FieldExists) {
            return Ok(ComputedRelocationValue {
                value: 1,
                access: Access::None,
            });
        }

        let AccessSpec {
            btf,
            root_type_id: _,
            root: _,
            accessors,
            relocation: _,
            bit_offset,
        } = spec;
        let Accessor {
            index,
            type_id,
            name,
        } = accessors.last().unwrap();
        let (index, type_id) = (*index, *type_id);
        if name.is_none() {
            // the last accessor is unnamed, meaning that this is an array access
            let size = btf.type_size(type_id)? as u32;
            return match kind {
                RelocationKind::FieldByteOffset => Ok(ComputedRelocationValue {
                    value: *bit_offset / 8,
                    access: Access::Field { size, type_id },
                }),
                RelocationKind::FieldByteSize => Ok(ComputedRelocationValue {
                    value: u64::from(size),
                    access: Access::None,
                }),
                rel_kind => {
                    let ty = btf.type_by_id(type_id)?;
                    return Err(RelocationError::InvalidRelocationKindForType {
                        relocation_number: number,
                        relocation_kind: format!("{rel_kind:?}"),
                        type_kind: format!("{:?}", ty.kind()),
                        error: "invalid relocation kind for array type",
                    });
                }
            };
        }

        let ty = btf.type_by_id(type_id)?;
        let (ll_ty, member) = match ty {
            BtfType::Struct(t) => (ty, &t.members[index]),
            BtfType::Union(t) => (ty, &t.members[index]),
            _ => {
                return Err(RelocationError::InvalidRelocationKindForType {
                    relocation_number: number,
                    relocation_kind: format!("{kind:?}"),
                    type_kind: format!("{:?}", ty.kind()),
                    error: "field relocation on a type that doesn't have fields",
                });
            }
        };

        let BtfMember {
            name_offset: _,
            btf_type,
            offset: _,
        } = member;
        let member_type_id = btf.resolve_type(*btf_type)?;
        let member_ty = btf.type_by_id(member_type_id)?;

        let bit_size = ll_ty.member_bit_field_size(member).unwrap() as u64;
        let is_bitfield = bit_size > 0;
        let too_wide = |bit_size| RelocationError::FieldTooWide {
            relocation_number: number,
            kind,
            field: spec.path(),
            bit_offset: *bit_offset,
            bit_size,
        };
        let type_size = || btf.type_size(member_type_id).map(|size| size as u32);
        // The number of bytes to load, and the position of the field in them, in bits.
        let load = || -> Result<(u32, u64), RelocationError> {
            if !is_bitfield {
                let byte_size = type_size()?;
                return Ok((byte_size, bit_offset % 8));
            }
            // find out the smallest int size to load the bitfield
            let mut byte_size = member_ty.size().filter(|size| *size != 0).ok_or_else(|| {
                RelocationError::UnsizedBitfield {
                    relocation_number: number,
                    field: spec.path(),
                    member_kind: member_ty.kind(),
                }
            })?;
            loop {
                let load_bits = u64::from(byte_size) * 8;
                let shift = bit_offset % load_bits;
                if shift + bit_size <= load_bits {
                    return Ok((byte_size, shift));
                }
                if byte_size >= 8 {
                    return Err(too_wide(bit_size));
                }
                byte_size *= 2;
            }
        };
        let bit_size = || -> Result<u64, RelocationError> {
            if is_bitfield {
                return Ok(bit_size);
            }
            let byte_size = type_size()?;
            Ok(u64::from(byte_size) * 8)
        };

        let mut access = Access::None;
        let value = match kind {
            RelocationKind::FieldByteOffset => {
                let (byte_size, shift) = load()?;
                let bit_size = bit_size()?;
                access = if is_bitfield {
                    Access::Bitfield(Bitfield {
                        bit_offset: *bit_offset,
                        bit_size,
                    })
                } else {
                    Access::Field {
                        size: byte_size,
                        type_id: member_type_id,
                    }
                };
                (bit_offset - shift) / 8
            }
            RelocationKind::FieldByteSize => {
                let (byte_size, _shift) = load()?;
                u64::from(byte_size)
            }
            RelocationKind::FieldSigned => match member_ty {
                BtfType::Enum(en) => u64::from(en.is_signed()),
                BtfType::Enum64(en) => u64::from(en.is_signed()),
                BtfType::Int(i) => i.encoding() as u64 & IntEncoding::Signed as u64,
                _ => 0,
            },
            RelocationKind::FieldLShift64 => {
                let (byte_size, shift) = load()?;
                let bit_size = bit_size()?;
                let padding = if cfg!(target_endian = "little") {
                    64u64.checked_sub(shift + bit_size)
                } else {
                    64u64
                        .checked_sub(u64::from(byte_size) * 8)
                        .map(|unused| unused + shift)
                };
                padding.ok_or_else(|| too_wide(bit_size))?
            }
            RelocationKind::FieldRShift64 => {
                let bit_size = bit_size()?;
                64u64
                    .checked_sub(bit_size)
                    .ok_or_else(|| too_wide(bit_size))?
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
        };

        Ok(ComputedRelocationValue { value, access })
    }

    fn compute_type_relocation(
        rel: &Relocation,
        spec: &AccessSpec<'_>,
    ) -> Result<ComputedRelocationValue, RelocationError> {
        let value = match rel.kind {
            RelocationKind::TypeIdLocal | RelocationKind::TypeIdTarget => {
                u64::from(spec.root_type_id)
            }
            RelocationKind::TypeExists => 1,
            RelocationKind::TypeSize => {
                let size = spec.btf.type_size(spec.root_type_id)?;
                size as u64
            }
            kind => {
                #[expect(
                    clippy::unreachable,
                    reason = "unexpected relocation kinds indicate an internal bug"
                )]
                {
                    unreachable!("unexpected relocation kind {:?}", kind)
                }
            }
        };

        Ok(ComputedRelocationValue {
            value,
            access: Access::None,
        })
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;
    use crate::btf::Int;

    // Adds `struct record` with one field: `record_size` bytes, and a member of an unsigned
    // integer type of `base_size` bytes. A `bit_width` of 0 makes it an ordinary member.
    fn add_record(
        btf: &mut Btf,
        record_size: u32,
        base_size: u32,
        bit_offset: u32,
        bit_width: u32,
    ) -> u32 {
        let field = btf.add_string("field");
        let record = btf.add_string("record");
        let base = btf.add_type(BtfType::Int(Int::new(0, base_size, IntEncoding::None, 0)));
        let member = BtfMember {
            name_offset: field,
            btf_type: base,
            offset: (bit_width << 24) | bit_offset,
        };
        btf.add_type(BtfType::Struct(
            Struct::new(record, vec![member], record_size).with_bitfields(),
        ))
    }

    fn relocation(kind: RelocationKind, type_id: u32) -> Relocation {
        Relocation {
            kind,
            ins_offset: 0,
            type_id,
            access_str_offset: 0,
            number: 7,
        }
    }

    #[test]
    fn root_index_offset() {
        let mut btf = Btf::new();
        let type_id = add_record(&mut btf, 16, 4, 32, 0);
        let rel = relocation(RelocationKind::FieldByteOffset, type_id);
        let local = AccessSpec::new(&btf, type_id, "2:0", rel).unwrap();
        let candidate = Candidate {
            name: "record".into(),
            btf: &btf,
            type_id,
        };
        let target = match_candidate(&local, &candidate).unwrap().unwrap();
        for spec in [&local, &target] {
            let ComputedRelocationValue { value, access: _ } =
                ComputedRelocation::compute_field_relocation(&rel, spec).unwrap();
            assert_eq!(value, 2 * 16 + 4);
        }
    }

    #[rstest]
    // A bitfield can use part of a type that is wider than a register.
    #[case::wide_type_offset(RelocationKind::FieldByteOffset, 16, 60, 8, 0)]
    #[case::wide_type_size(RelocationKind::FieldByteSize, 16, 60, 8, 16)]
    // The load grows until it contains the bitfield.
    #[case::straddling_offset(RelocationKind::FieldByteOffset, 1, 20, 8, 2)]
    #[case::straddling_size(RelocationKind::FieldByteSize, 1, 20, 8, 2)]
    #[case::straddling_right_shift(RelocationKind::FieldRShift64, 1, 20, 8, 56)]
    #[case::full_width(RelocationKind::FieldRShift64, 8, 64, 64, 0)]
    // The sign and the right shift don't depend on the load, even if none fits the bitfield.
    #[case::crossing_signed(RelocationKind::FieldSigned, 8, 60, 8, 0)]
    #[case::crossing_right_shift(RelocationKind::FieldRShift64, 8, 60, 8, 56)]
    fn field_value(
        #[case] kind: RelocationKind,
        #[case] base_size: u32,
        #[case] bit_offset: u32,
        #[case] bit_width: u32,
        #[case] expected: u64,
    ) {
        let mut btf = Btf::new();
        let type_id = add_record(&mut btf, 16, base_size, bit_offset, bit_width);
        let rel = relocation(kind, type_id);
        let spec = AccessSpec::new(&btf, type_id, "0:0", rel).unwrap();
        let ComputedRelocationValue { value, access: _ } =
            ComputedRelocation::compute_field_relocation(&rel, &spec).unwrap();
        assert_eq!(value, expected);
    }

    #[rstest]
    #[case::zero_sized_type(
        RelocationKind::FieldByteOffset,
        0,
        0,
        8,
        "relocation #7 refers to the bitfield `record.field`, whose type `Int` has no size"
    )]
    #[case::unaligned_64_bits(
        RelocationKind::FieldByteOffset,
        8,
        4,
        64,
        "relocation #7 of kind `FieldByteOffset` can't extract `record.field`, 64 bits at bit 4, with a 64-bit load"
    )]
    #[case::wide_left_shift(
        RelocationKind::FieldLShift64,
        16,
        0,
        65,
        "relocation #7 of kind `FieldLShift64` can't extract `record.field`, 65 bits at bit 0, with a 64-bit load"
    )]
    #[case::wide_right_shift(
        RelocationKind::FieldRShift64,
        16,
        0,
        0,
        "relocation #7 of kind `FieldRShift64` can't extract `record.field`, 128 bits at bit 0, with a 64-bit load"
    )]
    fn field_error(
        #[case] kind: RelocationKind,
        #[case] base_size: u32,
        #[case] bit_offset: u32,
        #[case] bit_width: u32,
        #[case] expected: &str,
    ) {
        let mut btf = Btf::new();
        let type_id = add_record(&mut btf, 16, base_size, bit_offset, bit_width);
        let rel = relocation(kind, type_id);
        let spec = AccessSpec::new(&btf, type_id, "0:0", rel).unwrap();
        let error = ComputedRelocation::compute_field_relocation(&rel, &spec).unwrap_err();
        assert_eq!(error.to_string(), expected);
    }

    #[test]
    fn offset_overflow() {
        let mut btf = Btf::new();
        // This overflows with a 32-bit `usize` too.
        let type_id = add_record(&mut btf, u32::MAX, 4, 0, 0);
        let rel = relocation(RelocationKind::FieldByteOffset, type_id);
        let error = AccessSpec::new(&btf, type_id, &format!("{}:0", usize::MAX), rel).unwrap_err();
        assert_eq!(
            error.to_string(),
            "the bit offset of the field in relocation #7 overflows 64 bits"
        );
    }

    #[rstest]
    #[case::type_id(RelocationKind::TypeIdTarget)]
    #[case::type_size(RelocationKind::TypeSize)]
    fn missing_target_type(#[case] kind: RelocationKind) {
        let mut btf = Btf::new();
        let type_id = add_record(&mut btf, 16, 4, 0, 0);
        let rel = relocation(kind, type_id);
        let local = AccessSpec::new(&btf, type_id, "0", rel).unwrap();
        let ComputedRelocation { local: _, target } =
            ComputedRelocation::new(&rel, &local, None).unwrap();
        assert!(target.is_none(), "{target:?}");
    }

    #[test]
    fn target_field_error() {
        let mut btf = Btf::new();
        let local_id = add_record(&mut btf, 16, 4, 0, 8);
        let target_id = add_record(&mut btf, 16, 0, 0, 8);
        let rel = relocation(RelocationKind::FieldByteOffset, local_id);
        let local = AccessSpec::new(&btf, local_id, "0:0", rel).unwrap();
        let target = AccessSpec::new(&btf, target_id, "0:0", rel).unwrap();
        let ComputedRelocation {
            local: _,
            target: missing,
        } = ComputedRelocation::new(&rel, &local, None).unwrap();
        assert!(missing.is_none(), "{missing:?}");
        let error = ComputedRelocation::new(&rel, &local, Some(&target)).unwrap_err();
        assert_eq!(
            error.to_string(),
            "relocation #7 refers to the bitfield `record.field`, whose type `Int` has no size"
        );
    }

    #[test]
    fn recursive_target_type() {
        let mut btf = Btf::new();
        let local_id = add_record(&mut btf, 16, 4, 0, 0);
        let rel = relocation(RelocationKind::FieldByteOffset, local_id);
        let local = AccessSpec::new(&btf, local_id, "0:0", rel).unwrap();

        // An anonymous member with the type of its parent.
        let mut target_btf = Btf::new();
        let name = target_btf.add_string("record");
        let type_id = add_record(&mut target_btf, 16, 4, 0, 0) + 1;
        let member = BtfMember {
            name_offset: 0,
            btf_type: type_id,
            offset: 0,
        };
        let added = target_btf.add_type(BtfType::Struct(Struct::new(name, vec![member], 16)));
        assert_eq!(added, type_id);
        let candidate = Candidate {
            name: "record".into(),
            btf: &target_btf,
            type_id,
        };
        let error = match_candidate(&local, &candidate).unwrap_err();
        assert_eq!(
            error.to_string(),
            "maximum nesting level reached evaluating candidate type `record`"
        );
    }

    // Applies relocations of the first field of the record, one per instruction.
    fn relocate_field<const N: usize>(
        mut local_btf: Btf,
        type_id: u32,
        target_btf: &Btf,
        relocations: [(RelocationKind, u32); N],
    ) -> Result<[bpf_insn; N], RelocationError> {
        let access_str_offset = local_btf.add_string("0:0");
        let instructions = relocations.map(|(_, code)| bpf_insn {
            code: code as u8,
            _bitfield_1: bpf_insn::new_bitfield_1(0, 0),
            off: 0,
            imm: 0,
        });
        let mut ins_offset = 0;
        let relos = relocations.map(|(kind, _)| {
            let rel = Relocation {
                ins_offset,
                access_str_offset,
                ..relocation(kind, type_id)
            };
            ins_offset += size_of::<bpf_insn>();
            rel
        });
        let function = Function {
            address: 0,
            name: "program".to_owned(),
            section_index: SectionIndex(0),
            section_offset: 0,
            instructions: instructions.to_vec(),
            func_info: Default::default(),
            line_info: Default::default(),
            func_info_rec_size: 0,
            line_info_rec_size: 0,
        };
        let mut functions = BTreeMap::from([((0, 0), function)]);
        relocate_btf_functions(
            SectionIndex(0),
            &mut functions,
            &relos,
            &relocated_shifts(relos.iter()),
            &local_btf,
            target_btf,
            &mut TargetCandidates::default(),
        )?;
        let function = functions.remove(&(0, 0)).unwrap();
        Ok(function.instructions.try_into().unwrap())
    }

    // Two target types whose fields are at the same offset.
    #[rstest]
    #[case::narrow_first([4, 8])]
    #[case::wide_first([8, 4])]
    fn ambiguous_width(#[case] sizes: [u32; 2]) {
        let mut target_btf = Btf::new();
        for size in sizes {
            let _type_id = add_record(&mut target_btf, 16, size, 0, 0);
        }
        let relocate = |code| {
            let mut local_btf = Btf::new();
            let type_id = add_record(&mut local_btf, 16, 4, 0, 0);
            let relocations = [(RelocationKind::FieldByteOffset, code)];
            relocate_field(local_btf, type_id, &target_btf, relocations)
        };

        let error = relocate(BPF_LDX | BPF_W).unwrap_err();
        assert!(
            matches!(error, RelocationError::ConflictingCandidates { .. }),
            "{error:?}"
        );

        // The offset alone is the same for both.
        let [ins] = relocate(BPF_ALU64).unwrap();
        assert_eq!(ins.imm, 0);
    }

    #[test]
    fn equivalent_candidates() {
        let mut target_btf = Btf::new();
        for _ in 0..2 {
            let _type_id = add_record(&mut target_btf, 16, 8, 32, 0);
        }
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 16, 4, 0, 0);
        let relocations = [(RelocationKind::FieldByteOffset, BPF_LDX | BPF_W)];
        let [ins] = relocate_field(local_btf, type_id, &target_btf, relocations).unwrap();
        assert_eq!((u32::from(ins.code), ins.off), (BPF_LDX | BPF_DW, 4));
    }

    // Relocates uses of a 4-bit field that moved from bit 0 to `target`. The 4-byte type of the
    // target field makes libbpf's rule pick offset 0 for all of these.
    fn relocate_bitfield<const N: usize>(
        (bit_offset, bit_width): (u32, u32),
        relocations: [(RelocationKind, u32); N],
    ) -> Result<[bpf_insn; N], RelocationError> {
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 16, 1, 0, 4);
        let mut target_btf = Btf::new();
        let _type_id = add_record(&mut target_btf, 16, 4, bit_offset, bit_width);
        relocate_field(local_btf, type_id, &target_btf, relocations)
    }

    #[test]
    fn moved_bitfield_load() {
        let relocations = [(RelocationKind::FieldByteOffset, BPF_LDX | BPF_B)];
        let [load] = relocate_bitfield((8, 4), relocations).unwrap();
        assert_eq!((load.off, load.imm), (1, 0));
    }

    // Clang can load more bytes than the field needs, here from offset 0 for a field at bit 8.
    #[test]
    fn moved_bitfield_before_record() {
        let mut local_btf = Btf::new();
        let type_id = add_record(&mut local_btf, 16, 4, 8, 4);
        let mut target_btf = Btf::new();
        let _type_id = add_record(&mut target_btf, 16, 4, 0, 4);
        let relocations = [(RelocationKind::FieldByteOffset, BPF_LDX | BPF_W)];
        let error = relocate_field(local_btf, type_id, &target_btf, relocations).unwrap_err();
        assert_eq!(
            error.to_string(),
            "relocation #7 can't move the access to `record.field` from 4 bits at bit 8 to 4 bits at bit 0, use `BPF_CORE_READ_BITFIELD`"
        );
    }

    // The relocations of `BPF_CORE_READ_BITFIELD`.
    #[test]
    fn moved_bitfield_relocated_shifts() {
        let [offset, size, left_shift, right_shift] = relocate_bitfield(
            (8, 4),
            [
                RelocationKind::FieldByteOffset,
                RelocationKind::FieldByteSize,
                RelocationKind::FieldLShift64,
                RelocationKind::FieldRShift64,
            ]
            .map(|kind| (kind, BPF_ALU64)),
        )
        .unwrap();
        assert_eq!((offset.off, offset.imm), (0, 0));
        assert_eq!(size.imm, 4);
        let expected = cfg_select! {
            target_endian = "little" => 64 - 12,
            target_endian = "big" => 32 + 8,
        };
        assert_eq!(left_shift.imm, expected);
        assert_eq!(right_shift.imm, 60);
    }

    #[rstest]
    fn unclear_shifts(
        #[values(
            RelocationKind::FieldByteSize,
            RelocationKind::FieldLShift64,
            RelocationKind::FieldRShift64
        )]
        kind: RelocationKind,
    ) {
        let relocations = [
            (RelocationKind::FieldByteOffset, BPF_LDX | BPF_B),
            (kind, BPF_ALU64),
        ];
        let error = relocate_bitfield((8, 4), relocations).unwrap_err();
        assert_eq!(
            error.to_string(),
            "relocation #7 accesses the bitfield `record.field`, 4 bits at bit 0 locally and 4 bits at bit 8 in the target, but the program also relocates its size or shifts, so the right offset is unclear; only use `BPF_CORE_READ_BITFIELD` for this field"
        );

        // After a move by four bytes, both uses need the same offset.
        let [load, _] = relocate_bitfield((32, 4), relocations).unwrap();
        assert_eq!(load.off, 4);
    }

    #[rstest]
    #[case::partial_byte(
        (4, 4),
        "relocation #7 can't move the access to `record.field` from 4 bits at bit 0 to 4 bits at bit 4, use `BPF_CORE_READ_BITFIELD`"
    )]
    #[case::resized(
        (8, 5),
        "relocation #7 can't move the access to `record.field` from 4 bits at bit 0 to 5 bits at bit 8, use `BPF_CORE_READ_BITFIELD`"
    )]
    #[case::out_of_range(
        (40_000 * 8, 4),
        "instruction #0 referenced by relocation #7 is invalid: value `40000` overflows 16 bits offset field"
    )]
    #[case::ordinary_target(
        (0, 0),
        "instruction #0 referenced by relocation #7 is invalid: `record.field` is a bitfield in only one of the local and target types"
    )]
    fn moved_bitfield_error(#[case] target: (u32, u32), #[case] expected: &str) {
        let relocations = [(RelocationKind::FieldByteOffset, BPF_LDX | BPF_B)];
        let error = relocate_bitfield(target, relocations).unwrap_err();
        assert_eq!(error.to_string(), expected);
    }
}
