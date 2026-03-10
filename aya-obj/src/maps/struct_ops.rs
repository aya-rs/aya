use std::ops::Range;

use super::StructOpsMap;
use crate::btf::{Btf, BtfError, BtfMember, BtfType, MAX_RESOLVE_DEPTH, Struct};

/// A callback referenced by a struct ops initializer, relocated to kernel BTF.
#[derive(Debug)]
pub struct StructOpsProgram {
    /// The program symbol referenced by the initializer.
    pub name: String,
    /// The callback's member index in the kernel struct.
    pub member_index: u32,
    /// The callback's byte offset in the wrapper map value.
    pub offset: usize,
}

/// A struct ops initializer translated to the kernel's layout.
#[derive(Debug)]
pub struct StructOpsValue {
    /// Wrapper-sized bytes with scalar initializers at their kernel offsets.
    pub data: Vec<u8>,
    /// Callbacks whose file descriptors must be written into [`Self::data`].
    pub programs: Vec<StructOpsProgram>,
}

/// An error translating a struct ops initializer to a kernel layout.
#[derive(Debug, thiserror::Error)]
pub enum StructOpsRelocationError {
    /// Invalid BTF metadata.
    #[error(transparent)]
    Btf(#[from] BtfError),
    /// An incompatible or unsupported initializer or kernel layout.
    #[error("{0}")]
    Invalid(String),
}

use StructOpsRelocationError::Invalid;

impl StructOpsMap {
    /// Translates initialized members by name into the kernel's struct ops
    /// wrapper. Uninitialized members are left zero, and function pointers are
    /// populated only from this map's initializer relocations.
    pub fn relocate(
        &self,
        kernel_btf: &Btf,
        struct_type_id: u32,
        wrapper_type_id: u32,
    ) -> Result<StructOpsValue, StructOpsRelocationError> {
        let local = struct_type(&self.btf, self.struct_type_id)?;
        let target = struct_type(kernel_btf, struct_type_id)?;
        let wrapper = struct_type(kernel_btf, wrapper_type_id)?;
        let data_member = wrapper
            .members
            .iter()
            .find(|member| {
                kernel_btf
                    .string_at(member.name_offset)
                    .is_ok_and(|s| s == "data")
            })
            .ok_or_else(|| Invalid("struct ops wrapper has no `data` member".into()))?;
        if kernel_btf.resolve_type(data_member.btf_type)? != struct_type_id {
            return Err(Invalid(
                "struct ops wrapper `data` has the wrong type".into(),
            ));
        }
        let data_range = member_range(kernel_btf, wrapper, data_member)?;
        if self.data.len() != local.size as usize {
            return Err(Invalid(
                "struct ops initializer size does not match local BTF".into(),
            ));
        }
        let mut value = StructOpsValue {
            data: vec![0; wrapper.size as usize],
            programs: Vec::new(),
        };
        for member in &local.members {
            let range = member_range(&self.btf, local, member)?;
            let bytes = &self.data[range.clone()];
            let relocation = self.relocations.get(&(range.start as u32));
            if relocation.is_none() && bytes.iter().all(|&b| b == 0) {
                continue;
            }
            let name = self.btf.string_at(member.name_offset)?;
            let (index, target_member) = target
                .members
                .iter()
                .enumerate()
                .find(|(_, m)| kernel_btf.string_at(m.name_offset).is_ok_and(|s| s == name))
                .ok_or_else(|| {
                    Invalid(format!(
                        "initialized struct ops member `{name}` is absent from kernel BTF"
                    ))
                })?;
            let target_range = member_range(kernel_btf, target, target_member)?;
            let offset = data_range.start + target_range.start;
            if let Some(program_name) = relocation {
                if !is_callback(&self.btf, member.btf_type)?
                    || !is_callback(kernel_btf, target_member.btf_type)?
                    || range.len() != size_of::<u64>()
                    || target_range.len() != size_of::<u64>()
                {
                    return Err(Invalid(format!(
                        "relocated struct ops member `{name}` is not a callback"
                    )));
                }
                value.programs.push(StructOpsProgram {
                    name: program_name.clone(),
                    member_index: index as u32,
                    offset,
                });
            } else {
                if range.len() != target_range.len()
                    || !scalar_types_match(
                        &self.btf,
                        member.btf_type,
                        kernel_btf,
                        target_member.btf_type,
                        0,
                    )?
                {
                    return Err(Invalid(format!(
                        "incompatible initialized struct ops member `{name}`"
                    )));
                }
                value.data[offset..offset + bytes.len()].copy_from_slice(bytes);
            }
        }
        if value.programs.len() != self.relocations.len() {
            return Err(Invalid(
                "struct ops relocation does not identify a complete callback member".into(),
            ));
        }
        Ok(value)
    }
}

fn struct_type(btf: &Btf, id: u32) -> Result<&Struct, StructOpsRelocationError> {
    match btf.type_by_id(id)? {
        BtfType::Struct(s) => Ok(s),
        _ => Err(Invalid(format!("BTF type {id} is not a struct"))),
    }
}

fn member_range(
    btf: &Btf,
    s: &Struct,
    member: &BtfMember,
) -> Result<Range<usize>, StructOpsRelocationError> {
    let bit_offset = s.member_bit_offset(member);
    if s.member_bit_field_size(member) != 0 || !bit_offset.is_multiple_of(8) {
        return Err(Invalid(
            "struct ops bitfields and unaligned members are unsupported".into(),
        ));
    }
    let start = bit_offset / 8;
    let end = start
        .checked_add(btf.type_size(member.btf_type)?)
        .filter(|&end| end <= s.size as usize)
        .ok_or_else(|| Invalid("struct ops member exceeds its enclosing struct".into()))?;
    Ok(start..end)
}

fn is_callback(btf: &Btf, id: u32) -> Result<bool, BtfError> {
    let BtfType::Ptr(ptr) = btf.type_by_id(btf.resolve_type(id)?)? else {
        return Ok(false);
    };
    Ok(matches!(
        btf.type_by_id(btf.resolve_type(ptr.btf_type)?)?,
        BtfType::FuncProto(_)
    ))
}

fn scalar_types_match(
    local: &Btf,
    local_id: u32,
    target: &Btf,
    target_id: u32,
    depth: usize,
) -> Result<bool, BtfError> {
    if depth >= MAX_RESOLVE_DEPTH {
        return Err(BtfError::MaximumTypeDepthReached { type_id: local_id });
    }
    let local_type = local.type_by_id(local.resolve_type(local_id)?)?;
    let target_type = target.type_by_id(target.resolve_type(target_id)?)?;
    Ok(match (local_type, target_type) {
        (BtfType::Int(l), BtfType::Int(t)) => l.size == t.size && l.data == t.data,
        (BtfType::Enum(l), BtfType::Enum(t)) => l.size == t.size && l.is_signed() == t.is_signed(),
        (BtfType::Enum64(l), BtfType::Enum64(t)) => {
            l.size == t.size && l.is_signed() == t.is_signed()
        }
        (BtfType::Float(l), BtfType::Float(t)) => l.size == t.size,
        (BtfType::Array(l), BtfType::Array(t)) => {
            l.array.len == t.array.len
                && scalar_types_match(
                    local,
                    l.array.element_type,
                    target,
                    t.array.element_type,
                    depth + 1,
                )?
        }
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::btf::{Array, FuncProto, Int, IntEncoding, Ptr, Typedef};

    // Type IDs follow the declarations in base_btf and fixture.
    const U64: u32 = 1;
    const CHAR: u32 = 2;
    const NAME: u32 = 3;
    const PROTO: u32 = 4;
    const POINTER: u32 = 5;
    const CALLBACK: u32 = 6;
    const U32: u32 = 7;
    const I64: u32 = 8;
    const U16: u32 = 9;
    const SHORT_ARRAY: u32 = 10;
    const LOCAL: u32 = 11;
    const TARGET: u32 = 12;
    const WRAPPER: u32 = 13;

    type Member = (&'static str, u32, u32);

    const LOCAL_MEMBERS: &[Member] = &[
        ("flags", U64, 0),
        ("name", NAME, 8),
        ("init", CALLBACK, 24),
        ("unused", CALLBACK, 32),
    ];
    const TARGET_MEMBERS: &[Member] = &[
        ("unused", CALLBACK, 0),
        ("init", CALLBACK, 8),
        ("flags", U64, 16),
        ("name", NAME, 24),
    ];
    const WRAPPER_MEMBERS: &[Member] = &[("state", U64, 0), ("data", TARGET, 16)];
    const RELOCATIONS: &[(u32, &str)] = &[(24, "scx_init")];
    const DATA: &[u8] = &[
        // flags
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, // name
        b'd', b'e', b'm', b'o', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // init and unused
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];

    fn base_btf() -> Btf {
        let mut btf = Btf::new();
        for ty in [
            BtfType::Int(Int::new(0, 8, IntEncoding::None, 0)),
            BtfType::Int(Int::new(0, 1, IntEncoding::Char, 0)),
            BtfType::Array(Array::new(0, CHAR, U64, 16)),
            BtfType::FuncProto(FuncProto::new(Vec::new(), 0)),
            BtfType::Ptr(Ptr::new(0, PROTO)),
            BtfType::Typedef(Typedef::new(0, POINTER)),
            BtfType::Int(Int::new(0, 4, IntEncoding::None, 0)),
            BtfType::Int(Int::new(0, 8, IntEncoding::Signed, 0)),
            BtfType::Int(Int::new(0, 2, IntEncoding::None, 0)),
            BtfType::Array(Array::new(0, U16, U16, 8)),
        ] {
            btf.add_type(ty);
        }
        btf
    }

    fn members(btf: &mut Btf, definitions: &[Member]) -> Vec<BtfMember> {
        definitions
            .iter()
            .map(|&(name, btf_type, offset)| BtfMember {
                name_offset: btf.add_string(name),
                btf_type,
                offset: offset * 8,
            })
            .collect()
    }

    fn fixture(
        target_members: &[Member],
        wrapper_members: &[Member],
        data: &[u8],
        relocations: &[(u32, &str)],
    ) -> (StructOpsMap, Btf) {
        let mut btf = base_btf();
        let name = btf.add_string("test_ops");
        let local = members(&mut btf, LOCAL_MEMBERS);
        assert_eq!(
            btf.add_type(BtfType::Struct(Struct::new(name, local, 40))),
            LOCAL
        );
        let mut kernel = btf.clone();
        let target = members(&mut kernel, target_members);
        assert_eq!(
            kernel.add_type(BtfType::Struct(Struct::new(name, target, 40))),
            TARGET
        );
        let wrapper = members(&mut kernel, wrapper_members);
        assert_eq!(
            kernel.add_type(BtfType::Struct(Struct::new(0, wrapper, 56))),
            WRAPPER
        );
        let map = StructOpsMap {
            section_index: 1,
            symbol_index: 1,
            struct_type_name: "test_ops".into(),
            btf,
            struct_type_id: LOCAL,
            relocations: relocations
                .iter()
                .map(|&(offset, name)| (offset, name.into()))
                .collect::<BTreeMap<_, _>>(),
            data: data.to_vec(),
            auto_attach: true,
        };
        (map, kernel)
    }

    #[test]
    fn translates_reordered_scalar_array_and_callback_members() {
        let (map, kernel) = fixture(TARGET_MEMBERS, WRAPPER_MEMBERS, DATA, RELOCATIONS);
        let value = map.relocate(&kernel, TARGET, WRAPPER).unwrap();
        let expected: Vec<_> = [0; 32]
            .into_iter()
            .chain(DATA[..24].iter().copied())
            .collect();
        assert_eq!(value.data, expected);
        let [callback] = value.programs.as_slice() else {
            panic!("one referenced callback expected")
        };
        assert_eq!(callback.name, "scx_init");
        assert_eq!(callback.member_index, 1);
        assert_eq!(callback.offset, 24);
    }

    #[test]
    fn rejects_missing_or_out_of_bounds_wrapper_data() {
        for (wrapper_members, error) in [
            (&[("state", U64, 0)][..], "no `data`"),
            (&[("state", U64, 0), ("data", TARGET, 56)][..], "exceeds"),
        ] {
            let (map, kernel) = fixture(TARGET_MEMBERS, wrapper_members, DATA, RELOCATIONS);
            assert!(
                map.relocate(&kernel, TARGET, WRAPPER)
                    .unwrap_err()
                    .to_string()
                    .contains(error)
            );
        }
    }

    #[test]
    fn rejects_wrong_wrapper_data_type() {
        let (map, kernel) = fixture(
            TARGET_MEMBERS,
            &[("state", U64, 0), ("data", LOCAL, 16)],
            DATA,
            RELOCATIONS,
        );
        assert!(
            map.relocate(&kernel, TARGET, WRAPPER)
                .unwrap_err()
                .to_string()
                .contains("wrong type")
        );
    }

    #[test]
    fn rejects_truncated_initializer_and_member_ranges() {
        let (map, kernel) = fixture(TARGET_MEMBERS, WRAPPER_MEMBERS, &DATA[..39], RELOCATIONS);
        assert!(
            map.relocate(&kernel, TARGET, WRAPPER)
                .unwrap_err()
                .to_string()
                .contains("size does not match")
        );
        let (map, kernel) = fixture(
            &[
                ("unused", CALLBACK, 0),
                ("init", CALLBACK, 8),
                ("flags", U64, 40),
                ("name", NAME, 24),
            ],
            WRAPPER_MEMBERS,
            DATA,
            RELOCATIONS,
        );
        assert!(
            map.relocate(&kernel, TARGET, WRAPPER)
                .unwrap_err()
                .to_string()
                .contains("exceeds")
        );
    }

    #[test]
    fn requires_only_initialized_members_to_exist_in_kernel() {
        const WITHOUT_FLAGS: &[Member] = &[
            ("unused", CALLBACK, 0),
            ("init", CALLBACK, 8),
            ("name", NAME, 24),
        ];
        let (map, kernel) = fixture(WITHOUT_FLAGS, WRAPPER_MEMBERS, DATA, RELOCATIONS);
        assert!(
            map.relocate(&kernel, TARGET, WRAPPER)
                .unwrap_err()
                .to_string()
                .contains("absent")
        );
        let (map, kernel) = fixture(WITHOUT_FLAGS, WRAPPER_MEMBERS, &[0; 40], RELOCATIONS);
        map.relocate(&kernel, TARGET, WRAPPER).unwrap();
    }

    #[test]
    fn rejects_scalar_size_or_encoding_changes() {
        for target_members in [
            &[
                ("unused", CALLBACK, 0),
                ("init", CALLBACK, 8),
                ("flags", U32, 16),
                ("name", NAME, 24),
            ],
            &[
                ("unused", CALLBACK, 0),
                ("init", CALLBACK, 8),
                ("flags", I64, 16),
                ("name", NAME, 24),
            ],
        ] {
            let (map, kernel) = fixture(target_members, WRAPPER_MEMBERS, DATA, RELOCATIONS);
            assert!(
                map.relocate(&kernel, TARGET, WRAPPER)
                    .unwrap_err()
                    .to_string()
                    .contains("incompatible")
            );
        }
    }

    #[test]
    fn rejects_array_shape_changes_even_if_total_size_matches() {
        let (map, kernel) = fixture(
            &[
                ("unused", CALLBACK, 0),
                ("init", CALLBACK, 8),
                ("flags", U64, 16),
                ("name", SHORT_ARRAY, 24),
            ],
            WRAPPER_MEMBERS,
            DATA,
            RELOCATIONS,
        );
        assert!(
            map.relocate(&kernel, TARGET, WRAPPER)
                .unwrap_err()
                .to_string()
                .contains("incompatible")
        );
    }

    #[test]
    fn rejects_non_callback_and_interior_relocations() {
        for (relocations, error) in [
            (&[(25, "scx_init")][..], "complete callback"),
            (&[(0, "scx_init")][..], "not a callback"),
        ] {
            let (map, kernel) = fixture(TARGET_MEMBERS, WRAPPER_MEMBERS, DATA, relocations);
            assert!(
                map.relocate(&kernel, TARGET, WRAPPER)
                    .unwrap_err()
                    .to_string()
                    .contains(error)
            );
        }
        let (map, kernel) = fixture(
            &[
                ("unused", CALLBACK, 0),
                ("init", U64, 8),
                ("flags", U64, 16),
                ("name", NAME, 24),
            ],
            WRAPPER_MEMBERS,
            DATA,
            RELOCATIONS,
        );
        assert!(
            map.relocate(&kernel, TARGET, WRAPPER)
                .unwrap_err()
                .to_string()
                .contains("not a callback")
        );
    }

    #[test]
    fn rejects_nonzero_pointer_without_relocation() {
        let (map, kernel) = fixture(TARGET_MEMBERS, WRAPPER_MEMBERS, &[1; 40], RELOCATIONS);
        assert!(
            map.relocate(&kernel, TARGET, WRAPPER)
                .unwrap_err()
                .to_string()
                .contains("incompatible")
        );
    }
}
