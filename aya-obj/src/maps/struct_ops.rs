use std::ops::Range;

use object::Endianness;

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
    /// The callback's pointer slot size in the kernel layout, in bytes.
    pub size: usize,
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
        let pointer_size = kernel_pointer_size(kernel_btf)?;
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
        let data_range = member_range(kernel_btf, wrapper, data_member, pointer_size)?;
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
            // BPF object pointers are always 64-bit, even for 32-bit loaders.
            let range = member_range(&self.btf, local, member, size_of::<u64>() as u32)?;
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
            let target_range = member_range(kernel_btf, target, target_member, pointer_size)?;
            let offset = data_range.start + target_range.start;
            if let Some(program_name) = relocation {
                if !is_callback(&self.btf, member.btf_type)?
                    || !is_callback(kernel_btf, target_member.btf_type)?
                    || range.len() != size_of::<u64>()
                    || target_range.len() != pointer_size as usize
                {
                    return Err(Invalid(format!(
                        "relocated struct ops member `{name}` is not a callback"
                    )));
                }
                value.programs.push(StructOpsProgram {
                    name: program_name.clone(),
                    member_index: index as u32,
                    offset,
                    size: target_range.len(),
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
                let destination = &mut value.data[offset..offset + bytes.len()];
                destination.copy_from_slice(bytes);
                if self.endianness != Endianness::default() {
                    swap_scalar_endianness(&self.btf, member.btf_type, destination, 0)?;
                }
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

fn kernel_pointer_size(btf: &Btf) -> Result<u32, StructOpsRelocationError> {
    // Match libbpf's determine_ptr_size long spellings, but never fall back to
    // the loader's architecture when the kernel BTF is insufficient.
    for ty in btf.types() {
        let BtfType::Int(int) = ty else {
            continue;
        };
        if matches!(int.size, 4 | 8)
            && matches!(
                btf.string_at(int.name_offset)?.as_ref(),
                "long"
                    | "long int"
                    | "int long"
                    | "unsigned long"
                    | "long unsigned"
                    | "unsigned long int"
                    | "unsigned int long"
                    | "long unsigned int"
                    | "long int unsigned"
                    | "int unsigned long"
                    | "int long unsigned"
            )
        {
            return Ok(int.size);
        }
    }
    Err(Invalid(
        "cannot determine kernel pointer size from BTF long integer types".into(),
    ))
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
    pointer_size: u32,
) -> Result<Range<usize>, StructOpsRelocationError> {
    let bit_offset = s.member_bit_offset(member);
    if s.member_bit_field_size(member) != 0 || !bit_offset.is_multiple_of(8) {
        return Err(Invalid(
            "struct ops bitfields and unaligned members are unsupported".into(),
        ));
    }
    let start = bit_offset / 8;
    let end = start
        .checked_add(btf.type_size_with_pointer_size(member.btf_type, pointer_size)?)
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
        (BtfType::Int(l), BtfType::Int(t)) => {
            // Different toolchains (e.g. clang for BPF, GCC + pahole for the
            // kernel) can produce different integer encodings in BTF. These
            // differences do not affect the byte copy performed during
            // relocation, so ignore them.
            l.size == t.size && l.offset() == t.offset() && l.bits() == t.bits()
        }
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

// Called only after scalar_types_match has validated the complete member.
fn swap_scalar_endianness(
    btf: &Btf,
    type_id: u32,
    bytes: &mut [u8],
    depth: usize,
) -> Result<(), BtfError> {
    if depth >= MAX_RESOLVE_DEPTH {
        return Err(BtfError::MaximumTypeDepthReached { type_id });
    }
    match btf.type_by_id(btf.resolve_type(type_id)?)? {
        BtfType::Array(array) => {
            // Empty arrays and arrays of zero-sized elements have no bytes to
            // convert. In particular, never pass a zero chunk size below.
            if array.array.len != 0 && !bytes.is_empty() {
                let element_size = bytes.len() / array.array.len as usize;
                for element in bytes.chunks_exact_mut(element_size) {
                    swap_scalar_endianness(btf, array.array.element_type, element, depth + 1)?;
                }
            }
        }
        BtfType::Int(_) | BtfType::Enum(_) | BtfType::Enum64(_) | BtfType::Float(_) => {
            // Reversing the representation also preserves signed integers and
            // floating-point bit patterns. One-byte values remain unchanged.
            bytes.reverse();
        }
        _ => return Err(BtfError::UnexpectedBtfType { type_id }),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::btf::{Array, Enum, Enum64, Float, FuncProto, Int, IntEncoding, Ptr, Typedef};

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
    const UNSIGNED_CHAR: u32 = 11;
    const UNSIGNED_NAME: u32 = 12;
    const CHAR_MARKER: u32 = 13;
    const CHAR_MARKER_NAME: u32 = 14;
    const OFFSET_U64: u32 = 15;
    const LOCAL: u32 = 16;
    const TARGET: u32 = 17;
    const WRAPPER: u32 = 18;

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
            BtfType::Int(Int::new(0, 1, IntEncoding::Signed, 0)),
            BtfType::Array(Array::new(0, CHAR, U64, 16)),
            BtfType::FuncProto(FuncProto::new(Vec::new(), 0)),
            BtfType::Ptr(Ptr::new(0, PROTO)),
            BtfType::Typedef(Typedef::new(0, POINTER)),
            BtfType::Int(Int::new(0, 4, IntEncoding::None, 0)),
            BtfType::Int(Int::new(0, 8, IntEncoding::Signed, 0)),
            BtfType::Int(Int::new(0, 2, IntEncoding::None, 0)),
            BtfType::Array(Array::new(0, U16, U16, 8)),
            BtfType::Int(Int::new(0, 1, IntEncoding::None, 0)),
            BtfType::Array(Array::new(0, UNSIGNED_CHAR, U64, 16)),
            BtfType::Int(Int::new(0, 1, IntEncoding::Char, 0)),
            BtfType::Array(Array::new(0, CHAR_MARKER, U64, 16)),
            BtfType::Int(Int::new(0, 8, IntEncoding::None, 1)),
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
        fixture_with_long(
            target_members,
            wrapper_members,
            data,
            relocations,
            "long",
            8,
        )
    }

    fn fixture_with_long(
        target_members: &[Member],
        wrapper_members: &[Member],
        data: &[u8],
        relocations: &[(u32, &str)],
        long_name: &str,
        long_size: u32,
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
        let long_name = kernel.add_string(long_name);
        kernel.add_type(BtfType::Int(Int::new(
            long_name,
            long_size,
            IntEncoding::Signed,
            0,
        )));
        let map = StructOpsMap {
            endianness: Endianness::default(),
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
    fn relocates_numeric_initializers_to_native_endian() {
        const BIG: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        const LITTLE_2: &[u8] = &[2, 1, 4, 3, 6, 5, 8, 7, 10, 9, 12, 11, 14, 13, 16, 15];
        const LITTLE_4: &[u8] = &[4, 3, 2, 1, 8, 7, 6, 5, 12, 11, 10, 9, 16, 15, 14, 13];
        const LITTLE_8: &[u8] = &[8, 7, 6, 5, 4, 3, 2, 1, 16, 15, 14, 13, 12, 11, 10, 9];
        const LITTLE_16: &[u8] = &[16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1];

        let mut btf = Btf::new();
        let long_name = btf.add_string("long");
        for ty in [
            BtfType::Int(Int::new(long_name, 8, IntEncoding::Signed, 0)), // 1
            BtfType::Int(Int::new(0, 1, IntEncoding::None, 0)),           // 2
            BtfType::Int(Int::new(0, 2, IntEncoding::None, 0)),           // 3
            BtfType::Int(Int::new(0, 4, IntEncoding::None, 0)),           // 4
            BtfType::Int(Int::new(0, 16, IntEncoding::None, 0)),          // 5
            BtfType::Enum(Enum::new(0, false, Vec::new())),               // 6
            BtfType::Enum64(Enum64::new(0, false, Vec::new())),           // 7
            BtfType::Float(Float::new(0, 4)),                             // 8
            BtfType::Float(Float::new(0, 8)),                             // 9
            BtfType::Array(Array::new(0, 2, 4, 16)),                      // 10: bytes
            BtfType::Array(Array::new(0, 3, 4, 8)),                       // 11: u16s
            BtfType::Array(Array::new(0, 4, 4, 4)),                       // 12: u32s
            BtfType::Array(Array::new(0, 1, 4, 2)),                       // 13: u64s
            BtfType::Array(Array::new(0, 3, 4, 2)),                       // 14: inner u16s
            BtfType::Array(Array::new(0, 14, 4, 4)),                      // 15: nested u16s
            BtfType::Typedef(Typedef::new(0, 15)),                        // 16
            BtfType::Array(Array::new(0, 6, 4, 4)),                       // 17: enums
            BtfType::Array(Array::new(0, 7, 4, 2)),                       // 18: enum64s
            BtfType::Array(Array::new(0, 8, 4, 4)),                       // 19: floats
            BtfType::Array(Array::new(0, 9, 4, 2)),                       // 20: doubles
            BtfType::Array(Array::new(0, 2, 4, 4)),                       // 21: inner bytes
            BtfType::Array(Array::new(0, 21, 4, 4)),                      // 22: nested bytes
        ] {
            btf.add_type(ty);
        }
        for (type_id, size, little) in [
            (1, 8, LITTLE_8),
            (2, 1, BIG),
            (3, 2, LITTLE_2),
            (4, 4, LITTLE_4),
            (5, 16, LITTLE_16),
            (6, 4, LITTLE_4),
            (7, 8, LITTLE_8),
            (8, 4, LITTLE_4),
            (9, 8, LITTLE_8),
            (10, 16, BIG),
            (11, 16, LITTLE_2),
            (12, 16, LITTLE_4),
            (13, 16, LITTLE_8),
            (15, 16, LITTLE_2),
            (16, 16, LITTLE_2),
            (17, 16, LITTLE_4),
            (18, 16, LITTLE_8),
            (19, 16, LITTLE_4),
            (20, 16, LITTLE_8),
            (22, 16, BIG),
        ] {
            let mut local = btf.clone();
            let local_members = members(&mut local, &[("value", type_id, 0)]);
            let struct_id = local.add_type(BtfType::Struct(Struct::new(0, local_members, size)));
            let mut kernel = local.clone();
            let wrapper_members = members(&mut kernel, &[("data", struct_id, 8)]);
            let wrapper_id =
                kernel.add_type(BtfType::Struct(Struct::new(0, wrapper_members, size + 8)));
            for endianness in [Endianness::Little, Endianness::Big] {
                let source = if endianness == Endianness::Little {
                    little
                } else {
                    BIG
                };
                let expected = if Endianness::default() == Endianness::Little {
                    little
                } else {
                    BIG
                };
                let map = StructOpsMap {
                    endianness,
                    section_index: 1,
                    symbol_index: 1,
                    struct_type_name: "test_ops".into(),
                    btf: local.clone(),
                    struct_type_id: struct_id,
                    relocations: BTreeMap::new(),
                    data: source[..size as usize].to_vec(),
                    auto_attach: true,
                };
                let value = map.relocate(&kernel, struct_id, wrapper_id).unwrap();
                assert_eq!(&value.data[..8], &[0; 8]);
                assert_eq!(
                    &value.data[8..],
                    &expected[..size as usize],
                    "type {type_id}, {endianness:?}"
                );
            }
        }
    }

    #[test]
    fn resolves_pointer_sizes_independently_of_host() {
        let btf = base_btf();
        for pointer_size in [4, 8] {
            assert_eq!(
                btf.type_size_with_pointer_size(CALLBACK, pointer_size)
                    .unwrap(),
                pointer_size as usize
            );
            assert_eq!(
                btf.type_size_with_pointer_size(NAME, pointer_size).unwrap(),
                16
            );
        }
        assert_eq!(btf.type_size(CALLBACK).unwrap(), size_of::<usize>());
    }

    #[test]
    fn relocates_callbacks_to_kernel_pointer_slots() {
        for pointer_size in [4, 8] {
            let (map, kernel) = fixture_with_long(
                &[
                    ("unused", CALLBACK, 0),
                    ("init", CALLBACK, pointer_size),
                    ("flags", U64, 2 * pointer_size),
                    ("name", NAME, 2 * pointer_size + 8),
                ],
                WRAPPER_MEMBERS,
                DATA,
                RELOCATIONS,
                "long unsigned int",
                pointer_size,
            );
            let value = map.relocate(&kernel, TARGET, WRAPPER).unwrap();
            assert_eq!(value.programs[0].offset, 16 + pointer_size as usize);
            assert_eq!(value.programs[0].size, pointer_size as usize);
            assert_eq!(value.programs[0].member_index, 1);
            let scalar_offset = 16 + 2 * pointer_size as usize;
            assert_eq!(&value.data[scalar_offset..scalar_offset + 24], &DATA[..24]);
        }
    }

    #[test]
    fn rejects_missing_or_invalid_kernel_long() {
        for (name, size) in [("", 8), ("long long", 8), ("long", 2)] {
            let (map, kernel) = fixture_with_long(
                TARGET_MEMBERS,
                WRAPPER_MEMBERS,
                DATA,
                RELOCATIONS,
                name,
                size,
            );
            assert!(
                map.relocate(&kernel, TARGET, WRAPPER)
                    .unwrap_err()
                    .to_string()
                    .contains("cannot determine kernel pointer size")
            );
        }
    }

    #[test]
    fn validates_callback_bounds_with_kernel_pointer_size() {
        const MEMBERS: &[Member] = &[
            ("unused", CALLBACK, 0),
            ("init", CALLBACK, 36),
            ("flags", U64, 8),
            ("name", NAME, 16),
        ];
        for pointer_size in [4, 8] {
            let (map, kernel) = fixture_with_long(
                MEMBERS,
                WRAPPER_MEMBERS,
                DATA,
                RELOCATIONS,
                "unsigned long",
                pointer_size,
            );
            let result = map.relocate(&kernel, TARGET, WRAPPER);
            if pointer_size == 4 {
                let value = result.unwrap();
                assert_eq!(value.programs[0].offset, 52);
                assert_eq!(value.programs[0].size, 4);
            } else {
                assert!(result.unwrap_err().to_string().contains("exceeds"));
            }
        }
    }

    #[test]
    fn rejects_nonzero_upper_half_of_unrelocated_bpf_pointer() {
        let data = [&[0; 36][..], &[1, 0, 0, 0]].concat();
        let (map, kernel) = fixture(TARGET_MEMBERS, WRAPPER_MEMBERS, &data, &[]);
        assert!(
            map.relocate(&kernel, TARGET, WRAPPER)
                .unwrap_err()
                .to_string()
                .contains("incompatible")
        );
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
    fn accepts_scalars_with_different_encodings() {
        for (flags_type, name_type) in [(U64, UNSIGNED_NAME), (U64, CHAR_MARKER_NAME), (I64, NAME)]
        {
            let (map, kernel) = fixture(
                &[
                    ("unused", CALLBACK, 0),
                    ("init", CALLBACK, 8),
                    ("flags", flags_type, 16),
                    ("name", name_type, 24),
                ],
                WRAPPER_MEMBERS,
                DATA,
                RELOCATIONS,
            );
            let value = map.relocate(&kernel, TARGET, WRAPPER).unwrap();
            assert_eq!(&value.data[32..], &DATA[..24]);
        }
    }

    #[test]
    fn rejects_scalar_size_or_bit_offset_changes() {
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
                ("flags", OFFSET_U64, 16),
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
