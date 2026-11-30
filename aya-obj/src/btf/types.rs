#![expect(clippy::unused_self, reason = "these APIs are horrible")]
#![expect(missing_docs, reason = "TODO")]

use std::{fmt::Display, string::ToString as _};

use object::{Endian as _, Endianness};

use crate::btf::{Btf, BtfError, MAX_RESOLVE_DEPTH};

#[derive(Clone, Debug)]
pub enum BtfType {
    Unknown,
    Fwd(Fwd),
    Const(Const),
    Volatile(Volatile),
    Restrict(Restrict),
    Ptr(Ptr),
    Typedef(Typedef),
    Func(Func),
    Int(Int),
    Float(Float),
    Enum(Enum),
    Array(Array),
    Struct(Struct),
    Union(Union),
    FuncProto(FuncProto),
    Var(Var),
    DataSec(DataSec),
    DeclTag(DeclTag),
    TypeTag(TypeTag),
    Enum64(Enum64),
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct Fwd {
    pub name_offset: u32,
    info: u32,
    _unused: u32,
}

impl Fwd {
    pub(crate) fn to_bytes(&self, endianness: Endianness) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            _unused,
        } = self;
        three_words(endianness, *name_offset, *info, *_unused)
    }

    pub(crate) const fn kind(&self) -> BtfKind {
        BtfKind::Fwd
    }

    pub(crate) const fn type_info_size(&self) -> usize {
        size_of::<Self>()
    }
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct Const {
    pub name_offset: u32,
    info: u32,
    pub btf_type: u32,
}

impl Const {
    pub(crate) fn to_bytes(&self, endianness: Endianness) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            btf_type,
        } = self;
        three_words(endianness, *name_offset, *info, *btf_type)
    }

    pub(crate) const fn kind(&self) -> BtfKind {
        BtfKind::Const
    }

    pub(crate) const fn type_info_size(&self) -> usize {
        size_of::<Self>()
    }

    pub(crate) const fn new(btf_type: u32) -> Self {
        let info = (BtfKind::Const as u32) << 24;
        Self {
            name_offset: 0,
            info,
            btf_type,
        }
    }
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct Volatile {
    pub name_offset: u32,
    info: u32,
    pub btf_type: u32,
}

impl Volatile {
    pub(crate) fn to_bytes(&self, endianness: Endianness) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            btf_type,
        } = self;
        three_words(endianness, *name_offset, *info, *btf_type)
    }

    pub(crate) const fn kind(&self) -> BtfKind {
        BtfKind::Volatile
    }

    pub(crate) const fn type_info_size(&self) -> usize {
        size_of::<Self>()
    }
}

#[derive(Clone, Debug)]
pub struct Restrict {
    pub name_offset: u32,
    _info: u32,
    pub btf_type: u32,
}

impl Restrict {
    pub(crate) fn to_bytes(&self, endianness: Endianness) -> Vec<u8> {
        let Self {
            name_offset,
            _info,
            btf_type,
        } = self;
        three_words(endianness, *name_offset, *_info, *btf_type)
    }

    pub(crate) const fn kind(&self) -> BtfKind {
        BtfKind::Restrict
    }

    pub(crate) const fn type_info_size(&self) -> usize {
        size_of::<Self>()
    }
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct Ptr {
    pub name_offset: u32,
    info: u32,
    pub btf_type: u32,
}

impl Ptr {
    pub(crate) fn to_bytes(&self, endianness: Endianness) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            btf_type,
        } = self;
        three_words(endianness, *name_offset, *info, *btf_type)
    }

    pub(crate) const fn kind(&self) -> BtfKind {
        BtfKind::Ptr
    }

    pub(crate) const fn type_info_size(&self) -> usize {
        size_of::<Self>()
    }

    pub const fn new(name_offset: u32, btf_type: u32) -> Self {
        let info = (BtfKind::Ptr as u32) << 24;
        Self {
            name_offset,
            info,
            btf_type,
        }
    }
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct Typedef {
    pub name_offset: u32,
    info: u32,
    pub btf_type: u32,
}

impl Typedef {
    pub(crate) fn to_bytes(&self, endianness: Endianness) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            btf_type,
        } = self;
        three_words(endianness, *name_offset, *info, *btf_type)
    }

    pub(crate) const fn kind(&self) -> BtfKind {
        BtfKind::Typedef
    }

    pub(crate) const fn type_info_size(&self) -> usize {
        size_of::<Self>()
    }

    pub(crate) const fn new(name_offset: u32, btf_type: u32) -> Self {
        let info = (BtfKind::Typedef as u32) << 24;
        Self {
            name_offset,
            info,
            btf_type,
        }
    }
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct Float {
    pub name_offset: u32,
    info: u32,
    pub size: u32,
}

impl Float {
    pub(crate) fn to_bytes(&self, endianness: Endianness) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            size,
        } = self;
        three_words(endianness, *name_offset, *info, *size)
    }

    pub(crate) const fn kind(&self) -> BtfKind {
        BtfKind::Float
    }
    pub(crate) const fn type_info_size(&self) -> usize {
        size_of::<Self>()
    }

    pub const fn new(name_offset: u32, size: u32) -> Self {
        let info = (BtfKind::Float as u32) << 24;
        Self {
            name_offset,
            info,
            size,
        }
    }
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct Func {
    pub name_offset: u32,
    info: u32,
    pub btf_type: u32,
}

#[repr(u32)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FuncLinkage {
    Static = 0,
    Global = 1,
    Extern = 2,
    Unknown,
}

impl From<u32> for FuncLinkage {
    fn from(v: u32) -> Self {
        match v {
            0 => Self::Static,
            1 => Self::Global,
            2 => Self::Extern,
            _ => Self::Unknown,
        }
    }
}

impl Func {
    pub(crate) fn to_bytes(&self, endianness: Endianness) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            btf_type,
        } = self;
        three_words(endianness, *name_offset, *info, *btf_type)
    }

    pub(crate) const fn kind(&self) -> BtfKind {
        BtfKind::Func
    }
    pub(crate) const fn type_info_size(&self) -> usize {
        size_of::<Self>()
    }

    pub const fn new(name_offset: u32, proto: u32, linkage: FuncLinkage) -> Self {
        let mut info = (BtfKind::Func as u32) << 24;
        info |= (linkage as u32) & 0xFFFF;
        Self {
            name_offset,
            info,
            btf_type: proto,
        }
    }

    pub(crate) fn linkage(&self) -> FuncLinkage {
        (self.info & 0xFFFF).into()
    }

    pub(crate) const fn set_linkage(&mut self, linkage: FuncLinkage) {
        self.info = (self.info & 0xFFFF0000) | (linkage as u32) & 0xFFFF;
    }
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct TypeTag {
    pub name_offset: u32,
    info: u32,
    pub btf_type: u32,
}

impl TypeTag {
    pub(crate) fn to_bytes(&self, endianness: Endianness) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            btf_type,
        } = self;
        three_words(endianness, *name_offset, *info, *btf_type)
    }

    pub(crate) const fn kind(&self) -> BtfKind {
        BtfKind::TypeTag
    }

    pub(crate) const fn type_info_size(&self) -> usize {
        size_of::<Self>()
    }

    pub const fn new(name_offset: u32, btf_type: u32) -> Self {
        let info = (BtfKind::TypeTag as u32) << 24;
        Self {
            name_offset,
            info,
            btf_type,
        }
    }
}

#[repr(u32)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IntEncoding {
    None,
    Signed = 1,
    Char = 2,
    Bool = 4,
    Unknown,
}

impl From<u32> for IntEncoding {
    fn from(v: u32) -> Self {
        match v {
            0 => Self::None,
            1 => Self::Signed,
            2 => Self::Char,
            4 => Self::Bool,
            _ => Self::Unknown,
        }
    }
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct Int {
    pub name_offset: u32,
    info: u32,
    pub size: u32,
    pub data: u32,
}

impl Int {
    pub(crate) fn to_bytes(&self, endianness: Endianness) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            size,
            data,
        } = self;
        [
            endianness.write_u32(*name_offset),
            endianness.write_u32(*info),
            endianness.write_u32(*size),
            endianness.write_u32(*data),
        ]
        .concat()
    }

    pub(crate) const fn kind(&self) -> BtfKind {
        BtfKind::Int
    }
    pub(crate) const fn type_info_size(&self) -> usize {
        size_of::<Self>()
    }

    pub const fn new(name_offset: u32, size: u32, encoding: IntEncoding, offset: u32) -> Self {
        let info = (BtfKind::Int as u32) << 24;
        let mut data = 0u32;
        data |= (encoding as u32 & 0x0f) << 24;
        data |= (offset & 0xff) << 16;
        data |= (size * 8) & 0xff;
        Self {
            name_offset,
            info,
            size,
            data,
        }
    }

    pub(crate) fn encoding(&self) -> IntEncoding {
        ((self.data & 0x0f000000) >> 24).into()
    }

    pub(crate) const fn offset(&self) -> u32 {
        (self.data & 0x00ff0000) >> 16
    }

    // TODO: Remove directive this when this crate is pub
    #[cfg(test)]
    pub(crate) const fn bits(&self) -> u32 {
        self.data & 0x000000ff
    }
}

#[repr(C)]
#[derive(Debug, Clone)]
pub struct BtfEnum {
    pub name_offset: u32,
    pub value: u32,
}

impl BtfEnum {
    pub const fn new(name_offset: u32, value: u32) -> Self {
        Self { name_offset, value }
    }
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct Enum {
    pub name_offset: u32,
    info: u32,
    pub size: u32,
    pub variants: Vec<BtfEnum>,
}

impl Enum {
    pub(crate) fn to_bytes(&self, endianness: Endianness) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            size,
            variants,
        } = self;
        [
            endianness.write_u32(*name_offset),
            endianness.write_u32(*info),
            endianness.write_u32(*size),
        ]
        .into_iter()
        .chain(variants.iter().flat_map(|BtfEnum { name_offset, value }| {
            [endianness.write_u32(*name_offset), endianness.write_u32(*value)]
        }))
        .flatten()
        .collect()
    }

    pub(crate) const fn kind(&self) -> BtfKind {
        BtfKind::Enum
    }

    pub(crate) const fn type_info_size(&self) -> usize {
        size_of::<Fwd>() + size_of::<BtfEnum>() * self.variants.len()
    }

    pub const fn new(name_offset: u32, signed: bool, variants: Vec<BtfEnum>) -> Self {
        let mut info = (BtfKind::Enum as u32) << 24;
        info |= (variants.len() as u32) & 0xFFFF;
        if signed {
            info |= 1 << 31;
        }
        Self {
            name_offset,
            info,
            size: 4,
            variants,
        }
    }

    pub(crate) const fn is_signed(&self) -> bool {
        self.info >> 31 == 1
    }

    pub(crate) const fn set_signed(&mut self, signed: bool) {
        if signed {
            self.info |= 1 << 31;
        } else {
            self.info &= !(1 << 31);
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BtfEnum64 {
    pub name_offset: u32,
    pub value_low: u32,
    pub value_high: u32,
}

impl BtfEnum64 {
    pub const fn new(name_offset: u32, value: u64) -> Self {
        Self {
            name_offset,
            value_low: value as u32,
            value_high: (value >> 32) as u32,
        }
    }
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct Enum64 {
    pub name_offset: u32,
    info: u32,
    pub size: u32,
    pub variants: Vec<BtfEnum64>,
}

impl Enum64 {
    pub(crate) fn to_bytes(&self, endianness: Endianness) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            size,
            variants,
        } = self;
        [
            endianness.write_u32(*name_offset),
            endianness.write_u32(*info),
            endianness.write_u32(*size),
        ]
        .into_iter()
        .chain(variants.iter().flat_map(
            |BtfEnum64 {
                 name_offset,
                 value_low,
                 value_high,
             }| {
                [
                    endianness.write_u32(*name_offset),
                    endianness.write_u32(*value_low),
                    endianness.write_u32(*value_high),
                ]
            },
        ))
        .flatten()
        .collect()
    }

    pub(crate) const fn kind(&self) -> BtfKind {
        BtfKind::Enum64
    }

    pub(crate) const fn type_info_size(&self) -> usize {
        size_of::<Fwd>() + size_of::<BtfEnum64>() * self.variants.len()
    }

    pub(crate) const fn is_signed(&self) -> bool {
        self.info >> 31 == 1
    }

    pub const fn new(name_offset: u32, signed: bool, variants: Vec<BtfEnum64>) -> Self {
        let mut info = (BtfKind::Enum64 as u32) << 24;
        if signed {
            info |= 1 << 31
        }
        info |= (variants.len() as u32) & 0xFFFF;
        Self {
            name_offset,
            info,
            // According to the documentation:
            //
            // https://www.kernel.org/doc/html/next/bpf/btf.html
            //
            // The size may be 1/2/4/8. Since BtfEnum64::new() takes a u64, we
            // can assume that the size is 8.
            size: 8,
            variants,
        }
    }
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct BtfMember {
    pub name_offset: u32,
    pub btf_type: u32,
    pub offset: u32,
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct Struct {
    pub name_offset: u32,
    info: u32,
    pub size: u32,
    pub members: Vec<BtfMember>,
}

impl Struct {
    pub(crate) fn to_bytes(&self, endianness: Endianness) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            size,
            members,
        } = self;
        [
            endianness.write_u32(*name_offset),
            endianness.write_u32(*info),
            endianness.write_u32(*size),
        ]
        .into_iter()
        .chain(members.iter().flat_map(
            |BtfMember {
                 name_offset,
                 btf_type,
                 offset,
             }| {
                [
                    endianness.write_u32(*name_offset),
                    endianness.write_u32(*btf_type),
                    endianness.write_u32(*offset),
                ]
            },
        ))
        .flatten()
        .collect()
    }

    pub(crate) const fn kind(&self) -> BtfKind {
        BtfKind::Struct
    }

    pub(crate) const fn type_info_size(&self) -> usize {
        size_of::<Fwd>() + size_of::<BtfMember>() * self.members.len()
    }

    pub(crate) const fn new(name_offset: u32, members: Vec<BtfMember>, size: u32) -> Self {
        let mut info = (BtfKind::Struct as u32) << 24;
        info |= (members.len() as u32) & 0xFFFF;
        Self {
            name_offset,
            info,
            size,
            members,
        }
    }

    pub(crate) const fn member_bit_offset(&self, member: &BtfMember) -> usize {
        let k_flag = self.info >> 31 == 1;
        let bit_offset = if k_flag {
            member.offset & 0xFFFFFF
        } else {
            member.offset
        };

        bit_offset as usize
    }

    pub(crate) const fn member_bit_field_size(&self, member: &BtfMember) -> usize {
        let k_flag = (self.info >> 31) == 1;
        let size = if k_flag { member.offset >> 24 } else { 0 };

        size as usize
    }
}

/// Snapshot of a single `ENUM64` variant so we can recover its 64-bit constant
/// after the type is rewritten into a UNION.
#[derive(Clone, Debug)]
pub struct Enum64VariantFallback {
    pub name_offset: u32,
    pub value: u64,
}

/// Aggregate of the metadata we need to faithfully reconstruct a downgraded
/// `ENUM64` during CO-RE relocation.
#[derive(Clone, Debug)]
pub struct Enum64Fallback {
    pub signed: bool,
    pub variants: Vec<Enum64VariantFallback>,
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct Union {
    pub name_offset: u32,
    info: u32,
    pub size: u32,
    pub members: Vec<BtfMember>,
    pub enum64_fallback: Option<Enum64Fallback>,
}

impl Union {
    pub(crate) const fn new(
        name_offset: u32,
        size: u32,
        members: Vec<BtfMember>,
        enum64_fallback: Option<Enum64Fallback>,
    ) -> Self {
        let mut info = (BtfKind::Union as u32) << 24;
        info |= (members.len() as u32) & 0xFFFF;
        Self {
            name_offset,
            info,
            size,
            members,
            enum64_fallback,
        }
    }

    pub(crate) fn to_bytes(&self, endianness: Endianness) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            size,
            members,
            enum64_fallback: _,
        } = self;
        [
            endianness.write_u32(*name_offset),
            endianness.write_u32(*info),
            endianness.write_u32(*size),
        ]
        .into_iter()
        .chain(members.iter().flat_map(
            |BtfMember {
                 name_offset,
                 btf_type,
                 offset,
             }| {
                [
                    endianness.write_u32(*name_offset),
                    endianness.write_u32(*btf_type),
                    endianness.write_u32(*offset),
                ]
            },
        ))
        .flatten()
        .collect()
    }

    pub(crate) const fn kind(&self) -> BtfKind {
        BtfKind::Union
    }

    pub(crate) const fn type_info_size(&self) -> usize {
        size_of::<Fwd>() + size_of::<BtfMember>() * self.members.len()
    }

    pub(crate) const fn member_bit_offset(&self, member: &BtfMember) -> usize {
        let k_flag = self.info >> 31 == 1;
        let bit_offset = if k_flag {
            member.offset & 0xFFFFFF
        } else {
            member.offset
        };

        bit_offset as usize
    }

    pub(crate) const fn member_bit_field_size(&self, member: &BtfMember) -> usize {
        let k_flag = (self.info >> 31) == 1;
        let size = if k_flag { member.offset >> 24 } else { 0 };

        size as usize
    }
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct BtfArray {
    pub element_type: u32,
    pub index_type: u32,
    pub len: u32,
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct Array {
    pub name_offset: u32,
    info: u32,
    _unused: u32,
    #[expect(clippy::struct_field_names, reason = "TODO")]
    pub array: BtfArray,
}

impl Array {
    pub(crate) fn to_bytes(&self, endianness: Endianness) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            _unused,
            array,
        } = self;
        [
            endianness.write_u32(*name_offset),
            endianness.write_u32(*info),
            #[expect(clippy::used_underscore_binding, reason = "need them bytes")]
            endianness.write_u32(*_unused),
            endianness.write_u32(array.element_type),
            endianness.write_u32(array.index_type),
            endianness.write_u32(array.len),
        ]
        .concat()
    }

    pub(crate) const fn kind(&self) -> BtfKind {
        BtfKind::Array
    }

    pub(crate) const fn type_info_size(&self) -> usize {
        size_of::<Self>()
    }

    #[cfg(test)]
    pub(crate) const fn new(
        name_offset: u32,
        element_type: u32,
        index_type: u32,
        len: u32,
    ) -> Self {
        let info = (BtfKind::Array as u32) << 24;
        Self {
            name_offset,
            info,
            _unused: 0,
            array: BtfArray {
                element_type,
                index_type,
                len,
            },
        }
    }
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct BtfParam {
    pub name_offset: u32,
    pub btf_type: u32,
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct FuncProto {
    pub name_offset: u32,
    info: u32,
    pub return_type: u32,
    pub params: Vec<BtfParam>,
}

impl FuncProto {
    pub(crate) fn to_bytes(&self, endianness: Endianness) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            return_type,
            params,
        } = self;
        [
            endianness.write_u32(*name_offset),
            endianness.write_u32(*info),
            endianness.write_u32(*return_type),
        ]
        .into_iter()
        .chain(params.iter().flat_map(
            |BtfParam {
                 name_offset,
                 btf_type,
             }| { [endianness.write_u32(*name_offset), endianness.write_u32(*btf_type)] },
        ))
        .flatten()
        .collect()
    }

    pub(crate) const fn kind(&self) -> BtfKind {
        BtfKind::FuncProto
    }

    pub(crate) const fn type_info_size(&self) -> usize {
        size_of::<Fwd>() + size_of::<BtfParam>() * self.params.len()
    }

    pub const fn new(params: Vec<BtfParam>, return_type: u32) -> Self {
        let mut info = (BtfKind::FuncProto as u32) << 24;
        info |= (params.len() as u32) & 0xFFFF;
        Self {
            name_offset: 0,
            info,
            return_type,
            params,
        }
    }
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VarLinkage {
    Static,
    Global,
    Extern,
    Unknown,
}

impl From<u32> for VarLinkage {
    fn from(v: u32) -> Self {
        match v {
            0 => Self::Static,
            1 => Self::Global,
            2 => Self::Extern,
            _ => Self::Unknown,
        }
    }
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct Var {
    pub name_offset: u32,
    info: u32,
    pub btf_type: u32,
    pub linkage: VarLinkage,
}

impl Var {
    pub(crate) fn to_bytes(&self, endianness: Endianness) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            btf_type,
            linkage,
        } = self;
        [
            endianness.write_u32(*name_offset),
            endianness.write_u32(*info),
            endianness.write_u32(*btf_type),
            endianness.write_u32(*linkage as u32),
        ]
        .concat()
    }

    pub(crate) const fn kind(&self) -> BtfKind {
        BtfKind::Var
    }

    pub(crate) const fn type_info_size(&self) -> usize {
        size_of::<Self>()
    }

    pub const fn new(name_offset: u32, btf_type: u32, linkage: VarLinkage) -> Self {
        let info = (BtfKind::Var as u32) << 24;
        Self {
            name_offset,
            info,
            btf_type,
            linkage,
        }
    }
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct DataSecEntry {
    pub btf_type: u32,
    pub offset: u32,
    pub size: u32,
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct DataSec {
    pub name_offset: u32,
    info: u32,
    pub size: u32,
    pub entries: Vec<DataSecEntry>,
}

impl DataSec {
    pub(crate) fn to_bytes(&self, endianness: Endianness) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            size,
            entries,
        } = self;
        [
            endianness.write_u32(*name_offset),
            endianness.write_u32(*info),
            endianness.write_u32(*size),
        ]
        .into_iter()
        .chain(entries.iter().flat_map(
            |DataSecEntry {
                 btf_type,
                 offset,
                 size,
             }| {
                [
                    endianness.write_u32(*btf_type),
                    endianness.write_u32(*offset),
                    endianness.write_u32(*size),
                ]
            },
        ))
        .flatten()
        .collect()
    }

    pub(crate) const fn kind(&self) -> BtfKind {
        BtfKind::DataSec
    }

    pub(crate) const fn type_info_size(&self) -> usize {
        size_of::<Fwd>() + size_of::<DataSecEntry>() * self.entries.len()
    }

    pub const fn new(name_offset: u32, entries: Vec<DataSecEntry>, size: u32) -> Self {
        let mut info = (BtfKind::DataSec as u32) << 24;
        info |= (entries.len() as u32) & 0xFFFF;
        Self {
            name_offset,
            info,
            size,
            entries,
        }
    }
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct DeclTag {
    pub name_offset: u32,
    info: u32,
    pub btf_type: u32,
    pub component_index: i32,
}

impl DeclTag {
    pub(crate) fn to_bytes(&self, endianness: Endianness) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            btf_type,
            component_index,
        } = self;
        [
            endianness.write_u32(*name_offset),
            endianness.write_u32(*info),
            endianness.write_u32(*btf_type),
            endianness.write_i32(*component_index),
        ]
        .concat()
    }

    pub(crate) const fn kind(&self) -> BtfKind {
        BtfKind::DeclTag
    }

    pub(crate) const fn type_info_size(&self) -> usize {
        size_of::<Self>()
    }

    pub const fn new(name_offset: u32, btf_type: u32, component_index: i32) -> Self {
        let info = (BtfKind::DeclTag as u32) << 24;
        Self {
            name_offset,
            info,
            btf_type,
            component_index,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
#[repr(u32)]
pub enum BtfKind {
    #[default]
    Unknown = 0,
    Int = 1,
    Ptr = 2,
    Array = 3,
    Struct = 4,
    Union = 5,
    Enum = 6,
    Fwd = 7,
    Typedef = 8,
    Volatile = 9,
    Const = 10,
    Restrict = 11,
    Func = 12,
    FuncProto = 13,
    Var = 14,
    DataSec = 15,
    Float = 16,
    DeclTag = 17,
    TypeTag = 18,
    Enum64 = 19,
}

impl TryFrom<u32> for BtfKind {
    type Error = BtfError;

    fn try_from(v: u32) -> Result<Self, Self::Error> {
        Ok(match v {
            0 => Self::Unknown,
            1 => Self::Int,
            2 => Self::Ptr,
            3 => Self::Array,
            4 => Self::Struct,
            5 => Self::Union,
            6 => Self::Enum,
            7 => Self::Fwd,
            8 => Self::Typedef,
            9 => Self::Volatile,
            10 => Self::Const,
            11 => Self::Restrict,
            12 => Self::Func,
            13 => Self::FuncProto,
            14 => Self::Var,
            15 => Self::DataSec,
            16 => Self::Float,
            17 => Self::DeclTag,
            18 => Self::TypeTag,
            19 => Self::Enum64,
            kind => return Err(BtfError::InvalidTypeKind { kind }),
        })
    }
}

impl Display for BtfKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unknown => write!(f, "[UNKNOWN]"),
            Self::Int => write!(f, "[INT]"),
            Self::Float => write!(f, "[FLOAT]"),
            Self::Ptr => write!(f, "[PTR]"),
            Self::Array => write!(f, "[ARRAY]"),
            Self::Struct => write!(f, "[STRUCT]"),
            Self::Union => write!(f, "[UNION]"),
            Self::Enum => write!(f, "[ENUM]"),
            Self::Fwd => write!(f, "[FWD]"),
            Self::Typedef => write!(f, "[TYPEDEF]"),
            Self::Volatile => write!(f, "[VOLATILE]"),
            Self::Const => write!(f, "[CONST]"),
            Self::Restrict => write!(f, "[RESTRICT]"),
            Self::Func => write!(f, "[FUNC]"),
            Self::FuncProto => write!(f, "[FUNC_PROTO]"),
            Self::Var => write!(f, "[VAR]"),
            Self::DataSec => write!(f, "[DATASEC]"),
            Self::DeclTag => write!(f, "[DECL_TAG]"),
            Self::TypeTag => write!(f, "[TYPE_TAG]"),
            Self::Enum64 => write!(f, "[ENUM64]"),
        }
    }
}

/// Reads three little- or big-endian `u32` words (`[name_offset, info, third]`)
/// from the start of a BTF type record. BTF is a binary format whose field
/// byte order is defined by the object file's endianness, so the words must be
/// converted with `endianness` rather than read in the host's native order.
fn read_u32_triple(data: &[u8], endianness: Endianness) -> Result<([u32; 3], &[u8]), BtfError> {
    if size_of::<u32>() * 3 > data.len() {
        return Err(BtfError::InvalidTypeInfo);
    }
    let mut words = [0u32; 3];
    for (i, chunk) in data[..size_of::<u32>() * 3].chunks_exact(size_of::<u32>()).enumerate() {
        words[i] = endianness.read_u32(chunk.try_into().unwrap());
    }
    Ok((words, &data[size_of::<u32>() * 3..]))
}

/// Reads a single little- or big-endian `u32`.
fn read_u32(data: &[u8], endianness: Endianness) -> Result<u32, BtfError> {
    let (chunk, _) = data.split_first_chunk::<4>().ok_or(BtfError::InvalidTypeInfo)?;
    Ok(endianness.read_u32(*chunk))
}

/// Reads `count` little- or big-endian `u32` words.
fn read_u32s(data: &[u8], count: usize, endianness: Endianness) -> Result<Vec<u32>, BtfError> {
    if size_of::<u32>() * count > data.len() {
        return Err(BtfError::InvalidTypeInfo);
    }
    Ok(data[..size_of::<u32>() * count]
        .chunks_exact(size_of::<u32>())
        .map(|chunk| endianness.read_u32(chunk.try_into().unwrap()))
        .collect())
}

/// Serializes three `u32` words in the BTF record's byte order.
fn three_words(endianness: Endianness, a: u32, b: u32, c: u32) -> Vec<u8> {
    [endianness.write_u32(a), endianness.write_u32(b), endianness.write_u32(c)].concat()
}

impl BtfType {
    pub(crate) fn read(data: &[u8], endianness: Endianness) -> Result<Self, BtfError> {
        let (ty, data) = read_u32_triple(data, endianness)?;
        let vlen = type_vlen(ty[1]);
        Ok(match type_kind(ty[1])? {
            BtfKind::Unknown => Self::Unknown,
            BtfKind::Fwd => Self::Fwd(Fwd {
                name_offset: ty[0],
                info: ty[1],
                _unused: 0,
            }),
            BtfKind::Const => Self::Const(Const {
                name_offset: ty[0],
                info: ty[1],
                btf_type: ty[2],
            }),
            BtfKind::Volatile => Self::Volatile(Volatile {
                name_offset: ty[0],
                info: ty[1],
                btf_type: ty[2],
            }),
            BtfKind::Restrict => Self::Restrict(Restrict {
                name_offset: ty[0],
                _info: ty[1],
                btf_type: ty[2],
            }),
            BtfKind::Ptr => Self::Ptr(Ptr {
                name_offset: ty[0],
                info: ty[1],
                btf_type: ty[2],
            }),
            BtfKind::Typedef => Self::Typedef(Typedef {
                name_offset: ty[0],
                info: ty[1],
                btf_type: ty[2],
            }),
            BtfKind::Func => Self::Func(Func {
                name_offset: ty[0],
                info: ty[1],
                btf_type: ty[2],
            }),
            BtfKind::Int => {
                let (data, _remainder) =
                    data.split_first_chunk().ok_or(BtfError::InvalidTypeInfo)?;
                let data = endianness.read_u32(*data);
                Self::Int(Int {
                    name_offset: ty[0],
                    info: ty[1],
                    size: ty[2],
                    data,
                })
            }
            BtfKind::Float => Self::Float(Float {
                name_offset: ty[0],
                info: ty[1],
                size: ty[2],
            }),
            BtfKind::Enum => Self::Enum(Enum {
                name_offset: ty[0],
                info: ty[1],
                size: ty[2],
                variants: {
                    let words = read_u32s(data, vlen * 2, endianness)?;
                    (0..vlen)
                        .map(|i| BtfEnum::new(words[i * 2], words[i * 2 + 1]))
                        .collect()
                },
            }),
            BtfKind::Enum64 => Self::Enum64(Enum64 {
                name_offset: ty[0],
                info: ty[1],
                size: ty[2],
                variants: {
                    let words = read_u32s(data, vlen * 3, endianness)?;
                    (0..vlen)
                        .map(|i| {
                            let value = (u64::from(words[i * 3 + 2]) << 32)
                                | u64::from(words[i * 3 + 1]);
                            BtfEnum64::new(words[i * 3], value)
                        })
                        .collect()
                },
            }),
            BtfKind::Array => Self::Array(Array {
                name_offset: ty[0],
                info: ty[1],
                _unused: 0,
                array: {
                    let words = read_u32s(data, 3, endianness)?;
                    BtfArray {
                        element_type: words[0],
                        index_type: words[1],
                        len: words[2],
                    }
                },
            }),
            BtfKind::Struct => Self::Struct(Struct {
                name_offset: ty[0],
                info: ty[1],
                size: ty[2],
                members: {
                    let words = read_u32s(data, vlen * 3, endianness)?;
                    (0..vlen)
                        .map(|i| BtfMember {
                            name_offset: words[i * 3],
                            btf_type: words[i * 3 + 1],
                            offset: words[i * 3 + 2],
                        })
                        .collect()
                },
            }),
            BtfKind::Union => Self::Union(Union {
                name_offset: ty[0],
                info: ty[1],
                size: ty[2],
                members: {
                    let words = read_u32s(data, vlen * 3, endianness)?;
                    (0..vlen)
                        .map(|i| BtfMember {
                            name_offset: words[i * 3],
                            btf_type: words[i * 3 + 1],
                            offset: words[i * 3 + 2],
                        })
                        .collect()
                },
                enum64_fallback: None,
            }),
            BtfKind::FuncProto => Self::FuncProto(FuncProto {
                name_offset: ty[0],
                info: ty[1],
                return_type: ty[2],
                params: {
                    let words = read_u32s(data, vlen * 2, endianness)?;
                    (0..vlen)
                        .map(|i| BtfParam {
                            name_offset: words[i * 2],
                            btf_type: words[i * 2 + 1],
                        })
                        .collect()
                },
            }),
            BtfKind::Var => Self::Var(Var {
                name_offset: ty[0],
                info: ty[1],
                btf_type: ty[2],
                linkage: VarLinkage::from(read_u32(data, endianness)?),
            }),
            BtfKind::DataSec => Self::DataSec(DataSec {
                name_offset: ty[0],
                info: ty[1],
                size: ty[2],
                entries: {
                    let words = read_u32s(data, vlen * 3, endianness)?;
                    (0..vlen)
                        .map(|i| DataSecEntry {
                            btf_type: words[i * 3],
                            offset: words[i * 3 + 1],
                            size: words[i * 3 + 2],
                        })
                        .collect()
                },
            }),
            BtfKind::DeclTag => Self::DeclTag(DeclTag {
                name_offset: ty[0],
                info: ty[1],
                btf_type: ty[2],
                component_index: read_u32(data, endianness)? as i32,
            }),
            BtfKind::TypeTag => Self::TypeTag(TypeTag {
                name_offset: ty[0],
                info: ty[1],
                btf_type: ty[2],
            }),
        })
    }

    pub(crate) fn to_bytes(&self, endianness: Endianness) -> Vec<u8> {
        match self {
            Self::Unknown => vec![],
            Self::Fwd(t) => t.to_bytes(endianness),
            Self::Const(t) => t.to_bytes(endianness),
            Self::Volatile(t) => t.to_bytes(endianness),
            Self::Restrict(t) => t.to_bytes(endianness),
            Self::Ptr(t) => t.to_bytes(endianness),
            Self::Typedef(t) => t.to_bytes(endianness),
            Self::Func(t) => t.to_bytes(endianness),
            Self::Int(t) => t.to_bytes(endianness),
            Self::Float(t) => t.to_bytes(endianness),
            Self::Enum(t) => t.to_bytes(endianness),
            Self::Enum64(t) => t.to_bytes(endianness),
            Self::Array(t) => t.to_bytes(endianness),
            Self::Struct(t) => t.to_bytes(endianness),
            Self::Union(t) => t.to_bytes(endianness),
            Self::FuncProto(t) => t.to_bytes(endianness),
            Self::Var(t) => t.to_bytes(endianness),
            Self::DataSec(t) => t.to_bytes(endianness),
            Self::DeclTag(t) => t.to_bytes(endianness),
            Self::TypeTag(t) => t.to_bytes(endianness),
        }
    }

    /// Returns a copy of this type with every type-ID and string-offset
    /// reference rewritten. `remap_type` rewrites type-ID references (the
    /// `btf_type`/`element_type`/`index_type`/`return_type` fields and the
    /// per-member/param/entry type IDs); `remap_str` rewrites string-offset
    /// references (every `name_offset`). The packed `info` word (kind, vlen,
    /// linkage, signed flag) and the size/count words are left unchanged.
    ///
    /// Both remappers receive the original (input-local) value and return the
    /// value to store in the result; they must map `0` to `0` (type ID 0 is the
    /// "no type" marker, offset 0 is the empty string). This is what lets a
    /// linker merge several self-contained BTF tables into one by re-basing
    /// each input's references into the combined namespace.
    pub fn remap(
        &self,
        remap_type: impl Fn(u32) -> u32,
        remap_str: impl Fn(u32) -> u32,
    ) -> Self {
        let mut t = self.clone();
        match &mut t {
            Self::Unknown => {}
            Self::Fwd(f) => f.name_offset = remap_str(f.name_offset),
            Self::Const(c) => {
                c.name_offset = remap_str(c.name_offset);
                c.btf_type = remap_type(c.btf_type);
            }
            Self::Volatile(v) => {
                v.name_offset = remap_str(v.name_offset);
                v.btf_type = remap_type(v.btf_type);
            }
            Self::Restrict(r) => {
                r.name_offset = remap_str(r.name_offset);
                r.btf_type = remap_type(r.btf_type);
            }
            Self::Ptr(p) => {
                p.name_offset = remap_str(p.name_offset);
                p.btf_type = remap_type(p.btf_type);
            }
            Self::Typedef(d) => {
                d.name_offset = remap_str(d.name_offset);
                d.btf_type = remap_type(d.btf_type);
            }
            Self::Func(f) => {
                f.name_offset = remap_str(f.name_offset);
                f.btf_type = remap_type(f.btf_type);
            }
            Self::Int(i) => i.name_offset = remap_str(i.name_offset),
            Self::Float(f) => f.name_offset = remap_str(f.name_offset),
            Self::Enum(e) => {
                e.name_offset = remap_str(e.name_offset);
                for v in &mut e.variants {
                    v.name_offset = remap_str(v.name_offset);
                }
            }
            Self::Enum64(e) => {
                e.name_offset = remap_str(e.name_offset);
                for v in &mut e.variants {
                    v.name_offset = remap_str(v.name_offset);
                }
            }
            Self::Array(a) => {
                a.name_offset = remap_str(a.name_offset);
                a.array.element_type = remap_type(a.array.element_type);
                a.array.index_type = remap_type(a.array.index_type);
            }
            Self::Struct(s) => {
                s.name_offset = remap_str(s.name_offset);
                for m in &mut s.members {
                    m.name_offset = remap_str(m.name_offset);
                    m.btf_type = remap_type(m.btf_type);
                }
            }
            Self::Union(u) => {
                u.name_offset = remap_str(u.name_offset);
                for m in &mut u.members {
                    m.name_offset = remap_str(m.name_offset);
                    m.btf_type = remap_type(m.btf_type);
                }
            }
            Self::FuncProto(f) => {
                f.name_offset = remap_str(f.name_offset);
                f.return_type = remap_type(f.return_type);
                for p in &mut f.params {
                    p.name_offset = remap_str(p.name_offset);
                    p.btf_type = remap_type(p.btf_type);
                }
            }
            Self::Var(v) => {
                v.name_offset = remap_str(v.name_offset);
                v.btf_type = remap_type(v.btf_type);
            }
            Self::DataSec(d) => {
                d.name_offset = remap_str(d.name_offset);
                for e in &mut d.entries {
                    e.btf_type = remap_type(e.btf_type);
                }
            }
            Self::DeclTag(d) => {
                d.name_offset = remap_str(d.name_offset);
                d.btf_type = remap_type(d.btf_type);
            }
            Self::TypeTag(tg) => {
                tg.name_offset = remap_str(tg.name_offset);
                tg.btf_type = remap_type(tg.btf_type);
            }
        }
        t
    }

    pub(crate) const fn size(&self) -> Option<u32> {
        match self {
            Self::Int(t) => Some(t.size),
            Self::Float(t) => Some(t.size),
            Self::Enum(t) => Some(t.size),
            Self::Enum64(t) => Some(t.size),
            Self::Struct(t) => Some(t.size),
            Self::Union(t) => Some(t.size),
            Self::DataSec(t) => Some(t.size),
            Self::Ptr(_) => Some(size_of::<&()>() as u32),
            _ => None,
        }
    }

    pub(crate) const fn btf_type(&self) -> Option<u32> {
        match self {
            Self::Const(t) => Some(t.btf_type),
            Self::Volatile(t) => Some(t.btf_type),
            Self::Restrict(t) => Some(t.btf_type),
            Self::Ptr(t) => Some(t.btf_type),
            Self::Typedef(t) => Some(t.btf_type),
            // FuncProto contains the return type here, and doesn't directly reference another type
            Self::FuncProto(t) => Some(t.return_type),
            Self::Var(t) => Some(t.btf_type),
            Self::DeclTag(t) => Some(t.btf_type),
            Self::TypeTag(t) => Some(t.btf_type),
            _ => None,
        }
    }

    pub(crate) const fn type_info_size(&self) -> usize {
        match self {
            Self::Unknown => size_of::<Fwd>(),
            Self::Fwd(t) => t.type_info_size(),
            Self::Const(t) => t.type_info_size(),
            Self::Volatile(t) => t.type_info_size(),
            Self::Restrict(t) => t.type_info_size(),
            Self::Ptr(t) => t.type_info_size(),
            Self::Typedef(t) => t.type_info_size(),
            Self::Func(t) => t.type_info_size(),
            Self::Int(t) => t.type_info_size(),
            Self::Float(t) => t.type_info_size(),
            Self::Enum(t) => t.type_info_size(),
            Self::Enum64(t) => t.type_info_size(),
            Self::Array(t) => t.type_info_size(),
            Self::Struct(t) => t.type_info_size(),
            Self::Union(t) => t.type_info_size(),
            Self::FuncProto(t) => t.type_info_size(),
            Self::Var(t) => t.type_info_size(),
            Self::DataSec(t) => t.type_info_size(),
            Self::DeclTag(t) => t.type_info_size(),
            Self::TypeTag(t) => t.type_info_size(),
        }
    }

    pub(crate) const fn name_offset(&self) -> u32 {
        match self {
            Self::Unknown => 0,
            Self::Fwd(t) => t.name_offset,
            Self::Const(t) => t.name_offset,
            Self::Volatile(t) => t.name_offset,
            Self::Restrict(t) => t.name_offset,
            Self::Ptr(t) => t.name_offset,
            Self::Typedef(t) => t.name_offset,
            Self::Func(t) => t.name_offset,
            Self::Int(t) => t.name_offset,
            Self::Float(t) => t.name_offset,
            Self::Enum(t) => t.name_offset,
            Self::Enum64(t) => t.name_offset,
            Self::Array(t) => t.name_offset,
            Self::Struct(t) => t.name_offset,
            Self::Union(t) => t.name_offset,
            Self::FuncProto(t) => t.name_offset,
            Self::Var(t) => t.name_offset,
            Self::DataSec(t) => t.name_offset,
            Self::DeclTag(t) => t.name_offset,
            Self::TypeTag(t) => t.name_offset,
        }
    }

    pub(crate) const fn kind(&self) -> BtfKind {
        match self {
            Self::Unknown => BtfKind::Unknown,
            Self::Fwd(t) => t.kind(),
            Self::Const(t) => t.kind(),
            Self::Volatile(t) => t.kind(),
            Self::Restrict(t) => t.kind(),
            Self::Ptr(t) => t.kind(),
            Self::Typedef(t) => t.kind(),
            Self::Func(t) => t.kind(),
            Self::Int(t) => t.kind(),
            Self::Float(t) => t.kind(),
            Self::Enum(t) => t.kind(),
            Self::Enum64(t) => t.kind(),
            Self::Array(t) => t.kind(),
            Self::Struct(t) => t.kind(),
            Self::Union(t) => t.kind(),
            Self::FuncProto(t) => t.kind(),
            Self::Var(t) => t.kind(),
            Self::DataSec(t) => t.kind(),
            Self::DeclTag(t) => t.kind(),
            Self::TypeTag(t) => t.kind(),
        }
    }

    pub(crate) const fn is_composite(&self) -> bool {
        matches!(self, Self::Struct(_) | Self::Union(_))
    }

    pub(crate) fn members(&self) -> Option<impl Iterator<Item = &BtfMember>> {
        match self {
            Self::Struct(t) => Some(t.members.iter()),
            Self::Union(t) => Some(t.members.iter()),
            _ => None,
        }
    }

    pub(crate) const fn member_bit_field_size(&self, member: &BtfMember) -> Option<usize> {
        match self {
            Self::Struct(t) => Some(t.member_bit_field_size(member)),
            Self::Union(t) => Some(t.member_bit_field_size(member)),
            _ => None,
        }
    }

    pub(crate) const fn member_bit_offset(&self, member: &BtfMember) -> Option<usize> {
        match self {
            Self::Struct(t) => Some(t.member_bit_offset(member)),
            Self::Union(t) => Some(t.member_bit_offset(member)),
            _ => None,
        }
    }

    pub(crate) fn is_compatible(&self, other: &Self) -> bool {
        if self.kind() == other.kind() {
            return true;
        }

        matches!(
            (self.kind(), other.kind()),
            (BtfKind::Enum, BtfKind::Enum64) | (BtfKind::Enum64, BtfKind::Enum)
        )
    }
}

fn type_kind(info: u32) -> Result<BtfKind, BtfError> {
    ((info >> 24) & 0x1F).try_into()
}

const fn type_vlen(info: u32) -> usize {
    (info & 0xFFFF) as usize
}

pub(crate) fn types_are_compatible(
    local_btf: &Btf,
    root_local_id: u32,
    target_btf: &Btf,
    root_target_id: u32,
) -> Result<bool, BtfError> {
    let mut local_id = root_local_id;
    let mut target_id = root_target_id;
    let local_ty = local_btf.type_by_id(local_id)?;
    let target_ty = target_btf.type_by_id(target_id)?;

    if !local_ty.is_compatible(target_ty) {
        return Ok(false);
    }

    for () in core::iter::repeat_n((), MAX_RESOLVE_DEPTH) {
        local_id = local_btf.resolve_type(local_id)?;
        target_id = target_btf.resolve_type(target_id)?;
        let local_ty = local_btf.type_by_id(local_id)?;
        let target_ty = target_btf.type_by_id(target_id)?;

        if !local_ty.is_compatible(target_ty) {
            return Ok(false);
        }

        match local_ty {
            BtfType::Unknown
            | BtfType::Struct(_)
            | BtfType::Union(_)
            | BtfType::Enum(_)
            | BtfType::Enum64(_)
            | BtfType::Fwd(_)
            | BtfType::Float(_) => return Ok(true),
            BtfType::Int(local) => {
                if let BtfType::Int(target) = target_ty {
                    return Ok(local.offset() == 0 && target.offset() == 0);
                }
            }
            BtfType::Ptr(local) => {
                if let BtfType::Ptr(target) = target_ty {
                    local_id = local.btf_type;
                    target_id = target.btf_type;
                }
            }
            BtfType::Array(Array { array: local, .. }) => {
                if let BtfType::Array(Array { array: target, .. }) = target_ty {
                    local_id = local.element_type;
                    target_id = target.element_type;
                }
            }
            BtfType::FuncProto(local) => {
                if let BtfType::FuncProto(target) = target_ty {
                    if local.params.len() != target.params.len() {
                        return Ok(false);
                    }

                    for (l_param, t_param) in local.params.iter().zip(target.params.iter()) {
                        let local_id = local_btf.resolve_type(l_param.btf_type)?;
                        let target_id = target_btf.resolve_type(t_param.btf_type)?;
                        if !types_are_compatible(local_btf, local_id, target_btf, target_id)? {
                            return Ok(false);
                        }
                    }

                    local_id = local.return_type;
                    target_id = target.return_type;
                }
            }
            #[expect(clippy::unreachable, reason = "unexpected type")]
            local_ty => unreachable!("unexpected type {:?}", local_ty),
        }
    }

    Err(BtfError::MaximumTypeDepthReached { type_id: local_id })
}

pub(crate) fn fields_are_compatible(
    local_btf: &Btf,
    mut local_id: u32,
    target_btf: &Btf,
    mut target_id: u32,
) -> Result<bool, BtfError> {
    for () in core::iter::repeat_n((), MAX_RESOLVE_DEPTH) {
        local_id = local_btf.resolve_type(local_id)?;
        target_id = target_btf.resolve_type(target_id)?;
        let local_ty = local_btf.type_by_id(local_id)?;
        let target_ty = target_btf.type_by_id(target_id)?;

        if local_ty.is_composite() && target_ty.is_composite() {
            return Ok(true);
        }

        if !local_ty.is_compatible(target_ty) {
            return Ok(false);
        }

        match local_ty {
            BtfType::Fwd(_) | BtfType::Enum(_) | BtfType::Enum64(_) => {
                let flavorless_name =
                    |name: &str| name.split_once("___").map_or(name, |x| x.0).to_string();

                let local_name = flavorless_name(&local_btf.type_name(local_ty)?);
                let target_name = flavorless_name(&target_btf.type_name(target_ty)?);

                return Ok(local_name == target_name);
            }
            BtfType::Int(local) => {
                if let BtfType::Int(target) = target_ty {
                    return Ok(local.offset() == 0 && target.offset() == 0);
                }
            }
            BtfType::Float(_) => return Ok(true),
            BtfType::Ptr(_) => return Ok(true),
            BtfType::Array(Array { array: local, .. }) => {
                if let BtfType::Array(Array { array: target, .. }) = target_ty {
                    local_id = local.element_type;
                    target_id = target.element_type;
                }
            }
            #[expect(clippy::unreachable, reason = "unexpected type")]
            local_ty => unreachable!("unexpected type {:?}", local_ty),
        }
    }

    Err(BtfError::MaximumTypeDepthReached { type_id: local_id })
}

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;

    use super::*;

    /// `remap` must rewrite every type-ID and string-offset reference and leave
    /// the packed `info` (kind, vlen, linkage), size and count words untouched.
    #[test]
    fn test_remap_rewrites_references() {
        let endianness = Endianness::default();

        // PTR with a name and a type reference.
        let ptr = BtfType::Ptr(Ptr::new(5, 3));
        assert_matches!(ptr.remap(|t| t + 10, |s| s + 100), BtfType::Ptr(p) => {
            assert_eq!(p.name_offset, 105);
            assert_eq!(p.btf_type, 13);
            // The info word (kind=Ptr, no vlen/linkage) is unchanged, so the
            // remapped type serializes to the same byte length as the original.
            assert_eq!(p.to_bytes(endianness).len(), ptr.to_bytes(endianness).len());
        });

        // A STRUCT member carries both a name and a type reference; the
        // struct's own size and member count (vlen) are not remapped.
        let members = vec![BtfMember { name_offset: 7, btf_type: 4, offset: 8 }];
        let st = BtfType::Struct(Struct::new(1, members, 16));
        assert_matches!(st.remap(|t| t * 2, |s| s + 1), BtfType::Struct(s) => {
            assert_eq!(s.name_offset, 2);
            assert_eq!(s.size, 16);
            assert_matches!(*s.members, [BtfMember { name_offset, btf_type, offset }] => {
                assert_eq!(name_offset, 8);
                assert_eq!(btf_type, 8);
                assert_eq!(offset, 8, "member byte offset is not a type ref");
            });
        });

        // FUNC_PROTO remaps the return type and each param's name and type.
        let params = vec![
            BtfParam { name_offset: 11, btf_type: 12 },
            BtfParam { name_offset: 0, btf_type: 0 },
        ];
        let fp = BtfType::FuncProto(FuncProto::new(params, 9));
        assert_matches!(fp.remap(|t| if t == 0 { 0 } else { t + 1 }, |s| if s == 0 { 0 } else { s + 20 }), BtfType::FuncProto(f) => {
            assert_eq!(f.name_offset, 0, "FuncProto::new has an empty name");
            assert_eq!(f.return_type, 10);
            assert_matches!(*f.params, [BtfParam { name_offset: 31, btf_type: 13 }, BtfParam { name_offset: 0, btf_type: 0 }]);
        });

        // A 0 type-ID and 0 string offset must map to 0 (the remappers are the
        // caller's responsibility, but the common case is identity at 0).
        let var = BtfType::Var(Var::new(0, 0, VarLinkage::Static));
        assert_matches!(var.remap(|t| t, |s| s), BtfType::Var(v) => {
            assert_eq!(v.name_offset, 0);
            assert_eq!(v.btf_type, 0);
            assert_eq!(v.linkage, VarLinkage::Static, "linkage (in info) is not a type ref");
        });
    }

    #[test]
    fn test_read_btf_type_int() {
        let endianness = Endianness::default();
        let bpf_type = BtfType::Int(Int::new(1, 8, IntEncoding::None, 0));
        let data: &[u8] = &bpf_type.to_bytes(endianness);
        assert_matches!(BtfType::read(data, endianness).unwrap(), BtfType::Int(new @ Int {
            name_offset,
            info: _,
            size,
            data: _,
        }) => {
                assert_eq!(name_offset, 1);
                assert_eq!(size, 8);
                assert_eq!(new.bits(), 64);
                assert_eq!(new.to_bytes(endianness), data);
        });
    }

    #[test]
    fn test_read_btf_type_ptr() {
        let endianness = Endianness::default();
        let bpf_type = BtfType::Ptr(Ptr::new(0, 0x06));
        let data: &[u8] = &bpf_type.to_bytes(endianness);
        assert_matches!(BtfType::read(data, endianness).unwrap(), BtfType::Ptr(got) => {
            assert_eq!(got.to_bytes(endianness), data);
        });
    }

    #[test]
    fn test_read_btf_type_array() {
        let endianness = Endianness::default();
        let bpf_type = BtfType::Array(Array::new(0, 1, 0x12, 2));
        let data: &[u8] = &bpf_type.to_bytes(endianness);
        assert_matches!(BtfType::read(data, endianness).unwrap(), BtfType::Array(got) => {
            assert_eq!(got.to_bytes(endianness), data);
        });
    }

    #[test]
    fn test_read_btf_type_struct() {
        let endianness = Endianness::default();
        let members = vec![BtfMember {
            name_offset: 0x0247,
            btf_type: 0x12,
            offset: 0,
        }];
        let bpf_type = BtfType::Struct(Struct::new(0, members, 4));
        let data: &[u8] = &bpf_type.to_bytes(endianness);
        assert_matches!(BtfType::read(data, endianness).unwrap(), BtfType::Struct(got) => {
            assert_eq!(got.to_bytes(endianness), data);
        });
    }

    #[test]
    fn test_read_btf_type_union() {
        let endianness = Endianness::default();
        let members = vec![BtfMember {
            name_offset: 0x040d,
            btf_type: 0x68,
            offset: 0,
        }];
        let bpf_type = BtfType::Union(Union::new(0, 4, members, None));
        let data: &[u8] = &bpf_type.to_bytes(endianness);
        assert_matches!(BtfType::read(data, endianness).unwrap(), BtfType::Union(got) => {
            assert_eq!(got.to_bytes(endianness), data);
        });
    }

    #[test]
    fn test_read_btf_type_enum() {
        let endianness = Endianness::default();
        let enum1 = BtfEnum::new(0xc9, 0);
        let enum2 = BtfEnum::new(0xcf, 1);
        let variants = vec![enum1, enum2];
        let bpf_type = BtfType::Enum(Enum::new(0, false, variants));
        let data: &[u8] = &bpf_type.to_bytes(endianness);
        assert_matches!(BtfType::read(data, endianness).unwrap(), BtfType::Enum(got) => {
            assert_eq!(got.to_bytes(endianness), data);
        });
    }

    #[test]
    fn test_read_btf_type_fwd() {
        let endianness = Endianness::default();
        let info = (BtfKind::Fwd as u32) << 24;
        let bpf_type = BtfType::Fwd(Fwd {
            name_offset: 0x550b,
            info,
            _unused: 0,
        });
        let data: &[u8] = &bpf_type.to_bytes(endianness);
        assert_matches!(BtfType::read(data, endianness).unwrap(), BtfType::Fwd(got) => {
            assert_eq!(got.to_bytes(endianness), data);
        });
    }

    #[test]
    fn test_read_btf_type_typedef() {
        let endianness = Endianness::default();
        let bpf_type = BtfType::Typedef(Typedef::new(0x31, 0x0b));
        let data: &[u8] = &bpf_type.to_bytes(endianness);
        assert_matches!(BtfType::read(data, endianness).unwrap(), BtfType::Typedef(got) => {
            assert_eq!(got.to_bytes(endianness), data);
        });
    }

    #[test]
    fn test_read_btf_type_volatile() {
        let endianness = Endianness::default();
        let info = (BtfKind::Volatile as u32) << 24;
        let bpf_type = BtfType::Volatile(Volatile {
            name_offset: 0,
            info,
            btf_type: 0x24,
        });
        let data: &[u8] = &bpf_type.to_bytes(endianness);
        assert_matches!(BtfType::read(data, endianness).unwrap(), BtfType::Volatile(got) => {
            assert_eq!(got.to_bytes(endianness), data);
        });
    }

    #[test]
    fn test_read_btf_type_const() {
        let endianness = Endianness::default();
        let bpf_type = BtfType::Const(Const::new(1));
        let data: &[u8] = &bpf_type.to_bytes(endianness);
        assert_matches!(BtfType::read(data, endianness).unwrap(), BtfType::Const(got) => {
            assert_eq!(got.to_bytes(endianness), data);
        });
    }

    #[test]
    fn test_read_btf_type_restrict() {
        let endianness = Endianness::default();
        let info = (BtfKind::Restrict as u32) << 24;
        let bpf_type = BtfType::Restrict(Restrict {
            name_offset: 0,
            _info: info,
            btf_type: 4,
        });
        let data: &[u8] = &bpf_type.to_bytes(endianness);
        assert_matches!(BtfType::read(data, endianness).unwrap(), BtfType::Restrict(got) => {
            assert_eq!(got.to_bytes(endianness), data);
        });
    }

    #[test]
    fn test_read_btf_type_func() {
        let endianness = Endianness::default();
        let bpf_type = BtfType::Func(Func::new(0x000f8b17, 0xe4f0, FuncLinkage::Global));
        let data: &[u8] = &bpf_type.to_bytes(endianness);
        assert_matches!(BtfType::read(data, endianness).unwrap(), BtfType::Func(got) => {
            assert_eq!(got.to_bytes(endianness), data);
        });
    }

    #[test]
    fn test_read_btf_type_func_proto() {
        let endianness = Endianness::default();
        let params = vec![BtfParam {
            name_offset: 0,
            btf_type: 0x12,
        }];
        let bpf_type = BtfType::FuncProto(FuncProto::new(params, 0));
        let data: &[u8] = &bpf_type.to_bytes(endianness);
        assert_matches!(BtfType::read(data, endianness).unwrap(), BtfType::FuncProto(got) => {
            assert_eq!(got.to_bytes(endianness), data);
        });
    }

    #[test]
    fn test_read_btf_type_func_var() {
        let endianness = Endianness::default();
        // NOTE: There was no data in /sys/kernell/btf/vmlinux for this type
        let bpf_type = BtfType::Var(Var::new(0, 0xf0, VarLinkage::Static));
        let data: &[u8] = &bpf_type.to_bytes(endianness);
        assert_matches!(BtfType::read(data, endianness).unwrap(), BtfType::Var(got) => {
            assert_eq!(got.to_bytes(endianness), data);
        });
    }

    #[test]
    fn test_read_btf_type_func_datasec() {
        let endianness = Endianness::default();
        let entries = vec![DataSecEntry {
            btf_type: 11,
            offset: 0,
            size: 4,
        }];
        let bpf_type = BtfType::DataSec(DataSec::new(0xd9, entries, 0));
        let data: &[u8] = &bpf_type.to_bytes(endianness);
        assert_matches!(BtfType::read(data, endianness).unwrap(), BtfType::DataSec(DataSec {
            name_offset: _,
            info: _,
            size,
            entries,
         }) => {
                assert_eq!(size, 0);
                assert_matches!(*entries, [
                    DataSecEntry {
                        btf_type: 11,
                        offset: 0,
                        size: 4,
                    }
                ]);
            }
        );
    }

    #[test]
    fn test_read_btf_type_float() {
        let endianness = Endianness::default();
        let bpf_type = BtfType::Float(Float::new(0x02fd, 8));
        let data: &[u8] = &bpf_type.to_bytes(endianness);
        assert_matches!(BtfType::read(data, endianness).unwrap(), BtfType::Float(got) => {
            assert_eq!(got.to_bytes(endianness), data);
        });
    }

    #[test]
    fn test_write_btf_func_proto() {
        let endianness = Endianness::default();
        let params = vec![
            BtfParam {
                name_offset: 1,
                btf_type: 1,
            },
            BtfParam {
                name_offset: 3,
                btf_type: 1,
            },
        ];
        let func_proto = FuncProto::new(params, 2);
        let data = func_proto.to_bytes(endianness);
        assert_matches!(BtfType::read(&data, Endianness::default()).unwrap(), BtfType::FuncProto(FuncProto {
            name_offset: _,
            info: _,
            return_type: _,
            params,
        }) => {
            assert_matches!(*params, [
                _,
                _,
            ])
        });
    }

    #[test]
    fn test_types_are_compatible() {
        let mut btf = Btf::new();
        let name_offset = btf.add_string("u32");
        let u32t = btf.add_type(BtfType::Int(Int::new(name_offset, 4, IntEncoding::None, 0)));
        let name_offset = btf.add_string("u64");
        let u64t = btf.add_type(BtfType::Int(Int::new(name_offset, 8, IntEncoding::None, 0)));
        let name_offset = btf.add_string("widgets");
        let array_type = btf.add_type(BtfType::Array(Array::new(name_offset, u64t, u32t, 16)));

        assert!(types_are_compatible(&btf, u32t, &btf, u32t).unwrap());
        // int types are compatible if offsets match. size and encoding aren't compared
        assert!(types_are_compatible(&btf, u32t, &btf, u64t).unwrap());
        assert!(types_are_compatible(&btf, array_type, &btf, array_type).unwrap());
    }

    #[test]
    fn test_read_btf_type_enum64() {
        let endianness = Endianness::default();
        let variants = vec![BtfEnum64::new(0, 0xbbbbbbbbaaaaaaaau64)];
        let bpf_type = BtfType::Enum64(Enum64::new(0, false, variants));
        let data: &[u8] = &bpf_type.to_bytes(endianness);
        assert_matches!(BtfType::read(data, endianness).unwrap(), BtfType::Enum64(got) => {
            assert_eq!(got.to_bytes(endianness), data);
        });
    }
}
