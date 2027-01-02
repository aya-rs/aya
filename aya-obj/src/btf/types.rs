#![expect(clippy::unused_self, reason = "these APIs are horrible")]
#![expect(missing_docs, reason = "TODO")]

use std::{fmt::Display, num::NonZeroU32, ptr};

use object::{Endian as _, Endianness};

use crate::{
    btf::{BtfError, MAX_RESOLVE_DEPTH, Type},
    generated::BTF_INT_SIGNED,
    util::HashSet,
};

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
    pub(crate) name_offset: u32,
    info: u32,
    _unused: u32,
}

impl Fwd {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        bytes_of::<Self>(self).to_vec()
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
    pub(crate) name_offset: u32,
    info: u32,
    pub(crate) btf_type: u32,
}

impl Const {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        bytes_of::<Self>(self).to_vec()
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
    pub(crate) name_offset: u32,
    info: u32,
    pub(crate) btf_type: u32,
}

impl Volatile {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        bytes_of::<Self>(self).to_vec()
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
    pub(crate) name_offset: u32,
    _info: u32,
    pub(crate) btf_type: u32,
}

impl Restrict {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        bytes_of::<Self>(self).to_vec()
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
    pub(crate) name_offset: u32,
    info: u32,
    pub(crate) btf_type: u32,
}

impl Ptr {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        bytes_of::<Self>(self).to_vec()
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
    pub(crate) name_offset: u32,
    info: u32,
    pub(crate) btf_type: u32,
}

impl Typedef {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        bytes_of::<Self>(self).to_vec()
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
    pub(crate) name_offset: u32,
    info: u32,
    pub(crate) size: u32,
}

impl Float {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        bytes_of::<Self>(self).to_vec()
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
    pub(crate) name_offset: u32,
    info: u32,
    pub(crate) btf_type: u32,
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
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        bytes_of::<Self>(self).to_vec()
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
    pub(crate) name_offset: u32,
    info: u32,
    pub(crate) btf_type: u32,
}

impl TypeTag {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        bytes_of::<Self>(self).to_vec()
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
    pub(crate) name_offset: u32,
    info: u32,
    pub(crate) size: u32,
    pub(crate) data: u32,
}

impl Int {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            size,
            data,
        } = self;
        [
            bytes_of::<u32>(name_offset),
            bytes_of::<u32>(info),
            bytes_of::<u32>(size),
            bytes_of::<u32>(data),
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

    // TODO: Remove directive this when this crate is pub
    #[cfg(test)]
    pub(crate) fn encoding(&self) -> IntEncoding {
        ((self.data & 0x0f000000) >> 24).into()
    }

    pub(crate) const fn is_signed(&self) -> bool {
        (self.data >> 24) & BTF_INT_SIGNED != 0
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
    pub(crate) name_offset: u32,
    info: u32,
    pub(crate) size: u32,
    pub(crate) variants: Vec<BtfEnum>,
}

impl Enum {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            size,
            variants,
        } = self;
        [
            bytes_of::<u32>(name_offset),
            bytes_of::<u32>(info),
            bytes_of::<u32>(size),
        ]
        .into_iter()
        .chain(variants.iter().flat_map(|BtfEnum { name_offset, value }| {
            [bytes_of::<u32>(name_offset), bytes_of::<u32>(value)]
        }))
        .flatten()
        .copied()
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
    pub(crate) name_offset: u32,
    pub(crate) value_low: u32,
    pub(crate) value_high: u32,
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
    pub(crate) name_offset: u32,
    info: u32,
    pub(crate) size: u32,
    pub(crate) variants: Vec<BtfEnum64>,
}

impl Enum64 {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            size,
            variants,
        } = self;
        [
            bytes_of::<u32>(name_offset),
            bytes_of::<u32>(info),
            bytes_of::<u32>(size),
        ]
        .into_iter()
        .chain(variants.iter().flat_map(
            |BtfEnum64 {
                 name_offset,
                 value_low,
                 value_high,
             }| {
                [
                    bytes_of::<u32>(name_offset),
                    bytes_of::<u32>(value_low),
                    bytes_of::<u32>(value_high),
                ]
            },
        ))
        .flatten()
        .copied()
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
pub(crate) struct BtfMember {
    pub(crate) name_offset: u32,
    pub(crate) btf_type: u32,
    pub(crate) offset: u32,
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct Struct {
    pub(crate) name_offset: u32,
    info: u32,
    pub(crate) size: u32,
    pub(crate) members: Vec<BtfMember>,
}

impl Struct {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            size,
            members,
        } = self;
        [
            bytes_of::<u32>(name_offset),
            bytes_of::<u32>(info),
            bytes_of::<u32>(size),
        ]
        .into_iter()
        .chain(members.iter().flat_map(
            |BtfMember {
                 name_offset,
                 btf_type,
                 offset,
             }| {
                [
                    bytes_of::<u32>(name_offset),
                    bytes_of::<u32>(btf_type),
                    bytes_of::<u32>(offset),
                ]
            },
        ))
        .flatten()
        .copied()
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

    #[cfg(test)]
    pub(crate) const fn with_bitfields(mut self) -> Self {
        self.info |= 1 << 31;
        self
    }
}

/// A decoded member of a struct or union.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Member {
    pub(crate) name_offset: u32,
    pub(crate) type_id: u32,
    pub(crate) bit_offset: u32,
    /// `None` if this isn't a bitfield.
    pub(crate) bit_width: Option<NonZeroU32>,
    /// Whether this is the last member.
    pub(crate) trailing: bool,
}

/// A variant of any kind of enum, with its value extended to 64 bits.
pub(crate) struct Variant {
    pub(crate) name_offset: u32,
    pub(crate) value: u64,
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct Union {
    pub(crate) name_offset: u32,
    info: u32,
    pub(crate) size: u32,
    pub(crate) members: Vec<BtfMember>,
    /// The original variants, if sanitizing replaced an ENUM64 with this. The members are only
    /// placeholders then.
    pub(crate) enum64_fallback: Option<Vec<BtfEnum64>>,
}

impl Union {
    pub(crate) const fn new(
        name_offset: u32,
        size: u32,
        members: Vec<BtfMember>,
        enum64_fallback: Option<Vec<BtfEnum64>>,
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

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            size,
            members,
            enum64_fallback: _,
        } = self;
        [
            bytes_of::<u32>(name_offset),
            bytes_of::<u32>(info),
            bytes_of::<u32>(size),
        ]
        .into_iter()
        .chain(members.iter().flat_map(
            |BtfMember {
                 name_offset,
                 btf_type,
                 offset,
             }| {
                [
                    bytes_of::<u32>(name_offset),
                    bytes_of::<u32>(btf_type),
                    bytes_of::<u32>(offset),
                ]
            },
        ))
        .flatten()
        .copied()
        .collect()
    }

    pub(crate) const fn kind(&self) -> BtfKind {
        BtfKind::Union
    }

    pub(crate) const fn type_info_size(&self) -> usize {
        size_of::<Fwd>() + size_of::<BtfMember>() * self.members.len()
    }
}

#[repr(C)]
#[derive(Clone, Debug)]
pub(crate) struct BtfArray {
    pub(crate) element_type: u32,
    pub(crate) index_type: u32,
    pub(crate) len: u32,
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct Array {
    pub(crate) name_offset: u32,
    info: u32,
    _unused: u32,
    #[expect(clippy::struct_field_names, reason = "TODO")]
    pub(crate) array: BtfArray,
}

impl Array {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            _unused,
            array,
        } = self;
        [
            bytes_of::<u32>(name_offset),
            bytes_of::<u32>(info),
            #[expect(clippy::used_underscore_binding, reason = "need them bytes")]
            bytes_of::<u32>(_unused),
            bytes_of::<BtfArray>(array),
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
    pub(crate) name_offset: u32,
    info: u32,
    pub(crate) return_type: u32,
    pub(crate) params: Vec<BtfParam>,
}

impl FuncProto {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            return_type,
            params,
        } = self;
        [
            bytes_of::<u32>(name_offset),
            bytes_of::<u32>(info),
            bytes_of::<u32>(return_type),
        ]
        .into_iter()
        .chain(params.iter().flat_map(
            |BtfParam {
                 name_offset,
                 btf_type,
             }| { [bytes_of::<u32>(name_offset), bytes_of::<u32>(btf_type)] },
        ))
        .flatten()
        .copied()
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
#[derive(Clone, Debug, PartialEq, Eq)]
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
    pub(crate) name_offset: u32,
    info: u32,
    pub(crate) btf_type: u32,
    pub(crate) linkage: VarLinkage,
}

impl Var {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            btf_type,
            linkage,
        } = self;
        [
            bytes_of::<u32>(name_offset),
            bytes_of::<u32>(info),
            bytes_of::<u32>(btf_type),
            bytes_of::<VarLinkage>(linkage),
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
    pub(crate) name_offset: u32,
    info: u32,
    pub(crate) size: u32,
    pub(crate) entries: Vec<DataSecEntry>,
}

impl DataSec {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            size,
            entries,
        } = self;
        [
            bytes_of::<u32>(name_offset),
            bytes_of::<u32>(info),
            bytes_of::<u32>(size),
        ]
        .into_iter()
        .chain(entries.iter().flat_map(
            |DataSecEntry {
                 btf_type,
                 offset,
                 size,
             }| {
                [
                    bytes_of::<u32>(btf_type),
                    bytes_of::<u32>(offset),
                    bytes_of::<u32>(size),
                ]
            },
        ))
        .flatten()
        .copied()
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
    pub(crate) name_offset: u32,
    info: u32,
    pub(crate) btf_type: u32,
    pub(crate) component_index: i32,
}

impl DeclTag {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let Self {
            name_offset,
            info,
            btf_type,
            component_index,
        } = self;
        [
            bytes_of::<u32>(name_offset),
            bytes_of::<u32>(info),
            bytes_of::<u32>(btf_type),
            bytes_of::<i32>(component_index),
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

const unsafe fn read<T>(data: &[u8]) -> Result<T, BtfError> {
    if size_of::<T>() > data.len() {
        return Err(BtfError::InvalidTypeInfo);
    }

    Ok(unsafe { ptr::read_unaligned(data.as_ptr().cast()) })
}

unsafe fn read_array<T>(data: &[u8], len: usize) -> Result<Vec<T>, BtfError> {
    if size_of::<T>() * len > data.len() {
        return Err(BtfError::InvalidTypeInfo);
    }
    let data = &data[0..size_of::<T>() * len];
    let r = data
        .chunks(size_of::<T>())
        .map(|chunk| unsafe { ptr::read_unaligned(chunk.as_ptr().cast()) })
        .collect();
    Ok(r)
}

impl BtfType {
    pub(crate) unsafe fn read(data: &[u8], endianness: Endianness) -> Result<Self, BtfError> {
        let ty = unsafe { read_array::<u32>(data, 3)? };
        let data = &data[size_of::<u32>() * 3..];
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
                variants: unsafe { read_array::<BtfEnum>(data, vlen)? },
            }),
            BtfKind::Enum64 => Self::Enum64(Enum64 {
                name_offset: ty[0],
                info: ty[1],
                size: ty[2],
                variants: unsafe { read_array::<BtfEnum64>(data, vlen)? },
            }),
            BtfKind::Array => Self::Array(Array {
                name_offset: ty[0],
                info: ty[1],
                _unused: 0,
                array: unsafe { read(data)? },
            }),
            BtfKind::Struct => Self::Struct(Struct {
                name_offset: ty[0],
                info: ty[1],
                size: ty[2],
                members: unsafe { read_array::<BtfMember>(data, vlen)? },
            }),
            BtfKind::Union => Self::Union(Union {
                name_offset: ty[0],
                info: ty[1],
                size: ty[2],
                members: unsafe { read_array::<BtfMember>(data, vlen)? },
                enum64_fallback: None,
            }),
            BtfKind::FuncProto => Self::FuncProto(FuncProto {
                name_offset: ty[0],
                info: ty[1],
                return_type: ty[2],
                params: unsafe { read_array::<BtfParam>(data, vlen)? },
            }),
            BtfKind::Var => Self::Var(Var {
                name_offset: ty[0],
                info: ty[1],
                btf_type: ty[2],
                linkage: VarLinkage::from(unsafe { read::<u32>(data)? }),
            }),
            BtfKind::DataSec => Self::DataSec(DataSec {
                name_offset: ty[0],
                info: ty[1],
                size: ty[2],
                entries: unsafe { read_array::<DataSecEntry>(data, vlen)? },
            }),
            BtfKind::DeclTag => Self::DeclTag(DeclTag {
                name_offset: ty[0],
                info: ty[1],
                btf_type: ty[2],
                component_index: unsafe { read(data)? },
            }),
            BtfKind::TypeTag => Self::TypeTag(TypeTag {
                name_offset: ty[0],
                info: ty[1],
                btf_type: ty[2],
            }),
        })
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Unknown => vec![],
            Self::Fwd(t) => t.to_bytes(),
            Self::Const(t) => t.to_bytes(),
            Self::Volatile(t) => t.to_bytes(),
            Self::Restrict(t) => t.to_bytes(),
            Self::Ptr(t) => t.to_bytes(),
            Self::Typedef(t) => t.to_bytes(),
            Self::Func(t) => t.to_bytes(),
            Self::Int(t) => t.to_bytes(),
            Self::Float(t) => t.to_bytes(),
            Self::Enum(t) => t.to_bytes(),
            Self::Enum64(t) => t.to_bytes(),
            Self::Array(t) => t.to_bytes(),
            Self::Struct(t) => t.to_bytes(),
            Self::Union(t) => t.to_bytes(),
            Self::FuncProto(t) => t.to_bytes(),
            Self::Var(t) => t.to_bytes(),
            Self::DataSec(t) => t.to_bytes(),
            Self::DeclTag(t) => t.to_bytes(),
            Self::TypeTag(t) => t.to_bytes(),
        }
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

    /// Returns `None` if this isn't an enum.
    pub(crate) fn variants(&self) -> Option<Box<dyn ExactSizeIterator<Item = Variant> + '_>> {
        match self {
            Self::Enum(ty) => Some(Box::new(ty.variants.iter().map(
                |BtfEnum { name_offset, value }| Variant {
                    name_offset: *name_offset,
                    value: if ty.is_signed() {
                        *value as i32 as u64
                    } else {
                        u64::from(*value)
                    },
                },
            ))),
            Self::Enum64(Enum64 { variants, .. })
            | Self::Union(Union {
                enum64_fallback: Some(variants),
                ..
            }) => Some(Box::new(variants.iter().map(
                |BtfEnum64 {
                     name_offset,
                     value_low,
                     value_high,
                 }| Variant {
                    name_offset: *name_offset,
                    value: (u64::from(*value_high) << 32) | u64::from(*value_low),
                },
            ))),
            Self::Unknown
            | Self::Fwd(_)
            | Self::Const(_)
            | Self::Volatile(_)
            | Self::Restrict(_)
            | Self::Ptr(_)
            | Self::Typedef(_)
            | Self::Func(_)
            | Self::Int(_)
            | Self::Float(_)
            | Self::Array(_)
            | Self::Struct(_)
            | Self::Union(Union {
                enum64_fallback: None,
                ..
            })
            | Self::FuncProto(_)
            | Self::Var(_)
            | Self::DataSec(_)
            | Self::DeclTag(_)
            | Self::TypeTag(_) => None,
        }
    }

    /// Returns `None` if this isn't a struct or union.
    pub(crate) fn members(&self) -> Option<impl ExactSizeIterator<Item = Member>> {
        let (members, info) = match self {
            Self::Struct(Struct {
                name_offset: _,
                info,
                size: _,
                members,
            }) => (members, *info),
            Self::Union(Union {
                name_offset: _,
                info,
                size: _,
                members,
                enum64_fallback: None,
            }) => (members, *info),
            Self::Unknown
            | Self::Fwd(_)
            | Self::Const(_)
            | Self::Volatile(_)
            | Self::Restrict(_)
            | Self::Ptr(_)
            | Self::Typedef(_)
            | Self::Func(_)
            | Self::Int(_)
            | Self::Float(_)
            | Self::Enum(_)
            | Self::Enum64(_)
            | Self::Union(Union {
                enum64_fallback: Some(_),
                ..
            })
            | Self::Array(_)
            | Self::FuncProto(_)
            | Self::Var(_)
            | Self::DataSec(_)
            | Self::DeclTag(_)
            | Self::TypeTag(_) => return None,
        };
        let has_bitfields = info >> 31 == 1;
        let len = members.len();
        Some(members.iter().enumerate().map(move |(index, member)| {
            let BtfMember {
                name_offset,
                btf_type,
                offset,
            } = member;
            let (bit_offset, bit_width) = if has_bitfields {
                (offset & 0xFFFFFF, NonZeroU32::new(offset >> 24))
            } else {
                (*offset, None)
            };
            Member {
                name_offset: *name_offset,
                type_id: *btf_type,
                bit_offset,
                bit_width,
                trailing: index + 1 == len,
            }
        }))
    }

    pub(crate) const fn is_signed(&self) -> bool {
        match self {
            Self::Int(ty) => ty.is_signed(),
            Self::Enum(ty) => ty.is_signed(),
            Self::Enum64(ty) => ty.is_signed(),
            Self::Unknown
            | Self::Fwd(_)
            | Self::Const(_)
            | Self::Volatile(_)
            | Self::Restrict(_)
            | Self::Ptr(_)
            | Self::Typedef(_)
            | Self::Func(_)
            | Self::Float(_)
            | Self::Array(_)
            | Self::Struct(_)
            | Self::Union(_)
            | Self::FuncProto(_)
            | Self::Var(_)
            | Self::DataSec(_)
            | Self::DeclTag(_)
            | Self::TypeTag(_) => false,
        }
    }

    /// The kind that a relocation compares. The size of an enum can change, and sanitizing turns an
    /// ENUM64 into a UNION.
    pub(crate) const fn relocation_kind(&self) -> BtfKind {
        match self {
            Self::Enum64(_)
            | Self::Union(Union {
                enum64_fallback: Some(_),
                ..
            }) => BtfKind::Enum,
            ty => ty.kind(),
        }
    }

    pub(crate) fn is_compatible(&self, other: &Self) -> bool {
        self.relocation_kind() == other.relocation_kind()
    }
}

fn type_kind(info: u32) -> Result<BtfKind, BtfError> {
    ((info >> 24) & 0x1F).try_into()
}

const fn type_vlen(info: u32) -> usize {
    (info & 0xFFFF) as usize
}

/// Strips the suffix that lets a program declare several versions of a type.
pub(crate) fn flavorless_name(name: &str) -> &str {
    // Like in libbpf, it starts at the last run of exactly three underscores inside the name:
    // https://github.com/torvalds/linux/blob/e02705d32/tools/lib/bpf/libbpf.c#L5993-L6016
    name.as_bytes()
        .windows(5)
        .rposition(|window| match window {
            [before, b'_', b'_', b'_', after] => *before != b'_' && *after != b'_',
            _ => false,
        })
        .map_or(name, |before| &name[..=before])
}

const fn int_offsets_are_zero(local: &Int, target: &Int) -> bool {
    local.offset() == 0 && target.offset() == 0
}

/// Whether a relocation of the local type can use the target type.
pub(crate) fn types_are_compatible(local: Type<'_>, target: Type<'_>) -> Result<bool, BtfError> {
    // `nesting` limits prototypes in the parameters of other ones, separately from the steps to a
    // type, like libbpf:
    // https://github.com/torvalds/linux/blob/e02705d32/tools/lib/bpf/relo_core.c#L145-L216
    //
    // `compared` holds the parameters that were compared, by their ids and the nesting that is left.
    // Prototypes can use each other several times, and comparing them every time would take
    // exponential time. A parameter that is found there is compatible: a comparison that fails ends
    // all of them, and one that is still running has more nesting left than any inside of it.
    fn compare(
        mut local: Type<'_>,
        mut target: Type<'_>,
        nesting: usize,
        compared: &mut HashSet<(u32, u32, usize)>,
    ) -> Result<bool, BtfError> {
        for () in core::iter::repeat_n((), MAX_RESOLVE_DEPTH) {
            local = local.resolve()?;
            target = target.resolve()?;

            let (local_id, target_id) = match local.ty() {
                BtfType::Unknown
                | BtfType::Struct(_)
                | BtfType::Union(_)
                | BtfType::Enum(_)
                | BtfType::Enum64(_)
                | BtfType::Fwd(_)
                | BtfType::Float(_) => return Ok(local.ty().is_compatible(target.ty())),
                BtfType::Int(local) => {
                    let BtfType::Int(target) = target.ty() else {
                        return Ok(false);
                    };
                    return Ok(int_offsets_are_zero(local, target));
                }
                BtfType::Ptr(local) => {
                    let BtfType::Ptr(target) = target.ty() else {
                        return Ok(false);
                    };
                    (local.btf_type, target.btf_type)
                }
                BtfType::Array(Array { array: local, .. }) => {
                    let BtfType::Array(Array { array: target, .. }) = target.ty() else {
                        return Ok(false);
                    };
                    (local.element_type, target.element_type)
                }
                BtfType::FuncProto(local_proto) => {
                    let BtfType::FuncProto(target_proto) = target.ty() else {
                        return Ok(false);
                    };
                    if local_proto.params.len() != target_proto.params.len() {
                        return Ok(false);
                    }
                    for (local_param, target_param) in
                        local_proto.params.iter().zip(&target_proto.params)
                    {
                        let Some(nesting) = nesting.checked_sub(1) else {
                            return Err(BtfError::MaximumTypeDepthReached {
                                type_id: local.id(),
                            });
                        };
                        let key = (local_param.btf_type, target_param.btf_type, nesting);
                        if !compared.insert(key) {
                            continue;
                        }
                        let local = local.btf().get(local_param.btf_type)?;
                        let target = target.btf().get(target_param.btf_type)?;
                        let compatible = compare(local, target, nesting, compared)?;
                        if !compatible {
                            return Ok(false);
                        }
                    }
                    (local_proto.return_type, target_proto.return_type)
                }
                // Not the type of a value, or skipped by `resolve`.
                BtfType::Func(_)
                | BtfType::Var(_)
                | BtfType::DataSec(_)
                | BtfType::DeclTag(_)
                | BtfType::Const(_)
                | BtfType::Volatile(_)
                | BtfType::Restrict(_)
                | BtfType::Typedef(_)
                | BtfType::TypeTag(_) => return Ok(false),
            };
            local = local.btf().get(local_id)?;
            target = target.btf().get(target_id)?;
        }

        Err(BtfError::MaximumTypeDepthReached {
            type_id: local.id(),
        })
    }

    if !local.ty().is_compatible(target.ty()) {
        return Ok(false);
    }
    compare(local, target, MAX_RESOLVE_DEPTH, &mut HashSet::new())
}

/// Whether a relocation of a field of the local type can use a field of the target type.
pub(crate) fn fields_are_compatible(
    mut local: Type<'_>,
    mut target: Type<'_>,
) -> Result<bool, BtfError> {
    for () in core::iter::repeat_n((), MAX_RESOLVE_DEPTH) {
        local = local.resolve()?;
        target = target.resolve()?;

        match local.ty() {
            BtfType::Fwd(_)
            | BtfType::Enum(_)
            | BtfType::Enum64(_)
            | BtfType::Union(Union {
                enum64_fallback: Some(_),
                ..
            }) => {
                if !local.ty().is_compatible(target.ty()) {
                    return Ok(false);
                }
                let local_name = local.name()?;
                let target_name = target.name()?;
                // An anonymous type has no name to compare.
                return Ok(local_name.is_empty()
                    || target_name.is_empty()
                    || flavorless_name(&local_name) == flavorless_name(&target_name));
            }
            BtfType::Struct(_)
            | BtfType::Union(Union {
                enum64_fallback: None,
                ..
            }) => return Ok(target.ty().members().is_some()),
            BtfType::Int(local) => {
                let BtfType::Int(target) = target.ty() else {
                    return Ok(false);
                };
                return Ok(int_offsets_are_zero(local, target));
            }
            BtfType::Float(_) | BtfType::Ptr(_) => {
                return Ok(local.ty().is_compatible(target.ty()));
            }
            BtfType::Array(Array {
                array: local_array, ..
            }) => {
                let BtfType::Array(Array {
                    array: target_array,
                    ..
                }) = target.ty()
                else {
                    return Ok(false);
                };
                local = local.btf().get(local_array.element_type)?;
                target = target.btf().get(target_array.element_type)?;
            }
            // Not the type of a field, or skipped by `resolve`.
            BtfType::Unknown
            | BtfType::Func(_)
            | BtfType::FuncProto(_)
            | BtfType::Var(_)
            | BtfType::DataSec(_)
            | BtfType::DeclTag(_)
            | BtfType::Const(_)
            | BtfType::Volatile(_)
            | BtfType::Restrict(_)
            | BtfType::Typedef(_)
            | BtfType::TypeTag(_) => return Ok(false),
        }
    }

    Err(BtfError::MaximumTypeDepthReached {
        type_id: local.id(),
    })
}

const fn bytes_of<T>(val: &T) -> &[u8] {
    // Safety: all btf types are POD
    //
    // TODO: This is a fragile assumption and we should stop doing this. We should also remove
    // repr(C) from our types, it doesn't make sense to rely on this.
    unsafe { crate::util::bytes_of(val) }
}

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;
    use rstest::rstest;

    use super::*;
    use crate::btf::Btf;

    #[test]
    fn test_read_btf_type_int() {
        let endianness = Endianness::default();
        let bpf_type = BtfType::Int(Int::new(1, 8, IntEncoding::None, 0));
        let data: &[u8] = &bpf_type.to_bytes();
        assert_matches!(unsafe { BtfType::read(data, endianness) }.unwrap(), BtfType::Int(new @ Int {
            name_offset,
            info: _,
            size,
            data: _,
        }) => {
                assert_eq!(name_offset, 1);
                assert_eq!(size, 8);
                assert_eq!(new.bits(), 64);
                assert_eq!(new.to_bytes(), data);
        });
    }

    #[test]
    fn test_read_btf_type_ptr() {
        let endianness = Endianness::default();
        let bpf_type = BtfType::Ptr(Ptr::new(0, 0x06));
        let data: &[u8] = &bpf_type.to_bytes();
        assert_matches!(unsafe { BtfType::read(data, endianness) }.unwrap(), BtfType::Ptr(got) => {
            assert_eq!(got.to_bytes(), data);
        });
    }

    #[test]
    fn test_read_btf_type_array() {
        let endianness = Endianness::default();
        let bpf_type = BtfType::Array(Array::new(0, 1, 0x12, 2));
        let data: &[u8] = &bpf_type.to_bytes();
        assert_matches!(unsafe { BtfType::read(data, endianness) }.unwrap(), BtfType::Array(got) => {
            assert_eq!(got.to_bytes(), data);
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
        let data: &[u8] = &bpf_type.to_bytes();
        assert_matches!(unsafe { BtfType::read(data, endianness) }.unwrap(), BtfType::Struct(got) => {
            assert_eq!(got.to_bytes(), data);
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
        let data: &[u8] = &bpf_type.to_bytes();
        assert_matches!(unsafe { BtfType::read(data, endianness) }.unwrap(), BtfType::Union(got) => {
            assert_eq!(got.to_bytes(), data);
        });
    }

    #[test]
    fn test_read_btf_type_enum() {
        let endianness = Endianness::default();
        let enum1 = BtfEnum::new(0xc9, 0);
        let enum2 = BtfEnum::new(0xcf, 1);
        let variants = vec![enum1, enum2];
        let bpf_type = BtfType::Enum(Enum::new(0, false, variants));
        let data: &[u8] = &bpf_type.to_bytes();
        assert_matches!(unsafe { BtfType::read(data, endianness) }.unwrap(), BtfType::Enum(got) => {
            assert_eq!(got.to_bytes(), data);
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
        let data: &[u8] = &bpf_type.to_bytes();
        assert_matches!(unsafe { BtfType::read(data, endianness) }.unwrap(), BtfType::Fwd(got) => {
            assert_eq!(got.to_bytes(), data);
        });
    }

    #[test]
    fn test_read_btf_type_typedef() {
        let endianness = Endianness::default();
        let bpf_type = BtfType::Typedef(Typedef::new(0x31, 0x0b));
        let data: &[u8] = &bpf_type.to_bytes();
        assert_matches!(unsafe { BtfType::read(data, endianness) }.unwrap(), BtfType::Typedef(got) => {
            assert_eq!(got.to_bytes(), data);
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
        let data: &[u8] = &bpf_type.to_bytes();
        assert_matches!(unsafe { BtfType::read(data, endianness) }.unwrap(), BtfType::Volatile(got) => {
            assert_eq!(got.to_bytes(), data);
        });
    }

    #[test]
    fn test_read_btf_type_const() {
        let endianness = Endianness::default();
        let bpf_type = BtfType::Const(Const::new(1));
        let data: &[u8] = &bpf_type.to_bytes();
        assert_matches!(unsafe { BtfType::read(data, endianness) }.unwrap(), BtfType::Const(got) => {
            assert_eq!(got.to_bytes(), data);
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
        let data: &[u8] = &bpf_type.to_bytes();
        assert_matches!(unsafe { BtfType::read(data, endianness) }.unwrap(), BtfType::Restrict(got) => {
            assert_eq!(got.to_bytes(), data);
        });
    }

    #[test]
    fn test_read_btf_type_func() {
        let endianness = Endianness::default();
        let bpf_type = BtfType::Func(Func::new(0x000f8b17, 0xe4f0, FuncLinkage::Global));
        let data: &[u8] = &bpf_type.to_bytes();
        assert_matches!(unsafe { BtfType::read(data, endianness) }.unwrap(), BtfType::Func(got) => {
            assert_eq!(got.to_bytes(), data);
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
        let data: &[u8] = &bpf_type.to_bytes();
        assert_matches!(unsafe { BtfType::read(data, endianness) }.unwrap(), BtfType::FuncProto(got) => {
            assert_eq!(got.to_bytes(), data);
        });
    }

    #[test]
    fn test_read_btf_type_func_var() {
        let endianness = Endianness::default();
        // NOTE: There was no data in /sys/kernell/btf/vmlinux for this type
        let bpf_type = BtfType::Var(Var::new(0, 0xf0, VarLinkage::Static));
        let data: &[u8] = &bpf_type.to_bytes();
        assert_matches!(unsafe { BtfType::read(data, endianness) }.unwrap(), BtfType::Var(got) => {
            assert_eq!(got.to_bytes(), data);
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
        let data: &[u8] = &bpf_type.to_bytes();
        assert_matches!(unsafe { BtfType::read(data, endianness) }.unwrap(), BtfType::DataSec(DataSec {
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
        let data: &[u8] = &bpf_type.to_bytes();
        assert_matches!(unsafe { BtfType::read(data, endianness) }.unwrap(), BtfType::Float(got) => {
            assert_eq!(got.to_bytes(), data);
        });
    }

    #[test]
    fn test_write_btf_func_proto() {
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
        let data = func_proto.to_bytes();
        assert_matches!(unsafe { BtfType::read(&data, Endianness::default()) }.unwrap(), BtfType::FuncProto(FuncProto {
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

        let compatible = |local, target| {
            types_are_compatible(btf.get(local).unwrap(), btf.get(target).unwrap()).unwrap()
        };
        assert!(compatible(u32t, u32t));
        // int types are compatible if offsets match. size and encoding aren't compared
        assert!(compatible(u32t, u64t));
        assert!(compatible(array_type, array_type));
    }

    #[rstest]
    #[case::none("foo_bar", "foo_bar")]
    #[case::flavor("foo___bar", "foo")]
    #[case::last("foo___bar___v2", "foo___bar")]
    #[case::four_underscores("foo____bar", "foo____bar")]
    #[case::four_underscores_later("foo___bar____v2", "foo")]
    #[case::prefix("___foo", "___foo")]
    #[case::suffix("foo___", "foo___")]
    #[case::not_ascii("\u{e4}___\u{f6}", "\u{e4}")]
    #[case::empty("", "")]
    fn name_without_flavor(#[case] name: &str, #[case] expected: &str) {
        assert_eq!(flavorless_name(name), expected);
    }

    #[test]
    fn anonymous_enum_fields_are_compatible() {
        let mut btf = Btf::new();
        let mut add_enum = |name| {
            let name = btf.add_string(name);
            btf.add_type(BtfType::Enum(Enum::new(name, false, vec![])))
        };
        let anonymous = add_enum("");
        let first = add_enum("first");
        let second = add_enum("second");
        let compatible = |local, target| {
            fields_are_compatible(btf.get(local).unwrap(), btf.get(target).unwrap()).unwrap()
        };
        assert!(compatible(anonymous, first));
        assert!(compatible(first, anonymous));
        assert!(!compatible(first, second));
    }

    #[test]
    fn functions_are_incompatible() {
        let mut btf = Btf::new();
        let prototype = btf.add_type(BtfType::FuncProto(FuncProto::new(vec![], 0)));
        let function = btf.add_type(BtfType::Func(Func::new(0, prototype, FuncLinkage::Global)));
        let function = btf.get(function).unwrap();
        assert!(!types_are_compatible(function, function).unwrap());
        assert!(!fields_are_compatible(function, function).unwrap());
    }

    // Comparing every use of a prototype would take 2^30 steps.
    #[test]
    fn repeated_prototypes() {
        let mut btf = Btf::new();
        let mut inner = add_prototype(&mut btf, &[], 0);
        for _ in 0..30 {
            let callback = add_pointers(&mut btf, 1, inner);
            inner = add_prototype(&mut btf, &[callback, callback], 0);
        }
        let prototype = btf.get(inner).unwrap();
        assert!(types_are_compatible(prototype, prototype).unwrap());
    }

    fn add_pointers(btf: &mut Btf, count: usize, mut id: u32) -> u32 {
        for _ in 0..count {
            id = btf.add_type(BtfType::Ptr(Ptr::new(0, id)));
        }
        id
    }

    fn add_prototype(btf: &mut Btf, params: &[u32], return_type: u32) -> u32 {
        let params = params
            .iter()
            .map(|btf_type| BtfParam {
                name_offset: 0,
                btf_type: *btf_type,
            })
            .collect();
        btf.add_type(BtfType::FuncProto(FuncProto::new(params, return_type)))
    }

    // A parameter can be as many steps away from its type as any other type.
    #[test]
    fn long_parameter() {
        let mut btf = Btf::new();
        let int = btf.add_type(BtfType::Int(Int::new(0, 4, IntEncoding::None, 0)));
        let param = add_pointers(&mut btf, MAX_RESOLVE_DEPTH - 1, int);
        let longer = add_pointers(&mut btf, 1, param);
        let [prototype, longer] = [param, longer].map(|param| add_prototype(&mut btf, &[param], 0));
        let prototype = btf.get(prototype).unwrap();
        assert!(types_are_compatible(prototype, prototype).unwrap());
        let longer = btf.get(longer).unwrap();
        assert_matches!(
            types_are_compatible(longer, longer),
            Err(BtfError::MaximumTypeDepthReached { type_id }) if type_id == int
        );
    }

    // The first of two parameters is within a limit, the second isn't. The result must not depend on
    // their order.
    #[rstest]
    #[case::steps(|btf: &mut Btf| {
        let prototype = add_prototype(btf, &[], 0);
        [1, MAX_RESOLVE_DEPTH - 1].map(|count| add_pointers(btf, count, prototype))
    })]
    #[case::nesting(|btf: &mut Btf| {
        let mut param = 0;
        [MAX_RESOLVE_DEPTH - 1, 1].map(|count| {
            for _ in 0..count {
                let prototype = add_prototype(btf, &[param], 0);
                param = add_pointers(btf, 1, prototype);
            }
            param
        })
    })]
    fn parameters_at_limit(
        #[case] add_params: fn(&mut Btf) -> [u32; 2],
        #[values(false, true)] reversed: bool,
    ) {
        let mut btf = Btf::new();
        let mut params = add_params(&mut btf);
        let first = add_prototype(&mut btf, &params[..1], 0);
        let first = btf.get(first).unwrap();
        assert!(types_are_compatible(first, first).unwrap());
        if reversed {
            params.reverse();
        }
        let prototype = add_prototype(&mut btf, &params, 0);
        let prototype = btf.get(prototype).unwrap();
        assert_matches!(
            types_are_compatible(prototype, prototype),
            Err(BtfError::MaximumTypeDepthReached { type_id: _ })
        );
    }

    #[test]
    fn repeated_parameter_with_other_type() {
        let mut btf = Btf::new();
        let int = btf.add_type(BtfType::Int(Int::new(0, 4, IntEncoding::None, 0)));
        let [first, second] = [0, int].map(|return_type| {
            let prototype = add_prototype(&mut btf, &[], return_type);
            add_pointers(&mut btf, 1, prototype)
        });
        let same = add_prototype(&mut btf, &[first, first], 0);
        let other = add_prototype(&mut btf, &[first, second], 0);
        let same = btf.get(same).unwrap();
        let other = btf.get(other).unwrap();
        assert!(!types_are_compatible(same, other).unwrap());
        assert!(!types_are_compatible(other, same).unwrap());
    }

    #[test]
    fn nested_prototypes() {
        let mut btf = Btf::new();
        let mut nest = |mut prototype, count| {
            for _ in 0..count {
                let param = add_pointers(&mut btf, 1, prototype);
                prototype = add_prototype(&mut btf, &[param], 0);
            }
            prototype
        };
        let innermost = nest(0, 1);
        let deepest = nest(innermost, MAX_RESOLVE_DEPTH - 1);
        let deeper = nest(deepest, 1);
        let deepest = btf.get(deepest).unwrap();
        assert!(types_are_compatible(deepest, deepest).unwrap());
        let deeper = btf.get(deeper).unwrap();
        assert_matches!(
            types_are_compatible(deeper, deeper),
            Err(BtfError::MaximumTypeDepthReached { type_id }) if type_id == innermost
        );
    }

    #[test]
    fn recursive_prototype() {
        let mut btf = Btf::new();
        // A prototype whose parameter is the prototype itself. Ids are sequential.
        let id = btf.add_type(BtfType::Unknown) + 1;
        let param = BtfParam {
            name_offset: 0,
            btf_type: id,
        };
        let added = btf.add_type(BtfType::FuncProto(FuncProto::new(vec![param], 0)));
        assert_eq!(added, id);
        let prototype = btf.get(id).unwrap();
        assert_matches!(
            types_are_compatible(prototype, prototype),
            Err(BtfError::MaximumTypeDepthReached { type_id }) if type_id == id
        );
    }

    #[test]
    fn test_read_btf_type_enum64() {
        let endianness = Endianness::default();
        let variants = vec![BtfEnum64::new(0, 0xbbbbbbbbaaaaaaaau64)];
        let bpf_type = BtfType::Enum64(Enum64::new(0, false, variants));
        let data: &[u8] = &bpf_type.to_bytes();
        assert_matches!(unsafe { BtfType::read(data, endianness) }.unwrap(), BtfType::Enum64(got) => {
            assert_eq!(got.to_bytes(), data);
        });
    }
}
