//! Program relocation handling.

use std::{
    borrow::ToOwned as _,
    collections::{BTreeMap, hash_map::Entry},
};

use log::debug;
use object::{
    ObjectSymbol, SectionIndex, SymbolFlags, SymbolKind,
    elf::{STB_GLOBAL, STB_WEAK, STT_NOTYPE},
};

use crate::{
    EbpfSectionKind,
    extern_types::{ExternDesc, ExternResolution},
    generated::{
        BPF_CALL, BPF_DW, BPF_IMM, BPF_JMP, BPF_K, BPF_LD, BPF_PSEUDO_BTF_ID, BPF_PSEUDO_CALL,
        BPF_PSEUDO_FUNC, BPF_PSEUDO_KFUNC_CALL, BPF_PSEUDO_MAP_FD, BPF_PSEUDO_MAP_VALUE, bpf_insn,
    },
    maps::Map,
    obj::{Function, Object},
    util::{HashMap, HashSet},
};

type RawFd = std::os::fd::RawFd;

pub(crate) const INS_SIZE: usize = size_of::<bpf_insn>();

/// The error type returned by [`Object::relocate_maps`] and [`Object::relocate_calls`]
#[derive(thiserror::Error, Debug)]
#[error("error relocating `{function}`")]
pub struct EbpfRelocationError {
    /// The function name
    function: String,
    #[source]
    /// The original error
    error: RelocationError,
}

/// Relocation failures
#[derive(Debug, thiserror::Error)]
pub enum RelocationError {
    /// Unknown symbol
    #[error("unknown symbol, index `{index}`")]
    UnknownSymbol {
        /// The symbol index
        index: usize,
    },

    /// Section not found
    #[error("section `{section_index}` not found, referenced by symbol `{}` #{symbol_index}",
            .symbol_name.clone().unwrap_or_default())]
    SectionNotFound {
        /// The section index
        section_index: usize,
        /// The symbol index
        symbol_index: usize,
        /// The symbol name
        symbol_name: Option<String>,
    },

    /// Unknown function
    #[error("function {address:#x} not found while relocating `{caller_name}`")]
    UnknownFunction {
        /// The function address
        address: u64,
        /// The caller name
        caller_name: String,
    },

    /// BTF function info mismatch
    #[error("BTF function info for `{name}` does not match the program")]
    FunctionInfoMismatch {
        /// The function name
        name: String,
    },

    /// Unknown function
    #[error(
        "program at section {section_index} and address {address:#x} was not found while relocating"
    )]
    UnknownProgram {
        /// The function section index
        section_index: usize,
        /// The function address
        address: u64,
    },

    /// Invalid relocation offset
    #[error("invalid offset `{offset}` applying relocation #{relocation_number}")]
    InvalidRelocationOffset {
        /// The relocation offset
        offset: u64,
        /// The relocation number
        relocation_number: usize,
    },

    /// Extern not found.
    #[error("extern `{name}` not found")]
    ExternNotFound {
        /// Name of the extern symbol.
        name: String,
    },

    /// Strong symbol not found anywhere (neither BTF nor kallsyms).
    #[error("strong extern `{name}` not resolvable (not in kernel BTF or kallsyms)")]
    UnresolvableSymbol {
        /// Name of the extern symbol
        name: String,
    },
}

#[derive(Debug, Copy, Clone)]
pub(crate) struct Relocation {
    // byte offset of the instruction to be relocated
    pub(crate) offset: u64,
    pub(crate) size: u8,
    // index of the symbol to relocate to
    pub(crate) symbol_index: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct Symbol {
    pub(crate) index: usize,
    pub(crate) section_index: Option<usize>,
    pub(crate) name: Option<String>,
    pub(crate) address: u64,
    pub(crate) size: u64,
    pub(crate) is_definition: bool,
    pub(crate) kind: SymbolKind,
    /// Only for a symbol that refers to a function or variable of the kernel.
    pub(crate) extern_binding: Option<ExternBinding>,
}

impl Symbol {
    /// Returns the name and binding if this symbol is an extern.
    pub(crate) fn as_extern(&self) -> Option<(&str, ExternBinding)> {
        self.name.as_deref().zip(self.extern_binding)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExternBinding {
    Strong,
    /// The program can be loaded without the symbol.
    Weak,
}

impl ExternBinding {
    /// Returns the binding if the symbol is an extern by libbpf's condition [1].
    ///
    /// [1]: https://github.com/torvalds/linux/blob/7d0a66e4b/tools/lib/bpf/libbpf.c#L4001-L4008
    pub(crate) fn of<'data>(symbol: &impl ObjectSymbol<'data>) -> Option<Self> {
        if !symbol.is_undefined() {
            return None;
        }
        let SymbolFlags::Elf {
            st_info,
            st_other: _,
        } = symbol.flags()
        else {
            return None;
        };
        if st_info.st_type() != STT_NOTYPE {
            return None;
        }
        match st_info.st_bind() {
            STB_GLOBAL => Some(Self::Strong),
            STB_WEAK => Some(Self::Weak),
            _ => None,
        }
    }
}

impl Object<'_> {
    /// Relocates the map references
    pub fn relocate_maps<'a, I: Iterator<Item = (&'a str, RawFd, &'a Map)>>(
        &mut self,
        maps: I,
        text_sections: &HashSet<usize>,
    ) -> Result<(), EbpfRelocationError> {
        let mut maps_by_section = HashMap::new();
        let mut maps_by_symbol = HashMap::new();
        for (name, fd, map) in maps {
            maps_by_section.insert(map.section_index(), (name, fd, map));
            if let Some(index) = map.symbol_index() {
                maps_by_symbol.insert(index, (name, fd, map));
            }
        }

        for function in self.functions.values_mut() {
            if let Some(relocations) = self.relocations.get(&function.section_index) {
                relocate_maps(
                    function,
                    relocations.values(),
                    &maps_by_section,
                    &maps_by_symbol,
                    &self.symbol_table,
                    text_sections,
                )
                .map_err(|error| EbpfRelocationError {
                    function: function.name.clone(),
                    error,
                })?;
            }
        }

        Ok(())
    }

    /// Relocates extern kernel symbol references after they have been resolved.
    pub fn relocate_externs(&mut self) -> Result<(), EbpfRelocationError> {
        let Some(obj_btf) = self.btf.as_mut() else {
            return Ok(());
        };

        for (name, extern_desc) in obj_btf.externs.iter() {
            // The kernel hides its addresses from most users, so keep them out of the log.
            let resolution = match extern_desc.resolution {
                None => "none",
                Some(ExternResolution::BtfId(_)) => "BTF id",
                Some(ExternResolution::Address(_)) => "address",
            };
            debug!("extern '{name}': resolution={resolution}");
        }

        for function in self.functions.values_mut() {
            if let Some(relocations) = self.relocations.get(&function.section_index) {
                patch_extern_relocations(
                    function,
                    relocations.values(),
                    &obj_btf.externs.externs,
                    &self.symbol_table,
                )
                .map_err(|error| EbpfRelocationError {
                    function: function.name.clone(),
                    error,
                })?;
            }
        }

        Ok(())
    }

    /// Relocates function calls
    pub fn relocate_calls(
        &mut self,
        text_sections: &HashSet<usize>,
    ) -> Result<(), EbpfRelocationError> {
        for (name, program) in &self.programs {
            let linker = FunctionLinker::new(
                &self.functions,
                &self.relocations,
                &self.symbol_table,
                text_sections,
            );

            let func_orig =
                self.functions
                    .get(&program.function_key())
                    .ok_or_else(|| EbpfRelocationError {
                        function: name.clone(),
                        error: RelocationError::UnknownProgram {
                            section_index: program.section_index,
                            address: program.address,
                        },
                    })?;

            let func = linker
                .link(func_orig)
                .map_err(|error| EbpfRelocationError {
                    function: name.to_owned(),
                    error,
                })?;

            self.functions.insert(program.function_key(), func);
        }

        Ok(())
    }
}

fn patch_extern_relocations<'a, I: Iterator<Item = &'a Relocation>>(
    fun: &mut Function,
    relocations: I,
    externs: &HashMap<String, ExternDesc>,
    symbol_table: &HashMap<usize, Symbol>,
) -> Result<(), RelocationError> {
    let section_offset = fun.section_offset;
    let instructions = &mut fun.instructions;
    let function_size = instructions.len() * INS_SIZE;

    for (rel_n, rel) in relocations.enumerate() {
        let rel_offset = rel.offset as usize;
        if rel_offset < section_offset || rel_offset >= section_offset + function_size {
            continue;
        }

        let ins_offset = rel_offset - section_offset;
        if !ins_offset.is_multiple_of(INS_SIZE) {
            return Err(RelocationError::InvalidRelocationOffset {
                offset: rel.offset,
                relocation_number: rel_n,
            });
        }
        let ins_index = ins_offset / INS_SIZE;

        let sym = symbol_table
            .get(&rel.symbol_index)
            .ok_or(RelocationError::UnknownSymbol {
                index: rel.symbol_index,
            })?;

        // Only process extern symbols
        let Some((extern_name, _binding)) = sym.as_extern() else {
            continue;
        };
        let extern_desc =
            externs
                .get(extern_name)
                .ok_or_else(|| RelocationError::ExternNotFound {
                    name: extern_name.to_owned(),
                })?;

        let ins = &mut instructions[ins_index];
        // Extern relocations use CALL opcode to identify kfunc-call sites.
        // `insn_is_call()` is for internal pseudo-calls.
        let is_call = ins.code == (BPF_JMP | BPF_CALL) as u8;

        // We can't borrow two instructions mutably at once. Start from
        // modifying the first one, and carry the override of `imm` for the
        // next instruction if necessary.
        let ins_next_imm = if is_call {
            ins.set_src_reg(BPF_PSEUDO_KFUNC_CALL as u8);
            match extern_desc.resolution {
                Some(ExternResolution::BtfId(btf_id)) => {
                    ins.imm = btf_id as i32;
                    ins.off = 0; // btf_fd_idx, typically 0 for vmlinux
                }
                // Unresolved weak kfunc call
                None if extern_desc.binding == ExternBinding::Weak => {
                    poison_kfunc_call(ins, rel.symbol_index)
                }
                None | Some(ExternResolution::Address(_)) => {
                    return Err(RelocationError::UnresolvableSymbol {
                        name: extern_name.to_owned(),
                    });
                }
            }
            None
        } else {
            if ins.code != (BPF_LD | BPF_DW | BPF_IMM) as u8 {
                return Err(RelocationError::InvalidRelocationOffset {
                    offset: rel.offset,
                    relocation_number: rel_n,
                });
            }

            Some(match extern_desc.resolution {
                // symbol found in kernel BTF
                Some(ExternResolution::BtfId(btf_id)) => {
                    ins.set_src_reg(BPF_PSEUDO_BTF_ID as u8);
                    ins.imm = btf_id as i32;
                    0 // vmlinux
                }
                // typeless symbol found in kallsyms
                Some(ExternResolution::Address(addr)) => {
                    ins.set_src_reg(0); // Standard 64-bit absolute load
                    ins.imm = (addr & 0xFFFFFFFF) as i32;
                    (addr >> 32) as i32
                }
                // weak symbol not found, null-patch
                None if extern_desc.binding == ExternBinding::Weak => {
                    ins.set_src_reg(0);
                    ins.imm = 0;
                    0
                }
                // strong symbol not found anywhere
                None => {
                    return Err(RelocationError::UnresolvableSymbol {
                        name: extern_name.to_owned(),
                    });
                }
            })
        };
        if let Some(ins_next_imm) = ins_next_imm {
            // Non-call extern relocations should always target an ld_imm64 (LDDW),
            // which occupies two instructions. Guard against malformed relocations.
            let ins_next = instructions.get_mut(ins_index + 1).ok_or(
                RelocationError::InvalidRelocationOffset {
                    offset: rel.offset,
                    relocation_number: rel_n,
                },
            )?;
            ins_next.imm = ins_next_imm;
        }
    }

    Ok(())
}

const POISON_CALL_KFUNC_BASE: i32 = 2002000000;

fn poison_kfunc_call(ins: &mut bpf_insn, ext_idx: usize) {
    ins.code = (BPF_JMP | BPF_CALL) as u8;
    ins.set_dst_reg(0);
    ins.set_src_reg(0);
    ins.off = 0;
    ins.imm = POISON_CALL_KFUNC_BASE.wrapping_add(ext_idx as i32);
}

fn relocate_maps<'a, I: Iterator<Item = &'a Relocation>>(
    fun: &mut Function,
    relocations: I,
    maps_by_section: &HashMap<usize, (&str, RawFd, &Map)>,
    maps_by_symbol: &HashMap<usize, (&str, RawFd, &Map)>,
    symbol_table: &HashMap<usize, Symbol>,
    text_sections: &HashSet<usize>,
) -> Result<(), RelocationError> {
    let Function {
        address: _,
        name: _,
        section_index: SectionIndex(function_section),
        section_offset,
        instructions,
        func_info: _,
        line_info: _,
        func_info_rec_size: _,
        line_info_rec_size: _,
    } = fun;
    let section_offset = *section_offset;
    let function_size = instructions.len() * INS_SIZE;

    for (rel_n, rel) in relocations.enumerate() {
        let Relocation {
            offset,
            size: _,
            symbol_index,
        } = *rel;
        let rel_offset = offset as usize;
        if rel_offset < section_offset || rel_offset >= section_offset + function_size {
            // the relocation doesn't apply to this function
            continue;
        }

        // make sure that the relocation offset is properly aligned
        let ins_offset = rel_offset - section_offset;
        if !ins_offset.is_multiple_of(INS_SIZE) {
            return Err(RelocationError::InvalidRelocationOffset {
                offset,
                relocation_number: rel_n,
            });
        }
        let ins_index = ins_offset / INS_SIZE;

        // a map relocation points to the ELF section that contains the map
        let sym = symbol_table
            .get(&symbol_index)
            .ok_or(RelocationError::UnknownSymbol {
                index: symbol_index,
            })?;

        let Symbol {
            index: _,
            section_index,
            name: symbol_name,
            address,
            size: _,
            is_definition: _,
            kind: _,
            extern_binding: _,
        } = sym;
        let Some(section_index) = *section_index else {
            // this is not a map relocation
            continue;
        };

        // calls and relocation to .text symbols are handled in a separate step
        if insn_is_call(instructions[ins_index]) || text_sections.contains(&section_index) {
            continue;
        }

        let (fd, map) = if let Some((_, fd, map)) = maps_by_symbol.get(&symbol_index) {
            debug!(
                "relocating map by symbol index {:?}, kind {:?} at insn {ins_index} in section {}",
                map.symbol_index(),
                map.section_kind(),
                *function_section
            );
            debug_assert_eq!(map.symbol_index().unwrap(), symbol_index);
            (fd, map)
        } else {
            let Some((_, fd, map)) = maps_by_section.get(&section_index) else {
                debug!("failed relocating map by section index {section_index}");
                return Err(RelocationError::SectionNotFound {
                    symbol_index,
                    symbol_name: symbol_name.clone(),
                    section_index,
                });
            };
            debug!(
                "relocating map by section index {}, kind {:?} at insn {ins_index} in section {}",
                map.section_index(),
                map.section_kind(),
                *function_section,
            );

            debug_assert_eq!(map.symbol_index(), None);
            debug_assert!(matches!(
                map.section_kind(),
                EbpfSectionKind::Bss | EbpfSectionKind::Data | EbpfSectionKind::Rodata
            ));
            (fd, map)
        };
        debug_assert_eq!(map.section_index(), section_index);

        let invalid_offset = || RelocationError::InvalidRelocationOffset {
            offset,
            relocation_number: rel_n,
        };
        let Some([load, value, ..]) = instructions.get_mut(ins_index..) else {
            return Err(invalid_offset());
        };
        let bpf_insn {
            code,
            imm,
            _bitfield_1: _,
            off: _,
        } = load;
        if *code != (BPF_LD | BPF_DW | BPF_IMM) as u8 {
            return Err(invalid_offset());
        }
        let pseudo = if map.data().is_empty() {
            BPF_PSEUDO_MAP_FD
        } else {
            let address = i32::try_from(*address)
                .map_err(|std::num::TryFromIntError { .. }| invalid_offset())?;
            let offset = imm.checked_add(address).ok_or_else(invalid_offset)?;
            value.imm = offset;
            BPF_PSEUDO_MAP_VALUE
        };
        load.set_src_reg(pseudo as u8);
        load.imm = *fd;
    }

    Ok(())
}

struct FunctionLinker<'a> {
    functions: &'a BTreeMap<(usize, u64), Function>,
    linked_functions: HashMap<(SectionIndex, u64), usize>,
    relocations: &'a HashMap<SectionIndex, HashMap<u64, Relocation>>,
    symbol_table: &'a HashMap<usize, Symbol>,
    text_sections: &'a HashSet<usize>,
}

impl<'a> FunctionLinker<'a> {
    fn new(
        functions: &'a BTreeMap<(usize, u64), Function>,
        relocations: &'a HashMap<SectionIndex, HashMap<u64, Relocation>>,
        symbol_table: &'a HashMap<usize, Symbol>,
        text_sections: &'a HashSet<usize>,
    ) -> Self {
        Self {
            functions,
            linked_functions: HashMap::new(),
            relocations,
            symbol_table,
            text_sections,
        }
    }

    fn link(mut self, program_function: &Function) -> Result<Function, RelocationError> {
        let mut fun = program_function.clone();
        // relocate calls in the program's main function. As relocation happens,
        // it will trigger linking in all the callees.
        self.relocate(&mut fun, program_function)?;

        // this now includes the program function plus all the other functions called during
        // execution
        Ok(fun)
    }

    fn link_function(
        linked_functions: &mut HashMap<(SectionIndex, u64), usize>,
        program: &mut Function,
        fun: &Function,
    ) -> Result<(usize, bool), RelocationError> {
        let Function {
            address,
            name,
            section_index,
            section_offset: _,
            instructions,
            func_info,
            line_info: _,
            func_info_rec_size: _,
            line_info_rec_size: _,
        } = fun;
        if func_info.func_info.is_empty() != program.func_info.func_info.is_empty() {
            return Err(RelocationError::FunctionInfoMismatch { name: name.clone() });
        }
        let start_ins = match linked_functions.entry((*section_index, *address)) {
            Entry::Occupied(entry) => return Ok((*entry.get(), false)),
            Entry::Vacant(entry) => *entry.insert(program.instructions.len()),
        };

        // Append the function once and use its instruction offset for pc-relative calls.
        program.instructions.extend(instructions);
        debug!("linked function `{name}` at instruction {start_ins}");

        // link func and line info into the main program
        // the offset needs to be adjusted
        Self::link_func_and_line_info(program, fun, start_ins);

        Ok((start_ins, true))
    }

    fn relocate(&mut self, program: &mut Function, fun: &Function) -> Result<(), RelocationError> {
        let Self {
            functions,
            linked_functions,
            relocations: section_relocations,
            symbol_table,
            text_sections,
        } = self;
        // Suspend the caller while visiting each newly linked callee. Keep the
        // traversal and instruction order of the original depth-first linker.
        let mut stack = vec![(fun, 0, 0..fun.instructions.len())];
        while let Some((fun, start_ins, mut instructions)) = stack.pop() {
            let Function {
                address: caller_address,
                name: caller_name,
                section_index,
                section_offset,
                instructions: _,
                func_info: _,
                line_info: _,
                func_info_rec_size: _,
                line_info_rec_size: _,
            } = fun;
            let &SectionIndex(section_number) = section_index;
            let relocations = section_relocations.get(section_index);
            while let Some(ins_index) = instructions.next() {
                let ins = program.instructions[ins_index];
                let is_call = insn_is_call(ins);

                let instruction_offset = (ins_index - start_ins) * INS_SIZE;
                let section_relocation_offset = (*section_offset + instruction_offset) as u64;
                let rel = relocations
                    .and_then(|relocations| relocations.get(&section_relocation_offset))
                    .and_then(
                        |&Relocation {
                             offset: _,
                             size,
                             symbol_index,
                         }| {
                            let symbol = symbol_table.get(&symbol_index)?;
                            if symbol.as_extern().is_some() {
                                return None;
                            }
                            let &Symbol {
                                index: _,
                                section_index,
                                name: _,
                                address,
                                size: _,
                                is_definition: _,
                                kind,
                                extern_binding: _,
                            } = symbol;
                            let is_text = kind == SymbolKind::Text
                                || section_index.is_some_and(|section_index| {
                                    text_sections.contains(&section_index)
                                });
                            is_text.then_some((size, section_index, address, kind))
                        },
                    );

                // not a call and not a text relocation, we don't need to do anything
                if !is_call && rel.is_none() {
                    continue;
                }

                let invalid_offset = || RelocationError::InvalidRelocationOffset {
                    offset: section_relocation_offset,
                    relocation_number: ins_index - start_ins,
                };
                let ins_size = INS_SIZE as i64;
                let call_delta = (i64::from(ins.imm) + 1) * ins_size;
                let (callee_section_index, callee_address) =
                    if let Some((size, section_index, address, kind)) = rel {
                        if !is_call
                            && (ins.code != (BPF_LD | BPF_DW | BPF_IMM) as u8
                                || ins_index + 1 >= instructions.end)
                        {
                            return Err(invalid_offset());
                        }
                        let delta = match (kind, size, is_call) {
                            (SymbolKind::Text, _, _) => 0,
                            // R_BPF_64_32: a call to a section-relative symbol.
                            (SymbolKind::Section, 32, true) => call_delta,
                            // R_BPF_64_64: an ld_imm64 referencing text.
                            (SymbolKind::Section, 64, false) => i64::from(ins.imm),
                            _ => return Err(invalid_offset()),
                        };
                        let section = section_index.ok_or_else(invalid_offset)?;
                        let address = address
                            .checked_add_signed(delta)
                            .ok_or_else(invalid_offset)?;
                        (section, address)
                    } else {
                        // A PC-relative call uses the caller's address in the ELF section.
                        let address = caller_address
                            .checked_add(instruction_offset as u64)
                            .and_then(|address| address.checked_add_signed(call_delta))
                            .ok_or_else(invalid_offset)?;
                        (section_number, address)
                    };

                debug!(
                    "relocating {} to callee address {:#x} in section {} ({}) at instruction {ins_index}",
                    if is_call { "call" } else { "reference" },
                    callee_address,
                    callee_section_index,
                    if rel.is_some() {
                        "relocation"
                    } else {
                        "pc-relative"
                    },
                );

                // lookup and link the callee if it hasn't been linked already. `callee_ins_index` will
                // contain the instruction index of the callee inside the program.
                let callee = functions
                    .get(&(callee_section_index, callee_address))
                    .ok_or_else(|| RelocationError::UnknownFunction {
                        address: callee_address,
                        caller_name: caller_name.clone(),
                    })?;

                debug!("callee is `{}`", callee.name);

                let (callee_start, is_new) =
                    Self::link_function(linked_functions, program, callee)?;
                let callee_ins_index = i32::try_from(callee_start)
                    .map_err(|std::num::TryFromIntError { .. }| invalid_offset())?;
                let current = i32::try_from(ins_index)
                    .map_err(|std::num::TryFromIntError { .. }| invalid_offset())?;
                let instruction_offset = callee_ins_index
                    .checked_sub(current)
                    .and_then(|offset| offset.checked_sub(1))
                    .ok_or_else(invalid_offset)?;
                let ins = &mut program.instructions[ins_index];
                ins.imm = instruction_offset;
                debug!(
                    "callee `{}` is at ins {callee_ins_index}, {} from current instruction {ins_index}",
                    callee.name, ins.imm
                );
                if !is_call {
                    ins.set_src_reg(BPF_PSEUDO_FUNC as u8);
                }
                if is_new {
                    stack.push((fun, start_ins, instructions));
                    stack.push((
                        callee,
                        callee_start,
                        callee_start..program.instructions.len(),
                    ));
                    break;
                }
            }
        }
        Ok(())
    }

    fn link_func_and_line_info(program: &mut Function, fun: &Function, start: usize) {
        let func_info = &fun.func_info.func_info;
        let func_info = func_info.iter().copied().map(|mut info| {
            // `start` is the new instruction offset of `fun` within `program`
            info.insn_off = start as u32;
            info
        });
        program.func_info.func_info.extend(func_info);
        program.func_info.num_info = program.func_info.func_info.len() as u32;

        let line_info = &fun.line_info.line_info;
        if !line_info.is_empty() {
            // this is the original offset
            let original_start_off = line_info[0].insn_off;

            let line_info = line_info.iter().copied().map(|mut info| {
                // rebase offsets on top of start, which is the offset of the
                // function in the program being linked
                info.insn_off = start as u32 + (info.insn_off - original_start_off);
                info
            });

            program.line_info.line_info.extend(line_info);
            program.line_info.num_info = program.line_info.line_info.len() as u32;
        }
    }
}

fn insn_is_call(ins: bpf_insn) -> bool {
    let klass = u32::from(ins.code & 0x07);
    let op = u32::from(ins.code & 0xF0);
    let src = u32::from(ins.code & 0x08);

    klass == BPF_JMP
        && op == BPF_CALL
        && src == BPF_K
        && u32::from(ins.src_reg()) == BPF_PSEUDO_CALL
        && ins.dst_reg() == 0
        && ins.off == 0
}

#[cfg(test)]
mod test {
    use std::string::ToString as _;

    use super::*;
    use crate::{
        extern_types::ExternType,
        maps::{BtfMap, LegacyMap},
    };

    fn fake_sym(index: usize, section_index: usize, address: u64, name: &str, size: u64) -> Symbol {
        Symbol {
            index,
            section_index: Some(section_index),
            name: Some(name.to_string()),
            address,
            size,
            is_definition: false,
            kind: SymbolKind::Data,
            extern_binding: None,
        }
    }

    fn fake_extern_sym(index: usize, name: &str, binding: ExternBinding) -> Symbol {
        Symbol {
            index,
            section_index: None,
            name: Some(name.to_string()),
            address: 0,
            size: 0,
            is_definition: false,
            kind: SymbolKind::Unknown,
            extern_binding: Some(binding),
        }
    }

    fn ins(bytes: &[u8; INS_SIZE]) -> bpf_insn {
        unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast()) }
    }

    fn fake_legacy_map(symbol_index: usize) -> Map {
        Map::Legacy(LegacyMap {
            def: Default::default(),
            inner_def: None,
            section_index: 0,
            section_kind: EbpfSectionKind::Undefined,
            symbol_index: Some(symbol_index),
            data: Vec::new(),
        })
    }

    fn fake_btf_map(symbol_index: usize) -> Map {
        Map::Btf(BtfMap {
            def: Default::default(),
            inner_def: None,
            section_index: 0,
            symbol_index,
            data: Vec::new(),
        })
    }

    fn fake_func(name: &str, instructions: Vec<bpf_insn>) -> Function {
        Function {
            address: Default::default(),
            name: name.to_string(),
            section_index: SectionIndex(0),
            section_offset: Default::default(),
            instructions,
            func_info: Default::default(),
            line_info: Default::default(),
            func_info_rec_size: Default::default(),
            line_info_rec_size: Default::default(),
        }
    }

    fn map_load() -> [bpf_insn; 2] {
        [ins(&[0x18, 0x01, 0, 0, 0, 0, 0, 0]), ins(&[0; 8])]
    }

    #[test]
    fn test_direct_call_in_section_with_nonzero_address() {
        let mut call = ins(&[(BPF_JMP | BPF_CALL) as u8, 0, 0, 0, 0, 0, 0, 0]);
        call.set_src_reg(BPF_PSEUDO_CALL as u8);
        call.imm = 1;
        let exit = ins(&[
            (BPF_JMP | crate::generated::BPF_EXIT) as u8,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ]);
        let mut caller = fake_func("caller", vec![call, exit]);
        caller.address = 0x1000;
        let mut callee = fake_func("callee", vec![exit]);
        callee.section_offset = 2 * INS_SIZE;
        callee.address = caller.address + callee.section_offset as u64;
        let functions = BTreeMap::from([((0, callee.address), callee)]);
        let relocations = HashMap::new();
        let symbols = HashMap::new();
        let text_sections = HashSet::new();

        let linked = FunctionLinker::new(&functions, &relocations, &symbols, &text_sections)
            .link(&caller)
            .unwrap();
        assert_eq!(linked.instructions.len(), 3);
        assert_eq!(linked.instructions[0].imm, 1);
    }

    #[test]
    fn test_single_legacy_map_relocation() {
        let mut fun = fake_func("test", map_load().to_vec());

        let symbol_table = HashMap::from([(1, fake_sym(1, 0, 0, "test_map", 0))]);

        let relocations = [Relocation {
            offset: 0x0,
            symbol_index: 1,
            size: 64,
        }];
        let maps_by_section = HashMap::new();

        let map = fake_legacy_map(1);
        let maps_by_symbol = HashMap::from([(1, ("test_map", 1, &map))]);

        relocate_maps(
            &mut fun,
            relocations.iter(),
            &maps_by_section,
            &maps_by_symbol,
            &symbol_table,
            &HashSet::new(),
        )
        .unwrap();

        assert_eq!(fun.instructions[0].src_reg(), BPF_PSEUDO_MAP_FD as u8);
        assert_eq!(fun.instructions[0].imm, 1);
    }

    #[test]
    fn test_multiple_legacy_map_relocation() {
        let mut fun = fake_func("test", [map_load(), map_load()].concat());

        let symbol_table = HashMap::from([
            (1, fake_sym(1, 0, 0, "test_map_1", 0)),
            (2, fake_sym(2, 0, 0, "test_map_2", 0)),
        ]);

        let relocations = [
            Relocation {
                offset: 0x0,
                symbol_index: 1,
                size: 64,
            },
            Relocation {
                offset: (2 * size_of::<bpf_insn>()) as u64,
                symbol_index: 2,
                size: 64,
            },
        ];
        let maps_by_section = HashMap::new();

        let map_1 = fake_legacy_map(1);
        let map_2 = fake_legacy_map(2);
        let maps_by_symbol = HashMap::from([
            (1, ("test_map_1", 1, &map_1)),
            (2, ("test_map_2", 2, &map_2)),
        ]);

        relocate_maps(
            &mut fun,
            relocations.iter(),
            &maps_by_section,
            &maps_by_symbol,
            &symbol_table,
            &HashSet::new(),
        )
        .unwrap();

        assert_eq!(fun.instructions[0].src_reg(), BPF_PSEUDO_MAP_FD as u8);
        assert_eq!(fun.instructions[0].imm, 1);

        assert_eq!(fun.instructions[2].src_reg(), BPF_PSEUDO_MAP_FD as u8);
        assert_eq!(fun.instructions[2].imm, 2);
    }

    #[test]
    fn test_single_btf_map_relocation() {
        let mut fun = fake_func("test", map_load().to_vec());

        let symbol_table = HashMap::from([(1, fake_sym(1, 0, 0, "test_map", 0))]);

        let relocations = [Relocation {
            offset: 0x0,
            symbol_index: 1,
            size: 64,
        }];
        let maps_by_section = HashMap::new();

        let map = fake_btf_map(1);
        let maps_by_symbol = HashMap::from([(1, ("test_map", 1, &map))]);

        relocate_maps(
            &mut fun,
            relocations.iter(),
            &maps_by_section,
            &maps_by_symbol,
            &symbol_table,
            &HashSet::new(),
        )
        .unwrap();

        assert_eq!(fun.instructions[0].src_reg(), BPF_PSEUDO_MAP_FD as u8);
        assert_eq!(fun.instructions[0].imm, 1);
    }

    #[test]
    fn test_multiple_btf_map_relocation() {
        let mut fun = fake_func("test", [map_load(), map_load()].concat());

        let symbol_table = HashMap::from([
            (1, fake_sym(1, 0, 0, "test_map_1", 0)),
            (2, fake_sym(2, 0, 0, "test_map_2", 0)),
        ]);

        let relocations = [
            Relocation {
                offset: 0x0,
                symbol_index: 1,
                size: 64,
            },
            Relocation {
                offset: (2 * size_of::<bpf_insn>()) as u64,
                symbol_index: 2,
                size: 64,
            },
        ];
        let maps_by_section = HashMap::new();

        let map_1 = fake_btf_map(1);
        let map_2 = fake_btf_map(2);
        let maps_by_symbol = HashMap::from([
            (1, ("test_map_1", 1, &map_1)),
            (2, ("test_map_2", 2, &map_2)),
        ]);

        relocate_maps(
            &mut fun,
            relocations.iter(),
            &maps_by_section,
            &maps_by_symbol,
            &symbol_table,
            &HashSet::new(),
        )
        .unwrap();

        assert_eq!(fun.instructions[0].src_reg(), BPF_PSEUDO_MAP_FD as u8);
        assert_eq!(fun.instructions[0].imm, 1);

        assert_eq!(fun.instructions[2].src_reg(), BPF_PSEUDO_MAP_FD as u8);
        assert_eq!(fun.instructions[2].imm, 2);
    }

    #[test]
    fn test_unresolved_weak_kfunc_call_is_poisoned() {
        let mut fun = fake_func(
            "test",
            vec![ins(&[0x85, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])],
        );

        let relocations = [Relocation {
            offset: 0,
            symbol_index: 1,
            size: 32,
        }];

        let externs = HashMap::from([(
            "missing_kfunc".to_string(),
            ExternDesc {
                name: "missing_kfunc".to_string(),
                extern_type: ExternType::Ksym,
                btf_id: 1,
                binding: ExternBinding::Weak,
                resolution: None,
                type_id: Some(1),
            },
        )]);

        let symbol_table =
            HashMap::from([(1, fake_extern_sym(1, "missing_kfunc", ExternBinding::Weak))]);

        patch_extern_relocations(&mut fun, relocations.iter(), &externs, &symbol_table).unwrap();

        let ins = fun.instructions[0];
        assert_eq!(ins.code, (BPF_JMP | BPF_CALL) as u8);
        assert_eq!(ins.src_reg(), 0);
        assert_eq!(ins.dst_reg(), 0);
        assert_eq!(ins.off, 0);
        assert_eq!(ins.imm, POISON_CALL_KFUNC_BASE + 1);
    }

    #[test]
    fn test_unresolved_strong_kfunc_call_is_rejected() {
        let mut fun = fake_func(
            "test",
            vec![ins(&[0x85, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])],
        );

        let relocations = [Relocation {
            offset: 0,
            symbol_index: 1,
            size: 32,
        }];

        let externs = HashMap::from([(
            "missing_kfunc".to_string(),
            ExternDesc {
                name: "missing_kfunc".to_string(),
                extern_type: ExternType::Ksym,
                btf_id: 1,
                binding: ExternBinding::Strong,
                resolution: None,
                type_id: Some(1),
            },
        )]);

        let symbol_table = HashMap::from([(
            1,
            fake_extern_sym(1, "missing_kfunc", ExternBinding::Strong),
        )]);

        let err = patch_extern_relocations(&mut fun, relocations.iter(), &externs, &symbol_table)
            .unwrap_err();

        assert!(matches!(
            err,
            RelocationError::UnresolvableSymbol { name } if name == "missing_kfunc"
        ));
    }

    #[test]
    fn test_unresolved_weak_var_reference_is_null_patched() {
        let mut fun = fake_func(
            "test",
            vec![
                ins(&[0x18, 0x11, 0x00, 0x00, 0xaa, 0xbb, 0xcc, 0xdd]),
                ins(&[0x00, 0x00, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44]),
            ],
        );

        let relocations = [Relocation {
            offset: 0,
            symbol_index: 1,
            size: 64,
        }];

        let externs = HashMap::from([(
            "missing_var".to_string(),
            ExternDesc {
                name: "missing_var".to_string(),
                extern_type: ExternType::Ksym,
                btf_id: 1,
                binding: ExternBinding::Weak,
                resolution: None,
                type_id: None,
            },
        )]);

        let symbol_table =
            HashMap::from([(1, fake_extern_sym(1, "missing_var", ExternBinding::Weak))]);

        patch_extern_relocations(&mut fun, relocations.iter(), &externs, &symbol_table).unwrap();

        assert_eq!(fun.instructions[0].src_reg(), 0);
        assert_eq!(fun.instructions[0].imm, 0);
        assert_eq!(fun.instructions[1].imm, 0);
    }

    #[test]
    fn test_extern_ldimm_relocation_requires_second_instruction() {
        let mut fun = fake_func(
            "test",
            vec![ins(&[0x18, 0x01, 0x00, 0x00, 0xaa, 0xbb, 0xcc, 0xdd])],
        );

        let relocations = [Relocation {
            offset: 0,
            symbol_index: 1,
            size: 64,
        }];

        let externs = HashMap::from([(
            "missing_var".to_string(),
            ExternDesc {
                name: "missing_var".to_string(),
                extern_type: ExternType::Ksym,
                btf_id: 1,
                binding: ExternBinding::Weak,
                resolution: None,
                type_id: None,
            },
        )]);

        let symbol_table =
            HashMap::from([(1, fake_extern_sym(1, "missing_var", ExternBinding::Weak))]);

        let err = patch_extern_relocations(&mut fun, relocations.iter(), &externs, &symbol_table)
            .unwrap_err();

        assert!(matches!(
            err,
            RelocationError::InvalidRelocationOffset {
                offset: 0,
                relocation_number: 0,
            }
        ));
    }

    #[test]
    fn test_extern_variable_relocation_requires_ldimm64() {
        let mut fun = fake_func(
            "test",
            vec![
                ins(&[0xb7, 0x00, 0x00, 0x00, 0xaa, 0xbb, 0xcc, 0xdd]),
                ins(&[0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
            ],
        );

        let relocations = [Relocation {
            offset: 0,
            symbol_index: 1,
            size: 64,
        }];

        let externs = HashMap::from([(
            "missing_var".to_string(),
            ExternDesc {
                name: "missing_var".to_string(),
                extern_type: ExternType::Ksym,
                btf_id: 1,
                binding: ExternBinding::Weak,
                resolution: None,
                type_id: None,
            },
        )]);

        let symbol_table =
            HashMap::from([(1, fake_extern_sym(1, "missing_var", ExternBinding::Weak))]);

        let err = patch_extern_relocations(&mut fun, relocations.iter(), &externs, &symbol_table)
            .unwrap_err();

        assert!(matches!(
            err,
            RelocationError::InvalidRelocationOffset {
                offset: 0,
                relocation_number: 0,
            }
        ));
    }
}
