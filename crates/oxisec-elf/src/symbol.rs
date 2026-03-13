use crate::header::{ElfClass, ElfHeader, Reader};
use crate::section::SectionHeader;
use crate::ParseError;

#[derive(Debug, Clone)]
pub struct Symbol {
    pub name_offset: u32,
    pub value: u64,
    pub size: u64,
    pub info: u8,
    pub other: u8,
    pub shndx: u16,
}

impl Symbol {
    pub fn parse_all(data: &[u8], section: &SectionHeader, header: &ElfHeader) -> Result<Vec<Self>, ParseError> {
        let entry_size = if section.entsize > 0 {
            section.entsize as usize
        } else {
            match header.class {
                ElfClass::Elf32 => 16,
                ElfClass::Elf64 => 24,
            }
        };

        let count = if entry_size > 0 {
            section.size as usize / entry_size
        } else {
            0
        };

        let r = Reader { data, endian: header.endian };
        let mut symbols = Vec::with_capacity(count);

        for i in 0..count {
            let offset = section.offset as usize + i * entry_size;
            if offset + entry_size > data.len() {
                break;
            }

            let sym = match header.class {
                ElfClass::Elf32 => Symbol {
                    name_offset: r.u32(offset),
                    value: r.u32(offset + 4) as u64,
                    size: r.u32(offset + 8) as u64,
                    info: data[offset + 12],
                    other: data[offset + 13],
                    shndx: r.u16(offset + 14),
                },
                ElfClass::Elf64 => Symbol {
                    name_offset: r.u32(offset),
                    info: data[offset + 4],
                    other: data[offset + 5],
                    shndx: r.u16(offset + 6),
                    value: r.u64(offset + 8),
                    size: r.u64(offset + 16),
                },
            };

            symbols.push(sym);
        }

        Ok(symbols)
    }

    /// Symbol binding (upper 4 bits of info)
    pub fn binding(&self) -> SymbolBinding {
        match self.info >> 4 {
            0 => SymbolBinding::Local,
            1 => SymbolBinding::Global,
            2 => SymbolBinding::Weak,
            x => SymbolBinding::Unknown(x),
        }
    }

    /// Symbol type (lower 4 bits of info)
    pub fn sym_type(&self) -> SymbolType {
        match self.info & 0xf {
            0 => SymbolType::NoType,
            1 => SymbolType::Object,
            2 => SymbolType::Func,
            3 => SymbolType::Section,
            4 => SymbolType::File,
            x => SymbolType::Unknown(x),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SymbolBinding {
    Local,
    Global,
    Weak,
    Unknown(u8),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SymbolType {
    NoType,
    Object,
    Func,
    Section,
    File,
    Unknown(u8),
}
