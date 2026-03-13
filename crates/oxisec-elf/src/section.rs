use crate::header::{ElfClass, ElfHeader, Reader};
use crate::ParseError;

#[derive(Debug, Clone)]
pub struct SectionHeader {
    pub name_offset: u32,
    pub sh_type: SectionType,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub info: u32,
    pub addralign: u64,
    pub entsize: u64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SectionType {
    Null,
    ProgBits,
    SymTab,
    StrTab,
    Rela,
    Hash,
    Dynamic,
    Note,
    NoBits,
    Rel,
    DynSym,
    InitArray,
    FiniArray,
    GnuHash,
    GnuVerneed,
    GnuVersym,
    Unknown(u32),
}

impl SectionType {
    pub fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::Null,
            1 => Self::ProgBits,
            2 => Self::SymTab,
            3 => Self::StrTab,
            4 => Self::Rela,
            5 => Self::Hash,
            6 => Self::Dynamic,
            7 => Self::Note,
            8 => Self::NoBits,
            9 => Self::Rel,
            11 => Self::DynSym,
            14 => Self::InitArray,
            15 => Self::FiniArray,
            0x6FFFFFF6 => Self::GnuHash,
            0x6FFFFFFE => Self::GnuVerneed,
            0x6FFFFFFF => Self::GnuVersym,
            x => Self::Unknown(x),
        }
    }
}

/// Section flags
pub const SHF_WRITE: u64 = 0x1;
pub const SHF_ALLOC: u64 = 0x2;
pub const SHF_EXECINSTR: u64 = 0x4;

impl SectionHeader {
    pub fn parse_all(data: &[u8], header: &ElfHeader) -> Result<Vec<Self>, ParseError> {
        let mut sections = Vec::with_capacity(header.sh_num as usize);
        let r = Reader { data, endian: header.endian };

        for i in 0..header.sh_num as usize {
            let offset = header.sh_offset as usize + i * header.sh_entry_size as usize;
            if offset + header.sh_entry_size as usize > data.len() {
                return Err(ParseError::InvalidSection);
            }

            let sh = match header.class {
                ElfClass::Elf32 => SectionHeader {
                    name_offset: r.u32(offset),
                    sh_type: SectionType::from_u32(r.u32(offset + 4)),
                    flags: r.u32(offset + 8) as u64,
                    addr: r.u32(offset + 12) as u64,
                    offset: r.u32(offset + 16) as u64,
                    size: r.u32(offset + 20) as u64,
                    link: r.u32(offset + 24),
                    info: r.u32(offset + 28),
                    addralign: r.u32(offset + 32) as u64,
                    entsize: r.u32(offset + 36) as u64,
                },
                ElfClass::Elf64 => SectionHeader {
                    name_offset: r.u32(offset),
                    sh_type: SectionType::from_u32(r.u32(offset + 4)),
                    flags: r.u64(offset + 8),
                    addr: r.u64(offset + 16),
                    offset: r.u64(offset + 24),
                    size: r.u64(offset + 32),
                    link: r.u32(offset + 40),
                    info: r.u32(offset + 44),
                    addralign: r.u64(offset + 48),
                    entsize: r.u64(offset + 56),
                },
            };

            sections.push(sh);
        }

        Ok(sections)
    }

    /// Check if section is writable
    pub fn is_writable(&self) -> bool {
        self.flags & SHF_WRITE != 0
    }

    /// Check if section is executable
    pub fn is_executable(&self) -> bool {
        self.flags & SHF_EXECINSTR != 0
    }

    /// Check if section is allocated in memory
    pub fn is_alloc(&self) -> bool {
        self.flags & SHF_ALLOC != 0
    }

    /// W^X violation: writable AND executable
    pub fn is_wx(&self) -> bool {
        self.is_writable() && self.is_executable()
    }
}
