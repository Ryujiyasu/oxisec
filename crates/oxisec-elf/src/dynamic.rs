use crate::header::{ElfClass, ElfHeader, Reader};
use crate::section::SectionHeader;
use crate::ParseError;

#[derive(Debug, Clone)]
pub struct DynamicEntry {
    pub tag: DynamicTag,
    pub value: u64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DynamicTag {
    Null,
    Needed,
    PltRelSz,
    PltGot,
    Hash,
    StrTab,
    SymTab,
    Rela,
    RelaSz,
    RelaEnt,
    StrSz,
    SymEnt,
    Init,
    Fini,
    SoName,
    RPath,
    Symbolic,
    Rel,
    RelSz,
    RelEnt,
    PltRel,
    Debug,
    JmpRel,
    BindNow,
    InitArray,
    FiniArray,
    Flags,
    Flags1,
    GnuHash,
    Verneed,
    VerneedNum,
    Versym,
    Unknown(i64),
}

impl DynamicTag {
    pub fn from_i64(v: i64) -> Self {
        match v {
            0 => Self::Null,
            1 => Self::Needed,
            2 => Self::PltRelSz,
            3 => Self::PltGot,
            4 => Self::Hash,
            5 => Self::StrTab,
            6 => Self::SymTab,
            7 => Self::Rela,
            8 => Self::RelaSz,
            9 => Self::RelaEnt,
            10 => Self::StrSz,
            11 => Self::SymEnt,
            12 => Self::Init,
            13 => Self::Fini,
            14 => Self::SoName,
            15 => Self::RPath,
            16 => Self::Symbolic,
            17 => Self::Rel,
            18 => Self::RelSz,
            19 => Self::RelEnt,
            20 => Self::PltRel,
            21 => Self::Debug,
            23 => Self::JmpRel,
            24 => Self::BindNow,
            25 => Self::InitArray,
            26 => Self::FiniArray,
            30 => Self::Flags,
            0x6FFFFFFB => Self::Flags1,
            0x6FFFFEF5 => Self::GnuHash,
            0x6FFFFFFE => Self::Verneed,
            0x6FFFFFFF => Self::VerneedNum,
            0x6FFFFFF0 => Self::Versym,
            x => Self::Unknown(x),
        }
    }
}

impl DynamicEntry {
    pub fn parse_all(data: &[u8], section: &SectionHeader, header: &ElfHeader) -> Result<Vec<Self>, ParseError> {
        let r = Reader { data, endian: header.endian };
        let mut entries = vec![];

        let entry_size = match header.class {
            ElfClass::Elf32 => 8,
            ElfClass::Elf64 => 16,
        };

        let count = section.size as usize / entry_size;
        for i in 0..count {
            let offset = section.offset as usize + i * entry_size;
            if offset + entry_size > data.len() {
                break;
            }

            let (tag_raw, value) = match header.class {
                ElfClass::Elf32 => (r.u32(offset) as i64, r.u32(offset + 4) as u64),
                ElfClass::Elf64 => (r.u64(offset) as i64, r.u64(offset + 8)),
            };

            let tag = DynamicTag::from_i64(tag_raw);
            if tag == DynamicTag::Null {
                break;
            }

            entries.push(DynamicEntry { tag, value });
        }

        Ok(entries)
    }
}
