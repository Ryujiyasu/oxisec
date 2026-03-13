use crate::ParseError;

#[derive(Debug, Clone)]
pub struct ElfHeader {
    pub class: ElfClass,
    pub endian: ElfEndian,
    pub elf_type: ElfType,
    pub machine: ElfMachine,
    pub entry_point: u64,
    pub ph_offset: u64,
    pub sh_offset: u64,
    pub ph_entry_size: u16,
    pub ph_num: u16,
    pub sh_entry_size: u16,
    pub sh_num: u16,
    pub e_shstrndx: u16,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ElfClass {
    Elf32,
    Elf64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ElfEndian {
    Little,
    Big,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ElfType {
    None,
    Relocatable,
    Executable,
    SharedObject,
    Core,
    Unknown(u16),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ElfMachine {
    None,
    X86,
    Arm,
    X86_64,
    AArch64,
    RiscV,
    Unknown(u16),
}

impl ElfHeader {
    pub fn parse(data: &[u8]) -> Result<Self, ParseError> {
        // Check ELF magic: 0x7F 'E' 'L' 'F'
        if data.len() < 16 || data[0..4] != [0x7F, b'E', b'L', b'F'] {
            return Err(ParseError::InvalidMagic);
        }

        let class = match data[4] {
            1 => ElfClass::Elf32,
            2 => ElfClass::Elf64,
            _ => return Err(ParseError::UnsupportedClass),
        };

        let endian = match data[5] {
            1 => ElfEndian::Little,
            2 => ElfEndian::Big,
            _ => return Err(ParseError::UnsupportedClass),
        };

        match class {
            ElfClass::Elf32 => Self::parse32(data, class, endian),
            ElfClass::Elf64 => Self::parse64(data, class, endian),
        }
    }

    fn parse32(data: &[u8], class: ElfClass, endian: ElfEndian) -> Result<Self, ParseError> {
        if data.len() < 52 {
            return Err(ParseError::TooSmall);
        }
        let r = Reader { data, endian };
        Ok(ElfHeader {
            class,
            endian,
            elf_type: ElfType::from_u16(r.u16(16)),
            machine: ElfMachine::from_u16(r.u16(18)),
            entry_point: r.u32(24) as u64,
            ph_offset: r.u32(28) as u64,
            sh_offset: r.u32(32) as u64,
            ph_entry_size: r.u16(42),
            ph_num: r.u16(44),
            sh_entry_size: r.u16(46),
            sh_num: r.u16(48),
            e_shstrndx: r.u16(50),
        })
    }

    fn parse64(data: &[u8], class: ElfClass, endian: ElfEndian) -> Result<Self, ParseError> {
        if data.len() < 64 {
            return Err(ParseError::TooSmall);
        }
        let r = Reader { data, endian };
        Ok(ElfHeader {
            class,
            endian,
            elf_type: ElfType::from_u16(r.u16(16)),
            machine: ElfMachine::from_u16(r.u16(18)),
            entry_point: r.u64(24),
            ph_offset: r.u64(32),
            sh_offset: r.u64(40),
            ph_entry_size: r.u16(54),
            ph_num: r.u16(56),
            sh_entry_size: r.u16(58),
            sh_num: r.u16(60),
            e_shstrndx: r.u16(62),
        })
    }
}

impl ElfType {
    pub fn from_u16(v: u16) -> Self {
        match v {
            0 => Self::None,
            1 => Self::Relocatable,
            2 => Self::Executable,
            3 => Self::SharedObject,
            4 => Self::Core,
            x => Self::Unknown(x),
        }
    }
}

impl ElfMachine {
    pub fn from_u16(v: u16) -> Self {
        match v {
            0 => Self::None,
            3 => Self::X86,
            40 => Self::Arm,
            62 => Self::X86_64,
            183 => Self::AArch64,
            243 => Self::RiscV,
            x => Self::Unknown(x),
        }
    }
}

impl std::fmt::Display for ElfType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => write!(f, "NONE"),
            Self::Relocatable => write!(f, "REL (Relocatable)"),
            Self::Executable => write!(f, "EXEC (Executable)"),
            Self::SharedObject => write!(f, "DYN (Shared Object)"),
            Self::Core => write!(f, "CORE (Core file)"),
            Self::Unknown(x) => write!(f, "Unknown ({x})"),
        }
    }
}

impl std::fmt::Display for ElfMachine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => write!(f, "None"),
            Self::X86 => write!(f, "x86 (i386)"),
            Self::Arm => write!(f, "ARM"),
            Self::X86_64 => write!(f, "x86-64 (AMD64)"),
            Self::AArch64 => write!(f, "AArch64"),
            Self::RiscV => write!(f, "RISC-V"),
            Self::Unknown(x) => write!(f, "Unknown ({x})"),
        }
    }
}

/// Endian-aware byte reader
pub(crate) struct Reader<'a> {
    pub data: &'a [u8],
    pub endian: ElfEndian,
}

impl<'a> Reader<'a> {
    pub fn u16(&self, offset: usize) -> u16 {
        let b = &self.data[offset..offset + 2];
        match self.endian {
            ElfEndian::Little => u16::from_le_bytes([b[0], b[1]]),
            ElfEndian::Big => u16::from_be_bytes([b[0], b[1]]),
        }
    }

    pub fn u32(&self, offset: usize) -> u32 {
        let b = &self.data[offset..offset + 4];
        match self.endian {
            ElfEndian::Little => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            ElfEndian::Big => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        }
    }

    pub fn u64(&self, offset: usize) -> u64 {
        let b = &self.data[offset..offset + 8];
        match self.endian {
            ElfEndian::Little => u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            ElfEndian::Big => u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        }
    }
}
