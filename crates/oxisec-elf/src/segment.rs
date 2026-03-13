use crate::header::{ElfClass, ElfHeader, Reader};
use crate::ParseError;

#[derive(Debug, Clone)]
pub struct ProgramHeader {
    pub seg_type: SegmentType,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub paddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SegmentType {
    Null,
    Load,
    Dynamic,
    Interp,
    Note,
    Phdr,
    Tls,
    GnuEhFrame,
    GnuStack,
    GnuRelro,
    Unknown(u32),
}

/// Segment permission flags
pub const PF_X: u32 = 0x1;
pub const PF_W: u32 = 0x2;
pub const PF_R: u32 = 0x4;

impl SegmentType {
    pub fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::Null,
            1 => Self::Load,
            2 => Self::Dynamic,
            3 => Self::Interp,
            4 => Self::Note,
            6 => Self::Phdr,
            7 => Self::Tls,
            0x6474E550 => Self::GnuEhFrame,
            0x6474E551 => Self::GnuStack,
            0x6474E552 => Self::GnuRelro,
            x => Self::Unknown(x),
        }
    }
}

impl ProgramHeader {
    pub fn parse_all(data: &[u8], header: &ElfHeader) -> Result<Vec<Self>, ParseError> {
        let mut segments = Vec::with_capacity(header.ph_num as usize);
        let r = Reader { data, endian: header.endian };

        for i in 0..header.ph_num as usize {
            let offset = header.ph_offset as usize + i * header.ph_entry_size as usize;
            if offset + header.ph_entry_size as usize > data.len() {
                return Err(ParseError::InvalidOffset);
            }

            let ph = match header.class {
                ElfClass::Elf32 => ProgramHeader {
                    seg_type: SegmentType::from_u32(r.u32(offset)),
                    offset: r.u32(offset + 4) as u64,
                    vaddr: r.u32(offset + 8) as u64,
                    paddr: r.u32(offset + 12) as u64,
                    filesz: r.u32(offset + 16) as u64,
                    memsz: r.u32(offset + 20) as u64,
                    flags: r.u32(offset + 24),
                    align: r.u32(offset + 28) as u64,
                },
                ElfClass::Elf64 => ProgramHeader {
                    seg_type: SegmentType::from_u32(r.u32(offset)),
                    flags: r.u32(offset + 4),
                    offset: r.u64(offset + 8),
                    vaddr: r.u64(offset + 16),
                    paddr: r.u64(offset + 24),
                    filesz: r.u64(offset + 32),
                    memsz: r.u64(offset + 40),
                    align: r.u64(offset + 48),
                },
            };

            segments.push(ph);
        }

        Ok(segments)
    }

    pub fn is_readable(&self) -> bool {
        self.flags & PF_R != 0
    }

    pub fn is_writable(&self) -> bool {
        self.flags & PF_W != 0
    }

    pub fn is_executable(&self) -> bool {
        self.flags & PF_X != 0
    }

    /// W^X violation
    pub fn is_wx(&self) -> bool {
        self.is_writable() && self.is_executable()
    }

    /// GNU_STACK with execute permission (stack is executable)
    pub fn is_executable_stack(&self) -> bool {
        self.seg_type == SegmentType::GnuStack && self.is_executable()
    }

    pub fn flags_string(&self) -> String {
        let mut s = String::with_capacity(3);
        s.push(if self.is_readable() { 'R' } else { '-' });
        s.push(if self.is_writable() { 'W' } else { '-' });
        s.push(if self.is_executable() { 'X' } else { '-' });
        s
    }
}
