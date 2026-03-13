pub mod header;
pub mod section;
pub mod segment;
pub mod symbol;
pub mod dynamic;
pub mod analysis;

pub use header::{ElfHeader, ElfClass, ElfEndian, ElfType, ElfMachine};
pub use section::{SectionHeader, SectionType};
pub use segment::{ProgramHeader, SegmentType};
pub use symbol::Symbol;
pub use dynamic::DynamicEntry;
pub use analysis::{ElfAnalysis, RiskLevel, ThreatIndicator};

/// Parse an ELF binary from raw bytes
pub fn parse(data: &[u8]) -> Result<ElfFile, ParseError> {
    ElfFile::parse(data)
}

#[derive(Debug)]
pub struct ElfFile {
    pub header: ElfHeader,
    pub sections: Vec<SectionHeader>,
    pub segments: Vec<ProgramHeader>,
    pub symbols: Vec<Symbol>,
    pub dynamic: Vec<DynamicEntry>,
    pub string_table: Vec<u8>,
    pub shstrtab: Vec<u8>,
    data: Vec<u8>,
}

impl ElfFile {
    pub fn parse(data: &[u8]) -> Result<Self, ParseError> {
        if data.len() < 64 {
            return Err(ParseError::TooSmall);
        }

        let header = ElfHeader::parse(data)?;
        let sections = SectionHeader::parse_all(data, &header)?;
        let segments = ProgramHeader::parse_all(data, &header)?;

        // Load section header string table
        let shstrtab = if (header.e_shstrndx as usize) < sections.len() {
            let sh = &sections[header.e_shstrndx as usize];
            let start = sh.offset as usize;
            let end = start + sh.size as usize;
            if end <= data.len() {
                data[start..end].to_vec()
            } else {
                vec![]
            }
        } else {
            vec![]
        };

        // Find .strtab and .symtab
        let mut string_table = vec![];
        let mut symbols = vec![];

        let strtab_idx = sections.iter().position(|s| {
            get_string(&shstrtab, s.name_offset as usize) == ".strtab"
        });

        if let Some(idx) = strtab_idx {
            let sh = &sections[idx];
            let start = sh.offset as usize;
            let end = start + sh.size as usize;
            if end <= data.len() {
                string_table = data[start..end].to_vec();
            }
        }

        let symtab = sections.iter().find(|s| {
            s.sh_type == SectionType::SymTab || s.sh_type == SectionType::DynSym
        });

        if let Some(sh) = symtab {
            symbols = Symbol::parse_all(data, sh, &header)?;
        }

        // Parse dynamic section
        let dynamic = if let Some(sh) = sections.iter().find(|s| s.sh_type == SectionType::Dynamic) {
            DynamicEntry::parse_all(data, sh, &header)?
        } else {
            vec![]
        };

        Ok(ElfFile {
            header,
            sections,
            segments,
            symbols,
            dynamic,
            string_table,
            shstrtab,
            data: data.to_vec(),
        })
    }

    /// Get a section name from the shstrtab
    pub fn section_name(&self, section: &SectionHeader) -> &str {
        get_str(&self.shstrtab, section.name_offset as usize)
    }

    /// Get a symbol name from the string table
    pub fn symbol_name(&self, symbol: &Symbol) -> &str {
        get_str(&self.string_table, symbol.name_offset as usize)
    }

    /// Get raw bytes of a section
    pub fn section_data(&self, section: &SectionHeader) -> &[u8] {
        let start = section.offset as usize;
        let end = (start + section.size as usize).min(self.data.len());
        if start < self.data.len() {
            &self.data[start..end]
        } else {
            &[]
        }
    }

    /// Run security analysis
    pub fn analyze(&self) -> ElfAnalysis {
        analysis::analyze(self)
    }
}

fn get_string(table: &[u8], offset: usize) -> String {
    if offset >= table.len() {
        return String::new();
    }
    let end = table[offset..].iter().position(|&b| b == 0).unwrap_or(table.len() - offset);
    String::from_utf8_lossy(&table[offset..offset + end]).to_string()
}

fn get_str(table: &[u8], offset: usize) -> &str {
    if offset >= table.len() {
        return "";
    }
    let end = table[offset..].iter().position(|&b| b == 0).unwrap_or(table.len() - offset);
    std::str::from_utf8(&table[offset..offset + end]).unwrap_or("")
}

#[derive(Debug)]
pub enum ParseError {
    TooSmall,
    InvalidMagic,
    UnsupportedClass,
    InvalidOffset,
    InvalidSection,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooSmall => write!(f, "File too small to be a valid ELF"),
            Self::InvalidMagic => write!(f, "Invalid ELF magic number"),
            Self::UnsupportedClass => write!(f, "Unsupported ELF class"),
            Self::InvalidOffset => write!(f, "Invalid offset in ELF file"),
            Self::InvalidSection => write!(f, "Invalid section header"),
        }
    }
}

impl std::error::Error for ParseError {}
