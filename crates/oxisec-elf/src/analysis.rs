use crate::ElfFile;
use crate::section::SectionType;
use crate::segment::SegmentType;

/// Security analysis result for an ELF binary
#[derive(Debug)]
pub struct ElfAnalysis {
    pub risk_score: u32,
    pub risk_level: RiskLevel,
    pub threats: Vec<ThreatIndicator>,
    pub mitigations: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RiskLevel {
    Clean,
    Low,
    Medium,
    High,
    Critical,
}

impl std::fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Clean => write!(f, "CLEAN"),
            Self::Low => write!(f, "LOW"),
            Self::Medium => write!(f, "MEDIUM"),
            Self::High => write!(f, "HIGH"),
            Self::Critical => write!(f, "CRITICAL"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ThreatIndicator {
    pub category: ThreatCategory,
    pub description: String,
    pub score: u32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ThreatCategory {
    MemoryCorruption,
    CodeInjection,
    AntiAnalysis,
    Persistence,
    NetworkActivity,
    PrivilegeEscalation,
    InformationDisclosure,
    SuspiciousStructure,
}

impl std::fmt::Display for ThreatCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemoryCorruption => write!(f, "Memory Corruption"),
            Self::CodeInjection => write!(f, "Code Injection"),
            Self::AntiAnalysis => write!(f, "Anti-Analysis"),
            Self::Persistence => write!(f, "Persistence"),
            Self::NetworkActivity => write!(f, "Network Activity"),
            Self::PrivilegeEscalation => write!(f, "Privilege Escalation"),
            Self::InformationDisclosure => write!(f, "Information Disclosure"),
            Self::SuspiciousStructure => write!(f, "Suspicious Structure"),
        }
    }
}

/// Suspicious symbol names commonly found in malware or exploits
const SUSPICIOUS_SYMBOLS: &[(&str, ThreatCategory, &str, u32)] = &[
    // Process injection
    ("ptrace", ThreatCategory::CodeInjection, "ptrace — process tracing/injection", 20),
    ("dlopen", ThreatCategory::CodeInjection, "dlopen — dynamic library loading", 10),
    ("dlsym", ThreatCategory::CodeInjection, "dlsym — dynamic symbol resolution", 10),
    ("mprotect", ThreatCategory::MemoryCorruption, "mprotect — memory permission change", 15),
    ("mmap", ThreatCategory::MemoryCorruption, "mmap — memory mapping (potential shellcode)", 5),

    // Anti-analysis
    ("anti_debug", ThreatCategory::AntiAnalysis, "Anti-debug function detected", 25),
    ("prctl", ThreatCategory::AntiAnalysis, "prctl — process control (potential anti-debug)", 10),

    // Network
    ("socket", ThreatCategory::NetworkActivity, "socket — network socket creation", 10),
    ("connect", ThreatCategory::NetworkActivity, "connect — outbound network connection", 15),
    ("bind", ThreatCategory::NetworkActivity, "bind — listen for incoming connections", 15),
    ("sendto", ThreatCategory::NetworkActivity, "sendto — network data transmission", 10),
    ("recvfrom", ThreatCategory::NetworkActivity, "recvfrom — network data reception", 10),

    // Persistence
    ("chmod", ThreatCategory::Persistence, "chmod — file permission modification", 5),
    ("chown", ThreatCategory::Persistence, "chown — file ownership modification", 5),
    ("symlink", ThreatCategory::Persistence, "symlink — symbolic link creation", 5),

    // Privilege escalation
    ("setuid", ThreatCategory::PrivilegeEscalation, "setuid — privilege change", 20),
    ("setgid", ThreatCategory::PrivilegeEscalation, "setgid — group privilege change", 15),
    ("execve", ThreatCategory::PrivilegeEscalation, "execve — process execution", 10),
    ("system", ThreatCategory::PrivilegeEscalation, "system — shell command execution", 20),

    // Info disclosure
    ("getenv", ThreatCategory::InformationDisclosure, "getenv — environment variable reading", 5),
    ("readdir", ThreatCategory::InformationDisclosure, "readdir — directory enumeration", 5),
    ("stat", ThreatCategory::InformationDisclosure, "stat — file information gathering", 3),
];

pub fn analyze(elf: &ElfFile) -> ElfAnalysis {
    let mut threats = vec![];
    let mut mitigations = vec![];
    let mut score: u32 = 0;

    // Check for W^X sections
    for section in &elf.sections {
        if section.is_wx() {
            let name = elf.section_name(section);
            let threat = ThreatIndicator {
                category: ThreatCategory::SuspiciousStructure,
                description: format!("W^X section: {name} (writable + executable)"),
                score: 25,
            };
            score += threat.score;
            threats.push(threat);
        }
    }

    // Check for W^X segments
    for segment in &elf.segments {
        if segment.is_wx() {
            let threat = ThreatIndicator {
                category: ThreatCategory::SuspiciousStructure,
                description: format!(
                    "W^X segment at 0x{:x} ({} — writable + executable)",
                    segment.vaddr,
                    segment.flags_string()
                ),
                score: 25,
            };
            score += threat.score;
            threats.push(threat);
        }

        // Executable stack
        if segment.is_executable_stack() {
            let threat = ThreatIndicator {
                category: ThreatCategory::MemoryCorruption,
                description: "Executable stack (GNU_STACK with X flag)".to_string(),
                score: 20,
            };
            score += threat.score;
            threats.push(threat);
        }
    }

    // Check NX (non-executable stack) mitigation
    let has_gnu_stack = elf.segments.iter().any(|s| s.seg_type == SegmentType::GnuStack);
    let stack_nx = elf.segments.iter().any(|s| {
        s.seg_type == SegmentType::GnuStack && !s.is_executable()
    });
    if stack_nx {
        mitigations.push("NX (non-executable stack)".to_string());
    } else if !has_gnu_stack {
        let threat = ThreatIndicator {
            category: ThreatCategory::SuspiciousStructure,
            description: "Missing GNU_STACK segment (stack may be executable)".to_string(),
            score: 10,
        };
        score += threat.score;
        threats.push(threat);
    }

    // Check RELRO
    let has_relro = elf.segments.iter().any(|s| s.seg_type == SegmentType::GnuRelro);
    if has_relro {
        // Check for full RELRO (BIND_NOW flag in dynamic)
        let has_bind_now = elf.dynamic.iter().any(|d| {
            d.tag == crate::dynamic::DynamicTag::BindNow ||
            (d.tag == crate::dynamic::DynamicTag::Flags1 && d.value & 0x1 != 0)
        });
        if has_bind_now {
            mitigations.push("Full RELRO".to_string());
        } else {
            mitigations.push("Partial RELRO".to_string());
        }
    }

    // Check PIE
    if elf.header.elf_type == crate::header::ElfType::SharedObject {
        mitigations.push("PIE (Position Independent Executable)".to_string());
    }

    // Scan symbols for suspicious functions
    for sym in &elf.symbols {
        let name = elf.symbol_name(sym);
        if name.is_empty() {
            continue;
        }
        for &(pattern, category, desc, s) in SUSPICIOUS_SYMBOLS {
            if name.contains(pattern) {
                let threat = ThreatIndicator {
                    category,
                    description: desc.to_string(),
                    score: s,
                };
                score += threat.score;
                threats.push(threat);
                break;
            }
        }
    }

    // Check for stripped binary (no symtab)
    let has_symtab = elf.sections.iter().any(|s| s.sh_type == SectionType::SymTab);
    if !has_symtab {
        let threat = ThreatIndicator {
            category: ThreatCategory::AntiAnalysis,
            description: "Stripped binary (no symbol table)".to_string(),
            score: 5,
        };
        score += threat.score;
        threats.push(threat);
    }

    // Determine risk level
    let risk_level = match score {
        0..=10 => RiskLevel::Clean,
        11..=25 => RiskLevel::Low,
        26..=50 => RiskLevel::Medium,
        51..=80 => RiskLevel::High,
        _ => RiskLevel::Critical,
    };

    let summary = format!(
        "Risk: {} (score: {}) — {} threat(s), {} mitigation(s)",
        risk_level, score, threats.len(), mitigations.len()
    );

    ElfAnalysis {
        risk_score: score,
        risk_level,
        threats,
        mitigations,
        summary,
    }
}
