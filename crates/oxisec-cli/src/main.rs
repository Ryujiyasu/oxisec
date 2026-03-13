use std::env;
use std::fs;
use std::process;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: oxisec <elf-file> [--json]");
        process::exit(1);
    }

    let path = &args[1];
    let json_mode = args.iter().any(|a| a == "--json");

    let data = match fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("Error reading {path}: {e}");
            process::exit(1);
        }
    };

    let elf = match oxisec_elf::parse(&data) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("Parse error: {e}");
            process::exit(1);
        }
    };

    if json_mode {
        print_json(&elf);
    } else {
        print_report(&elf, path);
    }
}

fn print_report(elf: &oxisec_elf::ElfFile, path: &str) {
    println!("═══════════════════════════════════════════════════");
    println!("  oxisec — ELF Security Analyzer");
    println!("═══════════════════════════════════════════════════");
    println!();
    println!("File: {path}");
    println!();

    // Header info
    println!("── ELF Header ──────────────────────────────────");
    println!("  Class:   {:?}", elf.header.class);
    println!("  Endian:  {:?}", elf.header.endian);
    println!("  Type:    {}", elf.header.elf_type);
    println!("  Machine: {}", elf.header.machine);
    println!("  Entry:   0x{:x}", elf.header.entry_point);
    println!();

    // Sections
    println!("── Sections ({}) ────────────────────────────────", elf.sections.len());
    for section in &elf.sections {
        let name = elf.section_name(section);
        if name.is_empty() {
            continue;
        }
        let flags = format!(
            "{}{}{}",
            if section.is_alloc() { "A" } else { "-" },
            if section.is_writable() { "W" } else { "-" },
            if section.is_executable() { "X" } else { "-" },
        );
        let wx = if section.is_wx() { " ⚠ W^X" } else { "" };
        println!("  {name:<20} {flags}  size: 0x{:x}{wx}", section.size);
    }
    println!();

    // Segments
    println!("── Segments ({}) ────────────────────────────────", elf.segments.len());
    for seg in &elf.segments {
        let extra = if seg.is_executable_stack() {
            " ⚠ EXECUTABLE STACK"
        } else if seg.is_wx() {
            " ⚠ W^X"
        } else {
            ""
        };
        let seg_type = format!("{:?}", seg.seg_type);
        println!(
            "  {seg_type:<15} {}  vaddr: 0x{:x}  memsz: 0x{:x}{extra}",
            seg.flags_string(),
            seg.vaddr,
            seg.memsz,
        );
    }
    println!();

    // Symbols (first 30)
    let syms: Vec<_> = elf.symbols.iter()
        .filter(|s| !elf.symbol_name(s).is_empty())
        .collect();
    if !syms.is_empty() {
        println!("── Symbols ({}) ─────────────────────────────────", syms.len());
        for sym in syms.iter().take(30) {
            println!("  {:?} {:?} {}", sym.binding(), sym.sym_type(), elf.symbol_name(sym));
        }
        if syms.len() > 30 {
            println!("  ... and {} more", syms.len() - 30);
        }
        println!();
    }

    // Security analysis
    let analysis = elf.analyze();
    println!("── Security Analysis ───────────────────────────");
    println!("  {}", analysis.summary);
    println!();

    if !analysis.mitigations.is_empty() {
        println!("  ✓ Mitigations:");
        for m in &analysis.mitigations {
            println!("    ✓ {m}");
        }
        println!();
    }

    if !analysis.threats.is_empty() {
        println!("  ⚠ Threats:");
        for t in &analysis.threats {
            println!("    [{:>3}] {} — {}", t.score, t.category, t.description);
        }
        println!();
    }

    // Verdict
    let verdict_color = match analysis.risk_level {
        oxisec_elf::RiskLevel::Clean => "🟢",
        oxisec_elf::RiskLevel::Low => "🟡",
        oxisec_elf::RiskLevel::Medium => "🟠",
        oxisec_elf::RiskLevel::High => "🔴",
        oxisec_elf::RiskLevel::Critical => "🔴",
    };
    println!("═══════════════════════════════════════════════════");
    println!("  {verdict_color} VERDICT: {} (score: {})", analysis.risk_level, analysis.risk_score);
    println!("═══════════════════════════════════════════════════");
}

fn print_json(elf: &oxisec_elf::ElfFile) {
    let analysis = elf.analyze();
    println!("{{");
    println!("  \"header\": {{");
    println!("    \"class\": \"{:?}\",", elf.header.class);
    println!("    \"endian\": \"{:?}\",", elf.header.endian);
    println!("    \"type\": \"{}\",", elf.header.elf_type);
    println!("    \"machine\": \"{}\",", elf.header.machine);
    println!("    \"entry_point\": \"0x{:x}\"", elf.header.entry_point);
    println!("  }},");
    println!("  \"sections\": {},", elf.sections.len());
    println!("  \"segments\": {},", elf.segments.len());
    println!("  \"symbols\": {},", elf.symbols.len());
    println!("  \"analysis\": {{");
    println!("    \"risk_score\": {},", analysis.risk_score);
    println!("    \"risk_level\": \"{}\",", analysis.risk_level);
    println!("    \"threats\": {},", analysis.threats.len());
    println!("    \"mitigations\": {:?}", analysis.mitigations);
    println!("  }}");
    println!("}}");
}
