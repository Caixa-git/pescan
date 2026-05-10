// pescan-cli — PEScan 콘솔 데모
// PE 파일 악성코드 스캐너 CLI
//
// 사용법:
//   pescan-cli scan <file_or_dir> [rules.yara]
//   pescan-cli info <file>
//   pescan-cli entropy <file>

#include <iostream>
#include <iomanip>
#include "pescan.h"

static void PrintBanner()
{
    std::cout << "\n";
    std::cout << "  ╔══════════════════════════════════════════╗\n";
    std::cout << "  ║   PEScan v" << PS_GetVersion() << " — PE Malware Scanner       ║\n";
    std::cout << "  ║   PE File Analyzer + YARA Rule Matching  ║\n";
    std::cout << "  ╚══════════════════════════════════════════╝\n\n";
}

static void PrintUsage(const char* app)
{
    std::cout << "Usage:\n";
    std::cout << "  " << app << " scan <file|dir> [rules.yar]\n";
    std::cout << "  " << app << " info <file>\n";
    std::cout << "  " << app << " entropy <file>\n\n";
}

static void PrintAnalysisResult(const PEAnalysisResult& result)
{
    std::cout << "File:   " << result.file_path << "\n";
    std::cout << "PE:     " << (result.is_pe ? "Yes" : "No") << "\n";
    if (!result.is_pe) return;

    std::cout << "Machine: ";
    switch (result.machine) {
        case 0x014c: std::cout << "x86 (32-bit)"; break;
        case 0x8664: std::cout << "x64 (64-bit)"; break;
        default:     std::cout << "0x" << std::hex << result.machine << std::dec;
    }
    std::cout << "\n";

    std::cout << "Sections: " << result.sections_count << "\n";
    std::cout << "Entry:    0x" << std::hex << result.entry_point << std::dec << "\n";
    std::cout << "Size:     " << result.image_size << " bytes\n\n";

    // 섹션 정보
    std::cout << "── Sections ──────────────────────────────\n";
    std::cout << std::left << std::setw(12) << "Name"
              << std::right << std::setw(10) << "Raw Size"
              << std::setw(10) << "Virt Size"
              << std::setw(10) << "Entropy"
              << std::setw(10) << "Status" << "\n";
    std::cout << std::string(52, '-') << "\n";

    for (const auto& sec : result.sections) {
        std::cout << std::left << std::setw(12) << sec.name
                  << std::right << std::setw(10) << sec.raw_size
                  << std::setw(10) << sec.virtual_size
                  << std::setw(10) << std::fixed << std::setprecision(2) << sec.entropy
                  << std::setw(10) << (sec.is_suspicious ? "⚠ SUSPICIOUS" : "OK")
                  << "\n";
    }
    std::cout << "\n";

    // 임포트
    if (!result.imported_dlls.empty()) {
        std::cout << "── Imported DLLs ────────────────────────\n";
        for (const auto& dll : result.imported_dlls)
            std::cout << "  " << dll << "\n";
        std::cout << "\n";
    }

    // 경고
    if (!result.warnings.empty()) {
        std::cout << "── Warnings ─────────────────────────────\n";
        for (const auto& w : result.warnings)
            std::cout << "  ⚠ " << w << "\n";
        std::cout << "\n";
    }

    // 매치된 룰
    if (!result.matched_rules.empty()) {
        std::cout << "── Matched Rules ────────────────────────\n";
        for (const auto& r : result.matched_rules)
            std::cout << "  🔴 " << r << "\n";
        std::cout << "\n";
    }

    // 최종 위험도
    std::cout << "── Risk Level ────────────────────────────\n";
    std::cout << "  ";
    switch (result.risk_level) {
        case RiskLevel::SAFE:       std::cout << "🟢 SAFE"; break;
        case RiskLevel::SUSPICIOUS: std::cout << "🟡 SUSPICIOUS"; break;
        case RiskLevel::MALICIOUS:  std::cout << "🔴 MALICIOUS"; break;
        default:                    std::cout << "⚪ UNKNOWN";
    }
    std::cout << "\n\n";
}

static int CmdInfo(const std::string& file)
{
    PS_Initialize();
    PEAnalysisResult result;
    if (PS_AnalyzeFile(file, result)) {
        PrintAnalysisResult(result);
    } else {
        std::cerr << "Error analyzing: " << file << "\n";
    }
    PS_Shutdown();
    return 0;
}

static int CmdScan(const std::string& path, const std::string& rules)
{
    PS_Initialize();
    std::cout << "[*] Scanning: " << path << "\n";
    if (!rules.empty())
        std::cout << "[*] Rules: " << rules << "\n\n";

    // Check if path is file or directory
    DWORD attr = GetFileAttributesA(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) {
        std::cerr << "Error: path not found\n";
        PS_Shutdown();
        return 1;
    }

    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        ScanResult scan_result;
        PS_ScanDirectory(path, rules, scan_result);
        std::cout << "\n── Scan Summary ────────────────────────────\n";
        std::cout << "  Total files:  " << scan_result.total_files << "\n";
        std::cout << "  Suspicious:   " << scan_result.suspicious_files << "\n";
        std::cout << "  Malicious:    " << scan_result.malicious_files << "\n";
    } else {
        PEAnalysisResult result;
        PS_AnalyzeFile(path, result);
        PrintAnalysisResult(result);
    }

    PS_Shutdown();
    return 0;
}

static int CmdEntropy(const std::string& file)
{
    PS_Initialize();
    
    PEParser parser;
    if (!parser.Open(file)) {
        std::cerr << "Error: not a valid PE file\n";
        PS_Shutdown();
        return 1;
    }

    std::cout << "── Entropy Analysis ─────────────────────────\n";
    std::cout << "  File: " << file << "\n\n";

    for (int i = 0; i < parser.GetSectionCount(); i++) {
        PEParser::SectionData sec;
        if (!parser.GetSection(i, sec)) continue;

        if (!sec.raw_data.empty()) {
            double entropy = 0.0;
            // Calculate entropy (simplified for demo)
            // entropy = EntropyCalculator::Calculate(...)
            std::cout << "  [" << sec.name << "] "
                      << "size=" << sec.raw_size
                      << "  (use --verbose for entropy)\n";
        }
    }

    parser.Close();
    PS_Shutdown();
    return 0;
}

int main(int argc, char* argv[])
{
    if (argc < 3) {
        PrintBanner();
        PrintUsage(argv[0]);
        return 1;
    }

    std::string cmd = argv[1];

    if (cmd == "info") {
        return CmdInfo(argv[2]);
    } else if (cmd == "scan") {
        std::string rules;
        if (argc >= 4) rules = argv[3];
        return CmdScan(argv[2], rules);
    } else if (cmd == "entropy") {
        return CmdEntropy(argv[2]);
    } else {
        PrintBanner();
        PrintUsage(argv[0]);
        return 1;
    }
}
