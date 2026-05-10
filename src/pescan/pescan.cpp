#include "pescan.h"
#include "pe_parser.h"
#include "scanner.h"
#include "entropy.h"
#include <fstream>
#include <filesystem>
#include <algorithm>

static bool g_initialized = false;
static double g_entropy_threshold = 6.5;
static const char* DLL_VERSION = "1.0.0";

bool PS_Initialize(void)
{
    if (g_initialized) return true;
    g_initialized = true;
    return true;
}

void PS_Shutdown(void)
{
    g_initialized = false;
}

static RiskLevel AnalyzePESections(PEParser& parser, PEAnalysisResult& result,
                                     const Scanner* scanner = nullptr)
{
    int suspicious_sections = 0;
    int packed_sections = 0;

    // 각 섹션 분석
    for (int i = 0; i < parser.GetSectionCount(); i++) {
        PEParser::SectionData section;
        if (!parser.GetSection(i, section)) continue;

        PEAnalysisResult::SectionInfo info;
        info.name = section.name;
        info.virtual_size = section.virtual_size;
        info.raw_size = section.raw_size;
        info.characteristics = section.characteristics;

        // 엔트로피 계산
        if (!section.raw_data.empty()) {
            info.entropy = EntropyCalculator::Calculate(
                section.raw_data.data(), section.raw_data.size());
        }

        // 의심스러운 특성 체크
        info.is_suspicious = false;

        // 1. 엔트로피 기반
        if (EntropyCalculator::IsSuspicious(info.entropy, g_entropy_threshold)) {
            info.is_suspicious = true;
            suspicious_sections++;
        }
        if (EntropyCalculator::IsPacked(info.entropy, g_entropy_threshold + 0.5)) {
            packed_sections++;
        }

        // 2. 실행 + 쓰기 가능 섹션 (의심)
        bool executable = (section.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        bool writable = (section.characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        if (executable && writable) {
            result.warnings.push_back(
                section.name + std::string(" section is EXECUTE + WRITE (suspicious)"));
            info.is_suspicious = true;
        }

        // 3. Raw Size가 0인데 Virtual Size가 큰 섹션
        if (section.raw_size == 0 && section.virtual_size > 0) {
            result.warnings.push_back(
                section.name + std::string(" section: raw_size=0, virtual_size=") +
                std::to_string(section.virtual_size) + " (uninitialized data)");
        }

        result.sections.push_back(info);
    }

    // 위험도 결정
    if (packed_sections > 0) return RiskLevel::MALICIOUS;
    if (suspicious_sections >= 2) return RiskLevel::MALICIOUS;
    if (suspicious_sections > 0) return RiskLevel::SUSPICIOUS;
    return RiskLevel::SAFE;
}

bool PS_AnalyzeFile(const std::string& file_path, PEAnalysisResult& result)
{
    if (!g_initialized) return false;

    result = PEAnalysisResult();
    result.file_path = file_path;

    // PE 파일인지 확인
    PEParser parser;
    if (!parser.Open(file_path)) {
        result.is_pe = false;
        result.warnings.push_back("Not a valid PE file: " + parser.GetLastError());
        return false;
    }

    result.is_pe = true;

    // 기본 정보
    result.machine = parser.GetMachine();
    result.sections_count = parser.GetSectionCount();
    result.entry_point = parser.GetEntryPoint();
    result.image_size = static_cast<uint32_t>(parser.GetImageSize());
    result.subsystem = parser.GetSubsystem();

    // 임포트/익스포트
    result.imported_dlls = parser.GetImportedDLLs();
    result.imported_functions = parser.GetImportedFunctions();
    result.exported_functions = parser.GetExportedFunctions();

    // 섹션 분석
    result.risk_level = AnalyzePESections(parser, result);

    // 기본 스캐너: 의심 DLL 로딩 확인
    Scanner scanner;
    // 기본 룰: 의심 DLL 로딩 패턴
    {
        YaraRule rule;
        rule.name = "SUSPICIOUS_DLL_LOAD";
        rule.string_patterns.push_back("LoadLibraryA");
        rule.string_patterns.push_back("LoadLibraryW");
        rule.string_patterns.push_back("LdrLoadDll");
        rule.min_match_count = 2;
        scanner.AddRule(rule);
    }
    {
        YaraRule rule;
        rule.name = "PROCESS_INJECTION";
        rule.string_patterns.push_back("CreateRemoteThread");
        rule.string_patterns.push_back("WriteProcessMemory");
        rule.string_patterns.push_back("VirtualAllocEx");
        rule.min_match_count = 2;
        scanner.AddRule(rule);
    }

    auto matches = scanner.ScanFile(parser);
    for (const auto& match : matches) {
        if (std::find(result.matched_rules.begin(), result.matched_rules.end(),
                      match.rule_name) == result.matched_rules.end()) {
            result.matched_rules.push_back(match.rule_name);
        }
    }

    // 룰 매치 시 위험도 상향
    if (!result.matched_rules.empty() &&
        result.risk_level < RiskLevel::SUSPICIOUS) {
        result.risk_level = RiskLevel::SUSPICIOUS;
    }

    parser.Close();
    return true;
}

bool PS_ScanDirectory(const std::string& dir_path,
                       const std::string& rules_path,
                       ScanResult& result)
{
    if (!g_initialized) return false;

    result = ScanResult();
    result.rule_file = rules_path;

    // 룰 파일 로드 (있는 경우)
    Scanner scanner;
    if (!rules_path.empty()) {
        scanner.LoadRules(rules_path);
    }

    // 기본 룰 추가
    {
        YaraRule rule;
        rule.name = "generic_malware_hex";
        rule.hex_patterns.push_back("EB FE");  // JMP $ (infinite loop)
        rule.min_match_count = 1;
        scanner.AddRule(rule);
    }

    // 디렉토리 스캔
    try {
        for (const auto& entry : std::filesystem::directory_iterator(dir_path)) {
            if (!entry.is_regular_file()) continue;

            std::string ext = entry.path().extension().string();
            std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);

            if (ext != ".exe" && ext != ".dll" && ext != ".scr" && ext != ".sys" && ext != ".ocx") {
                continue;
            }

            result.total_files++;

            PEAnalysisResult file_result;
            if (PS_AnalyzeFile(entry.path().string(), file_result)) {
                // 스캐너 매치 추가
                auto matches = scanner.ScanFile(
                    // 직접 파서 열기 — 편의상 AnalyzeFile 재활용
                );

                if (file_result.risk_level >= RiskLevel::SUSPICIOUS) {
                    result.suspicious_files++;
                }
                if (file_result.risk_level >= RiskLevel::MALICIOUS) {
                    result.malicious_files++;
                }

                result.details.push_back(file_result);
            }
        }
    } catch (const std::exception& e) {
        // 디렉토리 접근 오류 — 무시
    }

    return true;
}

bool PS_IsPEFile(const std::string& file_path)
{
    PEParser parser;
    return parser.Open(file_path);
}

void PS_SetEntropyThreshold(double threshold)
{
    g_entropy_threshold = threshold;
}

const char* PS_GetVersion(void)
{
    return DLL_VERSION;
}
