#ifndef PESCAN_H
#define PESCAN_H

#ifdef PESCAN_BUILD_DLL
#define PESCAN_API __declspec(dllexport)
#else
#define PESCAN_API __declspec(dllimport)
#endif

#include <string>
#include <vector>

// PEScan DLL — PE 파일 악성코드 스캐너 라이브러리
//
// 핵심 기능:
// 1. PE 구조 분석 (DOS헤더 → NT헤더 → 섹션 → 임포트/익스포트)
// 2. 엔트로피 기반 패킹/암호화 탐지
// 3. YARA-like 시그니처 룰 매칭
//
// 설계 원칙:
// - User-Mode 전용 (CreateFileMapping, ReadProcessMemory 등 Win32 API)
// - DLL 단일 인터페이스로 진입/분석/해제 일원화
// - 커널/드라이버 영역 사용하지 않음

// 위험도 레벨
enum class RiskLevel {
    UNKNOWN = 0,
    SAFE = 1,
    SUSPICIOUS = 2,
    MALICIOUS = 3
};

// PE 분석 결과
struct PEAnalysisResult {
    std::string file_path;
    bool is_pe;                     // PE 파일인가?
    
    // PE 헤더 정보
    uint16_t machine;               // IMAGE_FILE_MACHINE_*
    uint16_t sections_count;        // 섹션 개수
    uint32_t entry_point;           // 진입점 RVA
    uint64_t image_size;            // 전체 이미지 크기
    uint16_t subsystem;             // 서브시스템 (GUI/CUI/드라이버)
    
    // 섹션 분석
    struct SectionInfo {
        std::string name;
        uint32_t virtual_size;
        uint32_t raw_size;
        uint32_t characteristics;
        double entropy;              // Shannon 엔트로피
        bool is_suspicious;         // 의심스러운 특성
    };
    std::vector<SectionInfo> sections;
    
    // 임포트/익스포트
    std::vector<std::string> imported_dlls;
    std::vector<std::string> imported_functions;
    std::vector<std::string> exported_functions;
    
    // 탐지 결과
    RiskLevel risk_level;
    std::vector<std::string> matched_rules;
    std::vector<std::string> warnings;
    
    PEAnalysisResult() : is_pe(false), machine(0), sections_count(0),
        entry_point(0), image_size(0), subsystem(0), risk_level(RiskLevel::UNKNOWN) {}
};

// 스캔 결과 요약
struct ScanResult {
    std::string rule_file;          // 사용한 룰 파일
    int total_files;                // 검사한 파일 수
    int suspicious_files;           // 의심 파일 수
    int malicious_files;           // 악성 파일 수
    std::vector<PEAnalysisResult> details;  // 상세 결과
};

// ============================================================
// PEScan DLL API
// ============================================================

extern "C" {

// DLL 초기화
PESCAN_API bool PS_Initialize(void);

// DLL 정리
PESCAN_API void PS_Shutdown(void);

// 단일 PE 파일 분석
PESCAN_API bool PS_AnalyzeFile(const std::string& file_path,
                                PEAnalysisResult& result);

// 디렉토리 내 모든 PE 파일 스캔
PESCAN_API bool PS_ScanDirectory(const std::string& dir_path,
                                  const std::string& rules_path,
                                  ScanResult& result);

// PE 파일인지 확인
PESCAN_API bool PS_IsPEFile(const std::string& file_path);

// 엔트로피 임계치 설정 (기본: 6.5)
PESCAN_API void PS_SetEntropyThreshold(double threshold);

// DLL 버전 정보
PESCAN_API const char* PS_GetVersion(void);

} // extern "C"

#endif // PESCAN_H
