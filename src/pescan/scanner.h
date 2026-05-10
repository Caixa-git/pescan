#ifndef PESCAN_SCANNER_H
#define PESCAN_SCANNER_H

#include <string>
#include <vector>
#include "pe_parser.h"

// YARA-like 시그니처 스캐너
//
// 텍스트 형식의 시그니처 룰을 로드하여 PE 파일의 각 섹션을 스캔.
// 룰 포맷은 실제 YARA의 서브셋 (rule + strings + condition).
//
// ChatGPT한테 물어볼 질문 예시:
// "YARA 룰 포맷 설명해줘"
// "C++에서 hex 패턴 매칭하는 코드 예제"
//
// 실제 YARA 라이브러리 대신 심플한 자체 구현을 사용.
// 이유: (1) YARA 라이브러리 의존성 제거, (2) 코드에 대한 이해도 증명

struct YaraRule {
    std::string name;
    std::vector<std::string> hex_patterns;   // hex 바이트 패턴들
    std::vector<std::string> string_patterns; // 문자열 패턴들
    int min_match_count;                      // 조건: 최소 매치 수 (기본 1)
};

struct ScanMatch {
    std::string rule_name;
    std::string section_name;
    uint32_t offset;
    std::string pattern_type;  // "hex" or "string"
    std::string matched_value;
};

class Scanner {
public:
    Scanner();

    // 룰 파일 로드 (.yar 포맷, YARA 서브셋)
    bool LoadRules(const std::string& rules_path);

    // 룰 직접 추가
    void AddRule(const YaraRule& rule);

    // PE 파일 스캔 실행
    std::vector<ScanMatch> ScanFile(PEParser& parser);

    // 룰 개수
    int GetRuleCount() const { return static_cast<int>(rules_.size()); }

    // 마지막 에러
    std::string GetLastError() const { return last_error_; }

    // 룰 리스트 반환
    const std::vector<YaraRule>& GetRules() const { return rules_; }

private:
    // 단일 룰로 PE 파일 스캔
    std::vector<ScanMatch> ScanWithRule(const YaraRule& rule, PEParser& parser);

    // Hex 문자열 → 바이트 배열 변환 ("90 90 90" → {0x90, 0x90, 0x90})
    std::vector<uint8_t> HexStringToBytes(const std::string& hex_str);

    // 바이트 배열에서 패턴 검색 (Boyer-Moore-Horspool 유사)
    bool FindPattern(const uint8_t* data, size_t data_len,
                     const uint8_t* pattern, size_t pattern_len,
                     size_t& offset);

    // 룰 파일 파싱
    bool ParseYaraLine(const std::string& line, YaraRule* current_rule,
                       bool* in_rule, bool* in_strings, bool* in_condition);

    std::vector<YaraRule> rules_;
    std::string last_error_;
};

#endif // PESCAN_SCANNER_H
