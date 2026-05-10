#include "scanner.h"
#include <fstream>
#include <sstream>
#include <algorithm>
#include <cstring>
#include <cctype>

Scanner::Scanner() {}

bool Scanner::LoadRules(const std::string& rules_path)
{
    std::ifstream file(rules_path);
    if (!file) {
        last_error_ = "Cannot open rules file: " + rules_path;
        return false;
    }

    rules_.clear();
    YaraRule current_rule;
    bool in_rule = false;
    bool in_strings = false;
    bool in_condition = false;
    std::string line;

    while (std::getline(file, line)) {
        ParseYaraLine(line, &current_rule, &in_rule, &in_strings, &in_condition);
    }

    // 마지막 룰 저장
    if (in_rule && !current_rule.name.empty()) {
        if (current_rule.min_match_count == 0)
            current_rule.min_match_count = 1;
        rules_.push_back(current_rule);
    }

    return !rules_.empty();
}

void Scanner::AddRule(const YaraRule& rule)
{
    rules_.push_back(rule);
}

std::vector<ScanMatch> Scanner::ScanFile(PEParser& parser)
{
    std::vector<ScanMatch> all_matches;

    for (const auto& rule : rules_) {
        auto matches = ScanWithRule(rule, parser);
        all_matches.insert(all_matches.end(), matches.begin(), matches.end());
    }

    return all_matches;
}

std::vector<ScanMatch> Scanner::ScanWithRule(const YaraRule& rule, PEParser& parser)
{
    std::vector<ScanMatch> matches;
    int match_count = 0;

    // 모든 섹션 스캔
    for (int i = 0; i < parser.GetSectionCount(); i++) {
        PEParser::SectionData section;
        if (!parser.GetSection(i, section)) continue;
        if (section.raw_data.empty()) continue;

        // Hex 패턴 매칭
        for (const auto& hex_pat : rule.hex_patterns) {
            auto bytes = HexStringToBytes(hex_pat);
            if (bytes.empty()) continue;

            size_t offset = 0;
            if (FindPattern(section.raw_data.data(), section.raw_data.size(),
                            bytes.data(), bytes.size(), offset)) {
                ScanMatch match;
                match.rule_name = rule.name;
                match.section_name = section.name;
                match.offset = offset;
                match.pattern_type = "hex";
                match.matched_value = hex_pat;
                matches.push_back(match);
                match_count++;
            }
        }

        // 문자열 패턴 매칭
        for (const auto& str_pat : rule.string_patterns) {
            size_t offset = 0;
            if (FindPattern(section.raw_data.data(), section.raw_data.size(),
                            reinterpret_cast<const uint8_t*>(str_pat.data()),
                            str_pat.size(), offset)) {
                ScanMatch match;
                match.rule_name = rule.name;
                match.section_name = section.name;
                match.offset = offset;
                match.pattern_type = "string";
                match.matched_value = str_pat;
                matches.push_back(match);
                match_count++;
            }
        }
    }

    // 조건 검사: 최소 매치 수 충족 안 하면 결과에서 제외
    if (match_count < rule.min_match_count) {
        matches.clear();
    }

    return matches;
}

std::vector<uint8_t> Scanner::HexStringToBytes(const std::string& hex_str)
{
    std::vector<uint8_t> bytes;
    std::string cleaned;

    for (char c : hex_str) {
        if (std::isxdigit(static_cast<unsigned char>(c))) {
            cleaned += c;
        }
    }

    if (cleaned.length() < 2 || cleaned.length() % 2 != 0) {
        return bytes;
    }

    for (size_t i = 0; i < cleaned.length(); i += 2) {
        std::string byte_str = cleaned.substr(i, 2);
        uint8_t byte = static_cast<uint8_t>(std::stoi(byte_str, nullptr, 16));
        bytes.push_back(byte);
    }

    return bytes;
}

bool Scanner::FindPattern(const uint8_t* data, size_t data_len,
                           const uint8_t* pattern, size_t pattern_len,
                           size_t& offset)
{
    if (pattern_len == 0 || data_len < pattern_len) return false;

    // 단순 순차 검색 (ChatGPT한테 "Boyer-Moore 구현 알려줘" 물어보면
    // 더 빠른 알고리즘으로 교체 가능)
    for (size_t i = 0; i <= data_len - pattern_len; i++) {
        bool found = true;
        for (size_t j = 0; j < pattern_len; j++) {
            if (data[i + j] != pattern[j]) {
                found = false;
                break;
            }
        }
        if (found) {
            offset = i;
            return true;
        }
    }

    return false;
}

bool Scanner::ParseYaraLine(const std::string& line, YaraRule* current_rule,
                             bool* in_rule, bool* in_strings, bool* in_condition)
{
    std::string trimmed = line;
    trimmed.erase(0, trimmed.find_first_not_of(" \t\r\n"));
    trimmed.erase(trimmed.find_last_not_of(" \t\r\n") + 1);

    if (trimmed.empty() || trimmed[0] == '/' || trimmed[0] == '#') return true;

    // "rule rulename {"
    if (trimmed.find("rule ") == 0) {
        if (*in_rule && !current_rule->name.empty()) {
            rules_.push_back(*current_rule);
        }
        *current_rule = YaraRule();
        *in_rule = true;
        *in_strings = false;
        *in_condition = false;

        std::string after_rule = trimmed.substr(5);
        size_t brace_pos = after_rule.find('{');
        current_rule->name = after_rule.substr(0, brace_pos);
        current_rule->name.erase(
            current_rule->name.find_last_not_of(" \t") + 1);
        current_rule->min_match_count = 1;
        return true;
    }

    if (!*in_rule) return true;

    // "$s1 = \"string\""
    if (trimmed.find('$') == 0 && trimmed.find('"') != std::string::npos) {
        *in_strings = true;
        auto first_quote = trimmed.find('"');
        auto last_quote = trimmed.rfind('"');
        if (first_quote != std::string::npos && last_quote > first_quote) {
            std::string content = trimmed.substr(first_quote + 1,
                                                  last_quote - first_quote - 1);
            // Hex string?
            if (content.find('{') != std::string::npos ||
                content.find(' ') != std::string::npos ||
                content.find('?') != std::string::npos) {
                // Simple hex: strip braces and add
                std::string hex;
                for (char c : content) {
                    if (c != '{' && c != '}' && c != ' ') hex += c;
                }
                if (!hex.empty()) {
                    current_rule->hex_patterns.push_back(content);
                }
            } else {
                current_rule->string_patterns.push_back(content);
            }
        }
        return true;
    }

    // "$s1 = { 90 90 90 }" — hex 패턴
    if (trimmed.find('$') == 0 && trimmed.find('{') != std::string::npos) {
        *in_strings = true;
        auto start_brace = trimmed.find('{');
        auto end_brace = trimmed.find('}');
        if (start_brace != std::string::npos && end_brace > start_brace) {
            std::string hex_content = trimmed.substr(start_brace + 1,
                                                      end_brace - start_brace - 1);
            current_rule->hex_patterns.push_back(hex_content);
        }
        return true;
    }

    // "condition:" or "# of matches"
    if (trimmed.find("condition") == 0) {
        *in_strings = false;
        *in_condition = true;
        return true;
    }

    // "$x > 0" 형태의 condition
    if (*in_condition) {
        size_t pos;
        if ((pos = trimmed.find(">=")) != std::string::npos ||
            (pos = trimmed.find(">")) != std::string::npos) {
            std::string after = trimmed.substr(pos + (trimmed[pos+1] == '=' ? 2 : 1));
            after.erase(0, after.find_first_not_of(" \t"));
            try {
                current_rule->min_match_count = std::stoi(after);
            } catch (...) {}
        }
        return true;
    }

    // "}" — 닫는 중괄호
    if (trimmed == "}") {
        if (*in_rule && !current_rule->name.empty()) {
            if (current_rule->min_match_count == 0)
                current_rule->min_match_count = 1;
            rules_.push_back(*current_rule);
        }
        *in_rule = false;
        *in_strings = false;
        *in_condition = false;
        *current_rule = YaraRule();
        return true;
    }

    return true;
}
