#ifndef PESCAN_ENTROPY_H
#define PESCAN_ENTROPY_H

#include <vector>
#include <cstdint>

// Shannon 엔트로피 계산기
//
// 엔트로피 = 패킹/암호화 탐지의 핵심 지표
// - 일반 코드: entropy 4.0 ~ 6.0
// - 패킹된 코드: entropy 6.5 ~ 8.0
// - 암호화된 데이터: entropy 7.5 ~ 8.0 (거의 랜덤)
//
// ChatGPT한테 물어볼 질문:
// "Shannon entropy 계산하는 C++ 코드"
// "PE 섹션별 엔트로피 분석하는 방법"

class EntropyCalculator {
public:
    // 단일 데이터 블록의 Shannon 엔트로피 계산
    // return: 0.0 ~ 8.0 (8비트 기준 최대)
    static double Calculate(const uint8_t* data, size_t length);

    // 엔트로피 기반 위험도 판단
    static bool IsSuspicious(double entropy, double threshold = 6.5);
    static bool IsPacked(double entropy, double threshold = 7.0);

    // 엔트로피 구간별 레이블
    static const char* GetLabel(double entropy);

private:
    EntropyCalculator() = delete;  // static only
};

#endif // PESCAN_ENTROPY_H
