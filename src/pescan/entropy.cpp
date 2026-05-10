#include "entropy.h"
#include <cmath>
#include <array>

// Shannon 엔트로피 계산
// H(X) = -Σ p(x) * log₂(p(x))
// p(x) = 바이트 값 x의 발생 확률
double EntropyCalculator::Calculate(const uint8_t* data, size_t length)
{
    if (length == 0) return 0.0;

    // 바이트 빈도 계산
    std::array<size_t, 256> freq = {0};
    for (size_t i = 0; i < length; i++) {
        freq[data[i]]++;
    }

    // Shannon 엔트로피
    double entropy = 0.0;
    for (int i = 0; i < 256; i++) {
        if (freq[i] == 0) continue;
        double p = static_cast<double>(freq[i]) / static_cast<double>(length);
        entropy -= p * std::log2(p);
    }

    return entropy;
}

bool EntropyCalculator::IsSuspicious(double entropy, double threshold)
{
    return entropy > threshold;
}

bool EntropyCalculator::IsPacked(double entropy, double threshold)
{
    return entropy > threshold;
}

const char* EntropyCalculator::GetLabel(double entropy)
{
    if (entropy < 4.0) return "Very Low (실행코드 아님)";
    if (entropy < 5.5) return "Low (일반 코드)";
    if (entropy < 6.5) return "Normal (일반 실행파일)";
    if (entropy < 7.0) return "Suspicious (패킹 의심)";
    if (entropy < 7.5) return "High (패킹/암호화)";
    return "Very High (암호화됨)";
}
