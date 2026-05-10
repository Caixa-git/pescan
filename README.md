# 🔬 PEScan

> PE 파일 악성코드 스캐너 DLL — PE 구조 분석, YARA 시그니처 매칭, 엔트로피 기반 패킹 탐지

**PEScan**은 Windows PE(Portable Executable) 파일의 내부 구조를 분석하고 시그니처 기반으로 악성코드를 탐지하는 Windows DLL 라이브러리입니다.

---

## 🔑 핵심 기능

| 기능 | 설명 |
|:-----|:------|
| **📋 PE 구조 파싱** | DOS 헤더 → NT 헤더 → 섹션 테이블 → 임포트/익스포트 테이블 순차 파싱 |
| **📊 엔트로피 분석** | 섹션별 Shannon 엔트로피 계산 → 패킹/암호화 탐지 (임계치 6.5) |
| **🔍 시그니처 매칭** | YARA 포맷 시그니처 파일 로드 및 hex/문자열 패턴 매칭 |
| **🛡 탐지 룰** | 프로세스 인젝션, 의심 DLL 로딩, 안티디버깅 등 기본 탐지 룰 탑재 |
| **💻 CLI 데모** | 단일 파일 및 디렉토리 스캔 CLI 도구 포함 |

---

## 🏗️ 아키텍처

```
CLI (pescan_test.exe)
         │
         ▼
┌─────────────────────────────────────────────┐
│              PEScan Library (DLL)             │
│                                               │
│  ┌─────────────┐  ┌────────────┐             │
│  │  PE Parser   │  │  Scanner   │             │
│  │ pe_parser.*  │  │ scanner.*  │             │
│  ├─────────────┤  ├────────────┤             │
│  │ DOS Header  │  │ YARA Rule  │             │
│  │ NT Header   │  │ 로드/파싱  │             │
│  │ Sections    │  │ Hex Match  │             │
│  │ Imports     │  │ String     │             │
│  │ Exports     │  │ Match      │             │
│  └──────┬──────┘  └──────┬─────┘             │
│         │                │                    │
│         ▼                ▼                    │
│  ┌──────────────────────────────┐             │
│  │         Entropy              │             │
│  │        entropy.*             │             │
│  ├──────────────────────────────┤             │
│  │ Shannon Entropy 계산         │             │
│  │ 섹션별 0~8 스코어            │             │
│  │ 임계치 6.5 → 패킹 탐지       │             │
│  └──────────────────────────────┘             │
└─────────────────────────────────────────────┘
```

### 모듈 설명

| 모듈 | 파일 | 역할 |
|:-----|:-----|:------|
| **PE Parser** | `pe_parser.cpp/.h` | `CreateFileMapping` + `MapViewOfFile`로 PE 파일을 메모리에 매핑, DOS 헤더부터 섹션별 raw 데이터까지 구조체 기반 파싱 |
| **Scanner** | `scanner.cpp/.h` | YARA-format 시그니처 룰 파일 로드, hex 패턴과 문자열 패턴을 PE 데이터와 매칭, 탐지 결과 집계 |
| **Entropy** | `entropy.cpp/.h` | 각 섹션의 Shannon 엔트로피 계산 (0~8). packed/.text 등 패킹/암호화된 섹션은 보통 6.5 이상 |
| **PEScan Main** | `pescan.cpp/.h` | DLL 인터페이스 통합 — `pescan_load_rules()`, `pescan_scan_file()` 등 단일 API 제공 |
| **CLI Test App** | `testapp/pescan_test.cpp` | 명령줄에서 단일 파일 또는 디렉토리 스캔, 결과 출력 |

---

## 🛠️ 기술 스택

| 분야 | 기술 |
|:-----|:------|
| **언어** | C++17 |
| **플랫폼 API** | Win32 API (CreateFileMapping, MapViewOfFile) |
| **빌드** | CMake 3.16+ |
| **분석** | PE 포맷 구조 분석, Shannon 엔트로피, YARA 시그니처 |

---

## 📦 빌드 방법

```bash
cmake -B build -G "Visual Studio 17 2022"
cmake --build build --config Release
```

또는 MinGW:
```bash
cmake -B build -G "MinGW Makefiles"
cmake --build build
```

---

## 사용 예시

```bash
# 단일 파일 스캔
pescan_test.exe --rules rules.yara suspect.exe

# 디렉토리 스캔
pescan_test.exe --rules rules.yara --dir C:\samples\

# 엔트로피만 확인
pescan_test.exe --entropy suspect.exe
```

---

## 📂 프로젝트 구조

```
pescan/
├── README.md               ← 이 파일
├── CMakeLists.txt          ← 빌드 시스템
├── src/
│   ├── pescan/             ← DLL 라이브러리
│   │   ├── pescan.cpp/.h   ← 통합 인터페이스
│   │   ├── pe_parser.cpp/.h← PE 구조 파서
│   │   ├── scanner.cpp/.h  ← 시그니처 스캐너
│   │   ├── entropy.cpp/.h  ← 엔트로피 계산
│   │   └── dllmain.cpp     ← DLL 진입점
│   └── testapp/
│       └── pescan_test.cpp ← CLI 데모
├── docs/
│   └── architecture.md     ← 상세 아키텍처 문서
└── examples/
    └── malware_rules.yar   ← 샘플 탐지 룰
```

---

## 🎯 포트폴리오 컨텍스트

이 프로젝트는 **㈜이스트시큐리티(알약/ALYac)** 지원을 위해 개발한 포트폴리오입니다.

| 이스트시큐리티 요구사항 | 프로젝트 연결점 |
|:-----------------------|:--------------|
| Windows C++ 5~10년 | ✅ C++17 + Win32 API 기반 네이티브 DLL |
| Modern C++ (C++11↑) | ✅ C++17, CMake 기반 프로젝트 |
| 멀티쓰레드/네트워크/파일시스템 | ✅ CreateFileMapping, 메모리 매핑 파일 I/O |
| 리버스 엔지니어링 (우대) | ✅ PE 구조 분석, 엔트로피 기반 패킹 탐지, 시그니처 매칭 |
| 생성형 AI 활용 (우대) | ✅ AI 도구 참고하여 PE 파싱/엔트로피 구현 학습 및 적용 |
