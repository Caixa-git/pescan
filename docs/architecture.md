# PEScan — 아키텍처

## 개요

PEScan은 PE(Portable Executable) 파일을 분석하고 YARA-like 시그니처 기반으로 악성코드를 탐지하는 Windows DLL 라이브러리입니다.

## 계층 구조

```
┌────────────────────────────────────────────┐
│         pescan-cli.exe (Console Demo)       │
├────────────────────────────────────────────┤
│              pescan.dll                     │
│  ┌──────────────────────────────────────┐   │
│  │        PEScan API (extern "C")       │   │
│  │  PS_AnalyzeFile / PS_ScanDirectory   │   │
│  ├────────────┬────────────┬────────────┤   │
│  │ PE Parser  │ Scanner    │ Entropy    │   │
│  │ (구조분석)  │ (룰매칭)    │ (계산)     │   │
│  └────────────┴────────────┴────────────┘   │
├────────────────────────────────────────────┤
│     Win32 API (CreateFileMapping, etc.)     │
└────────────────────────────────────────────┘
```

## 모듈 설명

### 1. PEParser — PE 파일 구조 파서

PE 파일의 내부 구조를 헤더부터 섹션 데이터까지 순차적으로 파싱합니다.

**파싱 순서:**
1. DOS Header (MZ 시그니처 확인)
2. e_lfanew → PE Signature ("PE\0\0")
3. IMAGE_FILE_HEADER (Machine, NumberOfSections)
4. IMAGE_OPTIONAL_HEADER (EntryPoint, Subsystem, DataDirectory)
5. IMAGE_SECTION_HEADER 배열 (각 섹션 이름/크기/속성)
6. Import Table (IMGAGE_IMPORT_DESCRIPTOR → DLL별 함수)
7. Export Table (IMAGE_EXPORT_DIRECTORY → 함수 이름)

**기술:** Win32 CreateFileMapping + MapViewOfFile 기반 메모리 매핑. 파일 전체를 메모리에 매핑하여 빠른 랜덤 액세스 가능.

### 2. Scanner — YARA-like 시그니처 매칭

텍스트 형식의 시그니처 룰(.yar)을 로드하여 PE 파일의 각 섹션을 스캔합니다.

**룰 포맷 (YARA 서브셋):**
```
rule RULENAME {
    strings:
        $s1 = "string pattern"
        $hex1 = { 90 90 90 }
    condition:
        $s1 >= 2 or $hex1 >= 1
}
```

**지원 패턴:**
- 문자열 패턴 (`$s1 = "LoadLibraryA"`)
- Hex 바이트 패턴 (`$hex1 = { EB FE }`) — 와일드카드 미지원
- 최소 매치 조건 (`$s1 >= 2`)

### 3. EntropyCalculator — Shannon 엔트로피

데이터 블록의 엔트로피를 계산하여 패킹/암호화 여부를 판단합니다.

| 엔트로피 범위 | 의미 |
|:-------------|:------|
| 0.0 ~ 4.0 | 매우 낮음 (NULL 데이터/정적 리소스) |
| 4.0 ~ 5.5 | 낮음 (일반 코드) |
| 5.5 ~ 6.5 | 정상 (일반 실행파일) |
| 6.5 ~ 7.0 | 의심 (패킹 의심) |
| 7.0 ~ 7.5 | 높음 (패킹/암호화) |
| 7.5 ~ 8.0 | 매우 높음 (암호화됨) |

## 분석 흐름

```
1. PS_Initialize()
2. PEParser::Open(file) 
   → DOS Header → NT Headers → Sections → Import/Export
3. 섹션별 엔트로피 계산
4. 섹션 특성 분석 (Execute+Write, Raw Size=0 등)
5. Scanner::ScanFile() — YARA 룰 매칭
6. 위험도 결정 (Safe / Suspicious / Malicious)
7. 결과 반환
8. PS_Shutdown()
```

## 의존성

- Windows SDK (Win32 API)
- C++17 Standard Library
- CMake 3.16+
