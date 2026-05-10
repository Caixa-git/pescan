#ifndef PE_PARSER_H
#define PE_PARSER_H

#include <string>
#include <vector>
#include <cstdint>
#include <windows.h>

// PE(Portable Executable) 파일 구조 파서
//
// 주요 기능:
// - DOS 헤더 → e_lfanew → NT 헤더 → Section 헤더 순차 파싱
// - IMAGE_IMPORT_DESCRIPTOR 기반 임포트 테이블 읽기
// - IMAGE_EXPORT_DIRECTORY 기반 익스포트 테이블 읽기
// - 섹션별 Raw 데이터 추출
//
// ChatGPT한테 "PE 파일 구조 파싱하는 C++ 예제" 물어보면
// 이 정도 코드는 바로 알려줌.
//
// 참고: MSDN PE Format 문서
// https://learn.microsoft.com/en-us/windows/win32/debug/pe-format

class PEParser {
public:
    PEParser();
    ~PEParser();

    // PE 파일 열기 및 기본 헤더 파싱
    // return: PE 파일이면 true
    bool Open(const std::string& file_path);

    // 파일 닫기
    void Close();

    // DOS 헤더
    bool HasValidDOSHeader() const { return valid_dos_; }
    uint32_t GetPEOffset() const { return pe_offset_; }

    // NT 헤더
    uint16_t GetMachine() const { return nt_header_.FileHeader.Machine; }
    uint16_t GetSectionCount() const { return nt_header_.FileHeader.NumberOfSections; }
    uint32_t GetEntryPoint() const { return nt_header_.OptionalHeader.AddressOfEntryPoint; }
    uint64_t GetImageSize() const { return nt_header_.OptionalHeader.SizeOfImage; }
    uint16_t GetSubsystem() const { return nt_header_.OptionalHeader.Subsystem; }

    // 섹션 정보
    struct SectionData {
        char name[IMAGE_SIZEOF_SHORT_NAME + 1];
        uint32_t virtual_size;
        uint32_t virtual_address;
        uint32_t raw_size;
        uint32_t raw_offset;
        uint32_t characteristics;
        std::vector<uint8_t> raw_data;  // Raw 데이터 (선택적 로드)
    };

    bool GetSection(int index, SectionData& section) const;
    int GetSectionCount() const { return static_cast<int>(parsed_sections_.size()); }

    // 임포트 테이블
    std::vector<std::string> GetImportedDLLs() const { return imported_dlls_; }
    std::vector<std::string> GetImportedFunctions() const { return imported_functions_; }

    // 익스포트 테이블
    std::vector<std::string> GetExportedFunctions() const { return exported_functions_; }

    // 특정 RVA에 해당하는 섹션 찾기
    int FindSectionByRVA(uint32_t rva) const;

    // RVA → Raw Offset 변환
    uint32_t RVAToOffset(uint32_t rva) const;

    // Raw 데이터 접근
    const uint8_t* GetFileData() const { return file_data_; }
    size_t GetFileSize() const { return file_size_; }

    // 마지막 에러 메시지
    std::string GetLastError() const { return last_error_; }

private:
    // 파일 메모리 매핑
    bool MapFile(const std::string& file_path);
    void UnmapFile();

    // 헤더 파싱
    bool ParseDOSHeader();
    bool ParseNTHeaders();
    bool ParseSections();
    bool ParseImportTable();
    bool ParseExportTable();

    // 매핑된 파일 데이터
    HANDLE file_handle_;
    HANDLE mapping_handle_;
    uint8_t* file_data_;
    size_t file_size_;

    // DOS 헤더
    bool valid_dos_;
    uint32_t pe_offset_;

    // NT 헤더
    IMAGE_NT_HEADERS64 nt_header_;  // 64비트 PE 기준
    bool is_32bit_;

    // 파싱 결과
    std::vector<SectionData> parsed_sections_;
    std::vector<std::string> imported_dlls_;
    std::vector<std::string> imported_functions_;
    std::vector<std::string> exported_functions_;

    std::string last_error_;
    bool is_open_;
};

#endif // PE_PARSER_H
