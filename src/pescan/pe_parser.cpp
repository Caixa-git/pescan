#include "pe_parser.h"
#include <cstring>
#include <algorithm>

PEParser::PEParser()
    : file_handle_(INVALID_HANDLE_VALUE)
    , mapping_handle_(NULL)
    , file_data_(nullptr)
    , file_size_(0)
    , valid_dos_(false)
    , pe_offset_(0)
    , is_32bit_(false)
    , is_open_(false)
{
    ZeroMemory(&nt_header_, sizeof(nt_header_));
}

PEParser::~PEParser()
{
    Close();
}

bool PEParser::Open(const std::string& file_path)
{
    Close();

    if (!MapFile(file_path)) return false;
    if (!ParseDOSHeader()) return false;
    if (!ParseNTHeaders()) return false;
    if (!ParseSections()) return false;
    if (!ParseImportTable()) return false;
    if (!ParseExportTable()) return false;

    is_open_ = true;
    return true;
}

void PEParser::Close()
{
    UnmapFile();
    valid_dos_ = false;
    pe_offset_ = 0;
    is_32bit_ = false;
    is_open_ = false;
    parsed_sections_.clear();
    imported_dlls_.clear();
    imported_functions_.clear();
    exported_functions_.clear();
}

bool PEParser::MapFile(const std::string& file_path)
{
    file_handle_ = CreateFileA(
        file_path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );

    if (file_handle_ == INVALID_HANDLE_VALUE) {
        last_error_ = "Failed to open file";
        return false;
    }

    LARGE_INTEGER file_size;
    if (!GetFileSizeEx(file_handle_, &file_size)) {
        last_error_ = "Failed to get file size";
        CloseHandle(file_handle_);
        file_handle_ = INVALID_HANDLE_VALUE;
        return false;
    }

    file_size_ = static_cast<size_t>(file_size.QuadPart);
    if (file_size_ < sizeof(IMAGE_DOS_HEADER)) {
        last_error_ = "File too small (not a PE file)";
        CloseHandle(file_handle_);
        file_handle_ = INVALID_HANDLE_VALUE;
        return false;
    }

    mapping_handle_ = CreateFileMappingA(
        file_handle_,
        NULL,
        PAGE_READONLY,
        0, 0,
        NULL
    );

    if (!mapping_handle_) {
        last_error_ = "Failed to create file mapping";
        CloseHandle(file_handle_);
        file_handle_ = INVALID_HANDLE_VALUE;
        return false;
    }

    file_data_ = static_cast<uint8_t*>(MapViewOfFile(
        mapping_handle_,
        FILE_MAP_READ,
        0, 0, 0
    ));

    if (!file_data_) {
        last_error_ = "Failed to map view of file";
        CloseHandle(mapping_handle_);
        mapping_handle_ = NULL;
        CloseHandle(file_handle_);
        file_handle_ = INVALID_HANDLE_VALUE;
        return false;
    }

    return true;
}

void PEParser::UnmapFile()
{
    if (file_data_) {
        UnmapViewOfFile(file_data_);
        file_data_ = nullptr;
    }
    if (mapping_handle_) {
        CloseHandle(mapping_handle_);
        mapping_handle_ = NULL;
    }
    if (file_handle_ != INVALID_HANDLE_VALUE) {
        CloseHandle(file_handle_);
        file_handle_ = INVALID_HANDLE_VALUE;
    }
    file_size_ = 0;
}

bool PEParser::ParseDOSHeader()
{
    IMAGE_DOS_HEADER* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(file_data_);

    // DOS 시그니처 확인: "MZ"
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        last_error_ = "Invalid DOS signature (not a PE file)";
        return false;
    }

    valid_dos_ = true;
    pe_offset_ = dos->e_lfanew;

    if (pe_offset_ >= file_size_ - sizeof(uint32_t)) {
        last_error_ = "Invalid PE offset";
        return false;
    }

    return true;
}

bool PEParser::ParseNTHeaders()
{
    // PE 시그니처 확인: "PE\0\0"
    uint32_t* pe_signature = reinterpret_cast<uint32_t*>(file_data_ + pe_offset_);
    if (*pe_signature != IMAGE_NT_SIGNATURE) {
        last_error_ = "Invalid PE signature";
        return false;
    }

    // NT 헤더 읽기
    IMAGE_NT_HEADERS32* nt32 = reinterpret_cast<IMAGE_NT_HEADERS32*>(pe_signature);
    IMAGE_NT_HEADERS64* nt64 = reinterpret_cast<IMAGE_NT_HEADERS64*>(pe_signature);

    if (nt32->FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64 ||
        nt32->FileHeader.Machine == IMAGE_FILE_MACHINE_IA64) {
        is_32bit_ = false;
        CopyMemory(&nt_header_, nt64, sizeof(IMAGE_NT_HEADERS64));
    } else {
        is_32bit_ = true;
        // 32비트 → 64비트 구조로 변환
        nt_header_.Signature = nt32->Signature;
        nt_header_.FileHeader = nt32->FileHeader;
        nt_header_.OptionalHeader.Magic = nt32->OptionalHeader.Magic;
        nt_header_.OptionalHeader.SizeOfCode = nt32->OptionalHeader.SizeOfCode;
        nt_header_.OptionalHeader.SizeOfInitializedData = nt32->OptionalHeader.SizeOfInitializedData;
        nt_header_.OptionalHeader.SizeOfUninitializedData = nt32->OptionalHeader.SizeOfUninitializedData;
        nt_header_.OptionalHeader.AddressOfEntryPoint = nt32->OptionalHeader.AddressOfEntryPoint;
        nt_header_.OptionalHeader.BaseOfCode = nt32->OptionalHeader.BaseOfCode;
        nt_header_.OptionalHeader.ImageBase = nt32->OptionalHeader.ImageBase;
        nt_header_.OptionalHeader.SectionAlignment = nt32->OptionalHeader.SectionAlignment;
        nt_header_.OptionalHeader.FileAlignment = nt32->OptionalHeader.FileAlignment;
        nt_header_.OptionalHeader.SizeOfImage = nt32->OptionalHeader.SizeOfImage;
        nt_header_.OptionalHeader.SizeOfHeaders = nt32->OptionalHeader.SizeOfHeaders;
        nt_header_.OptionalHeader.Subsystem = nt32->OptionalHeader.Subsystem;
        nt_header_.OptionalHeader.NumberOfRvaAndSizes = nt32->OptionalHeader.NumberOfRvaAndSizes;
        CopyMemory(&nt_header_.OptionalHeader.DataDirectory,
                   &nt32->OptionalHeader.DataDirectory,
                   sizeof(IMAGE_DATA_DIRECTORY) * IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
    }

    return true;
}

bool PEParser::ParseSections()
{
    parsed_sections_.clear();

    // Section 헤더 위치 계산
    uint32_t section_offset;
    if (is_32bit_) {
        section_offset = pe_offset_ + sizeof(uint32_t) +
            sizeof(IMAGE_FILE_HEADER) +
            sizeof(IMAGE_OPTIONAL_HEADER32);
    } else {
        section_offset = pe_offset_ + sizeof(uint32_t) +
            sizeof(IMAGE_FILE_HEADER) +
            sizeof(IMAGE_OPTIONAL_HEADER64);
    }

    uint16_t num_sections = nt_header_.FileHeader.NumberOfSections;
    IMAGE_SECTION_HEADER* section_hdr =
        reinterpret_cast<IMAGE_SECTION_HEADER*>(file_data_ + section_offset);

    for (int i = 0; i < num_sections; i++) {
        SectionData sd;
        sd.virtual_size = section_hdr[i].Misc.VirtualSize;
        sd.virtual_address = section_hdr[i].VirtualAddress;
        sd.raw_size = section_hdr[i].SizeOfRawData;
        sd.raw_offset = section_hdr[i].PointerToRawData;
        sd.characteristics = section_hdr[i].Characteristics;

        // 섹션 이름 복사
        CopyMemory(sd.name, section_hdr[i].Name, IMAGE_SIZEOF_SHORT_NAME);
        sd.name[IMAGE_SIZEOF_SHORT_NAME] = '\0';

        // Raw 데이터 로드 (파일 내에 실제 데이터가 있는 경우)
        if (sd.raw_size > 0 && sd.raw_offset + sd.raw_size <= file_size_) {
            sd.raw_data.resize(sd.raw_size);
            CopyMemory(sd.raw_data.data(), file_data_ + sd.raw_offset, sd.raw_size);
        }

        parsed_sections_.push_back(sd);
    }

    return true;
}

bool PEParser::ParseImportTable()
{
    imported_dlls_.clear();
    imported_functions_.clear();

    // 임포트 디렉토리
    IMAGE_DATA_DIRECTORY import_dir =
        nt_header_.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];

    if (import_dir.Size == 0 || import_dir.VirtualAddress == 0) {
        return true;  // 임포트 없는 DLL도 있음 (드라이버 등)
    }

    // RVA → Raw Offset 변환
    uint32_t import_offset = RVAToOffset(import_dir.VirtualAddress);
    if (import_offset >= file_size_) return true;

    IMAGE_IMPORT_DESCRIPTOR* import_desc =
        reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(file_data_ + import_offset);

    while (import_desc->Name != 0) {
        // DLL 이름 읽기
        uint32_t name_offset = RVAToOffset(import_desc->Name);
        if (name_offset < file_size_) {
            const char* dll_name = reinterpret_cast<const char*>(file_data_ + name_offset);
            imported_dlls_.push_back(dll_name);
        }

        // 임포트 함수 읽기 (OriginalFirstThunk 또는 FirstThunk)
        uint32_t thunk_offset = RVAToOffset(
            import_desc->OriginalFirstThunk ? import_desc->OriginalFirstThunk
                                            : import_desc->FirstThunk);
        if (thunk_offset > 0 && thunk_offset < file_size_) {
            IMAGE_THUNK_DATA64* thunk =
                reinterpret_cast<IMAGE_THUNK_DATA64*>(file_data_ + thunk_offset);

            while (thunk->u1.AddressOfData != 0) {
                if (!(thunk->u1.Ordinal & IMAGE_ORDINAL_FLAG64)) {
                    // Import by name
                    uint32_t import_by_name_offset =
                        RVAToOffset(static_cast<uint32_t>(thunk->u1.AddressOfData));
                    if (import_by_name_offset < file_size_) {
                        IMAGE_IMPORT_BY_NAME* ibn =
                            reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
                                file_data_ + import_by_name_offset);
                        imported_functions_.push_back(
                            reinterpret_cast<const char*>(ibn->Name));
                    }
                }
                thunk++;
            }
        }

        import_desc++;
    }

    return true;
}

bool PEParser::ParseExportTable()
{
    exported_functions_.clear();

    IMAGE_DATA_DIRECTORY export_dir =
        nt_header_.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];

    if (export_dir.Size == 0 || export_dir.VirtualAddress == 0) {
        return true;  // 익스포트 없는 DLL도 많음
    }

    uint32_t export_offset = RVAToOffset(export_dir.VirtualAddress);
    if (export_offset >= file_size_) return true;

    IMAGE_EXPORT_DIRECTORY* export_desc =
        reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(file_data_ + export_offset);

    // 함수 이름들 (AddressOfNames)
    uint32_t names_offset = RVAToOffset(export_desc->AddressOfNames);
    uint32_t* names = reinterpret_cast<uint32_t*>(file_data_ + names_offset);

    for (DWORD i = 0; i < export_desc->NumberOfNames; i++) {
        uint32_t name_offset = RVAToOffset(names[i]);
        if (name_offset < file_size_) {
            exported_functions_.push_back(
                reinterpret_cast<const char*>(file_data_ + name_offset));
        }
    }

    return true;
}

int PEParser::FindSectionByRVA(uint32_t rva) const
{
    for (size_t i = 0; i < parsed_sections_.size(); i++) {
        const auto& sec = parsed_sections_[i];
        uint32_t start = sec.virtual_address;
        uint32_t end = start + (sec.virtual_size > 0 ? sec.virtual_size : sec.raw_size);
        if (rva >= start && rva < end) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

uint32_t PEParser::RVAToOffset(uint32_t rva) const
{
    // RVA가 헤더 영역이면 바로 반환
    if (rva < nt_header_.OptionalHeader.SizeOfHeaders) {
        return rva;
    }

    // 섹션 기반 변환
    for (const auto& sec : parsed_sections_) {
        uint32_t start = sec.virtual_address;
        uint32_t end = start + sec.raw_size;
        if (rva >= start && rva < end && sec.raw_offset > 0) {
            return sec.raw_offset + (rva - start);
        }
    }

    return 0;  // 변환 실패
}
