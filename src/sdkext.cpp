// SDK External
// For external cheats

#include "sdk/sdk.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <errhandlingapi.h>
#include <handleapi.h>
#include <minwindef.h>
#include <processthreadsapi.h>
#include <string>
#include <string_view>
#include <windows.h>
#include <tlhelp32.h>
#include <vector>
#include <winnt.h>
#include <winternl.h>

namespace sdk {
    typedef LONG (WINAPI *TNtReadVirtualMemory)(HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer, SIZE_T NumberOfBytesToRead, PSIZE_T NumberOfBytesReaded);
    typedef LONG (WINAPI *TNtWriteVirtualMemory)(HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer, SIZE_T NumberOfBytesToWrite, PSIZE_T  NumberOfBytesWritten);

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");

    auto NtReadVirtualMemory = (TNtReadVirtualMemory)GetProcAddress(ntdll, "NtReadVirtualMemory");
    auto NtWriteVirtualMemory = (TNtWriteVirtualMemory)GetProcAddress(ntdll, "NtWriteVirtualMemory");

    namespace process {
        std::expected<unsigned int, error> find_pid(std::string_view process_name) {
            const HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (snapshot == INVALID_HANDLE_VALUE)
                return std::unexpected(error::process_not_found);

            PROCESSENTRY32 entry{};
            entry.dwSize = sizeof(entry);

            unsigned int pid = 0;
            if (Process32First(snapshot, &entry)) {
                do {
                    if (process_name == entry.szExeFile) {
                        pid = entry.th32ProcessID;
                        break;
                    }
                } while (Process32Next(snapshot, &entry));
            }

            CloseHandle(snapshot);

            if (pid == 0)
                return std::unexpected(error::process_not_found);
            return pid;
        }

        std::expected<HANDLE, error> find_handle(unsigned int pid) {
            if (pid == 0)
                return std::unexpected(error::invalid_argument);

            HANDLE handle = OpenProcess(SYNCHRONIZE | PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE, FALSE, pid);
            if (handle == nullptr)
                return std::unexpected(error::open_failed);
            return handle;
        }

        std::vector<int> get_processes(std::string_view process_name) {
            const HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (snapshot == INVALID_HANDLE_VALUE)
                return {};

            PROCESSENTRY32 entry{};
            entry.dwSize = sizeof(entry);

            std::vector<int> list = {};
            if (Process32First(snapshot, &entry)) {
                do {
                    if (process_name == entry.szExeFile)
                        list.emplace_back(entry.th32ProcessID);
                } while (Process32Next(snapshot, &entry));
            }

            CloseHandle(snapshot);

            return list;
        }

        std::expected<void, error> read_raw(HANDLE handle, uintptr_t address, void* output, size_t size) {
            if (handle == nullptr)
                return std::unexpected(error::not_attached);
            if (output == nullptr || size == 0)
                return std::unexpected(error::invalid_argument);

            SIZE_T bytes_read = 0;
            if (NtReadVirtualMemory(handle, reinterpret_cast<void*>(address), output, size, &bytes_read) != 0 || bytes_read != size)
                return std::unexpected(error::read_failed);
            return {};
        }

        std::expected<void, error> write_raw(HANDLE handle, uintptr_t address, const void* input, size_t size) {
            if (handle == nullptr)
                return std::unexpected(error::not_attached);
            if (input == nullptr || size == 0)
                return std::unexpected(error::invalid_argument);

            SIZE_T bytes_written = 0;
            if (NtWriteVirtualMemory(handle, reinterpret_cast<void*>(address), const_cast<void*>(input), size, &bytes_written) != 0 || bytes_written != size)
                return std::unexpected(error::write_failed);
            return {};
        }

        std::expected<std::string, error> read_string(HANDLE handle, uintptr_t address) {
            uint32_t string_length{};
            if (auto result = read_raw(handle, address + 0x10, &string_length, sizeof(uint32_t)); !result)
                return std::unexpected(result.error());

            if (string_length == 0)
                return std::string();
            if (string_length > 255)
                return std::unexpected(error::invalid_string);

            uintptr_t string_address{};
            if (string_length >= 16) {
                if (auto result = read_raw(handle, address, &string_address, sizeof(uintptr_t)); !result)
                    return std::unexpected(result.error());
            } else {
                string_address = address;
            }

            std::vector<char> buffer(string_length + 1, 0);
            if (auto result = read_raw(handle, string_address, buffer.data(), string_length); !result)
                return std::unexpected(result.error());

            return std::string(buffer.data(), string_length);
        }

        std::expected<void, error> write_string(HANDLE handle, uintptr_t address, std::string_view value) {
            if (handle == nullptr)
                return std::unexpected(error::not_attached);
            if (address == 0 || value.size() > 255)
                return std::unexpected(error::invalid_argument);

            const uint32_t string_length = static_cast<uint32_t>(value.size());
            uintptr_t string_address = address;

            if (string_length >= 16) {
                if (auto result = read_raw(handle, address, &string_address, sizeof(string_address)); !result)
                    return std::unexpected(result.error());
                if (string_address == 0)
                    return std::unexpected(error::invalid_string);
            }

            if (string_length != 0) {
                if (auto result = write_raw(handle, string_address, value.data(), string_length); !result)
                    return std::unexpected(result.error());
            }

            return write_raw(handle, address + 0x10, &string_length, sizeof(string_length));
        }

        std::expected<uintptr_t, error> find_module_address(HANDLE handle, std::string_view module_name) {
            if (!handle)
                return std::unexpected(error::not_attached);

            uintptr_t module_address = 0;

            DWORD process_id = GetProcessId(handle);
            HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, process_id);

            if (snapshot == INVALID_HANDLE_VALUE)
                return std::unexpected(error::module_not_found);

            MODULEENTRY32 module_entry{};
            module_entry.dwSize = sizeof(MODULEENTRY32);

            if (Module32First(snapshot, &module_entry)) {
                do {
                    if (module_name == module_entry.szModule) {
                        module_address = reinterpret_cast<uintptr_t>(module_entry.modBaseAddr);
                        break;
                    }
                } while (Module32Next(snapshot, &module_entry));
            }

            CloseHandle(snapshot);

            if (module_address == 0)
                return std::unexpected(error::module_not_found);
            return module_address;
        }

        std::expected<uintptr_t, error> find_pattern(HANDLE handle, std::string_view module, std::string_view pattern) {
            if (!handle)
                return std::unexpected(error::not_attached);

            auto parsed_pattern = detail::parse_pattern(pattern);
            if (!parsed_pattern)
                return std::unexpected(parsed_pattern.error());

            uintptr_t module_base = 0;
            unsigned long module_size = 0;

            const DWORD pid = GetProcessId(handle);
            HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);

            if (hSnapshot == INVALID_HANDLE_VALUE)
                return std::unexpected(error::module_not_found);

            MODULEENTRY32 me32;
            me32.dwSize = sizeof(MODULEENTRY32);

            if (!Module32First(hSnapshot, &me32)) {
                CloseHandle(hSnapshot);
                return std::unexpected(error::module_not_found);
            }

            do {
                if (me32.szModule == module) {
                    module_base = (uintptr_t)me32.modBaseAddr;
                    module_size = me32.modBaseSize;
                    break;
                }
            } while (Module32Next(hSnapshot, &me32));

            CloseHandle(hSnapshot);

            if (module_base == 0 || module_size == 0)
                return std::unexpected(error::module_not_found);

            // read the module page by page so unreadable pages don't fail the whole scan
            std::vector<uint8_t> buffer(module_size);
            constexpr size_t page_size = 0x1000;
            const size_t page_count = (module_size + page_size - 1) / page_size;
            std::vector<bool> page_ok(page_count, false);
            bool any_ok = false;

            for (size_t page = 0; page < page_count; ++page) {
                const size_t offset = page * page_size;
                const size_t chunk = std::min<size_t>(page_size, module_size - offset);
                if (read_raw(handle, module_base + offset, buffer.data() + offset, chunk)) {
                    page_ok[page] = true;
                    any_ok = true;
                }
            }

            if (!any_ok)
                return std::unexpected(error::read_failed);

            auto offset = detail::scan_pattern(buffer.data(), buffer.size(), *parsed_pattern, &page_ok, page_size);
            if (!offset)
                return std::unexpected(offset.error());

            return module_base + *offset;
        }
    }

    std::expected<void, error> game::attach(std::string_view process_name) {
        auto pid = process::find_pid(process_name);
        if (!pid)
            return std::unexpected(pid.error());

        auto new_handle = process::find_handle(*pid);
        if (!new_handle)
            return std::unexpected(new_handle.error());

        if (_handle != nullptr)
            CloseHandle(_handle);

        _handle = *new_handle;
        _pid = *pid;
        return {};
    }

    bool game::alive() {
        return _handle != nullptr && WaitForSingleObject(_handle, 0) == WAIT_TIMEOUT;
    }

    void game::detach() {
        if (_handle != nullptr)
            CloseHandle(_handle);

        _handle = nullptr;
        _pid = 0;
    }

    game::game() = default;

    game::~game() {
        if (_handle != nullptr)
            CloseHandle(_handle);
    }
}
