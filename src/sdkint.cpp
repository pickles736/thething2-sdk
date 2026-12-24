// SDK Internal
// For internal cheats

#include "sdk/sdk.hpp"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <cstdint>
#include <handleapi.h>
#include <processthreadsapi.h>
#include <string>
#include <string_view>
#include <windows.h>
#include <tlhelp32.h>
#include <vector>

namespace sdk {
    namespace process {
        std::expected<void, error> read_raw([[maybe_unused]] HANDLE handle, uintptr_t address, void* output, size_t size) {
            if (address == 0 || output == nullptr || size == 0)
                return std::unexpected(error::invalid_argument);

            memcpy(output, reinterpret_cast<const void*>(address), size);
            return {};
        }

        std::expected<void, error> write_raw([[maybe_unused]] HANDLE handle, uintptr_t address, const void* input, size_t size) {
            if (address == 0 || input == nullptr || size == 0)
                return std::unexpected(error::invalid_argument);

            memcpy(reinterpret_cast<void*>(address), input, size);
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

        std::expected<void, error> write_string([[maybe_unused]] HANDLE handle, uintptr_t address, std::string_view value) {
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

            const std::string name(module_name);
            const auto base = reinterpret_cast<uintptr_t>(GetModuleHandleA(name.c_str()));
            if (base == 0)
                return std::unexpected(error::module_not_found);

            return base;
        }

        std::expected<uintptr_t, error> find_pattern(HANDLE handle, std::string_view module, std::string_view pattern) {
            auto parsed_pattern = detail::parse_pattern(pattern);
            if (!parsed_pattern)
                return std::unexpected(parsed_pattern.error());

            auto base = find_module_address(handle, module);
            if (!base)
                return std::unexpected(base.error());
            const uintptr_t module_base = *base;

            const auto dos_header = reinterpret_cast<const IMAGE_DOS_HEADER*>(module_base);
            if (dos_header->e_magic != IMAGE_DOS_SIGNATURE)
                return std::unexpected(error::module_not_found);

            const auto nt_headers = reinterpret_cast<const IMAGE_NT_HEADERS*>(module_base + dos_header->e_lfanew);
            if (nt_headers->Signature != IMAGE_NT_SIGNATURE)
                return std::unexpected(error::module_not_found);

            const size_t module_size = nt_headers->OptionalHeader.SizeOfImage;
            if (module_size == 0)
                return std::unexpected(error::module_not_found);

            constexpr size_t page_size = 0x1000;
            const size_t page_count = (module_size + page_size - 1) / page_size;
            std::vector<bool> page_ok(page_count, false);
            bool any_ok = false;

            for (size_t offset = 0; offset < module_size;) {
                MEMORY_BASIC_INFORMATION info{};
                if (VirtualQuery(reinterpret_cast<LPCVOID>(module_base + offset), &info, sizeof(info)) == 0)
                    break;

                const uintptr_t region_end_address = reinterpret_cast<uintptr_t>(info.BaseAddress) + info.RegionSize;
                const size_t region_end = std::min<size_t>(module_size, region_end_address - module_base);
                const bool readable = info.State == MEM_COMMIT && !(info.Protect & (PAGE_NOACCESS | PAGE_GUARD));

                if (readable) {
                    for (size_t page = offset / page_size; page * page_size < region_end; ++page) {
                        page_ok[page] = true;
                        any_ok = true;
                    }
                }

                offset = region_end;
            }

            if (!any_ok)
                return std::unexpected(error::read_failed);

            const auto* memory = reinterpret_cast<const uint8_t*>(module_base);
            auto offset = detail::scan_pattern(memory, module_size, *parsed_pattern, &page_ok, page_size);
            if (!offset)
                return std::unexpected(offset.error());

            return module_base + *offset;
        }
    }

    std::expected<void, error> game::attach([[maybe_unused]] std::string_view process_name) {
        _pid = GetCurrentProcessId();
        _handle = GetCurrentProcess();
        return {};
    }

    bool game::alive() {
        return _handle != nullptr;
    }

    void game::detach() {
        _handle = nullptr;
        _pid = 0;
    }

    game::game() = default;
    game::~game() = default;
}
