// SDK
// General functionality

#include "sdk/sdk.hpp"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <ranges>
#include <string>
#include <vector>

#include <handleapi.h>
#include <processthreadsapi.h>
#include <string_view>
#include <windows.h>
#include <tlhelp32.h>

// maybe later
// #include <LuaJIT/src/lua.h>
// #include <LuaJIT/src/lualib.h>
// #include <LuaJIT/src/lauxlib.h>

namespace sdk {
    namespace detail {
        std::expected<std::vector<int16_t>, error> parse_pattern(std::string_view pattern) {
            std::vector<int16_t> parsed_pattern;

            auto split = std::views::split(pattern, ' ');

            for (auto chunk : split) {
                std::string word(chunk.begin(), chunk.end());
                int16_t num;
                if (word.empty()) {
                    continue;
                } else if (word == "?" || word == "??") {
                    num = -1;
                } else {
                    size_t consumed = 0;
                    int value = 0;
                    try {
                        value = std::stoi(word, &consumed, 16);
                    } catch (const std::exception&) {
                        return std::unexpected(error::invalid_pattern);
                    }
                    if (consumed != word.size() || value < 0 || value > 0xFF)
                        return std::unexpected(error::invalid_pattern);
                    num = static_cast<int16_t>(value);
                }
                parsed_pattern.push_back(num);
            }

            if (parsed_pattern.empty())
                return std::unexpected(error::invalid_pattern);

            return parsed_pattern;
        }

        std::expected<size_t, error> scan_pattern(
            const uint8_t* data,
            size_t size,
            const std::vector<int16_t>& pattern,
            const std::vector<bool>* readable,
            size_t page_size
        ) {
            const size_t pattern_length = pattern.size();

            if (data == nullptr || pattern_length == 0 || pattern_length > size)
                return std::unexpected(error::invalid_argument);

            for (size_t i = 0; i <= size - pattern_length; ++i) {
                // a match must not touch a page that failed to read
                if (readable != nullptr && page_size != 0) {
                    const size_t first_page = i / page_size;
                    const size_t last_page = (i + pattern_length - 1) / page_size;
                    bool pages_ok = true;
                    for (size_t page = first_page; page <= last_page; ++page) {
                        if (!(*readable)[page]) {
                            pages_ok = false;
                            break;
                        }
                    }
                    if (!pages_ok)
                        continue;
                }

                bool found = true;
                for (size_t j = 0; j < pattern_length; ++j) {
                    if (pattern[j] != -1 && pattern[j] != data[i + j]) {
                        found = false;
                        break;
                    }
                }

                if (found)
                    return i;
            }

            return std::unexpected(error::pattern_not_found);
        }
    }

    namespace process {
        std::expected<std::string, error> get_module_path(HANDLE handle, const std::string& module_name) {
            if (!handle)
                return std::unexpected(error::not_attached);

            unsigned int pid = GetProcessId(handle);
            const HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
            if (snapshot == INVALID_HANDLE_VALUE) return "";

            MODULEENTRY32 moduleEntry;
            moduleEntry.dwSize = sizeof(MODULEENTRY32);

            if (Module32First(snapshot, &moduleEntry)) {
                do {
                    if (_stricmp(moduleEntry.szModule, module_name.c_str()) == 0) {
                        std::string path(moduleEntry.szExePath);
                        CloseHandle(snapshot);
                        return path;
                    }
                } while (Module32Next(snapshot, &moduleEntry));
            }

            CloseHandle(snapshot);
            return std::unexpected(error::module_not_found);
        }
    }
}
