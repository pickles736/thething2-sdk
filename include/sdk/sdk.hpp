// sdk.hpp
// The main sdk header

#pragma once

#include <cstdint>
#include <string_view>
#include <type_traits>
#include <string>
#include <cstddef>
#include <vector>
#include <expected>

typedef void* HANDLE;

namespace sdk {
    enum class error {
        not_attached, // no process handle (yet, or anymore)
        invalid_argument,
        read_failed,
        write_failed,
        process_not_found,
        open_failed, // process exists, but OpenProcess was refused
        module_not_found,
        invalid_pattern,
        pattern_not_found,
        invalid_string
    };

    namespace process {
        #ifdef EXTERNAL // functions for external mode only. variable defined in cmakelists

        std::expected<unsigned int, error> find_pid(std::string_view process_name);
        std::expected<HANDLE, error> find_handle(unsigned int pid);
        // Returns the PIDs of processes with the given name.
        std::vector<int> get_processes(std::string_view process_name);

        #elif INTERNAL // funtions for internal mode only

        

        #endif
        
        std::expected<void, error> read_raw(HANDLE handle, uintptr_t address, void* output, size_t size);
        std::expected<void, error> write_raw(HANDLE handle, uintptr_t address, const void* input, size_t size);
        std::expected<std::string, error> read_string(HANDLE handle, uintptr_t address);
        std::expected<void, error> write_string(HANDLE handle, uintptr_t address, std::string_view value);
        std::expected<uintptr_t, error> find_module_address(HANDLE handle, std::string_view module_name);
        std::expected<uintptr_t, error> find_pattern(HANDLE handle, std::string_view module, std::string_view pattern);
        std::expected<std::string, error> get_module_path(HANDLE handle, const std::string& module_name);
    }

    namespace detail { // private stuff for internal use
        std::expected<std::vector<int16_t>, error> parse_pattern(std::string_view pattern);
        std::expected<size_t, error> scan_pattern(
            const uint8_t* data,
            size_t size,
            const std::vector<int16_t>& pattern,
            const std::vector<bool>* readable = nullptr,
            size_t page_size = 0x1000
        );
    }

    class game {
    public:
        game(const game&) = delete;
        game& operator=(const game&) = delete;
        
        // Creates the game instance. Use attach to attach to a process afterwards.
        game();
        ~game();

        // Manually attempt to find and attach to the process in case it fails after passing it to the constructor.
        // To get the game's handle or check manually use `handle()`.
        [[nodiscard]] std::expected<void, error> attach(std::string_view process_name);

        // Manually attempt to find and attach to the process in case it fails after passing it to the constructor.
        // To get the game's handle or check manually use `handle()`.
        // This variant uses PID.
        [[nodiscard]] std::expected<void, error> attach(int pid);

        // Returns true if the attached process is still running.
        // A handle to an exited process stays non-null.
        [[nodiscard]] bool alive();

        // Drops the handle, returning the game to the detached state.
        void detach();

        // Return the game's HANDLE.
        [[nodiscard]] HANDLE handle() {
            return _handle;
        }

        // Return the game's PID.
        [[nodiscard]] unsigned int pid() {
            return _pid;
        };

        // Simple wrapper for ReadProcessMemory.
        // Can recognize and read strings.
        template<typename T>
        [[nodiscard]] std::expected<T, error> read(uintptr_t address) {
            if (!this->alive())
                return std::unexpected(error::not_attached);
            if constexpr (std::is_convertible_v<T, std::string_view>) {
                auto value = process::read_string(_handle, address);
                if (!value)
                    return std::unexpected(value.error());
                return T(std::move(*value));
            } else {
                T value{};
                auto result = process::read_raw(_handle, address, &value, sizeof(T));
                if (!result)
                    return std::unexpected(result.error());
                return value;
            }
        }

        // Reads a string from an address.
        // Same as read<std::string>(...).
        [[nodiscard]] std::expected<std::string, error> read_string(uintptr_t address) {
            if (!this->alive())
                return std::unexpected(error::not_attached);
            return read<std::string>(address);
        }

        // Simple wrapper for ReadProcessMemory.
        // Doesn't return the value, instead uses a buffer for large outputs.
        // Rarely useful.
        // WARN: Does not support strings (unlike the variant that returns the value).
        template<typename T>
        [[nodiscard]] std::expected<void, error> read(uintptr_t address, T* output) {
            if (!this->alive())
                return std::unexpected(error::not_attached);
            return process::read_raw(_handle, address, output, sizeof(T));
        }
        
        // Simple wrapper for WriteProcessMemory.
        template<typename T>
        [[nodiscard]] std::expected<void, error> write(uintptr_t address, const T value) {
            if (!this->alive())
                return std::unexpected(error::not_attached);
            if constexpr (std::is_convertible_v<T, std::string_view>) {
                return process::write_string(_handle, address, value);
            } else {
                return process::write_raw(_handle, address, &value, sizeof(T));
            }
        }

        // Find the base address of a module.
        [[nodiscard]] std::expected<uintptr_t, error> find_module_address(std::string_view module_name) {
            if (!this->alive())
                return std::unexpected(error::not_attached);
            return process::find_module_address(_handle, module_name);
        }

        // Pattern scanner with wildcard support.
        // Returns the beginning address of the pattern (excluding the first byte).
        [[nodiscard]] std::expected<uintptr_t, error> find_pattern(std::string_view module, std::string_view pattern) {
            if (!this->alive())
                return std::unexpected(error::not_attached);
            return process::find_pattern(_handle, module, pattern);
        }
    private:
        HANDLE _handle = nullptr;
        unsigned int _pid = 0;
    };
}