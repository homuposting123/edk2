#pragma once
#include <ProcessorBind.hpp>
extern "C" {
#include <Uefi.h>
}

namespace efi_net {
// Loader-only, lazy firmware DNS4/TCP4 client. Every operation is bounded by
// a 30-second idle timer and the caller-owned total deadline event.
class tcp_t final {
public:
    tcp_t() noexcept = default;
    ~tcp_t() noexcept;
    tcp_t(const tcp_t&) = delete;
    tcp_t& operator=(const tcp_t&) = delete;
    [[nodiscard]] EFI_STATUS open(const char* hostname, UINT16 port, EFI_EVENT deadline) noexcept;
    [[nodiscard]] EFI_STATUS send(const void* data, UINTN size) noexcept;
    // Success returns some bytes; an orderly TCP EOF returns EFI_CONNECTION_FIN.
    [[nodiscard]] EFI_STATUS receive(void* data, UINTN capacity, UINTN& received) noexcept;
    // A provider teardown failure is reported; its callback state stays alive.
    EFI_STATUS close() noexcept;
private:
    struct state_t;
    state_t* m_state{};
};
} // namespace efi_net
