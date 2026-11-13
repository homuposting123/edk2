#pragma once
#include "efi_tcp.hpp"

namespace efi_net {
// Owns the adapted EDK2 TLS library session; no firmware TLS/HTTP dependency.
// CA, peer/hostname verification and TLS 1.2 are set before the handshake.
class tls_t final {
public:
    tls_t() noexcept = default;
    ~tls_t() noexcept;
    tls_t(const tls_t&) = delete;
    tls_t& operator=(const tls_t&) = delete;
    [[nodiscard]] EFI_STATUS connect(tcp_t& tcp, const char* hostname) noexcept;
    [[nodiscard]] EFI_STATUS send(const void* data, UINTN size) noexcept;
    // Success returns authenticated application bytes. EFI_CONNECTION_FIN is
    // reserved for authenticated TLS close-notify, never an unclean TCP EOF.
    [[nodiscard]] EFI_STATUS receive(void* data, UINTN capacity, UINTN& received) noexcept;
    // Frees owned TLS objects; close-notify is best-effort and never waits for a peer.
    EFI_STATUS close() noexcept;
private:
    struct state_t;
    state_t* m_state{};
};
} // namespace efi_net
