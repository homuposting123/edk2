#pragma once
#include <kernel_info.hpp>
#include <ProcessorBind.hpp>
extern "C" {
#include <Uefi.h>
}

#define EFI_HTTP_MAX_PDB_BYTES (512u * 1024u * 1024u)

namespace efi_http {
// Lazy: construction/destruction without get_pdb must not initialize networking
// or provision TLS trust. Only the loader links this client, never the running HV.
class client_t final {
public:
    client_t() noexcept = default;
    ~client_t() noexcept;
    client_t(const client_t&) = delete;
    client_t& operator=(const client_t&) = delete;
    // Success returns AllocatePool-owned RAM; caller FreePool's it after
    // extraction. On failure data is null and size is zero. HTTPS only.
    [[nodiscard]] EFI_STATUS get_pdb(const kernel_info::image_identity_t& image,
                                    std::uint8_t*& data, std::size_t& size) noexcept;
private:
    struct state_t;
    state_t* m_state{};
};
} // namespace efi_http
