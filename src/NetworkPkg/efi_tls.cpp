// Loader-only TLS adapter for the ported EDK2 CryptoPkg TlsLib.
// BIO pumping follows NetworkPkg/HttpDxe/HttpsSupport.c; certificate acquisition
// follows TlsConfigCertificate. Reference: tianocore/edk2
// b9d8871d3432048a47371e39f5b7413a40e4a774.
// Copyright (c) 2016 - 2018, Intel Corporation. All rights reserved.
// (C) Copyright 2016 Hewlett Packard Enterprise Development LP
// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "efi_tls.hpp"
#include <shared_api.hpp>
#include <Guid/FileInfo.h>
#include <Protocol/LoadedImage.h>
#include <Protocol/SimpleFileSystem.h>
extern "C" {
#include <Library/TlsLib.h>
#include <Protocol/Tls.h>
}
#include <new>

#define KI_TLS_CA_LIMIT (1024u * 1024u)

namespace efi_net {
namespace {
EFI_GUID tls_ca_guid{0xfd2340d0, 0x3dab, 0x4349, {0xa6, 0xc7, 0x3b, 0x4f, 0x12, 0xb4, 0x8e, 0xae}};
CHAR16 tls_ca_name[] = L"TlsCaCertificate";
constexpr EFI_GUID x509_guid{0xa5c059a1, 0x94e4, 0x4aa7, {0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72}};
struct signature_list_t { EFI_GUID type; UINT32 list_size, header_size, signature_size; };
static_assert(sizeof(signature_list_t) == 28);
constexpr UINTN signature_owner_bytes = sizeof(EFI_GUID);
constexpr UINTN traffic_bytes = 32768, handshake_limit = 65536, plaintext_max = 16384;
// TlsGetError exposes SSL_get_error; classify immediately after SSL I/O.
constexpr INTN error_ssl = 1, error_want_read = 2, error_want_write = 3, error_closed = 6;
EFI_STATUS report_tls_failure(const char* operation, EFI_STATUS status) noexcept {
    LOG_DEBUG_SERIAL("kernel_info TLS: %a failed: %r", operation, status);
    return status;
}
UINTN length(const char* s, UINTN bound) noexcept {
    UINTN n{};
    if (s) { while (n < bound && s[n]) { ++n; } }
    return n;
}
} // namespace

struct tls_t::state_t {
    tcp_t* tcp{};
    void *context{}, *tls{}, *ca{};
    UINT8* out{};
    UINTN out_capacity{};
    EFI_STATUS fault{EFI_SUCCESS};
    bool ready{}, peer_closed{};
    char hostname[256];
    UINT8 inbound[traffic_bytes];
    state_t() noexcept {} // Scratch memory is filled before being read.
    ~state_t() noexcept {
        shutdown();
        if (tls) { TlsFree(tls); }
        if (context) { TlsCtxFree(context); }
        if (ca) { gBS->FreePool(ca); }
        if (out) { gBS->FreePool(out); }
    }
    EFI_STATUS fail(EFI_STATUS status) noexcept {
        if (!EFI_ERROR(fault)) { fault = status; }
        return status;
    }
    EFI_STATUS create() noexcept {
        if (!TlsInitialize()) { return report_tls_failure("EDK2 TlsInitialize/entropy", EFI_DEVICE_ERROR); }
        context = TlsCtxNew(3, 3);
        if (!context) { return report_tls_failure("TlsCtxNew", EFI_OUT_OF_RESOURCES); }
        tls = TlsNew(context);
        if (!tls) { return report_tls_failure("TlsNew", EFI_OUT_OF_RESOURCES); }
        out_capacity = traffic_bytes;
        const auto status = gBS->AllocatePool(EfiLoaderData, out_capacity, reinterpret_cast<void**>(&out));
        if (EFI_ERROR(status)) { out = nullptr; return report_tls_failure("TLS output allocation", status); }
        LOG_DEBUG_SERIAL("kernel_info TLS: bundled EDK2 TLS 1.2; firmware TLS is not used");
        return EFI_SUCCESS;
    }
    EFI_STATUS configure() noexcept {
        auto status = TlsSetVersion(tls, 3, 3);
        if (EFI_ERROR(status)) { return report_tls_failure("TlsSetVersion(TLS 1.2)", status); }
        status = TlsSetConnectionEnd(tls, FALSE);
        if (EFI_ERROR(status)) { return report_tls_failure("TlsSetConnectionEnd(client)", status); }
        TlsSetVerify(tls, EFI_TLS_VERIFY_PEER);
        status = TlsSetVerifyHost(tls, EFI_TLS_VERIFY_FLAG_NO_PARTIAL_WILDCARDS, hostname);
        if (EFI_ERROR(status)) { return report_tls_failure("TlsSetVerifyHost/SNI", status); }
        status = import_ca();
        // OpenSSL owns the parsed X.509 objects, not these source bytes.
        if (ca) { gBS->FreePool(ca); ca = nullptr; }
        return status;
    }
    // TlsConfigCertificate adaptation: import the read-only firmware trust store.
    EFI_STATUS import_ca() noexcept {
        UINTN size{};
        auto status = gRT->GetVariable(tls_ca_name, &tls_ca_guid, nullptr, &size, nullptr);
        if (status == EFI_NOT_FOUND) { return import_ca_file(); }
        if (status != EFI_BUFFER_TOO_SMALL) {
            return report_tls_failure("TlsCaCertificate lookup", EFI_ERROR(status) ? status : EFI_INVALID_PARAMETER);
        }
        if (size < sizeof(signature_list_t) || size > KI_TLS_CA_LIMIT) {
            return report_tls_failure("TlsCaCertificate size", EFI_BAD_BUFFER_SIZE);
        }
        status = gBS->AllocatePool(EfiLoaderData, size, &ca);
        if (EFI_ERROR(status)) { ca = nullptr; return report_tls_failure("TlsCaCertificate allocation", status); }
        status = gRT->GetVariable(tls_ca_name, &tls_ca_guid, nullptr, &size, ca);
        if (EFI_ERROR(status)) { return report_tls_failure("TlsCaCertificate read", status); }
        auto* bytes = static_cast<UINT8*>(ca);
        UINTN imported{};
        for (UINTN at = 0; at < size;) {
            if (size - at < sizeof(signature_list_t)) {
                return report_tls_failure("truncated EFI_SIGNATURE_LIST header", EFI_INVALID_PARAMETER);
            }
            signature_list_t list;
            CopyMem(&list, bytes + at, sizeof(list));
            if (list.list_size < sizeof(list) || list.list_size > size - at) {
                return report_tls_failure("EFI_SIGNATURE_LIST size", EFI_INVALID_PARAMETER);
            }
            if (CompareMem(&list.type, &x509_guid, sizeof(EFI_GUID))) {
                return report_tls_failure("non-X509 EFI_SIGNATURE_LIST", EFI_UNSUPPORTED);
            }
            if (list.header_size) { return report_tls_failure("X509 SignatureHeaderSize", EFI_INVALID_PARAMETER); }
            const UINTN entries_size = list.list_size - sizeof(list);
            if (list.signature_size <= signature_owner_bytes || entries_size % list.signature_size) {
                return report_tls_failure("EFI_SIGNATURE_DATA layout", EFI_INVALID_PARAMETER);
            }
            for (UINTN entry = at + sizeof(list); entry < at + list.list_size; entry += list.signature_size) {
                status = TlsSetCaCertificate(tls, bytes + entry + signature_owner_bytes,
                                             list.signature_size - signature_owner_bytes);
                if (EFI_ERROR(status)) { return report_tls_failure("TlsSetCaCertificate", status); }
                ++imported;
            }
            at += list.list_size;
        }
        if (!imported) { return report_tls_failure("TlsCaCertificate contents", EFI_INVALID_PARAMETER); }
        LOG_DEBUG_SERIAL("kernel_info TLS: imported %u X.509 CA certificate(s) from firmware TlsCaCertificate",
                         static_cast<unsigned>(imported));
        return EFI_SUCCESS;
    }

    // Absent variable: the bundled PEM from this image's boot filesystem goes
    // straight into the session configuration (TlsSetCaCertificate takes PEM).
    EFI_STATUS import_ca_file() noexcept {
        struct source_t {
            EFI_FILE_PROTOCOL *root{}, *file{};
            ~source_t() noexcept {
                if (file) { file->Close(file); }
                if (root) { root->Close(root); }
            }
        } source;
        EFI_LOADED_IMAGE_PROTOCOL* loaded{};
        EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* filesystem{};
        auto status = gBS->OpenProtocol(gImageHandle, &gEfiLoadedImageProtocolGuid,
            reinterpret_cast<void**>(&loaded), gImageHandle, nullptr, EFI_OPEN_PROTOCOL_GET_PROTOCOL);
        if (EFI_ERROR(status)) { return report_tls_failure("TLS CA loaded image lookup", status); }
        status = gBS->OpenProtocol(loaded->DeviceHandle, &gEfiSimpleFileSystemProtocolGuid,
            reinterpret_cast<void**>(&filesystem), loaded->DeviceHandle, nullptr, EFI_OPEN_PROTOCOL_GET_PROTOCOL);
        if (EFI_ERROR(status)) { return report_tls_failure("TLS CA source filesystem", status); }
        status = filesystem->OpenVolume(filesystem, &source.root);
        if (EFI_ERROR(status)) { return report_tls_failure("TLS CA source volume", status); }
        status = source.root->Open(source.root, &source.file,
            const_cast<CHAR16*>(L"\\certs\\DigiCertGlobalRootG2.pem"), EFI_FILE_MODE_READ, 0);
        if (EFI_ERROR(status)) { return report_tls_failure("TLS CA certificate file open", status); }
        alignas(EFI_FILE_INFO) UINT8 info_bytes[SIZE_OF_EFI_FILE_INFO + sizeof(L"DigiCertGlobalRootG2.pem")];
        UINTN info_size = sizeof(info_bytes);
        status = source.file->GetInfo(source.file, &gEfiFileInfoGuid, &info_size, info_bytes);
        if (EFI_ERROR(status)) { return report_tls_failure("TLS CA certificate file info", status); }
        const auto* info = reinterpret_cast<const EFI_FILE_INFO*>(info_bytes);
        if ((info->Attribute & EFI_FILE_DIRECTORY) || !info->FileSize || info->FileSize > KI_TLS_CA_LIMIT) {
            return report_tls_failure("TLS CA certificate size", EFI_BAD_BUFFER_SIZE);
        }
        const auto file_size = static_cast<UINTN>(info->FileSize);
        status = gBS->AllocatePool(EfiLoaderData, file_size, &ca);
        if (EFI_ERROR(status)) { ca = nullptr; return report_tls_failure("TLS CA certificate allocation", status); }
        for (UINTN read = 0; read < file_size;) {
            auto transferred = file_size - read;
            status = source.file->Read(source.file, &transferred, static_cast<UINT8*>(ca) + read);
            if (EFI_ERROR(status)) { return report_tls_failure("TLS CA certificate read", status); }
            if (!transferred || transferred > file_size - read) {
                return report_tls_failure("TLS CA certificate read length", EFI_END_OF_FILE);
            }
            read += transferred;
        }
        status = TlsSetCaCertificate(tls, ca, file_size);
        if (EFI_ERROR(status)) { return report_tls_failure("TlsSetCaCertificate(DigiCert Global Root G2)", status); }
        LOG_DEBUG_SERIAL("kernel_info TLS: firmware TlsCaCertificate absent; "
                         "\\certs\\DigiCertGlobalRootG2.pem loaded into TLS configuration (no variable writes)");
        return EFI_SUCCESS;
    }


    // Every generated ciphertext byte goes through the existing bounded TCP API.
    EFI_STATUS drain(bool& sent) noexcept {
        sent = false;
        for (;;) {
            const auto amount = TlsCtrlTrafficOut(tls, out, out_capacity);
            if (amount <= 0) { return EFI_SUCCESS; } // Empty memory BIO.
            if (static_cast<UINTN>(amount) > out_capacity) { return EFI_PROTOCOL_ERROR; }
            const auto status = tcp->send(out, static_cast<UINTN>(amount));
            if (EFI_ERROR(status)) { return report_tls_failure("TLS ciphertext transmit", status); }
            sent = true;
        }
    }
    EFI_STATUS feed() noexcept {
        UINTN received{};
        auto status = tcp->receive(inbound, sizeof(inbound), received);
        if (status == EFI_CONNECTION_FIN) {
            return report_tls_failure("TCP EOF without authenticated close_notify", EFI_PROTOCOL_ERROR);
        }
        if (EFI_ERROR(status)) { return report_tls_failure("TLS ciphertext receive", status); }
        if (!received || received > sizeof(inbound)) { return EFI_PROTOCOL_ERROR; }
        for (UINTN at = 0; at < received;) {
            const auto accepted = TlsCtrlTrafficIn(tls, inbound + at, received - at);
            if (accepted <= 0 || static_cast<UINTN>(accepted) > received - at) {
                return report_tls_failure("TlsCtrlTrafficIn", EFI_PROTOCOL_ERROR);
            }
            at += static_cast<UINTN>(accepted);
        }
        return EFI_SUCCESS;
    }
    EFI_STATUS grow(UINTN needed) noexcept {
        if (needed <= out_capacity || needed > handshake_limit) { return EFI_BAD_BUFFER_SIZE; }
        UINT8* replacement{};
        const auto status = gBS->AllocatePool(EfiLoaderData, needed, reinterpret_cast<void**>(&replacement));
        if (EFI_ERROR(status)) { return status; }
        gBS->FreePool(out); out = replacement; out_capacity = needed;
        return EFI_SUCCESS;
    }
    EFI_STATUS handshake_step(UINT8* input, UINTN input_size) noexcept {
        UINTN produced = out_capacity;
        auto status = TlsDoHandshake(tls, input, input_size, out, &produced);
        if (status == EFI_BUFFER_TOO_SMALL) {
            status = grow(produced);
            if (EFI_ERROR(status)) { return report_tls_failure("TLS handshake output size", status); }
            // EDK2 drains pending output before consuming input on this retry.
            status = TlsDoHandshake(tls, input, input_size, out, &produced);
        }
        if (EFI_ERROR(status)) { return report_tls_failure("EDK2 TLS handshake", status); }
        if (produced > out_capacity) { return EFI_PROTOCOL_ERROR; }
        if (produced) {
            status = tcp->send(out, produced);
            if (EFI_ERROR(status)) { return report_tls_failure("TLS handshake transmit", status); }
        }
        return EFI_SUCCESS;
    }
    EFI_STATUS handshake() noexcept {
        auto status = handshake_step(nullptr, 0);
        if (EFI_ERROR(status)) { return status; }
        while (TlsInHandshake(tls)) {
            UINTN received{};
            status = tcp->receive(inbound, sizeof(inbound), received);
            if (status == EFI_CONNECTION_FIN) { status = EFI_PROTOCOL_ERROR; }
            if (EFI_ERROR(status)) { return report_tls_failure("TLS handshake receive", status); }
            if (!received || received > sizeof(inbound)) { return EFI_PROTOCOL_ERROR; }
            status = handshake_step(inbound, received);
            if (EFI_ERROR(status)) { return status; }
        }
        status = TlsCheckPeerVerification(tls);
        if (EFI_ERROR(status)) { return report_tls_failure("TLS peer/hostname verification result", status); }
        if (TlsGetVersion(tls) != 0x0303) { return report_tls_failure("TLS 1.2 negotiation", EFI_SECURITY_VIOLATION); }
        LOG_DEBUG_SERIAL("kernel_info TLS: EDK2 verified chain and hostname for %a", hostname);
        ready = true;
        return EFI_SUCCESS;
    }
    EFI_STATUS io_failure(const char* operation, INTN error) noexcept {
        LOG_DEBUG_SERIAL("kernel_info TLS: %a SSL error %d", operation, static_cast<int>(error));
        return fail(report_tls_failure(operation, error == error_ssl ? EFI_SECURITY_VIOLATION : EFI_PROTOCOL_ERROR));
    }
    void shutdown() noexcept {
        if (!ready || EFI_ERROR(fault)) { return; }
        UINTN produced = out_capacity;
        auto status = TlsCloseNotify(tls, out, &produced);
        if (status == EFI_BUFFER_TOO_SMALL && !EFI_ERROR(grow(produced))) {
            status = TlsCloseNotify(tls, out, &produced);
        }
        if (!EFI_ERROR(status) && produced && produced <= out_capacity) { (void)tcp->send(out, produced); }
        ready = false;
    }
};

tls_t::~tls_t() noexcept { (void)close(); }
EFI_STATUS tls_t::connect(tcp_t& tcp, const char* hostname) noexcept {
    if (m_state) { return EFI_ALREADY_STARTED; }
    const auto size = length(hostname, sizeof(state_t::hostname));
    if (!size || size == sizeof(state_t::hostname)) { return EFI_INVALID_PARAMETER; }
    void* memory{};
    auto status = gBS->AllocatePool(EfiLoaderData, sizeof(state_t), &memory);
    if (EFI_ERROR(status)) { return status; }
    m_state = new (memory) state_t;
    m_state->tcp = &tcp;
    CopyMem(m_state->hostname, hostname, size + 1);
    status = m_state->create();
    if (!EFI_ERROR(status)) { status = m_state->configure(); }
    if (!EFI_ERROR(status)) { status = m_state->handshake(); }
    if (EFI_ERROR(status)) { (void)close(); }
    return status;
}
EFI_STATUS tls_t::send(const void* data, UINTN size) noexcept {
    if (!m_state || !m_state->ready) { return EFI_NOT_STARTED; }
    auto& state = *m_state;
    if (EFI_ERROR(state.fault)) { return state.fault; }
    if (state.peer_closed) { return EFI_ABORTED; }
    if (!data && size) { return EFI_INVALID_PARAMETER; }
    const auto* bytes = static_cast<const UINT8*>(data);
    while (size) {
        const UINTN chunk = size < plaintext_max ? size : plaintext_max;
        const auto accepted = TlsWrite(state.tls, const_cast<UINT8*>(bytes), chunk);
        const auto error = accepted > 0 ? 0 : TlsGetError(state.tls, accepted);
        bool sent{};
        auto status = state.drain(sent);
        if (EFI_ERROR(status)) { return state.fail(status); }
        if (accepted > 0) {
            if (static_cast<UINTN>(accepted) > chunk) { return state.fail(EFI_PROTOCOL_ERROR); }
            bytes += accepted; size -= static_cast<UINTN>(accepted);
        } else if (error == error_want_read) {
            status = state.feed();
            if (EFI_ERROR(status)) { return state.fail(status); }
        } else if (error != error_want_write || !sent) {
            return state.io_failure("TlsWrite", error);
        }
        // WANT_READ/WRITE retries preserve the exact plaintext pointer and size.
    }
    return EFI_SUCCESS;
}
EFI_STATUS tls_t::receive(void* data, UINTN capacity, UINTN& received) noexcept {
    received = 0;
    if (!m_state || !m_state->ready) { return EFI_NOT_STARTED; }
    auto& state = *m_state;
    if (EFI_ERROR(state.fault)) { return state.fault; }
    if (!data || !capacity) { return EFI_INVALID_PARAMETER; }
    if (state.peer_closed) { return EFI_CONNECTION_FIN; }
    const auto wanted = capacity < plaintext_max ? capacity : plaintext_max;
    for (;;) {
        const auto amount = TlsRead(state.tls, data, wanted);
        const auto error = amount > 0 ? 0 : TlsGetError(state.tls, amount);
        bool sent{};
        auto status = state.drain(sent);
        if (EFI_ERROR(status)) { return state.fail(status); }
        if (amount > 0) {
            if (static_cast<UINTN>(amount) > wanted) { return state.fail(EFI_PROTOCOL_ERROR); }
            received = static_cast<UINTN>(amount);
            return EFI_SUCCESS;
        }
        if (error == error_closed) {
            state.peer_closed = true;
            LOG_DEBUG_SERIAL("kernel_info TLS: authenticated close_notify from %a", state.hostname);
            return EFI_CONNECTION_FIN;
        }
        if (error == error_want_read) {
            status = state.feed();
            if (EFI_ERROR(status)) { return state.fail(status); }
        } else if (error != error_want_write || !sent) {
            return state.io_failure("TlsRead", error);
        }
    }
}
EFI_STATUS tls_t::close() noexcept {
    if (m_state) { m_state->~state_t(); gBS->FreePool(m_state); m_state = nullptr; }
    return EFI_SUCCESS;
}
} // namespace efi_net
