/** @file
  Loader-only IPv4 client adapted from EDK2 TcpIoCreateSocket/TcpIoConnect/
  TcpIoTransmit/TcpIoReceive and HttpDns4, with bounded token lifetimes.
  Reference: tianocore/edk2 b9d8871d3432048a47371e39f5b7413a40e4a774.

  Copyright (c) 2010 - 2018, Intel Corporation. All rights reserved.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "efi_tcp.hpp"
#include <shared_api.hpp>
extern "C" {
#include <Protocol/Tcp4.h>
#include <Protocol/Dns4.h>
#include <Protocol/Ip4Config2.h>
#include <Protocol/ServiceBinding.h>
}
#include <new>

namespace efi_net {
namespace {
EFI_GUID tcp_binding_guid = EFI_TCP4_SERVICE_BINDING_PROTOCOL_GUID;
EFI_GUID tcp_guid = EFI_TCP4_PROTOCOL_GUID;
EFI_GUID dns_binding_guid = EFI_DNS4_SERVICE_BINDING_PROTOCOL_GUID;
EFI_GUID dns_guid = EFI_DNS4_PROTOCOL_GUID;
EFI_GUID ip4_guid = EFI_IP4_CONFIG2_PROTOCOL_GUID;
constexpr UINT64 idle_ticks = 30ull * 10000000;
EFI_STATUS failure(const char* operation, EFI_STATUS status) noexcept {
    LOG_DEBUG_SERIAL("kernel_info network: %a failed: %r (0x%lx)", operation, status, status);
    return status;
}
bool ipv4_literal(const char* name, EFI_IPv4_ADDRESS& address) noexcept {
    EFI_IPv4_ADDRESS parsed{};
    for (unsigned part = 0; part < 4; ++part) {
        unsigned value{}, digits{};
        while (*name >= '0' && *name <= '9') {
            value = value * 10 + *name++ - '0';
            if (++digits > 3 || value > 255) { return false; }
        }
        if (!digits || (part < 3 ? *name++ != '.' : *name != 0)) { return false; }
        parsed.Addr[part] = static_cast<UINT8>(value);
    }
    address = parsed;
    return true;
}
} // namespace

struct tcp_t::state_t {
    EFI_HANDLE controller{}, tcp_child{}, dns_child{};
    EFI_SERVICE_BINDING_PROTOCOL *tcp_binding{}, *dns_binding{};
    EFI_TCP4_PROTOCOL* tcp{};
    EFI_DNS4_PROTOCOL* dns{};
    EFI_IP4_CONFIG2_PROTOCOL* ip4{};
    EFI_EVENT completion{}, idle{}, total{};
    volatile bool done{};
    bool tcp_opened{}, dns_opened{}, dns_pending{};
    EFI_STATUS terminal{EFI_SUCCESS};
    EFI_TCP4_COMPLETION_TOKEN* active_tcp{};
    EFI_TCP4_CONNECTION_TOKEN connection{};
    EFI_TCP4_IO_TOKEN io{};
    EFI_TCP4_TRANSMIT_DATA tx{};
    EFI_TCP4_RECEIVE_DATA rx{};
    EFI_DNS4_COMPLETION_TOKEN query{};
    EFI_IPv4_ADDRESS* dns_servers{};
    CHAR16 hostname[256];
    // Cancel is optional. Stage asynchronous I/O in owned memory so even a
    // provider refusing reset/destruction cannot retain a caller's buffer.
    UINT8 packet[32u * 1024u];
    state_t() noexcept {}

    static VOID EFIAPI notify(EFI_EVENT, VOID* context) {
        static_cast<state_t*>(context)->done = true;
    }
    EFI_STATUS deadline() noexcept {
        if (EFI_ERROR(terminal)) { return terminal; }
        const auto status = gBS->CheckEvent(total);
        if (status == EFI_SUCCESS) { terminal = EFI_TIMEOUT; }
        else if (status != EFI_NOT_READY) { terminal = status; }
        return terminal;
    }
    EFI_STATUS begin() noexcept {
        auto status = deadline();
        if (EFI_ERROR(status)) { return status; }
        done = false;
        status = gBS->SetTimer(idle, TimerRelative, idle_ticks);
        if (EFI_ERROR(status)) { terminal = status; }
        return status;
    }
    EFI_STATUS wait(bool resolving) noexcept {
        EFI_STATUS status = EFI_SUCCESS;
        while (!done) {
            status = deadline();
            if (EFI_ERROR(status)) { break; }
            status = gBS->CheckEvent(idle);
            if (status == EFI_SUCCESS) { status = EFI_TIMEOUT; break; }
            if (status != EFI_NOT_READY) { break; }
            status = resolving ? dns->Poll(dns) : tcp->Poll(tcp);
            // Poll timeout means a dropped packet; protocol retransmission and
            // our idle/total deadlines, not a new client retry, govern the token.
            if (EFI_ERROR(status) && status != EFI_NOT_READY && status != EFI_TIMEOUT) { break; }
        }
        if (done) {
            status = deadline();
            if (!EFI_ERROR(status)) { status = resolving ? query.Status : active_tcp->Status; }
        }
        gBS->SetTimer(idle, TimerCancel, 0);
        if (EFI_ERROR(status) && !done) {
            if (resolving) {
                dns->Cancel(dns, &query);
                if (!EFI_ERROR(dns->Configure(dns, nullptr))) { dns_pending = false; }
            } else {
                tcp->Cancel(tcp, active_tcp);
                if (!EFI_ERROR(tcp->Configure(tcp, nullptr))) { active_tcp = nullptr; }
            }
        }
        if (done) { if (resolving) { dns_pending = false; } else { active_tcp = nullptr; } }
        if (EFI_ERROR(status)) { terminal = status; }
        return status;
    }
    bool stop_dns() noexcept {
        if (dns) {
            if (dns_pending) { dns->Cancel(dns, &query); }
            if (!EFI_ERROR(dns->Configure(dns, nullptr))) { dns_pending = false; }
            if (dns_opened) {
                gBS->CloseProtocol(dns_child, &dns_guid, gImageHandle, controller);
                dns_opened = false;
            }
        }
        if (dns_child) {
            const auto status = dns_binding->DestroyChild(dns_binding, dns_child);
            if (EFI_ERROR(status)) { failure("DNS child destruction", status); return false; }
            dns_child = nullptr; dns = nullptr; dns_pending = false;
        }
        if (dns_pending) { return false; }
        if (query.RspData.H2AData) {
            if (query.RspData.H2AData->IpList) { gBS->FreePool(query.RspData.H2AData->IpList); }
            gBS->FreePool(query.RspData.H2AData);
            query.RspData.H2AData = nullptr;
        }
        if (dns_servers) { gBS->FreePool(dns_servers); dns_servers = nullptr; }
        return true;
    }
    bool shutdown() noexcept {
        bool stopped = stop_dns();
        terminal = EFI_NOT_STARTED;
        if (tcp) {
            if (active_tcp) { tcp->Cancel(tcp, active_tcp); }
            if (!EFI_ERROR(tcp->Configure(tcp, nullptr))) { active_tcp = nullptr; }
            if (tcp_opened) {
                gBS->CloseProtocol(tcp_child, &tcp_guid, gImageHandle, controller);
                tcp_opened = false;
            }
        }
        if (tcp_child) {
            const auto status = tcp_binding->DestroyChild(tcp_binding, tcp_child);
            if (EFI_ERROR(status)) { failure("TCP child destruction", status); stopped = false; }
            else { tcp_child = nullptr; tcp = nullptr; active_tcp = nullptr; }
        }
        if (!stopped || active_tcp || dns_pending) { return false; }
        if (completion) { gBS->CloseEvent(completion); completion = nullptr; }
        if (idle) { gBS->CloseEvent(idle); idle = nullptr; }
        return true;
    }
    EFI_STATUS select_controller(bool need_dns) noexcept {
        EFI_HANDLE* handles{};
        UINTN count{};
        auto status = gBS->LocateHandleBuffer(ByProtocol, &tcp_binding_guid, nullptr, &count, &handles);
        if (EFI_ERROR(status)) { return failure("locate TCP4 service binding", status); }
        for (UINTN i = 0; i < count; ++i) {
            if (EFI_ERROR(gBS->HandleProtocol(handles[i], &ip4_guid, reinterpret_cast<void**>(&ip4))) ||
                EFI_ERROR(gBS->HandleProtocol(handles[i], &tcp_binding_guid, reinterpret_cast<void**>(&tcp_binding)))) { continue; }
            if (need_dns && EFI_ERROR(gBS->HandleProtocol(handles[i], &dns_binding_guid, reinterpret_cast<void**>(&dns_binding)))) { continue; }
            controller = handles[i];
            break;
        }
        gBS->FreePool(handles);
        return controller ? EFI_SUCCESS : failure("select IPv4 TCP/DNS controller", EFI_NO_MAPPING);
    }
    EFI_STATUS resolve(EFI_IPv4_ADDRESS& address) noexcept {
        UINTN bytes{};
        auto status = ip4->GetData(ip4, Ip4Config2DataTypeDnsServer, &bytes, nullptr);
        if (status != EFI_BUFFER_TOO_SMALL || !bytes || bytes % sizeof(EFI_IPv4_ADDRESS)) {
            return failure("configured IPv4 DNS servers", EFI_ERROR(status) ? status : EFI_NOT_FOUND);
        }
        status = gBS->AllocatePool(EfiLoaderData, bytes, reinterpret_cast<void**>(&dns_servers));
        if (EFI_ERROR(status)) { return status; }
        status = ip4->GetData(ip4, Ip4Config2DataTypeDnsServer, &bytes, dns_servers);
        if (EFI_ERROR(status)) { return failure("IPv4 DNS server list", status); }
        status = dns_binding->CreateChild(dns_binding, &dns_child);
        if (EFI_ERROR(status)) { return failure("DNS CreateChild", status); }
        status = gBS->OpenProtocol(dns_child, &dns_guid, reinterpret_cast<void**>(&dns), gImageHandle, controller, EFI_OPEN_PROTOCOL_BY_DRIVER);
        if (EFI_ERROR(status)) { return failure("open DNS4 protocol", status); }
        dns_opened = true;
        if (!bytes || bytes % sizeof(EFI_IPv4_ADDRESS)) { return failure("IPv4 DNS server list size", EFI_COMPROMISED_DATA); }
        EFI_DNS4_CONFIG_DATA config{};
        config.DnsServerList = dns_servers;
        config.DnsServerListCount = bytes / sizeof(EFI_IPv4_ADDRESS);
        config.UseDefaultSetting = TRUE;
        config.EnableDnsCache = TRUE;
        config.Protocol = 17; // IANA UDP.
        status = dns->Configure(dns, &config);
        if (EFI_ERROR(status)) { return failure("DNS Configure(default IPv4)", status); }
        status = begin();
        if (EFI_ERROR(status)) { return status; }
        query.Event = completion; query.Status = EFI_NOT_READY;
        dns_pending = true;
        status = dns->HostNameToIp(dns, hostname, &query);
        if (EFI_ERROR(status)) { dns_pending = false; return failure("DNS HostNameToIp submission", status); }
        status = wait(true);
        if (EFI_ERROR(status)) { return failure("DNS HostNameToIp completion", status); }
        if (!query.RspData.H2AData || !query.RspData.H2AData->IpCount || !query.RspData.H2AData->IpList) { return EFI_COMPROMISED_DATA; }
        address = query.RspData.H2AData->IpList[0];
        if (!stop_dns()) { return EFI_DEVICE_ERROR; }
        LOG_DEBUG_SERIAL("kernel_info DNS4: resolved %u.%u.%u.%u", static_cast<unsigned>(address.Addr[0]), static_cast<unsigned>(address.Addr[1]), static_cast<unsigned>(address.Addr[2]), static_cast<unsigned>(address.Addr[3]));
        return EFI_SUCCESS;
    }
    EFI_STATUS connect(const char* name, UINT16 port, EFI_EVENT limit) noexcept {
        total = limit;
        UINTN length{};
        while (name[length]) {
            if (length + 1 == sizeof(hostname) / sizeof(hostname[0])) { return EFI_BAD_BUFFER_SIZE; }
            hostname[length] = static_cast<UINT8>(name[length]); ++length;
        }
        hostname[length] = 0;
        EFI_IPv4_ADDRESS remote{};
        const bool literal = ipv4_literal(name, remote);
        auto status = gBS->CreateEvent(EVT_NOTIFY_SIGNAL, TPL_NOTIFY, notify, this, &completion);
        if (EFI_ERROR(status)) { return status; }
        status = gBS->CreateEvent(EVT_TIMER, TPL_CALLBACK, nullptr, nullptr, &idle);
        if (EFI_ERROR(status)) { return status; }
        status = deadline();
        if (EFI_ERROR(status)) { return status; }
        status = select_controller(!literal);
        if (EFI_ERROR(status)) { return status; }
        if (!literal) { status = resolve(remote); if (EFI_ERROR(status)) { return status; } }
        status = tcp_binding->CreateChild(tcp_binding, &tcp_child);
        if (EFI_ERROR(status)) { return failure("TCP CreateChild", status); }
        status = gBS->OpenProtocol(tcp_child, &tcp_guid, reinterpret_cast<void**>(&tcp), gImageHandle, controller, EFI_OPEN_PROTOCOL_BY_DRIVER);
        if (EFI_ERROR(status)) { return failure("open TCP4 protocol", status); }
        tcp_opened = true;
        EFI_TCP4_CONFIG_DATA config{};
        config.TimeToLive = 255;
        config.AccessPoint.UseDefaultAddress = TRUE;
        config.AccessPoint.ActiveFlag = TRUE;
        config.AccessPoint.RemoteAddress = remote;
        config.AccessPoint.RemotePort = port;
        status = tcp->Configure(tcp, &config);
        if (EFI_ERROR(status)) { return failure("TCP Configure(default IPv4)", status); }
        status = begin();
        if (EFI_ERROR(status)) { return status; }
        connection.CompletionToken = {completion, EFI_NOT_READY};
        active_tcp = &connection.CompletionToken;
        status = tcp->Connect(tcp, &connection);
        if (EFI_ERROR(status)) { active_tcp = nullptr; return failure("TCP Connect submission", status); }
        status = wait(false);
        if (EFI_ERROR(status)) { return failure("TCP Connect completion", status); }
        LOG_DEBUG_SERIAL("kernel_info TCP4: connected to %u.%u.%u.%u:%u", static_cast<unsigned>(remote.Addr[0]), static_cast<unsigned>(remote.Addr[1]), static_cast<unsigned>(remote.Addr[2]), static_cast<unsigned>(remote.Addr[3]), static_cast<unsigned>(port));
        return EFI_SUCCESS;
    }
};

tcp_t::~tcp_t() noexcept { (void)close(); }
EFI_STATUS tcp_t::close() noexcept {
    if (!m_state) { return EFI_SUCCESS; }
    if (!m_state->shutdown()) {
        LOG_DEBUG_SERIAL("kernel_info network: provider refused child teardown; retaining callback state and I/O buffers");
        return EFI_DEVICE_ERROR;
    }
    m_state->~state_t(); gBS->FreePool(m_state); m_state = nullptr;
    return EFI_SUCCESS;
}
EFI_STATUS tcp_t::open(const char* hostname, UINT16 port, EFI_EVENT deadline) noexcept {
    const auto closed = close();
    if (EFI_ERROR(closed)) { return closed; }
    if (!hostname || !hostname[0] || !port || !deadline) { return EFI_INVALID_PARAMETER; }
    void* memory{};
    auto status = gBS->AllocatePool(EfiLoaderData, sizeof(state_t), &memory);
    if (EFI_ERROR(status)) { return status; }
    m_state = new (memory) state_t;
    status = m_state->connect(hostname, port, deadline);
    if (EFI_ERROR(status)) { (void)close(); }
    return status;
}
EFI_STATUS tcp_t::send(const void* data, UINTN size) noexcept {
    if (!m_state || !m_state->tcp) { return EFI_NOT_STARTED; }
    if (!data || !size) { return EFI_INVALID_PARAMETER; }
    auto& state = *m_state;
    auto* source = static_cast<const UINT8*>(data);
    while (size) {
        auto status = state.begin();
        if (EFI_ERROR(status)) { return status; }
        const auto amount = size < sizeof(state.packet) ? size : sizeof(state.packet);
        CopyMem(state.packet, source, amount);
        state.tx = {}; state.tx.Push = TRUE; state.tx.DataLength = static_cast<UINT32>(amount); state.tx.FragmentCount = 1;
        state.tx.FragmentTable[0] = {static_cast<UINT32>(amount), state.packet};
        state.io.CompletionToken = {state.completion, EFI_NOT_READY}; state.io.Packet.TxData = &state.tx;
        state.active_tcp = &state.io.CompletionToken;
        status = state.tcp->Transmit(state.tcp, &state.io);
        if (EFI_ERROR(status)) { state.active_tcp = nullptr; state.terminal = status; return failure("TCP Transmit submission", status); }
        status = state.wait(false);
        if (EFI_ERROR(status)) { return failure("TCP Transmit completion", status); }
        source += amount; size -= amount;
    }
    return EFI_SUCCESS;
}
EFI_STATUS tcp_t::receive(void* data, UINTN capacity, UINTN& received) noexcept {
    received = 0;
    if (!m_state || !m_state->tcp) { return EFI_NOT_STARTED; }
    if (!data || !capacity) { return EFI_INVALID_PARAMETER; }
    auto& state = *m_state;
    auto status = state.begin();
    if (EFI_ERROR(status)) { return status; }
    const auto amount = capacity < sizeof(state.packet) ? capacity : sizeof(state.packet);
    state.rx = {}; state.rx.DataLength = static_cast<UINT32>(amount); state.rx.FragmentCount = 1;
    state.rx.FragmentTable[0] = {static_cast<UINT32>(amount), state.packet};
    state.io.CompletionToken = {state.completion, EFI_NOT_READY}; state.io.Packet.RxData = &state.rx;
    state.active_tcp = &state.io.CompletionToken;
    status = state.tcp->Receive(state.tcp, &state.io);
    if (EFI_ERROR(status)) { state.active_tcp = nullptr; state.terminal = status; return failure("TCP Receive submission", status); }
    status = state.wait(false);
    if (EFI_ERROR(status)) { return status == EFI_CONNECTION_FIN ? status : failure("TCP Receive completion", status); }
    if (!state.rx.DataLength || state.rx.DataLength > amount) { state.terminal = EFI_COMPROMISED_DATA; return state.terminal; }
    received = state.rx.DataLength;
    CopyMem(data, state.packet, received);
    return EFI_SUCCESS;
}
} // namespace efi_net
