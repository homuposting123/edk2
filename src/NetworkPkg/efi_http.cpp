/** @file
  Bounded HTTPS PDB client over firmware DNS/TCP and adapted EDK2 TLS/HTTP libraries.
  Request policy stays in the client; HTTP tokenization/framing uses DxeHttpLib.
  Reference: tianocore/edk2 b9d8871d3432048a47371e39f5b7413a40e4a774.
  Copyright (c) 2010 - 2018, Intel Corporation. All rights reserved.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "efi_http.hpp"
#include "efi_tls.hpp"
#include <shared_api.hpp>
#include <Protocol/Http.h>
extern "C" {
#include <Library/HttpLib.h>
#include <Library/BaseLib.h>
}
#include <new>

#define KI_HTTP_URL_CHARS 4096u
#define KI_HTTP_BUFFER_BYTES (32u * 1024u)
#define KI_HTTP_CHUNK_BYTES (4u * 1024u * 1024u)
#define KI_HTTP_REDIRECT_LIMIT 8u
#define KI_HTTP_TOTAL_SECONDS 600u

namespace efi_http {
namespace {
unsigned lower(unsigned c) noexcept { return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c; }
std::size_t length(const char* s, std::size_t bound) noexcept {
    std::size_t n{};
    if (s) { while (n < bound && s[n]) { ++n; } }
    return n;
}
EFI_STATUS report_http_failure(const char* operation, EFI_STATUS status) noexcept {
    LOG_DEBUG_SERIAL("kernel_info HTTPS: %a failed: %r", operation, status);
    return status;
}
void log_url(const char* url, std::size_t size) noexcept {
    constexpr std::size_t chunk_bytes = MAX_DEBUG_MESSAGE_LENGTH / 2;
    for (std::size_t offset = 0; offset < size; offset += chunk_bytes) {
        const auto remaining = size - offset;
        const auto count = remaining < chunk_bytes ? remaining : chunk_bytes;
        LOG_DEBUG_SERIAL("kernel_info HTTPS GET URL[%u]: %.*a", static_cast<unsigned>(offset),
                         static_cast<UINTN>(count), url + offset);
    }
}
bool equal(const char* a, const char* b) noexcept {
    if (!a || !b) { return false; }
    for (std::size_t i = 0; i < KI_HTTP_URL_CHARS; ++i) {
        if (lower(static_cast<unsigned char>(a[i])) != lower(static_cast<unsigned char>(b[i]))) { return false; }
        if (!a[i]) { return true; }
    }
    return false;
}
bool prefix(const char* text, const char* wanted) noexcept {
    while (*wanted) { if (lower(*text++) != lower(*wanted++)) { return false; } }
    return true;
}
int hex(unsigned c) noexcept {
    c = lower(c);
    return c >= '0' && c <= '9' ? static_cast<int>(c - '0') : c >= 'a' && c <= 'f' ? static_cast<int>(c - 'a' + 10) : -1;
}
bool append(char* out, std::size_t& at, const char* text, std::size_t count) noexcept {
    if (count >= KI_HTTP_URL_CHARS - at) { return false; }
    CopyMem(out + at, text, count);
    at += count;
    out[at] = 0;
    return true;
}

EFI_STATUS pdb_url(const kernel_info::image_identity_t& image, char* output) noexcept {
    if (!kernel_info::valid_identity(image)) { return EFI_INVALID_PARAMETER; }
    const char digits[] = "0123456789ABCDEF";
    const std::uint8_t order[] = {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15};
    char key[41];
    for (unsigned i = 0; i < 16; ++i) {
        key[i * 2] = digits[image.pdb_guid[order[i]] >> 4];
        key[i * 2 + 1] = digits[image.pdb_guid[order[i]] & 15];
    }
    unsigned end = 32;
    bool started{};
    for (int shift = 28; shift >= 0; shift -= 4) {
        const auto digit = (image.pdb_age >> shift) & 15;
        if (digit || started || !shift) { key[end++] = digits[digit]; started = true; }
    }
    key[end] = 0;
    const char base[] = "https://msdl.microsoft.com/download/symbols/";
    std::size_t at{};
    if (!append(output, at, base, sizeof(base) - 1)) { return EFI_BAD_BUFFER_SIZE; }
    for (unsigned copy = 0; copy < 2; ++copy) {
        for (const unsigned char* p = reinterpret_cast<const unsigned char*>(image.pdb_name); *p; ++p) {
            const bool plain = (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
                (*p >= '0' && *p <= '9') || *p == '.' || *p == '_' || *p == '-';
            char encoded[3] = {'%', digits[*p >> 4], digits[*p & 15]};
            if (!append(output, at, plain ? reinterpret_cast<const char*>(p) : encoded, plain ? 1 : 3)) {
                return EFI_BAD_BUFFER_SIZE;
            }
        }
        if (!copy && (!append(output, at, "/", 1) || !append(output, at, key, end) || !append(output, at, "/", 1))) {
            return EFI_BAD_BUFFER_SIZE;
        }
    }
    return EFI_SUCCESS;
}

// HTTPS URI authority is copied separately for Host and TLS hostname validation.
EFI_STATUS authority(const char* url, char (&host)[256], char (&header)[264], std::size_t& end, UINT16* remote_port = nullptr) noexcept {
    const auto size = length(url, KI_HTTP_URL_CHARS);
    if (size == KI_HTTP_URL_CHARS || !prefix(url, "https://")) { return EFI_SECURITY_VIOLATION; }
    end = 8;
    while (end < size && url[end] != '/' && url[end] != '?' && url[end] != '#') { ++end; }
    if (end == 8 || end - 8 >= sizeof(header)) { return EFI_INVALID_PARAMETER; }
    std::size_t name_end = 8;
    while (name_end < end && url[name_end] != ':') {
        const auto c = static_cast<unsigned char>(url[name_end]);
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.')) {
            return EFI_INVALID_PARAMETER;
        }
        ++name_end;
    }
    if (name_end == 8 || name_end - 8 >= sizeof(host)) { return EFI_INVALID_PARAMETER; }
    unsigned port = 443;
    if (name_end < end) {
        port = 0;
        if (name_end + 1 == end) { return EFI_INVALID_PARAMETER; }
        for (auto i = name_end + 1; i < end; ++i) {
            if (url[i] < '0' || url[i] > '9' || port > 6553) { return EFI_INVALID_PARAMETER; }
            port = port * 10 + url[i] - '0';
        }
        if (!port || port > 65535) { return EFI_INVALID_PARAMETER; }
    }
    for (std::size_t i = 0; i < size; ++i) {
        if (static_cast<unsigned char>(url[i]) <= 32 || static_cast<unsigned char>(url[i]) >= 127 || url[i] == '\\' || url[i] == '#') {
            return EFI_INVALID_PARAMETER;
        }
    }
    CopyMem(host, url + 8, name_end - 8);
    host[name_end - 8] = 0;
    CopyMem(header, url + 8, end - 8);
    header[end - 8] = 0;
    if (remote_port) { *remote_port = static_cast<UINT16>(port); }
    return EFI_SUCCESS;
}

// RFC 3986 dot-segment removal; keep URI paths case-sensitive and preserve queries.
EFI_STATUS normalize_url(char* url) noexcept {
    char host[256], header[264];
    std::size_t origin{};
    auto status = authority(url, host, header, origin);
    if (EFI_ERROR(status)) { return status; }
    if (url[origin] != '/') {
        const auto size = length(url, KI_HTTP_URL_CHARS);
        if (size + 1 >= KI_HTTP_URL_CHARS) { return EFI_BAD_BUFFER_SIZE; }
        CopyMem(url + origin + 1, url + origin, size - origin + 1);
        url[origin] = '/';
    }
    std::size_t input = origin, output = origin;
    while (url[input] && url[input] != '?') {
        unsigned dots{};
        if (url[input] == '/' && url[input + 1] == '.') {
            dots = url[input + 2] == '.' ? 2 : 1;
            const auto end = url[input + dots + 1];
            if (end && end != '/' && end != '?') { dots = 0; }
        }
        if (dots) {
            input += dots + 1;
            if (dots == 2) {
                while (output > origin && url[output - 1] != '/') { --output; }
                if (output > origin) { --output; }
            }
            if (!url[input] || url[input] == '?') { url[output++] = '/'; }
        } else {
            if (url[input] == '/') { url[output++] = url[input++]; }
            while (url[input] && url[input] != '/' && url[input] != '?') { url[output++] = url[input++]; }
        }
    }
    CopyMem(url + output, url + input, length(url + input, KI_HTTP_URL_CHARS - input) + 1);
    return EFI_SUCCESS;
}

EFI_STATUS redirect(const char* current, const char* location, char* output) noexcept {
    auto size = length(location, KI_HTTP_URL_CHARS);
    if (!size || size == KI_HTTP_URL_CHARS) { return EFI_HTTP_ERROR; }
    for (std::size_t i = 0; i < size; ++i) { if (location[i] == '#') { size = i; break; } }
    std::size_t at{};
    if (!size) {
        if (!append(output, at, current, length(current, KI_HTTP_URL_CHARS))) { return EFI_BAD_BUFFER_SIZE; }
    } else if (prefix(location, "https://")) {
        if (!append(output, at, location, size)) { return EFI_BAD_BUFFER_SIZE; }
    } else if (location[0] == '/' && location[1] == '/') {
        if (!append(output, at, "https:", 6) || !append(output, at, location, size)) { return EFI_BAD_BUFFER_SIZE; }
    } else {
        for (std::size_t i = 0; i < size && location[i] != '/' && location[i] != '?'; ++i) {
            if (location[i] == ':') { return EFI_SECURITY_VIOLATION; }
        }
        std::size_t origin = 8;
        while (current[origin] && current[origin] != '/' && current[origin] != '?') { ++origin; }
        std::size_t base = origin;
        if (location[0] != '/') {
            while (current[base] && current[base] != '?') { ++base; }
            if (location[0] != '?') { while (base > origin && current[base - 1] != '/') { --base; } }
        }
        if (!append(output, at, current, base) ||
            (base == origin && location[0] != '/' && !append(output, at, "/", 1)) || !append(output, at, location, size)) {
            return EFI_BAD_BUFFER_SIZE;
        }
    }
    return normalize_url(output);
}

const char* field(const EFI_HTTP_MESSAGE& message, const char* name, bool& duplicate) noexcept {
    const char* result{};
    for (UINTN i = 0; i < message.HeaderCount; ++i) {
        const auto& h = message.Headers[i];
        if (equal(h.FieldName, name)) {
            if (result) { duplicate = true; }
            result = h.FieldValue;
        }
    }
    return result;
}
// Validate the existing non-folded header policy before EDK2 tokenization.
// The caller reserves four reusable bytes after each NUL-terminated input line.
bool header_pair(char* line, EFI_HTTP_HEADER& header) noexcept {
    auto* colon = line;
    while (*colon && *colon != ':') {
        const auto c = static_cast<unsigned char>(*colon);
        const bool token = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
            (c >= 'a' && c <= 'z') || c == '!' || c == '#' || c == '$' || c == '%' ||
            c == '&' || c == '\'' || c == '*' || c == '+' || c == '-' || c == '.' ||
            c == '^' || c == '_' || c == '`' || c == '|' || c == '~';
        if (!token) { return false; }
        ++colon;
    }
    if (colon == line || *colon != ':') { return false; }
    auto* end = colon + 1;
    while (*end) {
        const auto c = static_cast<unsigned char>(*end);
        if ((c < 32 && c != '\t') || c == 127) { return false; }
        ++end;
    }
    CopyMem(end, "\r\n\r\n", 5);
    if (!HttpGetFieldNameAndValue(line, &header.FieldName, &header.FieldValue)) { return false; }
    while (end > header.FieldValue && (end[-1] == ' ' || end[-1] == '\t')) { --end; }
    *end = 0;
    return true;
}

bool content_length(const char* value, std::size_t& result) noexcept {
    if (!value) { return false; }
    while (*value == ' ' || *value == '\t') { ++value; }
    if (*value < '0' || *value > '9' || length(value, 33) > 32) { return false; }
    UINTN decoded{};
    CHAR8* end{};
    const auto status = AsciiStrDecimalToUintnS(value, &end, &decoded);
    if (EFI_ERROR(status)) { return false; }
    while (*end == ' ' || *end == '\t') { ++end; }
    result = decoded;
    return !*end && decoded && decoded <= EFI_HTTP_MAX_PDB_BYTES;
}

struct chunks_t {
    struct block_t { block_t* next; std::size_t used; std::uint8_t data[1]; };
    block_t *first{}, *last{};
    std::size_t size{};
    ~chunks_t() noexcept {
        while (first) { auto* next = first->next; gBS->FreePool(first); first = next; }
    }
    EFI_STATUS add(const std::uint8_t* data, std::size_t count) noexcept {
        if (count > EFI_HTTP_MAX_PDB_BYTES - size) { return EFI_BAD_BUFFER_SIZE; }
        while (count) {
            if (!last || last->used == KI_HTTP_CHUNK_BYTES) {
                block_t* next{};
                const auto status = gBS->AllocatePool(EfiLoaderData, offsetof(block_t, data) + KI_HTTP_CHUNK_BYTES,
                                                     reinterpret_cast<void**>(&next));
                if (EFI_ERROR(status)) { return status; }
                next->next = nullptr;
                next->used = 0;
                if (last) { last->next = next; } else { first = next; }
                last = next;
            }
            const auto available = KI_HTTP_CHUNK_BYTES - last->used;
            const auto n = count < available ? count : available;
            CopyMem(last->data + last->used, data, n);
            last->used += n;
            size += n;
            count -= n;
            data += n;
        }
        return EFI_SUCCESS;
    }
    EFI_STATUS finish(std::uint8_t*& result) noexcept {
        if (!size) { return EFI_COMPROMISED_DATA; }
        auto status = gBS->AllocatePool(EfiLoaderData, size, reinterpret_cast<void**>(&result));
        if (EFI_ERROR(status)) { return status; }
        std::size_t at{};
        for (auto* p = first; p; p = p->next) { CopyMem(result + at, p->data, p->used); at += p->used; }
        return EFI_SUCCESS;
    }
};

// EDK2 DxeHttpLib handles transfer framing; only the bounded storage sink is local.
struct chunked_t {
    chunks_t output;
    VOID* parser{};
    ~chunked_t() noexcept { if (parser) { HttpFreeMsgParser(parser); } }
    static EFI_STATUS EFIAPI append_body(HTTP_BODY_PARSE_EVENT event, CHAR8* bytes,
                                         UINTN count, VOID* context) noexcept {
        if (event != BodyParseEventOnData) { return EFI_SUCCESS; }
        return static_cast<chunked_t*>(context)->output.add(
            reinterpret_cast<const std::uint8_t*>(bytes), count);
    }
    EFI_STATUS initialize(const EFI_HTTP_MESSAGE& fields) noexcept {
        return HttpInitMsgParser(HttpMethodGet, HTTP_STATUS_200_OK, fields.HeaderCount,
                                 fields.Headers, append_body, this, &parser);
    }
    bool done() const noexcept { return HttpIsMessageComplete(parser); }
    EFI_STATUS consume(const std::uint8_t* bytes, std::size_t count) noexcept {
        return HttpParseMessageBody(parser, count,
                                   reinterpret_cast<CHAR8*>(const_cast<std::uint8_t*>(bytes)));
    }
};
} // namespace


struct client_t::state_t {
    efi_net::tcp_t tcp;
    efi_net::tls_t tls;
    EFI_EVENT total{};
    char urls[2][KI_HTTP_URL_CHARS];
    char hostname[256], host_header[264];
    std::uint8_t buffer[KI_HTTP_BUFFER_BYTES];
    char header_bytes[KI_HTTP_BUFFER_BYTES + 4]; // Reused DxeHttpLib CRLF terminator.
    EFI_HTTP_HEADER headers[128];
    UINTN first{}, last{}, header_used{}, header_count{};

    state_t() noexcept {} // Scratch bytes are filled before their lengths expose them.
    ~state_t() noexcept {
        close_connection();
        if (total) { gBS->CloseEvent(total); }
    }
    EFI_STATUS close_connection() noexcept {
        const auto tls_status = tls.close();
        const auto tcp_status = tcp.close();
        first = last = 0;
        return EFI_ERROR(tls_status) ? tls_status : tcp_status;
    }
    EFI_STATUS initialize() noexcept {
        EFI_TIME time{};
        if (!gRT || EFI_ERROR(gRT->GetTime(&time, nullptr)) || time.Year < 1970) {
            return report_http_failure("firmware clock validation", EFI_SECURITY_VIOLATION);
        }
        const auto status = gBS->CreateEvent(EVT_TIMER, TPL_CALLBACK, nullptr, nullptr, &total);
        return EFI_ERROR(status) ? report_http_failure("CreateEvent(HTTPS total timer)", status) : status;
    }
    EFI_STATUS next_byte(char& value) noexcept {
        if (first == last) {
            first = last = 0;
            const auto status = tls.receive(buffer, sizeof(buffer), last);
            if (EFI_ERROR(status)) { return status == EFI_CONNECTION_FIN ? EFI_END_OF_FILE : status; }
            if (!last || last > sizeof(buffer)) { return EFI_COMPROMISED_DATA; }
        }
        value = static_cast<char>(buffer[first++]);
        return EFI_SUCCESS;
    }
    EFI_STATUS read_line(char*& line) noexcept {
        const auto start = header_used;
        for (;;) {
            if (header_used == KI_HTTP_BUFFER_BYTES) { return EFI_BAD_BUFFER_SIZE; }
            char value{};
            auto status = next_byte(value);
            if (EFI_ERROR(status)) { return status; }
            if (!value || value == '\n') { return EFI_COMPROMISED_DATA; }
            if (value == '\r') {
                status = next_byte(value);
                if (EFI_ERROR(status)) { return status; }
                if (value != '\n') { return EFI_COMPROMISED_DATA; }
                header_bytes[header_used++] = 0;
                line = header_bytes + start;
                return EFI_SUCCESS;
            }
            header_bytes[header_used++] = value;
        }
    }
    EFI_STATUS response_headers(unsigned& code) noexcept {
        for (;;) {
            header_used = header_count = 0;
            char* line{};
            auto status = read_line(line);
            if (EFI_ERROR(status)) { return status; }
            if (length(line, sizeof(header_bytes)) < 12 ||
                (CompareMem(line, "HTTP/1.1 ", 9) && CompareMem(line, "HTTP/1.0 ", 9)) ||
                line[9] < '1' || line[9] > '9' || line[10] < '0' || line[10] > '9' ||
                line[11] < '0' || line[11] > '9' || (line[12] && line[12] != ' ')) {
                return EFI_COMPROMISED_DATA;
            }
            code = static_cast<unsigned>((line[9] - '0') * 100 + (line[10] - '0') * 10 + line[11] - '0');
            for (;;) {
                status = read_line(line);
                if (EFI_ERROR(status)) { return status; }
                if (!*line) { break; }
                if (header_count == sizeof(headers) / sizeof(*headers) || !header_pair(line, headers[header_count])) {
                    return EFI_COMPROMISED_DATA;
                }
                ++header_count;
            }
            if (code >= 200) { return EFI_SUCCESS; }
            if (code == 101) { return EFI_UNSUPPORTED; }
        }
    }
    EFI_STATUS request(const char* url, std::size_t origin) noexcept {
        static constexpr char begin[] = "GET ";
        static constexpr char middle[] = " HTTP/1.1\r\nHost: ";
        static constexpr char end[] =
            "\r\nConnection: close\r\nAccept-Encoding: identity\r\nUser-Agent: KernelInfo\r\n\r\n";
        const auto url_size = length(url, KI_HTTP_URL_CHARS);
        const auto host_size = length(host_header, sizeof(host_header));
        const auto path_size = url_size - origin;
        const bool slash = url[origin] != '/';
        const auto amount = sizeof(begin) - 1 + slash + path_size + sizeof(middle) - 1 + host_size + sizeof(end) - 1;
        if (amount > sizeof(buffer)) { return EFI_BAD_BUFFER_SIZE; }
        auto* out = buffer;
        CopyMem(out, begin, sizeof(begin) - 1); out += sizeof(begin) - 1;
        if (slash) { *out++ = '/'; }
        CopyMem(out, url + origin, path_size); out += path_size;
        CopyMem(out, middle, sizeof(middle) - 1); out += sizeof(middle) - 1;
        CopyMem(out, host_header, host_size); out += host_size;
        CopyMem(out, end, sizeof(end) - 1);
        return tls.send(buffer, amount);
    }
    EFI_STATUS read_body(void* output, UINTN capacity, UINTN& received) noexcept {
        received = 0;
        if (first != last) {
            received = last - first < capacity ? last - first : capacity;
            CopyMem(output, buffer + first, received);
            first += received;
            return EFI_SUCCESS;
        }
        const auto status = tls.receive(output, capacity, received);
        if (EFI_ERROR(status)) { return status == EFI_CONNECTION_FIN ? EFI_END_OF_FILE : status; }
        return received && received <= capacity ? EFI_SUCCESS : EFI_COMPROMISED_DATA;
    }
    EFI_STATUS body(const EFI_HTTP_MESSAGE& fields, std::uint8_t*& data, std::size_t& size) noexcept {
        bool duplicate{};
        const auto* encoding = field(fields, "Content-Encoding", duplicate);
        const auto* transfer = field(fields, "Transfer-Encoding", duplicate);
        const auto* amount = field(fields, "Content-Length", duplicate);
        if (duplicate) { return EFI_COMPROMISED_DATA; }
        if (encoding && !equal(encoding, "identity")) { return EFI_UNSUPPORTED; }
        if (transfer) {
            if (amount || !equal(transfer, "chunked")) { return EFI_UNSUPPORTED; }
            chunked_t decoder;
            const auto initialized = decoder.initialize(fields);
            if (EFI_ERROR(initialized)) { return initialized; }
            while (!decoder.done()) {
                UINTN received{};
                const auto status = read_body(buffer, sizeof(buffer), received);
                if (EFI_ERROR(status)) { return status; }
                const auto decoded = decoder.consume(buffer, received);
                if (EFI_ERROR(decoded)) { return decoded; }
            }
            const auto status = decoder.output.finish(data);
            if (!EFI_ERROR(status)) { size = decoder.output.size; }
            return status;
        }
        std::size_t wanted{};
        if (!content_length(amount, wanted)) { return EFI_BAD_BUFFER_SIZE; }
        auto status = gBS->AllocatePool(EfiLoaderData, wanted, reinterpret_cast<void**>(&data));
        if (EFI_ERROR(status)) { return status; }
        while (size < wanted) {
            const auto remaining = wanted - size;
            const auto requested = remaining < KI_HTTP_BUFFER_BYTES ? remaining : KI_HTTP_BUFFER_BYTES;
            UINTN received{};
            status = read_body(data + size, requested, received);
            if (EFI_ERROR(status)) { return status; }
            size += received;
        }
        return EFI_SUCCESS;
    }
    EFI_STATUS download(const kernel_info::image_identity_t& image, std::uint8_t*& data, std::size_t& size) noexcept {
        auto status = pdb_url(image, urls[0]);
        if (EFI_ERROR(status)) { return report_http_failure("symbol URL construction", status); }
        status = gBS->SetTimer(total, TimerRelative, static_cast<UINT64>(KI_HTTP_TOTAL_SECONDS) * 10000000);
        if (EFI_ERROR(status)) { return report_http_failure("SetTimer(HTTPS total)", status); }
        unsigned current{};
        for (unsigned attempt = 0; attempt <= KI_HTTP_REDIRECT_LIMIT; ++attempt) {
            std::size_t origin{};
            UINT16 port{};
            status = authority(urls[current], hostname, host_header, origin, &port);
            if (EFI_ERROR(status)) { return report_http_failure("HTTPS URL validation", status); }
            const auto url_size = length(urls[current], KI_HTTP_URL_CHARS);
            log_url(urls[current], url_size);
            status = close_connection();
            if (EFI_ERROR(status)) { return report_http_failure("connection teardown", status); }
            status = tcp.open(hostname, port, total);
            if (EFI_ERROR(status)) { return status; }
            status = tls.connect(tcp, hostname);
            if (EFI_ERROR(status)) { return report_http_failure("TLS configuration/handshake", status); }
            LOG_DEBUG_SERIAL("kernel_info HTTPS: verified TLS session for %a:%u", hostname, static_cast<unsigned>(port));
            status = request(urls[current], origin);
            if (EFI_ERROR(status)) { return report_http_failure("HTTPS request transmit", status); }
            unsigned code{};
            status = response_headers(code);
            if (EFI_ERROR(status)) { return report_http_failure("HTTP response headers", status); }
            EFI_HTTP_MESSAGE fields{};
            fields.HeaderCount = header_count;
            fields.Headers = headers;
            switch (code) {
            case 301: case 302: case 303: case 307: case 308: {
                bool duplicate{};
                const auto* location = field(fields, "Location", duplicate);
                status = duplicate ? EFI_COMPROMISED_DATA : redirect(urls[current], location, urls[current ^ 1]);
                if (EFI_ERROR(status)) { return report_http_failure("HTTPS redirect", status); }
                if (url_size == length(urls[current ^ 1], KI_HTTP_URL_CHARS) &&
                    !CompareMem(urls[current], urls[current ^ 1], url_size)) {
                    return report_http_failure("HTTPS redirect cycle", EFI_NO_MAPPING);
                }
                current ^= 1;
                break;
            }
            case 200:
                LOG_DEBUG_SERIAL("kernel_info HTTPS: HTTP 200; receiving PDB body");
                status = body(fields, data, size);
                return EFI_ERROR(status) ? report_http_failure("PDB response body", status) : status;
            case 404:
                LOG_DEBUG_SERIAL("kernel_info HTTPS: HTTP 404; PDB not found at the requested symbol-server URL");
                return EFI_NOT_FOUND;
            default:
                LOG_DEBUG_SERIAL("kernel_info HTTPS: unexpected HTTP status=%u", code);
                return EFI_HTTP_ERROR;
            }
        }
        return EFI_HTTP_ERROR;
    }
};

client_t::~client_t() noexcept {
    if (m_state) { m_state->~state_t(); gBS->FreePool(m_state); }
}
EFI_STATUS client_t::get_pdb(const kernel_info::image_identity_t& image, std::uint8_t*& data, std::size_t& size) noexcept {
    data = nullptr;
    size = 0;
    if (!kernel_info::valid_identity(image)) { return EFI_INVALID_PARAMETER; }
    if (!m_state) {
        void* memory{};
        auto status = gBS->AllocatePool(EfiLoaderData, sizeof(state_t), &memory);
        if (EFI_ERROR(status)) { return status; }
        m_state = new (memory) state_t{};
        status = m_state->initialize();
        if (EFI_ERROR(status)) {
            m_state->~state_t(); gBS->FreePool(m_state); m_state = nullptr;
            return report_http_failure("HTTPS initialization", status);
        }
    }
    auto status = m_state->download(image, data, size);
    const auto closed = m_state->close_connection();
    if (EFI_ERROR(closed)) {
        report_http_failure("connection teardown", closed);
        if (!EFI_ERROR(status)) { status = closed; }
    }
    gBS->SetTimer(m_state->total, TimerCancel, 0);
    if (EFI_ERROR(status)) {
        if (data) { gBS->FreePool(data); }
        data = nullptr; size = 0;
        LOG_DEBUG_SERIAL("kernel_info HTTPS download failed: %r", status);
    }
    return status;
}
} // namespace efi_http
