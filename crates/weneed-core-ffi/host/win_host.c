// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "weneed_core.h"

_Static_assert(sizeof(void *) == 8, "Windows x64 required");
_Static_assert(sizeof(weneed_observation) == 40, "observation ABI");
_Static_assert(sizeof(weneed_observation_receipt) == 48, "observation receipt ABI");
_Static_assert(sizeof(weneed_status) == 80 && offsetof(weneed_status, phase) == 64, "status ABI");
_Static_assert(sizeof(weneed_stop_receipt) == 120 && offsetof(weneed_stop_receipt, tasks_started) == 64, "stop ABI");
_Static_assert(sizeof(weneed_session) == 48 && offsetof(weneed_session, socks_reply) == 36, "session ABI");

enum { IO_TIMEOUT_MS = 7000, WAIT_PROBE_MS = 150, FAST_STOP_US = 100000, MAX_PAYLOAD = 96 };

static SRWLOCK log_lock = SRWLOCK_INIT;
static LARGE_INTEGER clock_start, clock_frequency;
static unsigned log_sequence;

static void require(int ok, const char *expression, int line)
{
    if (!ok) {
        fprintf(stderr, "line %d: %s (Win32=%lu Winsock=%d)\n",
                line, expression, GetLastError(), WSAGetLastError());
        exit(EXIT_FAILURE);
    }
}
#define REQUIRE(expr) require(!!(expr), #expr, __LINE__)

static uint64_t timestamp_us(void)
{
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    return (uint64_t)(now.QuadPart - clock_start.QuadPart) * UINT64_C(1000000)
           / (uint64_t)clock_frequency.QuadPart;
}

static void log_event(const char *name, const char *fields, ...)
{
    AcquireSRWLockExclusive(&log_lock);
    printf("{\"seq\":%u,\"us\":%" PRIu64 ",\"pid\":%lu,\"event\":\"%s\"",
           ++log_sequence, timestamp_us(), GetCurrentProcessId(), name);
    va_list arguments;
    va_start(arguments, fields);
    vprintf(fields, arguments);
    va_end(arguments);
    puts("}");
    fflush(stdout);
    ReleaseSRWLockExclusive(&log_lock);
}

static void hex_bytes(const unsigned char *bytes, size_t length, char *hex)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t index = 0; index < length; ++index) {
        hex[2 * index] = digits[bytes[index] >> 4];
        hex[2 * index + 1] = digits[bytes[index] & 15];
    }
    hex[2 * length] = '\0';
}

static uint16_t local_port(SOCKET socket_fd)
{
    struct sockaddr_in address = {0};
    int length = sizeof(address);
    REQUIRE(getsockname(socket_fd, (struct sockaddr *)&address, &length) == 0);
    REQUIRE(address.sin_family == AF_INET && address.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    return ntohs(address.sin_port);
}

static struct sockaddr_in loopback(uint16_t port)
{
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return address;
}

static SOCKET reserve_port(void)
{
    SOCKET socket_fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    REQUIRE(socket_fd != INVALID_SOCKET);
    BOOL exclusive = TRUE;
    REQUIRE(setsockopt(socket_fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&exclusive, sizeof(exclusive)) == 0);
    struct sockaddr_in address = loopback(0);
    REQUIRE(bind(socket_fd, (const struct sockaddr *)&address, sizeof(address)) == 0);
    return socket_fd;
}

static void set_timeouts(SOCKET socket_fd)
{
    DWORD timeout = IO_TIMEOUT_MS;
    REQUIRE(setsockopt(socket_fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof(timeout)) == 0);
    REQUIRE(setsockopt(socket_fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeout, sizeof(timeout)) == 0);
}

static void send_all(SOCKET socket_fd, const unsigned char *data, int length)
{
    while (length > 0) {
        int sent = send(socket_fd, (const char *)data, length, 0);
        REQUIRE(sent > 0);
        data += sent;
        length -= sent;
    }
}

static void read_exact(SOCKET socket_fd, unsigned char *data, int length)
{
    while (length > 0) {
        int received = recv(socket_fd, (char *)data, length, 0);
        REQUIRE(received > 0);
        data += received;
        length -= received;
    }
}

/* The runner starts this mode in a separate process with its own raw log. */
static void run_peer(void)
{
    SOCKET listener = reserve_port();
    REQUIRE(listen(listener, 2) == 0);
    log_event("peer_ready", ",\"ip\":\"127.0.0.1\",\"port\":%u", (unsigned)local_port(listener));
    for (unsigned connection = 1; connection <= 2; ++connection) {
        struct sockaddr_in address = {0};
        int address_length = sizeof(address);
        SOCKET peer = accept(listener, (struct sockaddr *)&address, &address_length);
        REQUIRE(peer != INVALID_SOCKET);
        REQUIRE(address.sin_family == AF_INET && address.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
        set_timeouts(peer);
        unsigned char payload[MAX_PAYLOAD + 1];
        int size = 0;
        int close_code = 0;
        for (;;) {
            int count = recv(peer, (char *)payload + size, (int)sizeof(payload) - size, 0);
            if (count <= 0) {
                close_code = count == 0 ? 0 : WSAGetLastError();
                REQUIRE(close_code == 0 || close_code == WSAECONNRESET || close_code == WSAECONNABORTED);
                break;
            }
            send_all(peer, payload + size, count);
            size += count;
            REQUIRE(size <= MAX_PAYLOAD);
        }
        REQUIRE(size > 0);
        char hex[2 * MAX_PAYLOAD + 1];
        hex_bytes(payload, (size_t)size, hex);
        REQUIRE(closesocket(peer) == 0);
        log_event("peer_session", ",\"connection\":%u,\"client_port\":%u,\"received\":%d,\"sent\":%d,"
                  "\"received_hex\":\"%s\",\"close_code\":%d", connection,
                  (unsigned)ntohs(address.sin_port), size, size, hex, close_code);
    }
    REQUIRE(closesocket(listener) == 0);
}

typedef struct {
    weneed_create_fn *create;
    weneed_start_fn *start;
    weneed_get_status_fn *get_status;
    weneed_submit_observation_fn *submit_observation;
    weneed_take_observation_fn *take_observation;
    weneed_request_stop_fn *request_stop;
    weneed_wait_stopped_fn *wait_stopped;
    weneed_take_session_fn *take_session;
    weneed_release_fn *release;
} core_api;

static core_api load_exports(HMODULE module)
{
    core_api api = {0};
#define LOAD(name) do { \
    FARPROC address = GetProcAddress(module, "weneed_core_" #name); \
    REQUIRE(address != NULL); \
    _Static_assert(sizeof(api.name) == sizeof(address), "Windows function pointer layout"); \
    memcpy(&api.name, &address, sizeof(address)); \
} while (0)
    LOAD(create);
    LOAD(start);
    LOAD(get_status);
    LOAD(submit_observation);
    LOAD(take_observation);
    LOAD(request_stop);
    LOAD(wait_stopped);
    LOAD(take_session);
    LOAD(release);
#undef LOAD
    return api;
}

static void log_module(HMODULE module, const wchar_t *expected)
{
    wchar_t loaded[32768];
    DWORD length = GetModuleFileNameW(module, loaded, (DWORD)_countof(loaded));
    REQUIRE(length > 0 && length < _countof(loaded));
    REQUIRE(_wcsicmp(loaded, expected) == 0);
    int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, loaded, -1, NULL, 0, NULL, NULL);
    REQUIRE(size > 0);
    char *utf8 = malloc((size_t)size);
    char *escaped = malloc((size_t)size * 6);
    REQUIRE(utf8 != NULL && escaped != NULL);
    REQUIRE(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, loaded, -1, utf8, size, NULL, NULL) == size);
    char *output = escaped;
    for (const unsigned char *input = (const unsigned char *)utf8; *input != 0; ++input) {
        if (*input < 32) {
            REQUIRE(sprintf_s(output, 7, "\\u%04x", (unsigned)*input) == 6);
            output += 6;
        } else {
            if (*input == '\\' || *input == '"') {
                *output++ = '\\';
            }
            *output++ = (char)*input;
        }
    }
    *output = '\0';
    log_event("dll_loaded", ",\"path\":\"%s\",\"pointer_bits\":64", escaped);
    free(escaped);
    free(utf8);
}

typedef struct {
    weneed_handle generation;
    HANDLE entered, resume;
    volatile LONG calls;
    LONG hold_call;
} policy_context;

static int32_t __cdecl socket_policy(void *context, uint64_t generation, uint64_t attempt, uintptr_t borrowed)
{
    policy_context *policy = context;
    LONG call = InterlockedIncrement(&policy->calls);
    int type = 0;
    int length = sizeof(type);
    int valid = generation == policy->generation
        && getsockopt((SOCKET)borrowed, SOL_SOCKET, SO_TYPE, (char *)&type, &length) == 0
        && type == SOCK_STREAM;
    int held = call == policy->hold_call;
    log_event("callback_enter", ",\"generation\":%" PRIu64 ",\"attempt\":%" PRIu64
              ",\"call\":%ld,\"held\":%d,\"socket_valid\":%d,\"thread\":%lu",
              generation, attempt, call, held, valid, GetCurrentThreadId());
    DWORD gate_result = WAIT_OBJECT_0;
    if (held) {
        gate_result = SetEvent(policy->entered) ? WaitForSingleObject(policy->resume, IO_TIMEOUT_MS) : WAIT_FAILED;
    }
    int allow = valid && gate_result == WAIT_OBJECT_0;
    log_event("callback_returning", ",\"generation\":%" PRIu64 ",\"attempt\":%" PRIu64
              ",\"call\":%ld,\"allow\":%d,\"gate_result\":%lu", generation, attempt, call, allow, gate_result);
    return allow ? 0 : -1;
}

static weneed_status status(const core_api *api, weneed_handle handle, const char *event)
{
    weneed_status result;
    REQUIRE(api->get_status(handle, &result) == WENEED_OK);
    if (event != NULL) {
        log_event(event, ",\"generation\":%" PRIu64 ",\"source_epoch\":%" PRIu64
                  ",\"sequence\":%" PRIu64 ",\"path\":%" PRIu64 ",\"selection_version\":%" PRIu64
                  ",\"path_version\":%" PRIu64 ",\"resolver_version\":%" PRIu64 ",\"active_leases\":%" PRIu64
                  ",\"phase\":%u,\"socks_port\":%u,\"active_sessions\":%u,\"callbacks\":%u",
                  result.generation, result.source_epoch, result.accepted_sequence, result.selected_path,
                  result.selection_version, result.path_version, result.resolver_version, result.active_leases,
                  result.phase, result.socks_port, result.active_sessions, result.callbacks_in_flight);
    }
    return result;
}

static policy_context *start_core(const core_api *api, LONG hold_call, uint16_t *socks_port)
{
    policy_context *policy = calloc(1, sizeof(*policy));
    REQUIRE(policy != NULL);
    policy->hold_call = hold_call;
    policy->entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    policy->resume = CreateEventW(NULL, TRUE, FALSE, NULL);
    REQUIRE(policy->entered != NULL && policy->resume != NULL);
    SOCKET reservation = reserve_port();
    *socks_port = local_port(reservation);
    weneed_handle created = 0;
    REQUIRE(api->create(*socks_port, socket_policy, policy, &created) == WENEED_OK);
    policy->generation = created;
    weneed_status before = status(api, policy->generation, "prepared");
    REQUIRE(before.phase == WENEED_PREPARED && before.socks_port == 0);
    REQUIRE(closesocket(reservation) == 0);
    int32_t code = api->start(policy->generation);
    log_event("start_accepted", ",\"generation\":%" PRIu64 ",\"rc\":%d", policy->generation, code);
    REQUIRE(code == WENEED_OK);
    ULONGLONG deadline = GetTickCount64() + IO_TIMEOUT_MS;
    weneed_status running;
    do {
        running = status(api, policy->generation, NULL);
        REQUIRE(running.phase == WENEED_STARTING || running.phase == WENEED_RUNNING);
        REQUIRE(GetTickCount64() < deadline);
        if (running.phase == WENEED_STARTING) Sleep(1);
    } while (running.phase == WENEED_STARTING);
    running = status(api, policy->generation, "running");
    REQUIRE(running.phase == WENEED_RUNNING && running.socks_port == *socks_port);
    REQUIRE(running.selected_path == 0 && running.accepted_sequence == 0);
    return policy;
}

/* The host source uses the same loaded callback ingress for current and delayed notices. */
static int32_t notify(const core_api *api, weneed_handle handle, const weneed_observation *notice)
{
    int32_t code = api->submit_observation(handle, notice);
    log_event("observation_ingress", ",\"recipient\":%" PRIu64 ",\"generation\":%" PRIu64
              ",\"source_epoch\":%" PRIu64 ",\"sequence\":%" PRIu64 ",\"path\":%" PRIu64
              ",\"resolver_view\":%" PRIu64 ",\"rc\":%d", handle, notice->generation,
              notice->source_epoch, notice->sequence, notice->path_id, notice->resolver_view, code);
    return code;
}

static weneed_observation observe(const core_api *api, weneed_handle handle, uint64_t path, uint64_t view)
{
    const weneed_observation observation = {handle, status(api, handle, NULL).source_epoch, 1, path, view};
    REQUIRE(notify(api, handle, &observation) == WENEED_OK);
    weneed_observation_receipt receipt;
    ULONGLONG deadline = GetTickCount64() + IO_TIMEOUT_MS;
    int32_t code;
    while ((code = api->take_observation(handle, &receipt)) == WENEED_PENDING) {
        REQUIRE(GetTickCount64() < deadline);
        Sleep(1);
    }
    REQUIRE(code == WENEED_OK);
    log_event("observation_applied", ",\"generation\":%" PRIu64 ",\"source_epoch\":%" PRIu64
              ",\"sequence\":%" PRIu64 ",\"path\":%" PRIu64 ",\"resolver_view\":%" PRIu64
              ",\"rc\":%d,\"selection_changed\":%u", receipt.observation.generation,
              receipt.observation.source_epoch, receipt.observation.sequence, receipt.observation.path_id,
              receipt.observation.resolver_view, receipt.result, receipt.selection_changed);
    REQUIRE(memcmp(&observation, &receipt.observation, sizeof(observation)) == 0);
    REQUIRE(receipt.result == WENEED_OK && receipt.selection_changed == 1);
    return observation;
}

static SOCKET socks_request(uint16_t socks_port, uint16_t peer_port)
{
    SOCKET client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    REQUIRE(client != INVALID_SOCKET);
    set_timeouts(client);
    struct sockaddr_in address = loopback(socks_port);
    REQUIRE(connect(client, (const struct sockaddr *)&address, sizeof(address)) == 0);
    unsigned char greeting[] = {5, 1, 0};
    unsigned char method[2];
    send_all(client, greeting, sizeof(greeting));
    read_exact(client, method, sizeof(method));
    REQUIRE(method[0] == 5 && method[1] == 0);
    unsigned char request[] = {5, 1, 0, 1, 127, 0, 0, 1, (unsigned char)(peer_port >> 8), (unsigned char)peer_port};
    send_all(client, request, sizeof(request));
    return client;
}

static int exchange(SOCKET client, weneed_handle handle, uint16_t peer_port, unsigned round)
{
    unsigned char reply[10];
    read_exact(client, reply, 4);
    REQUIRE(reply[0] == 5 && reply[1] == 0 && reply[2] == 0 && reply[3] == 1);
    read_exact(client, reply + 4, 6);
    unsigned char sent[MAX_PAYLOAD], received[MAX_PAYLOAD];
    int size = snprintf((char *)sent, sizeof(sent), "stage22|pid=%lu|generation=%" PRIu64 "|round=%u",
                        GetCurrentProcessId(), handle, round);
    REQUIRE(size > 0 && size < (int)sizeof(sent));
    send_all(client, sent, size);
    read_exact(client, received, size);
    char send_hex[2 * MAX_PAYLOAD + 1], recv_hex[2 * MAX_PAYLOAD + 1];
    hex_bytes(sent, (size_t)size, send_hex);
    hex_bytes(received, (size_t)size, recv_hex);
    log_event("host_echo", ",\"generation\":%" PRIu64 ",\"round\":%u,\"client_port\":%u,\"target_port\":%u,"
              "\"socks_reply\":%u,\"sent_hex\":\"%s\",\"received_hex\":\"%s\"", handle, round,
              (unsigned)local_port(client), (unsigned)peer_port, (unsigned)reply[1], send_hex, recv_hex);
    REQUIRE(memcmp(sent, received, (size_t)size) == 0);
    return size;
}

static void request_stop(const core_api *api, weneed_handle handle, int repeat)
{
    uint64_t begin = timestamp_us();
    int32_t first = api->request_stop(handle);
    uint64_t after_first = timestamp_us();
    int32_t second = repeat ? api->request_stop(handle) : WENEED_OK;
    uint64_t after_second = timestamp_us();
    log_event("stop_request", ",\"generation\":%" PRIu64 ",\"ordinal\":1,\"rc\":%d,\"begin_us\":%" PRIu64
              ",\"duration_us\":%" PRIu64, handle, first, begin, after_first - begin);
    if (repeat) {
        log_event("stop_request", ",\"generation\":%" PRIu64 ",\"ordinal\":2,\"rc\":%d,\"begin_us\":%" PRIu64
                  ",\"duration_us\":%" PRIu64, handle, second, after_first, after_second - after_first);
        REQUIRE(second == WENEED_ALREADY_STOPPING && after_second - after_first < FAST_STOP_US);
    }
    REQUIRE(first == WENEED_OK && after_first - begin < FAST_STOP_US);
}

static void join_core(const core_api *api, weneed_handle handle, uint64_t tasks)
{
    weneed_stop_receipt result;
    int32_t code = api->wait_stopped(handle, IO_TIMEOUT_MS, &result);
    uint64_t end = timestamp_us();
    log_event("wait_returned", ",\"generation\":%" PRIu64 ",\"rc\":%d,\"end_us\":%" PRIu64, handle, code, end);
    REQUIRE(code == WENEED_OK);
    log_event("stop_completed", ",\"generation\":%" PRIu64 ",\"shutdown_us\":%" PRIu64
              ",\"phase\":%u,\"rc\":%d,\"clean\":%u,\"cleanup_failures\":%u,\"authority_stopped\":%u,"
              "\"active_leases\":%u,\"active_sessions\":%u,\"sockets\":%u,\"callbacks\":%u,"
              "\"listener_alive\":%u,\"owner_alive\":%u,\"workers\":%u,\"tasks_started\":%" PRIu64
              ",\"tasks_finished\":%" PRIu64 ",\"tasks_joined\":%" PRIu64 ",\"records_dropped\":%" PRIu64
              ",\"policy_calls\":%" PRIu64 ",\"connects_started\":%" PRIu64 ",\"direct_established\":%" PRIu64,
              result.generation, result.shutdown_us, result.phase, result.result, result.clean,
              result.cleanup_failures, result.authority_stopped, result.active_leases, result.active_sessions,
              result.sockets, result.callbacks_in_flight, result.listener_alive, result.owner_alive,
              result.worker_threads, result.tasks_started, result.tasks_finished, result.tasks_joined,
              result.records_dropped, result.policy_calls, result.connects_started, result.direct_established);
    REQUIRE(result.generation == handle && result.phase == WENEED_STOPPED && result.result == WENEED_OK);
    REQUIRE(result.clean == 1 && result.cleanup_failures == 0 && result.authority_stopped == 1);
    REQUIRE(result.active_leases == 0 && result.active_sessions == 0 && result.sockets == 0 && result.callbacks_in_flight == 0);
    REQUIRE(result.listener_alive == 0 && result.owner_alive == 0 && result.worker_threads == 0);
    REQUIRE(result.tasks_started == tasks && result.tasks_finished == tasks && result.tasks_joined == tasks);
    REQUIRE(result.records_dropped == 0 && result.policy_calls == tasks);
    REQUIRE(result.connects_started == 1 && result.direct_established == 1);
    weneed_stop_receipt cached;
    REQUIRE(api->wait_stopped(handle, 0, &cached) == WENEED_OK && memcmp(&result, &cached, sizeof(result)) == 0);
}

static weneed_session wait_session(const core_api *api, weneed_handle handle)
{
    weneed_session record;
    ULONGLONG deadline = GetTickCount64() + IO_TIMEOUT_MS;
    int32_t code;
    while ((code = api->take_session(handle, &record)) == WENEED_PENDING) {
        REQUIRE(GetTickCount64() < deadline);
        Sleep(1);
    }
    REQUIRE(code == WENEED_OK && record.generation == handle);
    log_event("core_session", ",\"generation\":%" PRIu64 ",\"session\":%" PRIu64 ",\"client_port\":%u,"
              "\"uploaded\":%" PRIu64 ",\"downloaded\":%" PRIu64 ",\"socks_reply\":%d,\"termination\":%u,\"close_error\":%u",
              record.generation, record.session_id, record.client_port, record.uploaded, record.downloaded,
              record.socks_reply, record.termination, record.close_error);
    return record;
}

static void expect_business(weneed_session record, uint16_t port, int size, unsigned termination)
{
    REQUIRE(record.client_port == port && record.termination == termination && record.socks_reply == 0);
    REQUIRE(record.uploaded == (uint64_t)size && record.downloaded == (uint64_t)size && record.close_error == 0);
}

static void release_core(const core_api *api, policy_context *policy)
{
    weneed_handle handle = policy->generation;
    int32_t code = api->release(handle);
    log_event("handle_release", ",\"generation\":%" PRIu64 ",\"rc\":%d", handle, code);
    REQUIRE(code == WENEED_OK);
    REQUIRE(CloseHandle(policy->entered) && CloseHandle(policy->resume));
    free(policy);
    log_event("context_freed", ",\"generation\":%" PRIu64, handle);
    weneed_status ignored;
    code = api->get_status(handle, &ignored);
    log_event("released_handle_check", ",\"generation\":%" PRIu64 ",\"rc\":%d", handle, code);
    REQUIRE(code == WENEED_UNKNOWN_HANDLE);
}

static weneed_observation first_generation(const core_api *api, uint16_t peer_port)
{
    uint16_t socks_port;
    policy_context *policy = start_core(api, 2, &socks_port);
    weneed_handle handle = policy->generation;
    weneed_observation late = observe(api, handle, 101, 11);
    ++late.sequence;
    log_event("late_notice_saved", ",\"generation\":%" PRIu64 ",\"source_epoch\":%" PRIu64
              ",\"sequence\":%" PRIu64 ",\"path\":%" PRIu64 ",\"resolver_view\":%" PRIu64,
              late.generation, late.source_epoch, late.sequence, late.path_id, late.resolver_view);
    SOCKET data = socks_request(socks_port, peer_port);
    int size = exchange(data, handle, peer_port, 1);
    uint16_t data_port = local_port(data);
    SOCKET held = socks_request(socks_port, peer_port);
    uint16_t held_port = local_port(held);
    log_event("held_request", ",\"generation\":%" PRIu64 ",\"client_port\":%u", handle, (unsigned)held_port);
    REQUIRE(WaitForSingleObject(policy->entered, IO_TIMEOUT_MS) == WAIT_OBJECT_0);
    weneed_status active = status(api, handle, "active_before_stop");
    REQUIRE(active.phase == WENEED_RUNNING && active.active_sessions == 2 && active.callbacks_in_flight == 1);
    REQUIRE(active.accepted_sequence == 1 && active.selected_path == 101 && active.active_leases >= 1);
    request_stop(api, handle, 1);

    weneed_stop_receipt result, sentinel;
    memset(&result, 0xa5, sizeof(result));
    memcpy(&sentinel, &result, sizeof(result));
    uint64_t begin = timestamp_us();
    int32_t code = api->wait_stopped(handle, WAIT_PROBE_MS, &result);
    uint64_t end = timestamp_us();
    int untouched = memcmp(&sentinel, &result, sizeof(result)) == 0;
    log_event("stop_wait_probe", ",\"generation\":%" PRIu64 ",\"rc\":%d,\"timeout_ms\":%u,"
              "\"begin_us\":%" PRIu64 ",\"end_us\":%" PRIu64 ",\"duration_us\":%" PRIu64 ",\"output_untouched\":%d",
              handle, code, (unsigned)WAIT_PROBE_MS, begin, end, end - begin, untouched);
    REQUIRE(code == WENEED_PENDING && untouched);
    weneed_status pending = status(api, handle, "active_while_stopping");
    REQUIRE(pending.phase == WENEED_STOPPING && pending.active_sessions >= 1 && pending.callbacks_in_flight == 1);
    code = api->release(handle);
    log_event("early_release", ",\"generation\":%" PRIu64 ",\"rc\":%d", handle, code);
    REQUIRE(code == WENEED_BUSY);
    REQUIRE(notify(api, handle, &late) == WENEED_BAD_STATE);
    log_event("open_callback_gate", ",\"generation\":%" PRIu64, handle);
    REQUIRE(SetEvent(policy->resume));
    join_core(api, handle, 2);
    REQUIRE(closesocket(data) == 0 && closesocket(held) == 0);

    weneed_session first = wait_session(api, handle);
    weneed_session second = wait_session(api, handle);
    weneed_session business = first.client_port == data_port ? first : second;
    weneed_session cancelled = first.client_port == data_port ? second : first;
    expect_business(business, data_port, size, WENEED_CANCELLED);
    REQUIRE(cancelled.client_port == held_port && cancelled.close_error == 0);
    REQUIRE((cancelled.termination == WENEED_CANCELLED && cancelled.socks_reply == -1)
            || ((cancelled.termination == WENEED_DISPATCH_STALE_CANDIDATE
                 || cancelled.termination == WENEED_DISPATCH_AUTHORITY_STOPPED) && cancelled.socks_reply == 1));
    REQUIRE(cancelled.uploaded == 0 && cancelled.downloaded == 0);
    REQUIRE(api->take_session(handle, &first) == WENEED_PENDING);
    release_core(api, policy);
    return late;
}

static void second_generation(const core_api *api, uint16_t peer_port, const weneed_observation *late)
{
    uint16_t socks_port;
    policy_context *policy = start_core(api, 0, &socks_port);
    weneed_handle handle = policy->generation;
    REQUIRE(handle > late->generation);
    observe(api, handle, 202, 22);
    weneed_status before = status(api, handle, "before_late");
    REQUIRE(before.phase == WENEED_RUNNING && before.selected_path == 202);
    REQUIRE(before.source_epoch == late->source_epoch && before.accepted_sequence < late->sequence);
    REQUIRE(notify(api, handle, late) == WENEED_STALE_GENERATION);
    weneed_observation_receipt unused;
    int32_t code = api->take_observation(handle, &unused);
    log_event("late_receipt_slot", ",\"generation\":%" PRIu64 ",\"rc\":%d", handle, code);
    REQUIRE(code == WENEED_PENDING);
    weneed_status after = status(api, handle, "after_late");
    REQUIRE(memcmp(&before, &after, sizeof(before)) == 0);
    SOCKET client = socks_request(socks_port, peer_port);
    int size = exchange(client, handle, peer_port, 2);
    uint16_t port = local_port(client);
    REQUIRE(shutdown(client, SD_SEND) == 0);
    unsigned char end;
    REQUIRE(recv(client, (char *)&end, 1, 0) == 0);
    REQUIRE(closesocket(client) == 0);
    expect_business(wait_session(api, handle), port, size, WENEED_DIRECTIONS_CLOSED);
    request_stop(api, handle, 0);
    join_core(api, handle, 1);
    weneed_session extra;
    REQUIRE(api->take_session(handle, &extra) == WENEED_PENDING);
    release_core(api, policy);
}

int wmain(int argc, wchar_t **argv)
{
    REQUIRE(QueryPerformanceFrequency(&clock_frequency) && QueryPerformanceCounter(&clock_start));
    WSADATA winsock;
    REQUIRE(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
    int echo_mode = argc == 2 && wcscmp(argv[1], L"--echo") == 0;
    if (echo_mode) {
        run_peer();
    } else {
        REQUIRE(argc == 4 && wcscmp(argv[1], L"--host") == 0);
        wchar_t *end;
        unsigned long port = wcstoul(argv[3], &end, 10);
        REQUIRE(*end == L'\0' && port > 0 && port <= UINT16_MAX);
        wchar_t full_path[32768];
        DWORD length = GetFullPathNameW(argv[2], (DWORD)_countof(full_path), full_path, NULL);
        REQUIRE(length > 0 && length < _countof(full_path));
        HMODULE dll = LoadLibraryExW(full_path, NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        REQUIRE(dll != NULL);
        log_module(dll, full_path);
        core_api api = load_exports(dll);
        weneed_observation late = first_generation(&api, (uint16_t)port);
        second_generation(&api, (uint16_t)port, &late);
        REQUIRE(FreeLibrary(dll));
        REQUIRE(GetModuleHandleW(full_path) == NULL);
        log_event("dll_unloaded", "");
    }
    REQUIRE(WSACleanup() == 0);
    log_event(echo_mode ? "peer_pass" : "host_pass", "");
    return EXIT_SUCCESS;
}
