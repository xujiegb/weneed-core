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
_Static_assert(sizeof(weneed_packet) == 1504, "packet ABI");
_Static_assert(sizeof(weneed_packet_status) == 104 && offsetof(weneed_packet_status, phase) == 72, "status ABI");
_Static_assert(sizeof(weneed_packet_trace) == 1536 && offsetof(weneed_packet_trace, packet) == 28, "trace ABI");
_Static_assert(sizeof(weneed_stop_receipt) == 120, "legacy stop ABI");

enum { CAPACITY = 2, TRACE_CAPACITY = 128, DEADLINE_MS = 5000, STOP_WAIT_MS = 12000 };

static SRWLOCK log_lock = SRWLOCK_INIT;
static LARGE_INTEGER start_tick, frequency;
static unsigned sequence;

static void require(int ok, const char *expression, int line)
{
    if (!ok) {
        fprintf(stderr, "line %d: %s (Win32=%lu Winsock=%d)\n",
                line, expression, GetLastError(), WSAGetLastError());
        exit(EXIT_FAILURE);
    }
}
#define REQUIRE(expr) require(!!(expr), #expr, __LINE__)

static uint64_t now_us(void)
{
    LARGE_INTEGER tick;
    QueryPerformanceCounter(&tick);
    return (uint64_t)(tick.QuadPart - start_tick.QuadPart) * UINT64_C(1000000)
           / (uint64_t)frequency.QuadPart;
}

static void log_event(const char *event, const char *fields, ...)
{
    AcquireSRWLockExclusive(&log_lock);
    printf("{\"seq\":%u,\"us\":%" PRIu64 ",\"pid\":%lu,\"event\":\"%s\"",
           ++sequence, now_us(), GetCurrentProcessId(), event);
    va_list args;
    va_start(args, fields);
    vprintf(fields, args);
    va_end(args);
    puts("}");
    REQUIRE(fflush(stdout) == 0);
    ReleaseSRWLockExclusive(&log_lock);
}

static void hex_bytes(const uint8_t *bytes, size_t len, char hex[2 * WENEED_PACKET_MTU + 1])
{
    static const char digits[] = "0123456789abcdef";
    REQUIRE(len <= WENEED_PACKET_MTU);
    for (size_t i = 0; i < len; ++i) {
        hex[2 * i] = digits[bytes[i] >> 4];
        hex[2 * i + 1] = digits[bytes[i] & 15];
    }
    hex[2 * len] = '\0';
}

static struct sockaddr_in loopback(uint16_t port)
{
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    return address;
}

/* Independent process, with the same executable and no DLL loaded. A stop
 * file is published by the runner only after the host has exited. */
static void peer(void)
{
    SOCKET fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    REQUIRE(fd != INVALID_SOCKET);
    BOOL exclusive = TRUE;
    REQUIRE(setsockopt(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&exclusive, sizeof(exclusive)) == 0);
    DWORD timeout_ms = 100;
    REQUIRE(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout_ms, sizeof(timeout_ms)) == 0);
    struct sockaddr_in address = loopback(0);
    int address_len = sizeof(address);
    REQUIRE(bind(fd, (const struct sockaddr *)&address, sizeof(address)) == 0);
    REQUIRE(getsockname(fd, (struct sockaddr *)&address, &address_len) == 0);
    REQUIRE(address.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    log_event("peer_ready", ",\"ip\":\"127.0.0.1\",\"port\":%u", (unsigned)ntohs(address.sin_port));
    const ULONGLONG deadline = GetTickCount64() + 30000;
    unsigned datagram = 0;
    for (;;) {
        REQUIRE(GetTickCount64() < deadline);
        uint8_t buffer[WENEED_PACKET_MTU];
        struct sockaddr_in client;
        int client_len = sizeof(client);
        int count = recvfrom(fd, (char *)buffer, sizeof(buffer), 0, (struct sockaddr *)&client, &client_len);
        if (count == SOCKET_ERROR) {
            REQUIRE(WSAGetLastError() == WSAETIMEDOUT);
            if (GetFileAttributesW(L"peer.stop") != INVALID_FILE_ATTRIBUTES) {
                break;
            }
            continue;
        }
        REQUIRE(client.sin_family == AF_INET && client.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
        char hex[2 * WENEED_PACKET_MTU + 1];
        hex_bytes(buffer, (size_t)count, hex);
        log_event("peer_receive", ",\"datagram\":%u,\"client_port\":%u,\"len\":%d,\"hex\":\"%s\"",
                  ++datagram, (unsigned)ntohs(client.sin_port), count, hex);
        REQUIRE(sendto(fd, (const char *)buffer, count, 0, (const struct sockaddr *)&client, client_len) == count);
        log_event("peer_send", ",\"datagram\":%u,\"client_port\":%u,\"len\":%d,\"hex\":\"%s\"",
                  datagram, (unsigned)ntohs(client.sin_port), count, hex);
    }
    REQUIRE(closesocket(fd) == 0);
    log_event("peer_done", ",\"datagrams\":%u", datagram);
}

typedef struct {
    weneed_create_packet_fn *create_packet;
    weneed_start_fn *start;
    weneed_get_status_fn *get_status;
    weneed_get_packet_status_fn *get_packet_status;
    weneed_submit_packets_fn *submit_packets;
    weneed_take_packets_fn *take_packets;
    weneed_wait_packet_writable_fn *wait_packet_writable;
    weneed_take_packet_trace_fn *take_packet_trace;
    weneed_request_stop_fn *request_stop;
    weneed_wait_stopped_fn *wait_stopped;
    weneed_release_fn *release;
} core_api;

static core_api load_exports(HMODULE module)
{
    core_api api = {0};
#define LOAD(name) do { \
    FARPROC symbol = GetProcAddress(module, "weneed_core_" #name); \
    REQUIRE(symbol != NULL && sizeof(api.name) == sizeof(symbol)); \
    memcpy(&api.name, &symbol, sizeof(symbol)); \
} while (0)
    LOAD(create_packet);
    LOAD(start);
    LOAD(get_status);
    LOAD(get_packet_status);
    LOAD(submit_packets);
    LOAD(take_packets);
    LOAD(wait_packet_writable);
    LOAD(take_packet_trace);
    LOAD(request_stop);
    LOAD(wait_stopped);
    LOAD(release);
#undef LOAD
    return api;
}

static void put16(uint8_t *bytes, uint16_t value)
{
    bytes[0] = (uint8_t)(value >> 8);
    bytes[1] = (uint8_t)value;
}

static uint32_t sum16(const uint8_t *bytes, size_t size)
{
    uint32_t sum = 0;
    for (size_t i = 0; i < size; ++i) {
        sum += (uint32_t)bytes[i] << (i % 2 == 0 ? 8 : 0);
    }
    return sum;
}

static uint16_t finish_checksum(uint32_t sum)
{
    while (sum >> 16) {
        sum = (sum & 0xffffu) + (sum >> 16);
    }
    return (uint16_t)~sum;
}

static weneed_packet udp_packet(uint8_t id, uint16_t payload_len, uint16_t source_port, uint16_t peer_port)
{
    REQUIRE(payload_len > 0 && payload_len <= WENEED_PACKET_MTU - 28);
    weneed_packet packet = {0};
    packet.len = 28u + payload_len;
    uint8_t *ip = packet.bytes;
    ip[0] = 0x45;
    put16(ip + 2, (uint16_t)packet.len);
    put16(ip + 4, id);
    ip[6] = 0x40;
    ip[8] = 64;
    ip[9] = 17;
    const uint8_t addresses[] = {198, 18, 0, 23, 127, 0, 0, 1};
    memcpy(ip + 12, addresses, sizeof(addresses));
    put16(ip + 10, finish_checksum(sum16(ip, 20)));
    const uint16_t udp_len = (uint16_t)(payload_len + 8);
    uint8_t *udp = ip + 20;
    put16(udp, source_port);
    put16(udp + 2, peer_port);
    put16(udp + 4, udp_len);
    udp[8] = id;
    for (unsigned i = 1; i < payload_len; ++i) {
        udp[8 + i] = (uint8_t)(id * 29u + i * 17u);
    }
    const uint16_t checksum = finish_checksum(sum16(ip + 12, 8) + 17 + udp_len + sum16(udp, udp_len));
    put16(udp + 6, checksum == 0 ? 0xffffu : checksum);
    return packet;
}

static void log_packet(const char *event, const char *batch, weneed_handle handle, unsigned index,
                       const weneed_packet *packet)
{
    char hex[2 * WENEED_PACKET_MTU + 1];
    hex_bytes(packet->bytes, packet->len, hex);
    log_event(event, ",\"batch\":\"%s\",\"handle\":%" PRIu64 ",\"index\":%u,\"len\":%u,\"hex\":\"%s\"",
              batch, handle, index, packet->len, hex);
}

static void submit(const core_api *api, weneed_handle handle, uint64_t generation, const char *batch,
                   const weneed_packet *packets, uint32_t count, int32_t expected, uint32_t accepted)
{
    for (unsigned i = 0; i < count; ++i) {
        log_packet("host_input", batch, handle, i, &packets[i]);
    }
    uint32_t copied = UINT32_MAX;
    int32_t rc = api->submit_packets(handle, generation, packets, count, &copied);
    log_event("submit", ",\"batch\":\"%s\",\"handle\":%" PRIu64 ",\"generation\":%" PRIu64
              ",\"count\":%u,\"accepted\":%u,\"rc\":%d", batch, handle, generation, count, copied, rc);
    REQUIRE(rc == expected && copied == accepted);
}

static void receive(const core_api *api, weneed_handle handle, const char *batch, uint32_t expected, int32_t expected_rc)
{
    weneed_packet packets[CAPACITY];
    memset(packets, 0xa5, sizeof(packets));
    uint32_t count = UINT32_MAX;
    int32_t rc = api->take_packets(handle, handle, packets, CAPACITY, &count);
    log_event("take", ",\"batch\":\"%s\",\"handle\":%" PRIu64 ",\"capacity\":%u,\"count\":%u,\"rc\":%d",
              batch, handle, (unsigned)CAPACITY, count, rc);
    REQUIRE(rc == expected_rc && count == expected);
    for (unsigned i = 0; i < count; ++i) {
        log_packet("host_output", batch, handle, i, &packets[i]);
    }
    for (size_t i = count * sizeof(weneed_packet); i < sizeof(packets); ++i) {
        REQUIRE(((const uint8_t *)packets)[i] == 0xa5);
    }
}

static int32_t __cdecl policy(void *context, uint64_t generation, uint64_t attempt, uintptr_t borrowed)
{
    const weneed_handle *expected = context;
    REQUIRE(*expected == generation && attempt > 0);
    int kind = 0;
    int len = sizeof(kind);
    REQUIRE(getsockopt((SOCKET)borrowed, SOL_SOCKET, SO_TYPE, (char *)&kind, &len) == 0);
    REQUIRE(kind == SOCK_DGRAM);
    log_event("policy", ",\"handle\":%" PRIu64 ",\"attempt\":%" PRIu64 ",\"socket_type\":%d", generation, attempt, kind);
    return 0;
}

static weneed_packet_status packet_status(const core_api *api, weneed_handle handle)
{
    weneed_packet_status state = {0};
    REQUIRE(api->get_packet_status(handle, handle, &state) == WENEED_OK);
    REQUIRE(state.generation == handle && state.capacity == CAPACITY && state.reserved == 0);
    return state;
}

static void log_status(const char *label, weneed_packet_status s)
{
    log_event("packet_status", ",\"label\":\"%s\",\"handle\":%" PRIu64 ",\"phase\":%u,\"capacity\":%u,"
              "\"ingress\":%u,\"egress\":%u,\"ingress_peak\":%u,\"egress_peak\":%u,\"waiters\":%u,"
              "\"accepted\":%" PRIu64 ",\"received\":%" PRIu64 ",\"queued\":%" PRIu64 ",\"returned\":%" PRIu64
              ",\"ingress_discarded\":%" PRIu64 ",\"egress_discarded\":%" PRIu64 ",\"stalls\":%" PRIu64 ",\"trace_dropped\":%" PRIu64,
              label, s.generation, s.phase, s.capacity, s.ingress_depth, s.egress_depth, s.ingress_peak, s.egress_peak,
              s.writable_waiters, s.accepted, s.core_received, s.core_queued, s.returned, s.ingress_discarded,
              s.egress_discarded, s.egress_stalls, s.trace_dropped);
}

static weneed_status core_status(const core_api *api, weneed_handle handle, const char *label)
{
    weneed_status s = {0};
    REQUIRE(api->get_status(handle, &s) == WENEED_OK);
    REQUIRE(s.generation == handle && s.socks_port == 0);
    log_event("core_status", ",\"label\":\"%s\",\"handle\":%" PRIu64 ",\"phase\":%u,\"socks_port\":%u,"
              "\"epoch\":%" PRIu64 ",\"sequence\":%" PRIu64 ",\"path\":%" PRIu64 ",\"leases\":%" PRIu64
              ",\"selection_version\":%" PRIu64 ",\"path_version\":%" PRIu64 ",\"resolver_version\":%" PRIu64
              ",\"active_sessions\":%u,\"callbacks\":%u", label, handle, s.phase, s.socks_port, s.source_epoch,
              s.accepted_sequence, s.selected_path, s.active_leases, s.selection_version, s.path_version,
              s.resolver_version, s.active_sessions, s.callbacks_in_flight);
    return s;
}

static weneed_handle create(const core_api *api, weneed_handle *context)
{
    weneed_handle handle = 0;
    int32_t rc = api->create_packet(CAPACITY, TRACE_CAPACITY, policy, context, &handle);
    log_event("create", ",\"handle\":%" PRIu64 ",\"rc\":%d,\"capacity\":%u,\"trace_capacity\":%u",
              handle, rc, (unsigned)CAPACITY, (unsigned)TRACE_CAPACITY);
    REQUIRE(rc == WENEED_OK && handle != 0);
    *context = handle;
    return handle;
}

static void start(const core_api *api, weneed_handle handle)
{
    int32_t rc = api->start(handle);
    log_event("start", ",\"handle\":%" PRIu64 ",\"rc\":%d", handle, rc);
    REQUIRE(rc == WENEED_OK);
    const ULONGLONG deadline = GetTickCount64() + DEADLINE_MS;
    weneed_packet_status s;
    while ((s = packet_status(api, handle)).phase != WENEED_PACKET_READY) {
        REQUIRE(s.phase == WENEED_PACKET_NOT_READY && GetTickCount64() < deadline);
        Sleep(1);
    }
    log_status("ready", s);
    const weneed_status core = core_status(api, handle, "ready");
    REQUIRE(core.phase == WENEED_RUNNING && core.source_epoch == 1 && core.selected_path == 1);
}

static void await_egress(const core_api *api, weneed_handle handle, const char *label, uint64_t stalls)
{
    const ULONGLONG deadline = GetTickCount64() + DEADLINE_MS;
    for (;;) {
        weneed_packet_status s = packet_status(api, handle);
        REQUIRE(s.phase == WENEED_PACKET_READY && GetTickCount64() < deadline);
        if (s.egress_depth == CAPACITY && s.egress_stalls >= stalls) {
            log_status(label, s);
            return;
        }
        Sleep(1);
    }
}

static void saturate_egress(const core_api *api, weneed_handle handle, uint16_t source, uint16_t port,
                            uint8_t first_id, const char *pair, const char *third, const char *blocked)
{
    const uint64_t stalls = packet_status(api, handle).egress_stalls;
    const weneed_packet first[] = {udp_packet(first_id, 11, source, port), udp_packet((uint8_t)(first_id + 1), 22, source, port)};
    submit(api, handle, handle, pair, first, 2, WENEED_OK, 2);
    await_egress(api, handle, pair, stalls);
    const weneed_packet pending = udp_packet((uint8_t)(first_id + 2), 33, source, port);
    submit(api, handle, handle, third, &pending, 1, WENEED_OK, 1);
    await_egress(api, handle, blocked, stalls + 1);
    REQUIRE(packet_status(api, handle).ingress_depth == 0);
}

static void wait_writable(const core_api *api, weneed_handle handle, const char *label, uint32_t ms, int32_t expected)
{
    log_event("wait_call", ",\"label\":\"%s\",\"handle\":%" PRIu64 ",\"timeout_ms\":%u", label, handle, ms);
    const uint64_t begin = now_us();
    int32_t rc = api->wait_packet_writable(handle, handle, ms);
    log_event("wait_return", ",\"label\":\"%s\",\"handle\":%" PRIu64 ",\"rc\":%d,\"elapsed_us\":%" PRIu64,
              label, handle, rc, now_us() - begin);
    REQUIRE(rc == expected);
}

static void pressure(const core_api *api, weneed_handle handle, uint16_t source, uint16_t port)
{
    saturate_egress(api, handle, source, port, 21, "pressure_fill", "pressure_pending", "pressure_blocked");
    weneed_packet packets[] = {udp_packet(31, 19, source, port), udp_packet(32, 77, source, port), udp_packet(33, 159, source, port)};
    submit(api, handle, handle, "partial", packets, 3, WENEED_BACKPRESSURE, 2);
    for (unsigned i = 0; i < CAPACITY; ++i) {
        memset(packets[i].bytes, 0xa5, sizeof(packets[i].bytes));
        log_packet("host_reuse", "partial", handle, i, &packets[i]);
    }
    const weneed_packet_status full = packet_status(api, handle);
    log_status("both_full", full);
    REQUIRE(full.ingress_depth == CAPACITY && full.egress_depth == CAPACITY);
    submit(api, handle, handle, "zero_prefix", &packets[2], 1, WENEED_BACKPRESSURE, 0);
    wait_writable(api, handle, "timeout", 45, WENEED_PENDING);
    receive(api, handle, "unblock", 2, WENEED_OK);
    wait_writable(api, handle, "resume", DEADLINE_MS, WENEED_OK);
    submit(api, handle, handle, "retry", &packets[2], 1, WENEED_OK, 1);
    await_egress(api, handle, "recovery_first", 0);
    receive(api, handle, "recovery_first", 2, WENEED_OK);
    await_egress(api, handle, "recovery_last", 0);
    receive(api, handle, "recovery_last", 2, WENEED_OK);
    receive(api, handle, "after_recovery", 0, WENEED_PENDING);
}

typedef struct {
    const core_api *api;
    weneed_handle handle;
} waiter_args;

static DWORD WINAPI waiting_thread(void *context)
{
    const waiter_args *args = context;
    wait_writable(args->api, args->handle, "stop", STOP_WAIT_MS, WENEED_BAD_STATE);
    return 0;
}

static void request_stop(const core_api *api, weneed_handle handle)
{
    log_event("stop_call", ",\"handle\":%" PRIu64, handle);
    int32_t rc = api->request_stop(handle);
    log_event("stop_return", ",\"handle\":%" PRIu64 ",\"rc\":%d", handle, rc);
    REQUIRE(rc == WENEED_OK);
}

static void trace(const core_api *api, weneed_handle handle)
{
    for (;;) {
        weneed_packet_trace event;
        int32_t rc = api->take_packet_trace(handle, handle, &event);
        if (rc == WENEED_PENDING) {
            break;
        }
        REQUIRE(rc == WENEED_OK);
        char hex[2 * WENEED_PACKET_MTU + 1];
        hex_bytes(event.packet.bytes, event.packet.len, hex);
        log_event("core_trace", ",\"handle\":%" PRIu64 ",\"trace_seq\":%" PRIu64 ",\"kind\":%u,\"detail\":%d,"
                  "\"ingress\":%u,\"egress\":%u,\"waiters\":%u,\"len\":%u,\"hex\":\"%s\"", handle, event.sequence,
                  event.event, event.detail, event.ingress_depth, event.egress_depth, event.writable_waiters,
                  event.packet.len, hex);
    }
    log_event("trace_drained", ",\"handle\":%" PRIu64, handle);
}

static void join_and_release(const core_api *api, weneed_handle handle)
{
    weneed_stop_receipt s = {0};
    int32_t rc = api->wait_stopped(handle, DEADLINE_MS, &s);
    log_event("join", ",\"handle\":%" PRIu64 ",\"generation\":%" PRIu64 ",\"rc\":%d,\"result\":%d,\"phase\":%u,"
              "\"clean\":%u,\"failures\":%u,\"fenced\":%u,\"leases\":%u,\"sessions\":%u,\"sockets\":%u,\"callbacks\":%u,"
              "\"listener\":%u,\"owner\":%u,\"workers\":%u,\"tasks_started\":%" PRIu64 ",\"tasks_finished\":%" PRIu64
              ",\"tasks_joined\":%" PRIu64 ",\"records_dropped\":%" PRIu64 ",\"policy_calls\":%" PRIu64
              ",\"connects_started\":%" PRIu64 ",\"shutdown_us\":%" PRIu64, handle, s.generation, rc, s.result, s.phase,
              s.clean, s.cleanup_failures, s.authority_stopped, s.active_leases, s.active_sessions, s.sockets, s.callbacks_in_flight,
              s.listener_alive, s.owner_alive, s.worker_threads, s.tasks_started, s.tasks_finished, s.tasks_joined,
              s.records_dropped, s.policy_calls, s.connects_started, s.shutdown_us);
    REQUIRE(rc == WENEED_OK && s.generation == handle && s.result == WENEED_OK && s.phase == WENEED_STOPPED && s.clean == 1);
    log_status("closed", packet_status(api, handle));
    trace(api, handle);
    rc = api->release(handle);
    log_event("release", ",\"handle\":%" PRIu64 ",\"rc\":%d", handle, rc);
    REQUIRE(rc == WENEED_OK);
    weneed_packet_status after = {0};
    rc = api->get_packet_status(handle, handle, &after);
    log_event("released_lookup", ",\"handle\":%" PRIu64 ",\"rc\":%d", handle, rc);
    REQUIRE(rc == WENEED_UNKNOWN_HANDLE && after.generation == 0);
}

static weneed_handle first_generation(const core_api *api, uint16_t port)
{
    enum { SOURCE = 20001 };
    weneed_handle callback_context;
    const weneed_handle handle = create(api, &callback_context);
    log_status("before_start", packet_status(api, handle));
    const weneed_packet early[] = {udp_packet(1, 15, SOURCE, port), udp_packet(2, 34, SOURCE, port)};
    submit(api, handle, handle, "early", early, 2, WENEED_NOT_READY, 0);
    receive(api, handle, "early", 0, WENEED_NOT_READY);
    start(api, handle);
    receive(api, handle, "empty_ready", 0, WENEED_PENDING);
    weneed_packet invalid[] = {udp_packet(3, 16, SOURCE, port), udp_packet(4, 18, SOURCE, port)};
    invalid[1].bytes[0] = 0x65;
    submit(api, handle, handle, "invalid", invalid, 2, WENEED_INVALID_ARGUMENT, 0);
    const weneed_packet initial[] = {udp_packet(11, 5, SOURCE, port), udp_packet(12, 1472, SOURCE, port)};
    submit(api, handle, handle, "ready", initial, 2, WENEED_OK, 2);
    await_egress(api, handle, "ready_outputs", 0);
    receive(api, handle, "ready", 2, WENEED_OK);
    pressure(api, handle, SOURCE, port);

    saturate_egress(api, handle, SOURCE, port, 41, "stop_fill", "stop_pending", "stop_blocked");
    const weneed_packet to_cancel[] = {udp_packet(51, 51, SOURCE, port), udp_packet(52, 52, SOURCE, port)};
    submit(api, handle, handle, "cancel", to_cancel, 2, WENEED_OK, 2);
    waiter_args args = {api, handle};
    HANDLE waiter = CreateThread(NULL, 0, waiting_thread, &args, 0, NULL);
    REQUIRE(waiter != NULL);
    const ULONGLONG deadline = GetTickCount64() + DEADLINE_MS;
    weneed_packet_status s;
    while ((s = packet_status(api, handle)).writable_waiters != 1) {
        REQUIRE(s.ingress_depth == CAPACITY && GetTickCount64() < deadline);
        Sleep(1);
    }
    log_status("stop_waiter_registered", s);
    REQUIRE(s.ingress_depth == CAPACITY && s.egress_depth == CAPACITY);
    int32_t rc = api->release(handle);
    log_event("release_while_waiting", ",\"handle\":%" PRIu64 ",\"rc\":%d", handle, rc);
    REQUIRE(rc == WENEED_BUSY);
    request_stop(api, handle);
    REQUIRE(WaitForSingleObject(waiter, DEADLINE_MS) == WAIT_OBJECT_0);
    DWORD waiter_exit = 1;
    REQUIRE(GetExitCodeThread(waiter, &waiter_exit) && waiter_exit == 0 && CloseHandle(waiter));
    log_event("waiter_join", ",\"handle\":%" PRIu64 ",\"exit\":%lu", handle, waiter_exit);
    receive(api, handle, "after_stop", 0, WENEED_BAD_STATE);
    join_and_release(api, handle);
    return handle;
}

static void second_generation(const core_api *api, weneed_handle old, uint16_t port)
{
    enum { SOURCE = 20002 };
    weneed_handle callback_context;
    const weneed_handle handle = create(api, &callback_context);
    REQUIRE(handle > old);
    start(api, handle);
    const weneed_status before = core_status(api, handle, "before_late");
    const weneed_packet_status packets_before = packet_status(api, handle);
    log_status("before_late", packets_before);
    const weneed_packet late = udp_packet(61, 61, SOURCE, port);
    submit(api, handle, old, "late", &late, 1, WENEED_STALE_GENERATION, 0);
    const weneed_status after = core_status(api, handle, "after_late");
    const weneed_packet_status packets_after = packet_status(api, handle);
    log_status("after_late", packets_after);
    REQUIRE(memcmp(&before, &after, sizeof(before)) == 0);
    REQUIRE(memcmp(&packets_before, &packets_after, sizeof(packets_before)) == 0);
    const weneed_packet packets[] = {udp_packet(71, 17, SOURCE, port), udp_packet(72, 341, SOURCE, port)};
    submit(api, handle, handle, "new", packets, 2, WENEED_OK, 2);
    await_egress(api, handle, "new_outputs", 0);
    receive(api, handle, "new", 2, WENEED_OK);
    receive(api, handle, "new_empty", 0, WENEED_PENDING);
    request_stop(api, handle);
    join_and_release(api, handle);
}

static void host(const wchar_t *dll, uint16_t port)
{
    HMODULE module = LoadLibraryExW(dll, NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    REQUIRE(module != NULL);
    wchar_t loaded[MAX_PATH], expected[MAX_PATH];
    const DWORD loaded_len = GetModuleFileNameW(module, loaded, MAX_PATH);
    const DWORD expected_len = GetFullPathNameW(dll, MAX_PATH, expected, NULL);
    REQUIRE(loaded_len > 0 && loaded_len < MAX_PATH && loaded_len == expected_len && _wcsicmp(loaded, expected) == 0);
    log_event("dll_load", ",\"path_match\":true,\"peer_port\":%u", (unsigned)port);
    const core_api api = load_exports(module);
    const weneed_handle old = first_generation(&api, port);
    second_generation(&api, old, port);
    REQUIRE(FreeLibrary(module));
    log_event("dll_unload", ",\"rc\":0");
}

int wmain(int argc, wchar_t **argv)
{
    REQUIRE(QueryPerformanceCounter(&start_tick) && QueryPerformanceFrequency(&frequency));
    WSADATA data;
    REQUIRE(WSAStartup(MAKEWORD(2, 2), &data) == 0);
    if (argc == 2 && wcscmp(argv[1], L"--peer") == 0) {
        peer();
    } else {
        REQUIRE(argc == 4 && wcscmp(argv[1], L"--host") == 0);
        wchar_t *end;
        unsigned long value = wcstoul(argv[3], &end, 10);
        REQUIRE(*end == L'\0' && value > 0 && value <= UINT16_MAX);
        host(argv[2], (uint16_t)value);
    }
    REQUIRE(WSACleanup() == 0);
    return EXIT_SUCCESS;
}
