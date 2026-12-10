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
_Static_assert(sizeof(weneed_stop_receipt) == 120, "stop receipt ABI");
_Static_assert(sizeof(weneed_packet) == 1504, "packet ABI");

enum { IO_TIMEOUT_MS = 8000, MAX_PAYLOAD = 96 };

static SRWLOCK log_lock = SRWLOCK_INIT;
static LARGE_INTEGER clock_start, clock_freq;
static unsigned log_seq;

static void require(int ok, const char *expr, int line)
{
    if (!ok) {
        fprintf(stderr, "line %d: %s (Win32=%lu Winsock=%d)\n",
                line, expr, GetLastError(), WSAGetLastError());
        exit(EXIT_FAILURE);
    }
}
#define REQUIRE(expr) require(!!(expr), #expr, __LINE__)

static uint64_t now_us(void)
{
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    return (uint64_t)(now.QuadPart - clock_start.QuadPart) * UINT64_C(1000000)
           / (uint64_t)clock_freq.QuadPart;
}

static void log_event(const char *event, const char *fields, ...)
{
    AcquireSRWLockExclusive(&log_lock);
    printf("{\"seq\":%u,\"us\":%" PRIu64 ",\"pid\":%lu,\"event\":\"%s\"",
           ++log_seq, now_us(), GetCurrentProcessId(), event);
    va_list args;
    va_start(args, fields);
    vprintf(fields, args);
    va_end(args);
    puts("}");
    REQUIRE(fflush(stdout) == 0);
    ReleaseSRWLockExclusive(&log_lock);
}

static void hex_bytes(const uint8_t *bytes, size_t len, char *out)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out[2 * i] = digits[bytes[i] >> 4];
        out[2 * i + 1] = digits[bytes[i] & 15];
    }
    out[2 * len] = '\0';
}

static struct sockaddr_in loopback(uint16_t port)
{
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return addr;
}

static uint16_t local_port(SOCKET s)
{
    struct sockaddr_in addr = {0};
    int len = sizeof(addr);
    REQUIRE(getsockname(s, (struct sockaddr *)&addr, &len) == 0);
    REQUIRE(addr.sin_family == AF_INET && addr.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    return ntohs(addr.sin_port);
}

static SOCKET reserve_tcp_port(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    REQUIRE(s != INVALID_SOCKET);
    BOOL excl = TRUE;
    REQUIRE(setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&excl, sizeof(excl)) == 0);
    struct sockaddr_in addr = loopback(0);
    REQUIRE(bind(s, (const struct sockaddr *)&addr, sizeof(addr)) == 0);
    return s;
}

static void set_timeouts(SOCKET s)
{
    DWORD t = IO_TIMEOUT_MS;
    REQUIRE(setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&t, sizeof(t)) == 0);
    REQUIRE(setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&t, sizeof(t)) == 0);
}

static void send_all(SOCKET s, const uint8_t *buf, int len)
{
    while (len > 0) {
        int n = send(s, (const char *)buf, len, 0);
        REQUIRE(n > 0);
        buf += n;
        len -= n;
    }
}

static void read_exact(SOCKET s, uint8_t *buf, int len)
{
    while (len > 0) {
        int n = recv(s, (char *)buf, len, 0);
        REQUIRE(n > 0);
        buf += n;
        len -= n;
    }
}

typedef struct {
    SOCKET tcp_listener;
} tcp_peer_args;

static DWORD WINAPI tcp_peer_thread(void *ctx)
{
    tcp_peer_args *args = ctx;
    for (unsigned conn = 1; conn <= 3; ++conn) {
        struct sockaddr_in client_addr = {0};
        int client_len = sizeof(client_addr);
        SOCKET c = accept(args->tcp_listener, (struct sockaddr *)&client_addr, &client_len);
        REQUIRE(c != INVALID_SOCKET);
        set_timeouts(c);
        uint8_t buf[MAX_PAYLOAD + 1];
        int total = 0;
        for (;;) {
            int n = recv(c, (char *)buf + total, (int)sizeof(buf) - total, 0);
            if (n <= 0) {
                break;
            }
            send_all(c, buf + total, n);
            total += n;
            REQUIRE(total <= MAX_PAYLOAD);
        }
        REQUIRE(total > 0);
        char hex[2 * MAX_PAYLOAD + 1];
        hex_bytes(buf, (size_t)total, hex);
        REQUIRE(closesocket(c) == 0);
        log_event("peer_tcp_session", ",\"connection\":%u,\"client_port\":%u,\"bytes\":%d,\"hex\":\"%s\"",
                  conn, (unsigned)ntohs(client_addr.sin_port), total, hex);
    }
    return 0;
}

static void run_peer(void)
{
    SOCKET tcp_l = reserve_tcp_port();
    REQUIRE(listen(tcp_l, 8) == 0);
    uint16_t tcp_port = local_port(tcp_l);

    SOCKET udp_s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    REQUIRE(udp_s != INVALID_SOCKET);
    BOOL excl = TRUE;
    REQUIRE(setsockopt(udp_s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&excl, sizeof(excl)) == 0);
    DWORD poll_ms = 50;
    REQUIRE(setsockopt(udp_s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&poll_ms, sizeof(poll_ms)) == 0);
    struct sockaddr_in uaddr = loopback(0);
    REQUIRE(bind(udp_s, (const struct sockaddr *)&uaddr, sizeof(uaddr)) == 0);
    uint16_t udp_port = local_port(udp_s);

    log_event("peer_ready", ",\"ip\":\"127.0.0.1\",\"tcp_port\":%u,\"udp_port\":%u",
              (unsigned)tcp_port, (unsigned)udp_port);

    tcp_peer_args targs = {tcp_l};
    HANDLE tthread = CreateThread(NULL, 0, tcp_peer_thread, &targs, 0, NULL);
    REQUIRE(tthread != NULL);

    const ULONGLONG deadline = GetTickCount64() + 40000;
    unsigned dgrams = 0;
    for (;;) {
        REQUIRE(GetTickCount64() < deadline);
        uint8_t buf[WENEED_PACKET_MTU];
        struct sockaddr_in from = {0};
        int from_len = sizeof(from);
        int n = recvfrom(udp_s, (char *)buf, sizeof(buf), 0, (struct sockaddr *)&from, &from_len);
        if (n == SOCKET_ERROR) {
            REQUIRE(WSAGetLastError() == WSAETIMEDOUT);
            if (GetFileAttributesW(L"peer.stop") != INVALID_FILE_ATTRIBUTES) {
                break;
            }
            continue;
        }
        char hex[2 * WENEED_PACKET_MTU + 1];
        hex_bytes(buf, (size_t)n, hex);
        log_event("peer_udp_session", ",\"datagram\":%u,\"client_port\":%u,\"bytes\":%d,\"hex\":\"%s\"",
                  ++dgrams, (unsigned)ntohs(from.sin_port), n, hex);
        REQUIRE(sendto(udp_s, (const char *)buf, n, 0, (const struct sockaddr *)&from, from_len) == n);
    }

    REQUIRE(WaitForSingleObject(tthread, IO_TIMEOUT_MS) == WAIT_OBJECT_0);
    DWORD texit = 1;
    REQUIRE(GetExitCodeThread(tthread, &texit) && texit == 0 && CloseHandle(tthread));
    REQUIRE(closesocket(tcp_l) == 0 && closesocket(udp_s) == 0);
    log_event("peer_pass", ",\"tcp_sessions\":3,\"udp_datagrams\":%u", dgrams);
}

typedef struct {
    weneed_create_fn *create;
    weneed_create_json_fn *create_json;
    weneed_create_packet_json_fn *create_packet_json;
    weneed_start_fn *start;
    weneed_get_status_fn *get_status;
    weneed_submit_observation_fn *submit_observation;
    weneed_take_observation_fn *take_observation;
    weneed_request_stop_fn *request_stop;
    weneed_wait_stopped_fn *wait_stopped;
    weneed_take_session_fn *take_session;
    weneed_release_fn *release;
    weneed_get_packet_status_fn *get_packet_status;
    weneed_submit_packets_fn *submit_packets;
    weneed_take_packets_fn *take_packets;
    weneed_take_packet_trace_fn *take_packet_trace;
} core_api;

static core_api load_exports(HMODULE m)
{
    core_api api = {0};
#define LOAD(name) do { \
    FARPROC p = GetProcAddress(m, "weneed_core_" #name); \
    REQUIRE(p != NULL && sizeof(api.name) == sizeof(p)); \
    memcpy(&api.name, &p, sizeof(p)); \
} while (0)
    LOAD(create);
    LOAD(create_json);
    LOAD(create_packet_json);
    LOAD(start);
    LOAD(get_status);
    LOAD(submit_observation);
    LOAD(take_observation);
    LOAD(request_stop);
    LOAD(wait_stopped);
    LOAD(take_session);
    LOAD(release);
    LOAD(get_packet_status);
    LOAD(submit_packets);
    LOAD(take_packets);
    LOAD(take_packet_trace);
#undef LOAD
    return api;
}

typedef struct {
    weneed_handle expected_gen;
    volatile LONG calls;
} policy_ctx;

static int32_t __cdecl allow_policy(void *ctx, uint64_t gen, uint64_t attempt, uintptr_t sock)
{
    policy_ctx *p = ctx;
    REQUIRE(p->expected_gen == gen && attempt > 0);
    int stype = 0;
    int slen = sizeof(stype);
    REQUIRE(getsockopt((SOCKET)sock, SOL_SOCKET, SO_TYPE, (char *)&stype, &slen) == 0);
    InterlockedIncrement(&p->calls);
    return 0;
}

static void put16(uint8_t *b, uint16_t v)
{
    b[0] = (uint8_t)(v >> 8);
    b[1] = (uint8_t)v;
}

static uint32_t sum16(const uint8_t *b, size_t n)
{
    uint32_t s = 0;
    for (size_t i = 0; i < n; ++i) {
        s += (uint32_t)b[i] << (i % 2 == 0 ? 8 : 0);
    }
    return s;
}

static uint16_t finish_csum(uint32_t s)
{
    while (s >> 16) {
        s = (s & 0xffffu) + (s >> 16);
    }
    return (uint16_t)~s;
}

static weneed_packet build_ipv4_udp(uint16_t src_port, uint16_t dst_port, const uint8_t *payload, uint16_t plen)
{
    weneed_packet pkt = {0};
    pkt.len = 28u + plen;
    uint8_t *ip = pkt.bytes;
    ip[0] = 0x45;
    put16(ip + 2, (uint16_t)pkt.len);
    put16(ip + 4, 0x1901);
    ip[6] = 0x40;
    ip[8] = 64;
    ip[9] = 17;
    const uint8_t addrs[8] = {172, 19, 0, 1, 127, 0, 0, 1};
    memcpy(ip + 12, addrs, 8);
    put16(ip + 10, finish_csum(sum16(ip, 20)));
    uint16_t ulen = (uint16_t)(8 + plen);
    uint8_t *udp = ip + 20;
    put16(udp, src_port);
    put16(udp + 2, dst_port);
    put16(udp + 4, ulen);
    memcpy(udp + 8, payload, plen);
    uint16_t ucs = finish_csum(sum16(ip + 12, 8) + 17 + ulen + sum16(udp, ulen));
    put16(udp + 6, ucs == 0 ? 0xffffu : ucs);
    return pkt;
}

static void run_socks_round(const core_api *api, unsigned load_idx, unsigned round_idx,
                            int use_json, uint16_t tcp_peer_port, weneed_handle *out_gen)
{
    SOCKET res = reserve_tcp_port();
    uint16_t socks_port = local_port(res);
    policy_ctx *ctx = calloc(1, sizeof(*ctx));
    REQUIRE(ctx != NULL);
    weneed_handle gen = 0;

    if (use_json) {
        char json_buf[512];
        int n = snprintf(json_buf, sizeof(json_buf),
            "{\"general\":{\"schema\":{\"major\":1,\"minor\":0}},"
            "\"inbound\":[{\"tag\":\"socks-in\",\"protocol\":\"socks\","
            "\"listen\":{\"address\":\"127.0.0.1\",\"port\":%u},"
            "\"settings\":{\"versions\":[\"5\"],\"udpRelay\":false}}],"
            "\"outbound\":[{\"tag\":\"direct\",\"protocol\":\"direct\"}],"
            "\"route\":{\"final\":\"direct\"}}",
            (unsigned)socks_port);
        REQUIRE(n > 0 && n < (int)sizeof(json_buf));
        REQUIRE(api->create_json((const uint8_t *)json_buf, (size_t)n, allow_policy, ctx, &gen) == WENEED_OK);
    } else {
        REQUIRE(api->create(socks_port, allow_policy, ctx, &gen) == WENEED_OK);
    }
    REQUIRE(gen != 0);
    ctx->expected_gen = gen;
    *out_gen = gen;
    REQUIRE(closesocket(res) == 0);
    REQUIRE(api->start(gen) == WENEED_OK);

    weneed_status st = {0};
    ULONGLONG dl = GetTickCount64() + IO_TIMEOUT_MS;
    do {
        REQUIRE(api->get_status(gen, &st) == WENEED_OK);
        REQUIRE(GetTickCount64() < dl);
        if (st.phase == WENEED_STARTING) Sleep(1);
    } while (st.phase == WENEED_STARTING);
    REQUIRE(st.phase == WENEED_RUNNING && st.socks_port == socks_port);

    weneed_observation obs = {gen, st.source_epoch, 1, 100u + round_idx, 10u + round_idx};
    REQUIRE(api->submit_observation(gen, &obs) == WENEED_OK);
    weneed_observation_receipt orec = {0};
    int32_t rc;
    while ((rc = api->take_observation(gen, &orec)) == WENEED_PENDING) {
        REQUIRE(GetTickCount64() < dl);
        Sleep(1);
    }
    REQUIRE(rc == WENEED_OK && orec.result == WENEED_OK);

    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    REQUIRE(c != INVALID_SOCKET);
    set_timeouts(c);
    struct sockaddr_in sa = loopback(socks_port);
    REQUIRE(connect(c, (const struct sockaddr *)&sa, sizeof(sa)) == 0);
    uint8_t greet[] = {5, 1, 0};
    uint8_t meth[2];
    send_all(c, greet, sizeof(greet));
    read_exact(c, meth, sizeof(meth));
    REQUIRE(meth[0] == 5 && meth[1] == 0);
    uint8_t req[] = {5, 1, 0, 1, 127, 0, 0, 1, (uint8_t)(tcp_peer_port >> 8), (uint8_t)tcp_peer_port};
    send_all(c, req, sizeof(req));
    uint8_t rep[10];
    read_exact(c, rep, sizeof(rep));
    REQUIRE(rep[0] == 5 && rep[1] == 0);

    uint8_t sent[MAX_PAYLOAD], recvd[MAX_PAYLOAD];
    int plen = snprintf((char *)sent, sizeof(sent), "reload190|load=%u|kind=%s|round=%u|gen=%" PRIu64,
                        load_idx, use_json ? "create_json" : "create", round_idx, gen);
    REQUIRE(plen > 0 && plen < (int)sizeof(sent));
    send_all(c, sent, plen);
    read_exact(c, recvd, plen);
    REQUIRE(memcmp(sent, recvd, (size_t)plen) == 0);
    char hex[2 * MAX_PAYLOAD + 1];
    hex_bytes(sent, (size_t)plen, hex);
    REQUIRE(shutdown(c, SD_SEND) == 0);
    uint8_t eofb;
    REQUIRE(recv(c, (char *)&eofb, 1, 0) == 0);
    REQUIRE(closesocket(c) == 0);

    weneed_session srec = {0};
    while ((rc = api->take_session(gen, &srec)) == WENEED_PENDING) {
        REQUIRE(GetTickCount64() < dl);
        Sleep(1);
    }
    REQUIRE(rc == WENEED_OK && srec.uploaded == (uint64_t)plen && srec.downloaded == (uint64_t)plen && srec.close_error == 0);

    REQUIRE(api->request_stop(gen) == WENEED_OK);
    weneed_stop_receipt stop = {0};
    REQUIRE(api->wait_stopped(gen, IO_TIMEOUT_MS, &stop) == WENEED_OK);
    REQUIRE(stop.phase == WENEED_STOPPED && stop.result == WENEED_OK && stop.clean == 1);
    REQUIRE(stop.cleanup_failures == 0 && stop.worker_threads == 0 && stop.listener_alive == 0 && stop.owner_alive == 0);
    REQUIRE(api->release(gen) == WENEED_OK);
    weneed_status after = {0};
    REQUIRE(api->get_status(gen, &after) == WENEED_UNKNOWN_HANDLE);
    free(ctx);

    log_event("socks_round", ",\"load\":%u,\"round\":%u,\"mode\":\"%s\",\"generation\":%" PRIu64
              ",\"socks_port\":%u,\"bytes\":%d,\"hex\":\"%s\",\"clean\":%u",
              load_idx, round_idx, use_json ? "create_json" : "create", gen, (unsigned)socks_port,
              plen, hex, stop.clean);
}

static void run_packet_json_round(const core_api *api, unsigned load_idx, uint16_t udp_peer_port)
{
    static const char pkt_json[] =
        "{\"general\":{\"schema\":{\"major\":1,\"minor\":0}},"
        "\"inbound\":[{\"tag\":\"tun-in\",\"protocol\":\"tun\",\"settings\":{"
        "\"address\":[\"172.19.0.1/30\"],\"mtu\":1500,\"stack\":\"mixed\","
        "\"route\":{\"autoRoute\":false},\"dns\":{\"mode\":\"disabled\"}}}],"
        "\"outbound\":[{\"tag\":\"direct\",\"protocol\":\"direct\"}],"
        "\"route\":{\"final\":\"direct\"}}";
    policy_ctx *ctx = calloc(1, sizeof(*ctx));
    REQUIRE(ctx != NULL);
    weneed_handle gen = 0;
    REQUIRE(api->create_packet_json((const uint8_t *)pkt_json, sizeof(pkt_json) - 1, 8, 32,
                                    allow_policy, ctx, &gen) == WENEED_OK);
    REQUIRE(gen != 0);
    ctx->expected_gen = gen;
    REQUIRE(api->start(gen) == WENEED_OK);

    weneed_packet_status ps = {0};
    ULONGLONG dl = GetTickCount64() + IO_TIMEOUT_MS;
    while (api->get_packet_status(gen, gen, &ps) == WENEED_OK && ps.phase != WENEED_PACKET_READY) {
        REQUIRE(ps.phase == WENEED_PACKET_NOT_READY && GetTickCount64() < dl);
        Sleep(1);
    }
    REQUIRE(ps.phase == WENEED_PACKET_READY);

    static const uint8_t payload[] = "reload190-udp-packet-echo";
    weneed_packet in_pkt = build_ipv4_udp(41901, udp_peer_port, payload, (uint16_t)(sizeof(payload) - 1));
    uint32_t accepted = 0;
    REQUIRE(api->submit_packets(gen, gen, &in_pkt, 1, &accepted) == WENEED_OK && accepted == 1);

    weneed_packet out_pkt = {0};
    uint32_t taken = 0;
    for (;;) {
        int32_t trc = api->take_packets(gen, gen, &out_pkt, 1, &taken);
        if (trc == WENEED_OK && taken == 1) {
            break;
        }
        REQUIRE(trc == WENEED_PENDING && GetTickCount64() < dl);
        Sleep(5);
    }
    REQUIRE(out_pkt.len == 28u + (uint32_t)(sizeof(payload) - 1));
    uint16_t src_p = (uint16_t)((out_pkt.bytes[20] << 8) | out_pkt.bytes[21]);
    uint16_t dst_p = (uint16_t)((out_pkt.bytes[22] << 8) | out_pkt.bytes[23]);
    REQUIRE(src_p == udp_peer_port && dst_p == 41901);
    REQUIRE(memcmp(out_pkt.bytes + 28, payload, sizeof(payload) - 1) == 0);
    char hex[2 * WENEED_PACKET_MTU + 1];
    hex_bytes(payload, sizeof(payload) - 1, hex);

    REQUIRE(api->request_stop(gen) == WENEED_OK);
    weneed_stop_receipt stop = {0};
    REQUIRE(api->wait_stopped(gen, IO_TIMEOUT_MS, &stop) == WENEED_OK);
    REQUIRE(stop.phase == WENEED_STOPPED && stop.result == WENEED_OK && stop.clean == 1);
    REQUIRE(stop.cleanup_failures == 0 && stop.worker_threads == 0);
    weneed_packet_trace trace = {0};
    unsigned trace_count = 0;
    while (api->take_packet_trace(gen, gen, &trace) == WENEED_OK) {
        ++trace_count;
    }
    REQUIRE(trace_count > 0);
    REQUIRE(api->release(gen) == WENEED_OK);
    REQUIRE(api->get_packet_status(gen, gen, &ps) == WENEED_UNKNOWN_HANDLE);
    free(ctx);

    log_event("packet_json_round", ",\"load\":%u,\"generation\":%" PRIu64 ",\"udp_port\":%u,\"bytes\":%u,\"hex\":\"%s\",\"trace_events\":%u,\"clean\":%u",
              load_idx, gen, (unsigned)udp_peer_port, (unsigned)(sizeof(payload) - 1), hex, trace_count, stop.clean);
}

int wmain(int argc, wchar_t **argv)
{
    REQUIRE(QueryPerformanceFrequency(&clock_freq) && QueryPerformanceCounter(&clock_start));
    WSADATA wsa;
    REQUIRE(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);

    if (argc == 2 && wcscmp(argv[1], L"--peer") == 0) {
        run_peer();
    } else {
        REQUIRE(argc == 5 && wcscmp(argv[1], L"--host") == 0);
        uint16_t tcp_port = (uint16_t)wcstoul(argv[3], NULL, 10);
        uint16_t udp_port = (uint16_t)wcstoul(argv[4], NULL, 10);
        REQUIRE(tcp_port > 0 && udp_port > 0);
        wchar_t full_path[32768];
        DWORD flen = GetFullPathNameW(argv[2], (DWORD)_countof(full_path), full_path, NULL);
        REQUIRE(flen > 0 && flen < _countof(full_path));

        /* Load #1 */
        HMODULE dll1 = LoadLibraryExW(full_path, NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        REQUIRE(dll1 != NULL && GetModuleHandleW(full_path) == dll1);
        log_event("dll_load", ",\"load\":1,\"pointer_bits\":64");
        core_api api1 = load_exports(dll1);
        weneed_handle g1 = 0, g2 = 0;
        run_socks_round(&api1, 1, 1, 0, tcp_port, &g1);
        run_socks_round(&api1, 1, 2, 1, tcp_port, &g2);
        REQUIRE(g2 > g1);
        REQUIRE(FreeLibrary(dll1));
        REQUIRE(GetModuleHandleW(full_path) == NULL);
        log_event("dll_unloaded", ",\"load\":1,\"handle_after_free\":0");

        /* Load #2 (Reload in same process after full OS unmap) */
        HMODULE dll2 = LoadLibraryExW(full_path, NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        REQUIRE(dll2 != NULL && GetModuleHandleW(full_path) == dll2);
        log_event("dll_reload", ",\"load\":2,\"pointer_bits\":64");
        core_api api2 = load_exports(dll2);
        weneed_handle g3 = 0;
        run_socks_round(&api2, 2, 3, 1, tcp_port, &g3);
        REQUIRE(g3 == 1); /* Static NEXT_GENERATION reset proves true DLL reload */
        log_event("generation_reset_verified", ",\"generation\":%" PRIu64, g3);
        run_packet_json_round(&api2, 2, udp_port);
        REQUIRE(FreeLibrary(dll2));
        REQUIRE(GetModuleHandleW(full_path) == NULL);
        log_event("dll_unloaded", ",\"load\":2,\"handle_after_free\":0");
    }

    REQUIRE(WSACleanup() == 0);
    log_event("host_pass", "");
    return EXIT_SUCCESS;
}
