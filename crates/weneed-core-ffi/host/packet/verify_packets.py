# SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
# SPDX-License-Identifier: BSD-3-Clause

"""Recompute the PacketChannel result from the C host, PacketIo and UDP peer bytes."""

import argparse
from copy import deepcopy
import json
from pathlib import Path, PureWindowsPath
import re
from struct import error as StructError, pack, unpack_from
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import verify as base_verify  # Reuse the adopted verifier's PE reader and lifecycle recount.
from verify import check, digest, events, one, ordered, read_json, select


DLL, EXE, HEADER, SOURCE = "weneed_core_ffi.dll", "weneed_packet_host.exe", "weneed_core.h", "win_packet_host.c"
RAW = (*base_verify.RAW, "peer.stop")
BASE = "8b88531ba5e7a793c9fc7270aa66ce16f7bb7f7d"
LEGACY_EXE = "28dc8b5282964bc550e9cf353b83ec1f8422ce95772977074edf58f9090046b1"
LEGACY_HDR = "1b0fe8bb2758d59013a7860044b19843ca6fe9df99a147d23255144346d7476a"
LOOPBACK, CLIENT = bytes((127, 0, 0, 1)), bytes((198, 18, 0, 23))
READY, RX, TX, STALL, WAIT, WAKE, STOP, DROP_IN, DROP_OUT, CLOSE, JOIN = range(1, 12)
TAKE_CASES = {
    "early": (0, -10), "empty_ready": (0, 1), "ready": (2, 0), "unblock": (2, 0),
    "recovery_first": (2, 0), "recovery_last": (2, 0), "after_recovery": (0, 1),
    "after_stop": (0, -3), "new": (2, 0), "new_empty": (0, 1),
}


def raw_bytes(row):
    encoded = row["hex"]
    check(re.fullmatch(r"[0-9a-f]*", encoded) and len(encoded) == 2 * row["len"],
          f"malformed byte boundary at {row['event']} seq {row['seq']}")
    return bytes.fromhex(encoded)


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return total ^ 0xFFFF


def ipv4_udp(source, destination, sport, dport, payload, identification=0):
    udp = pack("!HHHH", sport, dport, len(payload) + 8, 0) + payload
    udp_sum = checksum(source + destination + pack("!BBH", 0, 17, len(udp)) + udp) or 0xFFFF
    ip = pack("!BBHHHBBH", 0x45, 0, len(udp) + 20, identification, 0x4000, 64, 17, 0) + source + destination
    return ip[:10] + pack("!H", checksum(ip)) + ip[12:] + udp[:6] + pack("!H", udp_sum) + payload


def expected_input(pid, size, sport, port):
    payload = bytes([pid]) + bytes((pid * 29 + i * 17) % 256 for i in range(1, size))
    return ipv4_udp(CLIENT, LOOPBACK, sport, port, payload, identification=pid)


def udp_reply(request):
    sport, dport = unpack_from("!HH", request, 20)
    return ipv4_udp(request[16:20], request[12:16], dport, sport, request[28:])


def same_snapshot(left, right):
    metadata = {"seq", "us", "label"}
    check({k: v for k, v in left.items() if k not in metadata} ==
          {k: v for k, v in right.items() if k not in metadata}, "late batch changed live state")


def snapshot(host, generation, label, phase=2, **fields):
    row = one(host, "packet_status", handle=generation, label=label)
    check(row["phase"] == phase and row["capacity"] == 2 and row["trace_dropped"] == 0 and
          0 <= row["ingress"] <= row["ingress_peak"] <= 2 and 0 <= row["egress"] <= row["egress_peak"] <= 2 and
          row["accepted"] == row["received"] + row["ingress"] + row["ingress_discarded"] and
          row["queued"] == row["returned"] + row["egress"] + row["egress_discarded"] and
          all(row[key] == value for key, value in fields.items()), f"queue ledger differs at {label}")
    return row


def batches(host, first, second, port):
    plan = [
        ("early", [(1, 15), (2, 34)], -10, 0), ("invalid", [(3, 16), (4, 18)], -1, 0),
        ("ready", [(11, 5), (12, 1472)], 0, 2), ("pressure_fill", [(21, 11), (22, 22)], 0, 2),
        ("pressure_pending", [(23, 33)], 0, 1), ("partial", [(31, 19), (32, 77), (33, 159)], 3, 2),
        ("zero_prefix", [(33, 159)], 3, 0), ("retry", [(33, 159)], 0, 1),
        ("stop_fill", [(41, 11), (42, 22)], 0, 2), ("stop_pending", [(43, 33)], 0, 1),
        ("cancel", [(51, 51), (52, 52)], 0, 2), ("late", [(61, 61)], -5, 0),
        ("new", [(71, 17), (72, 341)], 0, 2),
    ]
    submits = select(host, "submit")
    check([row["batch"] for row in submits] == [row[0] for row in plan], "submit batch sequence differs")
    previous = one(host, "dll_load")
    accepted = {first: [], second: []}
    accounted = 0
    for submit, (label, expected, rc, copied) in zip(submits, plan):
        recipient = second if label in {"late", "new"} else first
        generation = first if label == "late" else recipient
        check((submit["handle"], submit["generation"], submit["count"], submit["rc"], submit["accepted"]) ==
              (recipient, generation, len(expected), rc, copied), f"wrong admission receipt at {label}")
        inputs = select(host, "host_input", batch=label)
        check([row["index"] for row in inputs] == list(range(len(expected))) and
              all(row["handle"] == recipient for row in inputs), f"wrong input boundaries at {label}")
        ordered(previous, *inputs, submit)
        previous = submit
        accounted += len(inputs)
        for index, (row, (packet_id, size)) in enumerate(zip(inputs, expected)):
            raw = expected_input(packet_id, size, 20002 if recipient == second else 20001, port)
            if label == "invalid" and index == 1:
                raw = b"\x65" + raw[1:]
            check(raw_bytes(row) == raw, f"input wire bytes differ in {label}[{index}]")
            if index < copied:
                accepted[recipient].append((raw, submit))
    check(accounted == len(select(host, "host_input")), "unaccounted C input")
    return accepted


def host_takes(host, first, second):
    takes = select(host, "take")
    check([row["batch"] for row in takes] == list(TAKE_CASES), "take order differs")
    stale_rejection = one(host, "submit", handle=second, batch="late", rc=-5)
    result = {first: [], second: []}
    for i, row in enumerate(takes):
        label = row["batch"]
        generation = second if label in {"new", "new_empty"} else first
        count, rc = TAKE_CASES[label]
        check((row["count"], row["rc"], row["handle"], row["capacity"]) == (count, rc, generation, 2),
              f"wrong take receipt at {label}")
        if generation == second:
            check(stale_rejection["seq"] < row["seq"],
                  f"second-generation take {label} precedes stale generation rejection")
        output = select(host, "host_output", batch=label)
        check([item["index"] for item in output] == list(range(count)) and
              all(item["handle"] == generation for item in output), f"wrong output boundaries at {label}")
        ordered(row, *output, takes[i + 1] if i + 1 < len(takes) else one(host, "dll_unload"))
        result[generation].extend((raw_bytes(item), row) for item in output)
    check(sum(map(len, result.values())) == len(select(host, "host_output")), "unaccounted C output")
    return result


def writable_wait(host, generation, label, timeout_ms, rc):
    call = one(host, "wait_call", handle=generation, label=label)
    returned = one(host, "wait_return", handle=generation, label=label)
    ordered(call, returned)
    check(call["timeout_ms"] == timeout_ms and returned["rc"] == rc, f"{label} wait request or result differs")
    elapsed = returned["elapsed_us"]
    interval = returned["us"] - call["us"]
    check(type(elapsed) is int and 0 <= elapsed <= interval,
          f"{label} wait elapsed_us outside host call interval: {elapsed!r} vs {interval} us")
    if rc == 1:
        check(elapsed >= timeout_ms * 1000, f"{label} wait elapsed_us below requested timeout")
    return call, returned, {"timeout_ms": timeout_ms, "elapsed_us": elapsed, "call_interval_us": interval}


def pressure_and_late(host, first, second):
    zero = dict(accepted=0, received=0, queued=0, returned=0, waiters=0, ingress_peak=0, egress_peak=0, stalls=0)
    early = snapshot(host, first, "before_start", phase=1, **zero)
    for generation in (first, second):
        core = one(host, "core_status", handle=generation, label="ready")
        check((core["phase"], core["epoch"], core["path"], core["socks_port"]) == (3, 1, 1, 0),
              "running Core configuration differs")
        ordered(one(host, "create", handle=generation, rc=0, capacity=2, trace_capacity=128),
                one(host, "start", handle=generation, rc=0), snapshot(host, generation, "ready", **zero), core)
    ordered(early, one(host, "submit", batch="early"), one(host, "take", batch="early"),
            one(host, "start", handle=first), one(host, "packet_status", handle=first, label="ready"),
            one(host, "submit", batch="invalid"), one(host, "submit", batch="ready"))
    blocked = snapshot(host, first, "pressure_blocked", ingress=0, egress=2, accepted=5,
                       received=5, queued=4, returned=2, stalls=1)
    full = snapshot(host, first, "both_full", ingress=2, egress=2, accepted=7, received=5, queued=4, returned=2)
    reuse = select(host, "host_reuse", handle=first, batch="partial")
    check(len(reuse) == len(select(host, "host_reuse")) == 2, "missing post-submit buffer reuse")
    for i, row in enumerate(reuse):
        previous = one(host, "host_input", batch="partial", index=i)
        check(row["index"] == i and row["len"] == previous["len"] and raw_bytes(row) == b"\xa5" * previous["len"],
              "host did not overwrite an accepted buffer")
    check(len(select(host, "wait_call")) == len(select(host, "wait_return")) == 3,
          "unexpected writable wait events")
    timeout_call, timeout_return, timeout = writable_wait(host, first, "timeout", 45, 1)
    resume_call, resume_return, resume = writable_wait(host, first, "resume", 5000, 0)
    ordered(one(host, "submit", batch="pressure_pending"), blocked, one(host, "submit", batch="partial"),
            *reuse, full, one(host, "submit", batch="zero_prefix"),
            timeout_call, timeout_return, one(host, "take", batch="unblock"), resume_call, resume_return,
            one(host, "submit", batch="retry"),
            one(host, "take", batch="recovery_last"), one(host, "submit", batch="stop_fill"))
    registered = snapshot(host, first, "stop_waiter_registered", ingress=2, egress=2, accepted=13,
                          received=11, queued=10, returned=8, waiters=1)
    stop_blocked = snapshot(host, first, "stop_blocked", ingress=0, egress=2, accepted=11, received=11,
                            queued=10, returned=8)
    stop_wait_call, wake, stop_wait = writable_wait(host, first, "stop", 12000, -3)
    stop_call = one(host, "stop_call", handle=first)
    ordered(one(host, "submit", batch="stop_pending"), stop_blocked,
            one(host, "submit", batch="cancel"), stop_wait_call,
            registered, one(host, "release_while_waiting", handle=first, rc=-4), stop_call,
            wake, one(host, "waiter_join", handle=first, exit=0), one(host, "take", batch="after_stop"),
            one(host, "join", handle=first, rc=0))
    stop_wait.update(call_to_stop_us=stop_call["us"] - stop_wait_call["us"],
                     registered_before_stop_us=stop_call["us"] - registered["us"],
                     stop_call_to_return_us=wake["us"] - stop_call["us"])
    check(stop_wait["registered_before_stop_us"] <= stop_wait["elapsed_us"],
          "stop wait elapsed_us omits time already parked before stop")
    check(stop_wait["stop_call_to_return_us"] < 5_000_000, "stop did not promptly wake the parked caller")
    before = snapshot(host, second, "before_late", **zero)
    after = snapshot(host, second, "after_late", **zero)
    same_snapshot(before, after)
    before_core = one(host, "core_status", handle=second, label="before_late")
    after_core = one(host, "core_status", handle=second, label="after_late")
    same_snapshot(before_core, after_core)
    ordered(one(host, "released_lookup", handle=first, rc=-2), one(host, "create", handle=second),
            before_core, before, one(host, "submit", batch="late"), after_core, after, one(host, "submit", batch="new"))
    return {"timeout": timeout, "resume": resume, "stop": stop_wait}


def reconcile_channel(host, generation, accepted, returned, stop_full):
    trace = select(host, "core_trace", handle=generation)
    check([row["trace_seq"] for row in trace] == list(range(1, len(trace) + 1)), "Core trace has a gap")
    check(trace and trace[0]["kind"] == READY and all(READY <= row["kind"] <= JOIN and
          0 <= row["ingress"] <= 2 and 0 <= row["egress"] <= 2 and 0 <= row["waiters"] <= 1 for row in trace),
          "invalid Core trace row")
    ready, stop, close, joined = (one(trace, "core_trace", kind=kind) for kind in (READY, STOP, CLOSE, JOIN))
    ordered(ready, stop, close, joined)
    check((stop["ingress"], stop["egress"], stop["waiters"]) == ((2, 2, 1) if stop_full else (0, 0, 0)),
          "Core did not accept stop in the required queue state")
    check(close["ingress"] == close["egress"] == joined["ingress"] == joined["egress"] == 0,
          "packet buffers remained after close/join")

    received, queued, dropped_in, dropped_out = [], [], [], []
    pending = None
    wait_returns = []
    current_wait = False
    for row in trace:
        kind, data = row["kind"], raw_bytes(row)
        check(bool(data) == (kind in (RX, TX, STALL, DROP_IN, DROP_OUT)), "trace packet boundary differs")
        check(row["detail"] == 0 or kind in (WAKE, JOIN), "unexpected trace detail")
        if kind == RX:
            ordered(ready, row, stop)
            received.append(data)
        elif kind in (TX, STALL):
            ordered(ready, row, stop)
            if kind == STALL:
                check(pending is None and row["egress"] == 2, "duplicate or non-full Core egress stall")
                pending = data
            else:
                check(pending is None or pending == data, "Core retried different egress bytes")
                pending = None
                queued.append(data)
        elif kind in (DROP_IN, DROP_OUT):
            ordered(stop, row, close)
            (dropped_in if kind == DROP_IN else dropped_out).append(data)
        elif kind == WAIT:
            ordered(ready, row, stop)
            check(not current_wait and row["ingress"] == 2 and row["waiters"] == 1, "wait was never parked on a full queue")
            current_wait = True
        elif kind == WAKE:
            check(current_wait and row["waiters"] == 0, "unmatched writable wake")
            if row["detail"] == -3:
                ordered(stop, row)
            else:
                ordered(row, stop)
            wait_returns.append(row["detail"])
            current_wait = False

    possible_waits = ([1, -3], [1, 0, -3]) if stop_full else ([],)
    check(not current_wait and wait_returns in possible_waits, "writable wait outcomes differ")
    check([packet for packet, _ in accepted] == received + dropped_in and len(dropped_in) == (2 if stop_full else 0),
          "accepted prefix does not equal Core reads plus stop discards")
    check(queued == [packet for packet, _ in returned] + dropped_out and len(dropped_out) == (2 if stop_full else 0),
          "Core egress FIFO does not equal C reads plus stop discards")
    check((pending is not None) == stop_full and joined["detail"] == int(stop_full), "stack retry discard mismatch")
    replies = queued + ([pending] if pending is not None else [])
    submit_by_reply = {udp_reply(packet): submit for packet, submit in accepted[:len(received)]}
    check(len(submit_by_reply) == len(received) and sorted(replies) == sorted(submit_by_reply),
          "wrong IPv4/UDP response semantics")
    read_sequence = {
        udp_reply(raw_bytes(row)): row["trace_seq"] for row in trace if row["kind"] == RX
    }
    for row in trace:
        if row["kind"] in (TX, STALL):
            check(read_sequence[raw_bytes(row)] < row["trace_seq"],
                  f"generation {generation} Core egress precedes its matching receive")
    for packet, take in returned:
        submit = submit_by_reply[packet]
        check(submit["seq"] < take["seq"],
              f"generation {generation} take {take['batch']} precedes its accepted submit receipt")
    if stop_full:
        check(sorted(packet[28] for packet in dropped_out) == [41, 42] and pending[28] == 43,
              "wrong replies discarded at busy stop")

    closed = snapshot(host, generation, "closed", phase=4, accepted=len(accepted), received=len(received),
                      queued=len(queued), returned=len(returned), ingress_discarded=len(dropped_in),
                      egress_discarded=len(dropped_out), ingress=0, egress=0, ingress_peak=2, egress_peak=2, waiters=0,
                      stalls=sum(row["kind"] == STALL for row in trace))
    receipt = one(host, "join", handle=generation, generation=generation, rc=0, result=0, phase=5, clean=1, fenced=1,
                  tasks_started=1, tasks_finished=1, tasks_joined=1, policy_calls=1, connects_started=1)
    check(all(receipt[key] == 0 for key in ("failures", "leases", "sessions", "sockets", "callbacks", "listener",
                                          "owner", "workers", "records_dropped")), "resources remained after join")
    one(host, "policy", handle=generation, socket_type=2)
    ordered(one(host, "stop_call", handle=generation), one(host, "stop_return", handle=generation, rc=0), receipt, closed, *trace,
            one(host, "trace_drained", handle=generation), one(host, "release", handle=generation, rc=0),
            one(host, "released_lookup", handle=generation, rc=-2), one(host, "dll_unload", rc=0))
    return received, {
        "generation": generation, "accepted": len(accepted), "core_received": len(received), "core_queued": len(queued),
        "c_received": len(returned), "stop_discarded_ingress": len(dropped_in), "stop_discarded_egress": len(dropped_out),
        "stop_discarded_stack": joined["detail"], "queue_peaks": [closed["ingress_peak"], closed["egress_peak"]],
        "core_stop_order": {"accepted": stop["trace_seq"], "wait_return": [r["trace_seq"] for r in trace
                            if r["kind"] == WAKE and r["detail"] == -3], "buffers_freed": close["trace_seq"],
                            "core_joined": joined["trace_seq"]}, "tasks_joined": receipt["tasks_joined"],
    }


def recount(run, host, peer):
    check(run["address"] == "127.0.0.1" and run["host_pid"] != run["peer_pid"] and
          run["host_exit"] == run["peer_exit"] == 0 and run["failure"] is None and run["killed"] == [] and
          run["peer_stop_after_host_exit"] is True, "process lifetime or exit mismatch")
    base_verify.validate_log(host, run["host_pid"])
    base_verify.validate_log(peer, run["peer_pid"])
    port = run["peer_port"]
    check(host[0] == one(host, "dll_load", path_match=True, peer_port=port) and host[-1] == one(host, "dll_unload", rc=0),
          "one matched DLL load must surround both generations")
    handles = [row["handle"] for row in select(host, "create")]
    check(len(handles) == 2 and 0 < handles[0] < handles[1], "generation reuse or extra handle")
    first, second = handles
    check(all(row.get("handle", first) in handles for row in host), "extra handle in host log")
    accepted = batches(host, first, second, port)
    returned = host_takes(host, first, second)
    waits = pressure_and_late(host, first, second)
    inputs1, gen1 = reconcile_channel(host, first, accepted[first], returned[first], stop_full=True)
    inputs2, gen2 = reconcile_channel(host, second, accepted[second], returned[second], stop_full=False)

    inputs = inputs1 + inputs2
    check(peer[0] == one(peer, "peer_ready", ip="127.0.0.1", port=port) and
          peer[-1] == one(peer, "peer_done", datagrams=len(inputs)) and len(peer) == 2 * len(inputs) + 2,
          "UDP peer has missing/extra events or wrong endpoints")
    ports = []
    for i, packet in enumerate(inputs, start=1):
        rx, tx = peer[2 * i - 1:2 * i + 1]
        check(rx["event"] == "peer_receive" and tx["event"] == "peer_send" and
              rx["datagram"] == tx["datagram"] == i and rx["client_port"] == tx["client_port"] and
              0 < rx["client_port"] < 65536 and raw_bytes(rx) == raw_bytes(tx) == packet[28:],
              f"peer wire payload or order differs at datagram {i}")
        ports.append(rx["client_port"])
    check(len(set(ports[:len(inputs1)])) == len(set(ports[len(inputs1):])) == 1,
          "expected one loopback UDP socket per generation")
    return {"passed": True, "peer_datagrams": len(inputs), "generations": [gen1, gen2],
            "ready_packet_lengths": [len(packet) for packet in inputs1[:2]], "waits": waits,
            "timeout_us": waits["timeout"]["elapsed_us"], "stop_wait_us": waits["stop"]["elapsed_us"], "late_rc": -5}


def controls(run, host, peer):
    first, second = [row["handle"] for row in select(host, "create")]
    source = one(host, "host_input", batch="partial", index=0)
    original = next(row for row in select(host, "core_trace", handle=first, kind=RX) if raw_bytes(row) == raw_bytes(source))
    output = one(host, "host_output", batch="new", index=0)
    core_output = next(row for row in select(host, "core_trace", handle=second, kind=TX) if row["hex"] == output["hex"])
    wrong_reply = ipv4_udp(LOOPBACK, CLIENT, run["peer_port"], 20003, raw_bytes(output)[28:]).hex()
    changes = {
        "accept_before_ready": [("host", one(host, "submit", batch="early"), "accepted", 1)],
        "borrow_after_c_reuse": [("host", original, "hex", "a5" * original["len"])],
        "count_unaccepted_suffix": [("host", one(host, "submit", batch="partial"), "accepted", 3)],
        "match_raw_with_wrong_udp_port": [("host", row, "hex", wrong_reply) for row in (core_output, output)],
        "no_parked_stop_waiter": [("host", one(host, "packet_status", label="stop_waiter_registered"), "waiters", 0)],
        "misreport_core_join": [("host", one(host, "join", handle=first), "tasks_joined", 0)],
        "late_mutates_second_path": [("host", one(host, "core_status", label="after_late"), "path", 9)],
        "changed_peer_datagram": [("peer", one(peer, "peer_receive", datagram=1), "hex", "00" * 5)],
    }
    rejected = {}
    for name, changeset in changes.items():
        rows = {"host": deepcopy(host), "peer": deepcopy(peer)}
        for side, row, field, value in changeset:
            rows[side][row["seq"] - 1][field] = value
        try:
            recount(run, rows["host"], rows["peer"])
        except ValueError as error:
            rejected[name] = str(error)
        else:
            raise ValueError(f"accepted counterexample: {name}")
    return rejected


def export_identity(build_dir, build):
    check(build["schema"] == "weneed-stage23-build-v1" and build["architecture"] == "x86_64-pc-windows-msvc" and
          all(re.fullmatch(r"[0-9a-f]{40}", build[field]) for field in ("source_commit", "source_tree")) and
          set(build["products"]) == {DLL, EXE, HEADER, SOURCE}, "unexpected build identity")
    check(set(build["commands"]) == {"rust", "c", "dll-pe", "host-pe"} and
          all(command["exit"] == 0 for command in build["commands"].values()), "build command receipt differs")
    dll, exe, header, _ = (base_verify.verified_product(build_dir, build, name) for name in (DLL, EXE, HEADER, SOURCE))
    symbols = set(base_verify.EXPORTS) | {
        "create_json", "create_packet", "create_packet_json", "get_packet_status",
        "submit_packets", "take_packets", "wait_packet_writable", "take_packet_trace",
    }
    declared = sorted(re.findall(r"(?m)^extern\s+weneed_\w+_fn\s+(weneed_core_\w+)\s*;", header.decode("ascii")))
    export = base_verify.pe_exports(dll)
    check(declared == sorted(f"weneed_core_{suffix}" for suffix in symbols) == export["names"] and
          export["function_count"] == export["name_count"] == export["populated_slots"] == len(symbols) and
          not export["ordinal_only"], "PE exports and C declarations disagree")
    pe, = unpack_from("<I", exe, 0x3C)
    check(exe[:2] == b"MZ" and exe[pe:pe + 4] == b"PE\0\0" and unpack_from("<H", exe, pe + 4)[0] == 0x8664 and
          DLL.casefold() not in (build_dir / "host-pe.stdout.log").read_text(encoding="utf-8-sig").casefold(),
          "C host is not x64 or imports the DLL at startup")
    return export


def run_identity(build_dir, run_dir, build, run, legacy=False):
    expected_schema = "weneed-stage22-run-v2" if legacy else "weneed-stage23-run-v1"
    check(run["schema"] == expected_schema and run["source_commit"] == build["source_commit"] and
          run["build_receipt_sha256"] == digest(build_dir / "BUILD.json"), "run/build provenance mismatch")
    products = {name: ident["sha256"] for name, ident in build["products"].items()}
    expected = {"exe": products["weneed_core_host.exe"], "dll": products[DLL]} if legacy else products
    check(run["before"] == run["after"] == expected, "executed binary digest differs")
    for key, name in (("exe", "weneed_core_host.exe" if legacy else EXE), ("dll", DLL)):
        path = PureWindowsPath(run[key])
        check(path.is_absolute() and path.name == name, f"wrong recorded {key} path")
    check(set(run["raw_sha256"]) == set(base_verify.RAW if legacy else RAW), "raw evidence file set differs")
    for name, sha in run["raw_sha256"].items():
        path = run_dir / name
        check(sha == digest(path), f"raw evidence digest differs: {name}")
        if name.endswith(".stderr.log"):
            check(path.stat().st_size == 0, f"unexpected stderr: {name}")
    if not legacy:
        check((run_dir / "peer.stop").read_text().strip() == "0", "peer control does not attest a zero host exit")


def regression(directory, candidate_dir, candidate):
    build_dir, run_dir = directory / "build", directory / "run"
    build = read_json(build_dir / "BUILD.json")
    run = read_json(run_dir / "RUN.json")
    run_identity(build_dir, run_dir, build, run, legacy=True)
    check(build["mode"] == "adopted-stage22-exe-with-stage23-dll" and
          build["stage23_build_sha256"] == digest(candidate_dir / "BUILD.json") and
          build["source_commit"] == candidate["source_commit"] and build["source_tree"] == candidate["source_tree"] and
          set(build["products"]) == set(base_verify.PRODUCTS), "legacy regression build binding differs")
    for name, expected, commit in (("weneed_core_host.exe", LEGACY_EXE, BASE), (HEADER, LEGACY_HDR, BASE),
                                   (DLL, candidate["products"][DLL]["sha256"], candidate["source_commit"])):
        base_verify.verified_product(build_dir, build, name)
        identity = build["products"][name]
        check(identity["sha256"] == expected and identity["source_commit"] == commit, f"wrong regression product {name}")
    host, peer = (events(run_dir / f"{side}.jsonl") for side in ("host", "peer"))
    result = base_verify.recount(run, host, peer)
    result["control_errors"] = base_verify.rejection_controls(run, host, peer)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--legacy", type=Path)
    parser.add_argument("--controls", action="store_true")
    args = parser.parse_args()
    build = read_json(args.build / "BUILD.json")
    run = read_json(args.run / "RUN.json")
    export = export_identity(args.build, build)
    run_identity(args.build, args.run, build, run)
    host, peer = (events(args.run / f"{side}.jsonl") for side in ("host", "peer"))
    result = recount(run, host, peer)
    result.update(source_commit=build["source_commit"], source_tree=build["source_tree"], products=build["products"],
                  dll_exports=export)
    if args.controls:
        result["control_errors"] = controls(run, host, peer)
    if args.legacy:
        result["legacy_lifecycle"] = regression(args.legacy, args.build, build)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, IndexError, StructError) as error:
        raise SystemExit(f"recount failed: {error}") from error
