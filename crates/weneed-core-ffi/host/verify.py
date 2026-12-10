# SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
# SPDX-License-Identifier: BSD-3-Clause

"""Recompute the Windows C ABI result from the two independent event logs."""

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path, PureWindowsPath
import re
from struct import error as StructError, unpack_from


PRODUCTS = ("weneed_core_ffi.dll", "weneed_core_host.exe", "weneed_core.h")
RAW = ("host.jsonl", "peer.jsonl", "host.stderr.log", "peer.stderr.log")
SCHEMAS = {
    "weneed-stage22-build-v1": "weneed-stage22-run-v1",
    "weneed-stage22-build-v2": "weneed-stage22-run-v2",
}
EXPORTS = (
    "create", "start", "get_status", "submit_observation", "take_observation",
    "request_stop", "wait_stopped", "take_session", "release",
)
NOTICE = ("generation", "source_epoch", "sequence", "path", "resolver_view")
NETWORK = ("selection_version", "path_version", "resolver_version")
ZERO_AT_JOIN = (
    "cleanup_failures", "active_leases", "active_sessions", "sockets", "callbacks",
    "listener_alive", "owner_alive", "workers", "records_dropped",
)


def check(ok, message):
    if not ok:
        raise ValueError(message)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def events(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8-sig").splitlines()]


def select(rows, event, **fields):
    return [row for row in rows if row["event"] == event
            and all(row.get(field) == value for field, value in fields.items())]


def one(rows, event, **fields):
    matches = select(rows, event, **fields)
    check(len(matches) == 1, f"expected one {event} {fields}; found {len(matches)}")
    return matches[0]


def ordered(*rows):
    indices = [row["seq"] for row in rows]
    check(all(left < right for left, right in zip(indices, indices[1:])),
          f"out of order: {[row['event'] for row in rows]}")


def validate_log(rows, pid):
    check(pid > 0 and rows and all(row["pid"] == pid for row in rows), "process identity differs")
    check([row["seq"] for row in rows] == list(range(1, len(rows) + 1)), "event sequence gap")
    ticks = [row["us"] for row in rows]
    check(all(type(tick) is int for tick in ticks) and ticks == sorted(ticks) and ticks[0] >= 0,
          "invalid or non-monotonic event clock")


def verified_product(build_dir, build, name):
    data = (build_dir / "dist" / name).read_bytes()
    identity = build["products"][name]
    check(identity["sha256"] == hashlib.sha256(data).hexdigest() and identity["bytes"] == len(data),
          f"build product altered: {name}")
    return data


def pe_exports(image):
    """Read a PE32+ DLL's export tables from the bytes already hash-checked."""
    check(image[:2] == b"MZ", "missing DOS header in DLL")
    pe, = unpack_from("<I", image, 0x3C)
    check(image[pe:pe + 4] == b"PE\0\0", "missing PE header in DLL")
    machine, section_count, _, _, _, optional_size, flags = unpack_from("<HHIIIHH", image, pe + 4)
    optional = pe + 24
    check(machine == 0x8664 and flags & 0x2000 and optional_size >= 120 and
          unpack_from("<H", image, optional)[0] == 0x20B, "DLL is not an x64 PE32+ image")
    check(unpack_from("<I", image, optional + 108)[0] >= 1, "DLL has no export data directory")
    export_rva, export_size = unpack_from("<II", image, optional + 112)
    check(export_rva and export_size >= 40, "DLL has no export directory")
    sections = [unpack_from("<III", image, optional + optional_size + 40 * i + 12)
                for i in range(section_count)]

    def locate(rva, width):
        for address, raw_size, raw_start in sections:
            delta = rva - address
            if raw_start and 0 <= delta and delta + width <= raw_size and raw_start + raw_size <= len(image):
                return raw_start + delta, raw_start + raw_size
        raise ValueError(f"DLL export RVA {rva:#x} is outside the file-backed PE sections")

    def table(rva, count, code, item_size):
        if not count:
            return ()
        return unpack_from(f"<{count}{code}", image, locate(rva, count * item_size)[0])

    directory = unpack_from("<IIHHIIIIIII", image, locate(export_rva, 40)[0])
    base, functions, names, function_table, name_table, ordinal_table = directory[5:]
    addresses = table(function_table, functions, "I", 4)
    name_rvas = table(name_table, names, "I", 4)
    slots = table(ordinal_table, names, "H", 2)
    check(all(slot < functions and addresses[slot] for slot in slots), "invalid named DLL export ordinal")
    symbols = []
    for rva in name_rvas:
        start, end = locate(rva, 1)
        symbols.append(image[start:image.index(b"\0", start, end)].decode("ascii"))
    named_slots = set(slots)
    return {
        "machine": "8664", "function_count": functions, "name_count": names,
        "populated_slots": sum(bool(address) for address in addresses),
        "names": sorted(symbols),
        "ordinal_only": [base + i for i, address in enumerate(addresses) if address and i not in named_slots],
    }


def check_exports(dll, header):
    declared = sorted(name.decode("ascii") for name in re.findall(
        rb"(?m)^extern\s+weneed_\w+_fn\s+(weneed_core_\w+)\s*;", header))
    check(declared == sorted(f"weneed_core_{name}" for name in EXPORTS), "C header export declarations differ")
    exports = pe_exports(dll)
    check(exports["function_count"] == exports["name_count"] == exports["populated_slots"] == len(declared) and
          exports["names"] == declared and not exports["ordinal_only"],
          f"DLL export set differs: {exports['function_count']} functions, {exports['name_count']} named, "
          f"{len(exports['ordinal_only'])} ordinal-only")
    return exports


def check_identity(build_dir, run_dir, build, run):
    check(build["schema"] in SCHEMAS and run["schema"] == SCHEMAS[build["schema"]],
          "unexpected evidence schema")
    check(re.fullmatch(r"[0-9a-f]{40}", build["source_commit"]) and
          re.fullmatch(r"[0-9a-f]{40}", build["source_tree"]), "missing Git source identity")
    check(run["source_commit"] == build["source_commit"] and
          run["build_receipt_sha256"] == digest(build_dir / "BUILD.json"), "build/run identity differs")
    check(build["architecture"] == "x86_64-pc-windows-msvc", "wrong build architecture")
    check(set(build["products"]) == set(PRODUCTS), "build products differ")
    dll, _, header = (verified_product(build_dir, build, name) for name in PRODUCTS)
    for key, name in zip(("dll", "exe"), PRODUCTS):
        check(run["before"][key] == run["after"][key] == build["products"][name]["sha256"],
              f"process product identity differs: {name}")
        check(PureWindowsPath(run[key]).is_absolute() and PureWindowsPath(run[key]).name == name,
              f"invalid recorded path: {name}")
    exports = check_exports(dll, header)
    pe_exe = (build_dir / "host.pe.txt").read_text(encoding="utf-8-sig")
    check(re.search(r"(?im)^\s*8664\s+machine\b", pe_exe), "host PE machine type differs")
    check(PRODUCTS[0].casefold() not in pe_exe.casefold(), "host has a static DLL dependency")
    check(set(run["raw_sha256"]) == set(RAW), "run raw file set differs")
    for name in RAW:
        path = run_dir / name
        check(run["raw_sha256"][name] == digest(path), f"raw file altered: {name}")
        if name.endswith(".stderr.log"):
            check(path.stat().st_size == 0, f"unexpected diagnostics in {name}")
    return exports


def check_start(rows, generation):
    prepared = one(rows, "prepared", generation=generation)
    accepted = one(rows, "start_accepted", generation=generation)
    running = one(rows, "running", generation=generation)
    check(prepared["phase"] == 1 and prepared["socks_port"] == 0 and accepted["rc"] == 0,
          "startup acceptance differs")
    check(running["phase"] == 3 and 0 < running["socks_port"] <= 65535 and
          running["path"] == running["sequence"] == running["callbacks"] == 0, "initial Core state differs")
    ingress = one(rows, "observation_ingress", recipient=generation, generation=generation, rc=0)
    receipt = one(rows, "observation_applied", generation=generation)
    check(receipt["rc"] == 0 and receipt["selection_changed"] == 1, "observation was not applied")
    check(all(ingress[key] == receipt[key] for key in NOTICE) and
          receipt["source_epoch"] == running["source_epoch"] > 0 and receipt["sequence"] == 1 and
          receipt["path"] > 0, "observation receipt identifies a different input")
    ordered(prepared, accepted, running, ingress, receipt)
    return prepared, running, receipt


def check_stop(rows, generation, tasks, callback_return, timed):
    wait = one(rows, "wait_returned", generation=generation)
    receipt = one(rows, "stop_completed", generation=generation)
    release = one(rows, "handle_release", generation=generation)
    free = one(rows, "context_freed", generation=generation)
    expired = one(rows, "released_handle_check", generation=generation)
    ordered(wait, receipt, release, free, expired)
    check(wait["rc"] == receipt["rc"] == release["rc"] == 0 and expired["rc"] == -2,
          "wait, handle release or invalidation differs")
    wait_end = wait["end_us"] if timed else wait["us"]
    check(callback_return["seq"] < wait["seq"] and callback_return["us"] <= wait_end,
          "callback return must precede successful wait_stopped")
    check(receipt["phase"] == 5 and receipt["clean"] == receipt["authority_stopped"] == 1 and
          all(receipt[key] == 0 for key in ZERO_AT_JOIN), "terminal ownership did not drain")
    check(receipt["tasks_started"] == receipt["tasks_finished"] == receipt["tasks_joined"] == tasks and
          receipt["policy_calls"] == tasks and receipt["connects_started"] == receipt["direct_established"] == 1,
          "task, policy or Direct dial counts differ")
    records = select(rows, "core_session", generation=generation)
    check(len(records) == tasks, "session read count differs for handle")
    check(all(record["seq"] < release["seq"] for record in records),
          "session reads must precede successful handle release")
    requests = select(rows, "stop_request", generation=generation)
    check([row["ordinal"] for row in requests] == list(range(1, tasks + 1)) and
          [row["rc"] for row in requests] == ([0, 2] if tasks == 2 else [0]), "stop idempotence differs")
    for request in requests:
        check(0 <= request["duration_us"] < 100_000 and
              request["begin_us"] + request["duration_us"] <= request["us"], "slow or invalid stop call")
        ordered(request, wait)
    check(type(wait_end) is int and requests[-1]["us"] <= wait_end <= wait["us"],
          "successful wait return is outside the host clock bounds")
    if tasks == 2:
        check(requests[1]["begin_us"] == requests[0]["begin_us"] + requests[0]["duration_us"],
              "stop calls were not consecutive")
    return requests, wait, receipt, expired


def check_probe_interval(probe, last_request, timed):
    duration = probe["duration_us"]
    if timed:
        begin, end = probe["begin_us"], probe["end_us"]
        valid = (type(begin) is type(end) is int and last_request["us"] <= begin <= end <= probe["us"]
                 and duration == end - begin)
    else:
        # Sealed v1 journals bound the call by the preceding host event and its return log.
        begin, end = last_request["us"], probe["us"]
        valid = 0 <= duration <= end - begin
    check(type(duration) is int and valid, "150 ms wait duration disagrees with the host monotonic call interval")
    return [begin, end]


def check_echo(host, peer, generation, round_id, port):
    client = one(host, "host_echo", generation=generation, round=round_id)
    remote = one(peer, "peer_session", connection=round_id)
    expected = f"stage22|pid={client['pid']}|generation={generation}|round={round_id}".encode("ascii")
    check(client["sent_hex"] == client["received_hex"] == remote["received_hex"] == expected.hex(),
          f"round {round_id}: byte mismatch between host and echo peer")
    check(client["target_port"] == port and remote["received"] == remote["sent"] == len(expected) and
          remote["close_code"] in (0, 10053, 10054), f"round {round_id}: wrong target or echo counts")
    record = one(host, "core_session", generation=generation, client_port=client["client_port"])
    check(record["uploaded"] == record["downloaded"] == len(expected) and
          record["socks_reply"] == client["socks_reply"] == record["close_error"] == 0 and
          record["termination"] == (2 if round_id == 1 else 1), f"round {round_id}: Core session differs")
    ordered(client, record)
    return client, record, len(expected)


def check_callbacks(host, first, second):
    pairs = {}
    for generation, calls in ((first, 2), (second, 1)):
        enters = select(host, "callback_enter", generation=generation)
        returns = select(host, "callback_returning", generation=generation)
        check(len(enters) == len(returns) == calls, "callback count differs")
        for idx in range(1, calls + 1):
            enter = one(enters, "callback_enter", call=idx)
            leave = one(returns, "callback_returning", call=idx)
            check(enter["attempt"] == leave["attempt"] == idx and enter["thread"] > 0 and
                  enter["held"] == (idx == 2) and enter["socket_valid"] == leave["allow"] == 1 and
                  leave["gate_result"] == 0, "callback or borrowed socket failed")
            ordered(enter, leave)
            pairs[generation, idx] = (enter, leave)
    return pairs


def recount(run, host, peer):
    check(run["host_exit"] == run["peer_exit"] == 0 and
          not run["failure"] and not run["killed"], "run did not exit normally")
    check(run["host_pid"] != run["peer_pid"], "echo process is not independent")
    validate_log(host, run["host_pid"])
    validate_log(peer, run["peer_pid"])
    loaded = one(host, "dll_loaded")
    unloaded = one(host, "dll_unloaded")
    check(loaded == host[0] and one(host, "host_pass") == host[-1] and loaded["pointer_bits"] == 64 and
          PureWindowsPath(loaded["path"]) == PureWindowsPath(run["dll"]), "loaded module differs")
    check([row["event"] for row in peer] == ["peer_ready", "peer_session", "peer_session", "peer_pass"] and
          peer[0]["ip"] == run["address"] == "127.0.0.1" and peer[0]["port"] == run["peer_port"],
          "unexpected echo peer activity or address")
    starts = select(host, "prepared")
    check(len(starts) == 2 and 0 < starts[0]["generation"] < starts[1]["generation"], "generation IDs reused")
    first, second = (row["generation"] for row in starts)
    timed = run["schema"] == "weneed-stage22-run-v2"
    prepared1, running1, applied1 = check_start(host, first)
    prepared2, running2, applied2 = check_start(host, second)
    current1, record1, bytes1 = check_echo(host, peer, first, 1, run["peer_port"])
    current2, record2, bytes2 = check_echo(host, peer, second, 2, run["peer_port"])
    callbacks = check_callbacks(host, first, second)
    first_enter, first_return = callbacks[first, 1]
    held_enter, held_return = callbacks[first, 2]
    second_enter, second_return = callbacks[second, 1]
    requests1, wait1, terminal1, retired1 = check_stop(host, first, 2, held_return, timed)
    requests2, _, terminal2, retired2 = check_stop(host, second, 1, second_return, timed)

    active = one(host, "active_before_stop", generation=first)
    check(active["phase"] == 3 and active["active_sessions"] == 2 and active["callbacks"] == 1 and
          active["active_leases"] >= 1 and active["path"] == applied1["path"] and
          active["sequence"] == applied1["sequence"] and all(active[key] == running1[key] + 1 for key in NETWORK),
          "first generation was not doing business on the applied path at stop")
    probe = one(host, "stop_wait_probe", generation=first)
    pending = one(host, "active_while_stopping", generation=first)
    early = one(host, "early_release", generation=first)
    stop_ingress = one(host, "observation_ingress", generation=first, recipient=first, rc=-3)
    gate = one(host, "open_callback_gate", generation=first)
    interval = check_probe_interval(probe, requests1[-1], timed)
    check(probe["rc"] == 1 and probe["output_untouched"] == 1 and probe["timeout_ms"] == 150 and
          probe["duration_us"] >= probe["timeout_ms"] * 1000 and pending["phase"] == 4 and
          pending["callbacks"] == 1 and pending["active_sessions"] >= 1 and early["rc"] == -4,
          "pending callback or early-release evidence differs")
    ordered(loaded, prepared1, applied1, first_enter, first_return, current1, held_enter, active,
            *requests1, probe, pending, early, stop_ingress, gate, held_return, wait1, terminal1,
            record1, retired1, prepared2)
    check(active["us"] <= requests1[0]["begin_us"], "stop began before the active snapshot")
    held_request = one(host, "held_request", generation=first)
    ordered(current1, held_request, active)
    held_port = held_request["client_port"]
    held_record = one(host, "core_session", generation=first, client_port=held_port)
    check(held_record["session"] != record1["session"] and held_record["downloaded"] == held_record["uploaded"] ==
          held_record["close_error"] == 0 and (held_record["termination"], held_record["socks_reply"]) in
          ((2, -1), (6, 1), (7, 1)), "held socket was not retired before establish")
    ordered(terminal1, held_record)

    saved = one(host, "late_notice_saved", generation=first)
    before = one(host, "before_late", generation=second)
    late = one(host, "observation_ingress", generation=first, recipient=second)
    slot = one(host, "late_receipt_slot", generation=second)
    after = one(host, "after_late", generation=second)
    check(all(saved[key] == late[key] == stop_ingress[key] for key in NOTICE) and
          saved["path"] == applied1["path"] and saved["resolver_view"] == applied1["resolver_view"] and
          late["sequence"] == before["sequence"] + 1 and late["source_epoch"] == before["source_epoch"] and
          late["path"] != before["path"] and late["resolver_view"] != applied2["resolver_view"],
          "late notice is not a valid old-generation update")
    check(late["rc"] == -5 and slot["rc"] == 1 and
          before["phase"] == 3 and before["path"] == applied2["path"] and
          before["sequence"] == applied2["sequence"] and all(before[key] == running2[key] + 1 for key in NETWORK),
          "late notice did not produce the expected rejection")
    ignored = {"event", "seq", "us"}
    check({k: v for k, v in before.items() if k not in ignored} ==
          {k: v for k, v in after.items() if k not in ignored}, "second-generation state changed")
    ordered(applied1, saved, first_enter)
    ordered(applied2, before, late, slot, after, second_enter, second_return, current2, record2,
            *requests2, terminal2, retired2, unloaded, host[-1])
    for name, count in (("observation_ingress", 4), ("observation_applied", 2), ("core_session", 3),
                        ("callback_enter", 3), ("callback_returning", 3), ("stop_request", 3),
                        ("wait_returned", 2), ("stop_completed", 2), ("handle_release", 2),
                        ("context_freed", 2), ("released_handle_check", 2)):
        check(len(select(host, name)) == count, f"unexpected {name} event count")

    return {
        "pass": True, "host_pid": run["host_pid"], "echo_pid": run["peer_pid"],
        "dll_path": loaded["path"], "echo_port": run["peer_port"], "generations": [first, second],
        "echo_bytes_per_direction": [bytes1, bytes2], "selected_paths": [active["path"], before["path"]],
        "stop_request_us": [request["duration_us"] for request in requests1],
        "pending_wait_us": probe["duration_us"], "pending_wait_interval_us": interval,
        "pending_wait_interval_source": "call samples" if timed else "surrounding journal events",
        "shutdown_us": [terminal1["shutdown_us"], terminal2["shutdown_us"]],
        "joined_tasks": [terminal1["tasks_joined"], terminal2["tasks_joined"]],
        "held_socket_terminal": [held_record["termination"], held_record["socks_reply"]],
        "late_rc": late["rc"], "late_sequence": late["sequence"], "second_sequence": after["sequence"],
        "raw_events": [len(host), len(peer)],
    }


def rejection_controls(run, host, peer):
    late = [row for row in select(host, "observation_ingress") if row["recipient"] != row["generation"]][0]
    controls = (
        ("altered_peer_byte", "peer", one(peer, "peer_session", connection=1), "received_hex", "00"),
        ("pending_reported_done", "host", one(host, "stop_wait_probe"), "rc", 0),
        ("unjoined_task", "host", one(host, "stop_completed", generation=late["generation"]), "tasks_joined", 1),
        ("slow_stop", "host", one(host, "stop_request", generation=late["generation"], ordinal=1), "duration_us", 500_000),
        ("late_reported_accepted", "host", late, "rc", 0),
        ("second_path_mutated", "host", one(host, "after_late"), "path", late["path"]),
    )
    rejected = {}
    for name, side, event, field, value in controls:
        traces = {"host": deepcopy(host), "peer": deepcopy(peer)}
        traces[side][event["seq"] - 1][field] = value
        try:
            recount(run, traces["host"], traces["peer"])
        except ValueError as error:
            rejected[name] = str(error)
        else:
            raise ValueError(f"accepted counterexample: {name}")
    return rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", required=True, type=Path)
    parser.add_argument("--run", required=True, type=Path)
    parser.add_argument("--controls", action="store_true")
    args = parser.parse_args()
    build = read_json(args.build / "BUILD.json")
    run = read_json(args.run / "RUN.json")
    exports = check_identity(args.build, args.run, build, run)
    host = events(args.run / "host.jsonl")
    peer = events(args.run / "peer.jsonl")
    summary = recount(run, host, peer)
    summary["source_commit"] = build["source_commit"]
    summary["source_tree"] = build["source_tree"]
    summary["products"] = build["products"]
    summary["dll_exports"] = exports
    if args.controls:
        summary["control_errors"] = rejection_controls(run, host, peer)
        summary["rejected_controls"] = list(summary["control_errors"])
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, StructError) as error:
        raise SystemExit(f"recount failed: {error}") from error
