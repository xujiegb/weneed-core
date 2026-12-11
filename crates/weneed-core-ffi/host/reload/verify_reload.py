#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
# SPDX-License-Identifier: BSD-3-Clause

"""Verify Windows C host FFI load -> start/stop -> release -> FreeLibrary unload -> reload lifecycle."""

import argparse
import hashlib
import json
from pathlib import Path
import re


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def events(path: Path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8-sig").splitlines() if line.strip()]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", required=True, type=Path)
    ap.add_argument("--run", required=True, type=Path)
    args = ap.parse_args()

    build = read_json(args.build / "BUILD.json")
    run = read_json(args.run / "RUN.json")
    assert build["schema"] == "weneed-ffi-reload-build-v1"
    assert run["schema"] == "weneed-ffi-reload-run-v1"
    assert run["source_commit"] == build["source_commit"]
    assert run["host_exit"] == 0 and run["peer_exit"] == 0
    assert run["before"] == run["after"]
    assert run["before"]["dll"] == build["products"]["weneed_core_ffi.dll"]["sha256"]
    assert run["before"]["exe"] == build["products"]["weneed_reload_host.exe"]["sha256"]

    host = events(args.run / "host.jsonl")
    peer = events(args.run / "peer.jsonl")
    stderr_lines = [ln for ln in (args.run / "host.stderr.log").read_text(encoding="utf-8-sig").splitlines() if ln.strip()]
    assert all(re.fullmatch(r"\d{4}-\d{2}-\d{2}T[\d:.]+Z INFO \[core\] (?:tun )?core (?:started|stopped)", ln) for ln in stderr_lines), stderr_lines
    assert (args.run / "peer.stderr.log").stat().st_size == 0

    by_ev = [e["event"] for e in host]
    assert by_ev == [
        "dll_load",
        "socks_round",
        "socks_round",
        "dll_unloaded",
        "dll_reload",
        "socks_round",
        "generation_reset_verified",
        "packet_json_round",
        "dll_unloaded",
        "host_pass",
    ], by_ev

    unloads = [e for e in host if e["event"] == "dll_unloaded"]
    assert len(unloads) == 2 and all(e["handle_after_free"] == 0 for e in unloads)
    gen_reset = [e for e in host if e["event"] == "generation_reset_verified"][0]
    assert gen_reset["generation"] == 1
    assert all(e["clean"] == 1 for e in host if e["event"] in ("socks_round", "packet_json_round"))

    tcp_sessions = [e for e in peer if e["event"] == "peer_tcp_session"]
    udp_sessions = [e for e in peer if e["event"] == "peer_udp_session"]
    assert len(tcp_sessions) == 3
    assert len(udp_sessions) == 1

    socks_rounds = [e for e in host if e["event"] == "socks_round"]
    for sr, pt in zip(socks_rounds, tcp_sessions):
        assert sr["hex"] == pt["hex"]
        assert sr["bytes"] == pt["bytes"]

    pkt_round = [e for e in host if e["event"] == "packet_json_round"][0]
    assert pkt_round["hex"] == udp_sessions[0]["hex"]
    assert pkt_round["trace_events"] > 0

    print(json.dumps({
        "pass": True,
        "toolchain_version": build["toolchain_version"],
        "dll_sha256": run["before"]["dll"],
        "unloads_verified_null_module": 2,
        "reload_generation_reset_to_1": True,
        "socks_rounds": len(socks_rounds),
        "packet_json_udp_echo_bytes": pkt_round["bytes"],
    }, indent=2))


if __name__ == "__main__":
    main()
