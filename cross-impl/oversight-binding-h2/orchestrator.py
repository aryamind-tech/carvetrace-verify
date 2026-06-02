#!/usr/bin/env python3
# Copyright (c) 2026 Aryamind SARL
# Apache License, Version 2.0
"""
Article 14 H2 cross-impl runtime gate — orchestrator + fixture generator.

ONE byte stream, TWO readers. This script generates 6 raw/events.proto byte streams
PROGRAMMATICALLY (one per scenario), then pipes the IDENTICAL stream to both the Java
wrapper (OversightBindingHarnessMain) and the WASM-side Node wrapper. It asserts
byte-identical canonical JSON verdicts AND failure_category fields per scenario.

Deliberately separate from carvetrace-verify/cross-impl/harness.py (which is the CTP
envelope-format fixture-corpus harness). See README.md in this dir for the H2/H3 split
rationale ; the user instruction (2026-06-03) was : bare-minimum runtime gate now, no
CTP-style fixture-corpus refactor, no CI workflow integration today.

Required env vars :
  JAVA_CP                   classpath/jar that contains
                            com.carvetrace.verify.chain.OversightBindingHarnessMain
                            (typically
                            carvetrace-verify/target/carvetrace-verify-0.3.0-SNAPSHOT-cli.jar)
  WASM_RUNNER               absolute path to
                            carvetrace-verify-wasm/harness/oversight_binding_node_runner.mjs
  CARVETRACE_WASM_NODE_PKG  absolute path to the wasm-pack --target nodejs output dir
                            (the Node wrapper forwards this to require())

Exit 0 only when all 6 scenarios agree. Non-zero + per-scenario diff to stderr on any
mismatch.
"""

import hashlib
import json
import os
import struct
import subprocess
import sys

# ----------------------------------------------------------------------------
# Schema-hash pins — MUST match :
#   carvetrace-verify-wasm/src/oversight_binding.rs:31-44   (drift-pinned in Rust)
#   carvetrace-protocol  LifecycleSchemaHashes              (Java reference)
#   carvetrace-sdk-python schema_hashes.py:34, 37           (Python reference)
# A protocol change rotates these → unit tests on both sides + this orchestrator
# all fail simultaneously, surfacing the rotation immediately.
# ----------------------------------------------------------------------------
AI_INFERENCE_SCHEMA_HASH = bytes.fromhex(
    "2442b2d878721e9469657a56566b7d8262a5bea984de322e46e14b92bd49bf3a"
)
HUMAN_OVERSIGHT_SCHEMA_HASH = bytes.fromhex(
    "c1b7abe5c79bd169d8ac747234d0b8dafc9bce9e266a89fd733b9f2d0914c531"
)


def synth_hash(seed: str) -> bytes:
    """Deterministic 32-byte content-addressable hash for an event in a fixture.

    We do NOT recompute the canonical chain hash (HashComputer) here — the binding
    verifier doesn't re-derive event hashes ; it just looks them up by the hash stored
    in the envelope. The orchestrator is responsible for pointing oversight events at
    referent hashes that exist (or deliberately don't) in the same fixture's stream.
    """
    return hashlib.sha256(seed.encode("utf-8")).digest()


def envelope_record(
    event_hash: bytes,
    parent_hash: bytes,
    schema_hash: bytes,
    payload: bytes,
) -> bytes:
    """Build one envelope record per the Java codec wire layout at
    CarveEventEnvelopeCodec.java:32-47 (version=1, no signature, no intended-after).
    """
    assert len(event_hash) == 32
    assert len(parent_hash) == 32
    assert len(schema_hash) == 32
    return (
        bytes([1])  # version
        + struct.pack(">Q", 0)  # hlc
        + event_hash
        + parent_hash
        + schema_hash
        + bytes(32)  # producer_key_fingerprint
        + struct.pack(">I", len(payload))
        + payload
        + struct.pack(">I", 0)  # signature_len
        + struct.pack(">I", 0)  # intended_after_count
    )


def frame(records):
    """Length-prefix each record per RawEventsExporter.java:130-142."""
    out = bytearray()
    for r in records:
        out += struct.pack(">I", len(r))
        out += r
    return bytes(out)


def oversight_payload(inference_event_hash: bytes) -> bytes:
    """Synthesise a HumanOversightEvent proto3 payload with field 1
    (inference_event_hash) set to the given bytes. Field 1, wire-type LEN, tag 0x0A.
    """
    p = bytearray([0x0A])  # tag : field=1, wire=LEN
    n = len(inference_event_hash)
    # varint-encode length
    while True:
        b = n & 0x7F
        n >>= 7
        if n != 0:
            b |= 0x80
        p.append(b)
        if n == 0:
            break
    p += inference_event_hash
    return bytes(p)


# ----------------------------------------------------------------------------
# Scenarios — 1-to-1 mirror of the unit-test scenarios on both sides.
# Read from :
#   Java : carvetrace-verify/src/test/java/.../OversightBindingVerifierTest.java
#   WASM : carvetrace-verify-wasm/src/oversight_binding.rs (tests module)
# Do NOT invent new scenarios here that the unit tests don't already cover.
# ----------------------------------------------------------------------------


def scenario_1_valid_binding():
    inf = synth_hash("inference")
    over = synth_hash("oversight")
    return (
        frame(
            [
                envelope_record(inf, bytes(32), AI_INFERENCE_SCHEMA_HASH, b""),
                envelope_record(
                    over, inf, HUMAN_OVERSIGHT_SCHEMA_HASH, oversight_payload(inf)
                ),
            ]
        ),
        {"oversight_count": 1, "verdict": "VERIFIED"},
    )


def scenario_2_empty_inference_event_hash():
    over = synth_hash("oversight")
    # payload = empty bytes → proto3 field 1 absent → empty/malformed path
    return (
        frame([envelope_record(over, bytes(32), HUMAN_OVERSIGHT_SCHEMA_HASH, b"")]),
        {"chain_index": 0, "failure_category": "EMPTY_HASH", "verdict": "FAILED"},
    )


def scenario_3_dangling_referent():
    dangling = bytes([0xAB] * 32)
    over = synth_hash("oversight")
    return (
        frame(
            [
                envelope_record(
                    over,
                    bytes(32),
                    HUMAN_OVERSIGHT_SCHEMA_HASH,
                    oversight_payload(dangling),
                )
            ]
        ),
        {
            "chain_index": 0,
            "failure_category": "DANGLING_REFERENT",
            "verdict": "FAILED",
        },
    )


def scenario_4_wrong_type_referent():
    # Referent is on the chain but is NOT an ai.inference (made-up schema_hash).
    other_schema_hash = bytes([0xEE] * 32)
    other_hash = synth_hash("other")
    over = synth_hash("oversight")
    return (
        frame(
            [
                envelope_record(other_hash, bytes(32), other_schema_hash, b""),
                envelope_record(
                    over,
                    other_hash,
                    HUMAN_OVERSIGHT_SCHEMA_HASH,
                    oversight_payload(other_hash),
                ),
            ]
        ),
        {
            "chain_index": 1,
            "failure_category": "WRONG_TYPE_REFERENT",
            "verdict": "FAILED",
        },
    )


def scenario_5_multiple_one_bad():
    inf = synth_hash("inference")
    good_over = synth_hash("good")
    bad_over = synth_hash("bad")
    dangling = bytes([0x99] * 32)
    return (
        frame(
            [
                envelope_record(inf, bytes(32), AI_INFERENCE_SCHEMA_HASH, b""),
                envelope_record(
                    good_over,
                    inf,
                    HUMAN_OVERSIGHT_SCHEMA_HASH,
                    oversight_payload(inf),
                ),
                envelope_record(
                    bad_over,
                    good_over,
                    HUMAN_OVERSIGHT_SCHEMA_HASH,
                    oversight_payload(dangling),
                ),
            ]
        ),
        {
            "chain_index": 2,
            "failure_category": "DANGLING_REFERENT",
            "verdict": "FAILED",
        },
    )


def scenario_6_no_oversights():
    inf = synth_hash("inference")
    return (
        frame([envelope_record(inf, bytes(32), AI_INFERENCE_SCHEMA_HASH, b"")]),
        {"oversight_count": 0, "verdict": "VERIFIED"},
    )


SCENARIOS = [
    ("1_valid_binding", scenario_1_valid_binding),
    ("2_empty_inference_event_hash", scenario_2_empty_inference_event_hash),
    ("3_dangling_referent", scenario_3_dangling_referent),
    ("4_wrong_type_referent", scenario_4_wrong_type_referent),
    ("5_multiple_oversights_one_bad", scenario_5_multiple_one_bad),
    ("6_no_oversights", scenario_6_no_oversights),
]


def run_java(events_bytes: bytes) -> dict:
    cp = os.environ["JAVA_CP"]
    proc = subprocess.run(
        [
            "java",
            "-cp",
            cp,
            "com.carvetrace.verify.chain.OversightBindingHarnessMain",
        ],
        input=events_bytes,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Java wrapper exit={proc.returncode}, stderr={proc.stderr.decode(errors='replace')}"
        )
    raw = proc.stdout.decode()
    return {"raw": raw, "obj": json.loads(raw)}


def run_wasm(events_bytes: bytes) -> dict:
    runner = os.environ["WASM_RUNNER"]
    proc = subprocess.run(
        ["node", runner],
        input=events_bytes,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"WASM wrapper exit={proc.returncode}, stderr={proc.stderr.decode(errors='replace')}"
        )
    raw = proc.stdout.decode()
    return {"raw": raw, "obj": json.loads(raw)}


def main():
    missing = [
        v
        for v in ("JAVA_CP", "WASM_RUNNER", "CARVETRACE_WASM_NODE_PKG")
        if v not in os.environ
    ]
    if missing:
        print(f"ERROR: missing env var(s) : {missing}", file=sys.stderr)
        print(__doc__, file=sys.stderr)
        return 2

    rows = []
    failures = []
    for name, scenario in SCENARIOS:
        events_bytes, expected = scenario()
        try:
            j = run_java(events_bytes)
            w = run_wasm(events_bytes)
        except RuntimeError as e:
            print(f"\nFATAL on {name}: {e}", file=sys.stderr)
            return 3

        # Byte-identical raw JSON is the strongest form of agreement we can
        # assert. Both wrappers emit alphabetical-key compact JSON specifically
        # to make this trivial.
        bytes_match = j["raw"] == w["raw"]
        expected_match = j["obj"] == expected and w["obj"] == expected
        ok = bytes_match and expected_match

        rows.append(
            {
                "scenario": name,
                "fixture_bytes": len(events_bytes),
                "java_json": j["raw"],
                "wasm_json": w["raw"],
                "expected": expected,
                "ok": ok,
                "bytes_match": bytes_match,
                "expected_match": expected_match,
            }
        )
        if not ok:
            failures.append(name)

    # ----- Render the agreement table -----
    print("Article 14 H2 cross-impl harness — 6-scenario agreement table")
    print("=" * 78)
    print(
        f"{'Scenario':<32} {'Bytes':>5}  {'J=W':<3}  {'J=E':<3}  {'Status'}"
    )
    print("-" * 78)
    for r in rows:
        je = r["java_json"] == json.dumps(
            r["expected"], sort_keys=True, separators=(",", ":")
        )
        mark_jw = "✓" if r["bytes_match"] else "✗"
        mark_je = "✓" if je else "✗"
        status = "PASS" if r["ok"] else "FAIL"
        print(
            f"{r['scenario']:<32} {r['fixture_bytes']:>5}  {mark_jw:<3}  {mark_je:<3}  {status}"
        )

    if failures:
        print(f"\nFAIL : {len(failures)} scenario(s) disagree :", file=sys.stderr)
        for r in rows:
            if not r["ok"]:
                print(f"\n--- {r['scenario']} ---", file=sys.stderr)
                print(f"  java : {r['java_json']}", file=sys.stderr)
                print(f"  wasm : {r['wasm_json']}", file=sys.stderr)
                print(
                    f"  expected (canonical): "
                    + json.dumps(r["expected"], sort_keys=True, separators=(",", ":")),
                    file=sys.stderr,
                )
        return 1

    print(
        "\nPASS : 6/6 scenarios — Java verdict bytes == WASM verdict bytes == expected"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
