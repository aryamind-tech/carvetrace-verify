#!/usr/bin/env python3
# Copyright (c) 2026 Aryamind SARL
# Apache License, Version 2.0
"""
CARVETRACE.FORGEABILITY Phase A.5 — Java↔WASM chain-signature symmetry smoke.

Build TWO fixtures (one honest, one with a garbage signature on event 1),
pipe each through (a) the Java verifyAuthenticated path via a tiny harness
runner that calls ChainVerifier.verifyAuthenticated, and (b) the WASM
verify_chain_signatures via the existing Node wrapper pattern. Assert both
agree on Verified count / Failed index per fixture.

This is a single-file smoke (not extending the H2 fixture orchestrator),
intentional per the same H2/H3 split rationale.

Required env vars :
  JAVA_CP                  classpath containing the harness Main below
  CARVETRACE_WASM_NODE_PKG path to pkg-node (with verify_chain_signatures export)
  PUBLIC_KEY_PEM_PATH      PEM file of the producer public key used to sign the fixtures
  PRIVATE_KEY_PEM_PATH     PEM file of the producer's private key (PKCS#8) used to mint fixtures
"""

import json
import os
import struct
import subprocess
import sys
import tempfile
import hashlib

# Use the cryptography library for ECDSA signing of test fixtures (same library
# the Python SDK uses elsewhere ; pip-installable, no external services).
try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding
    from cryptography.hazmat.backends import default_backend
except ImportError:
    print("ERROR: install 'cryptography' (pip install cryptography)", file=sys.stderr)
    sys.exit(2)


def gen_keypair():
    sk = ec.generate_private_key(ec.SECP256R1(), default_backend())
    pk = sk.public_key()
    pk_pem = pk.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pk_der = pk.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fp = hashlib.sha256(pk_der).digest()
    sk_pem = sk.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return sk, sk_pem, pk_pem, fp


def build_preimage(parent_hash, hlc, schema_hash, producer_fp, payload, intended_after):
    # Must match HashComputer.preimage(...) byte-for-byte.
    out = bytearray()
    out += parent_hash
    out += struct.pack(">q", hlc)  # BE int64
    out += schema_hash
    out += producer_fp
    intended_bytes = len(intended_after) * 32
    out += struct.pack(">I", intended_bytes)
    for h in intended_after:
        out += h
    out += struct.pack(">I", len(payload))
    out += payload
    return bytes(out)


def sign(sk, preimage):
    # ECDSA-P256-SHA256, DER-encoded — same as Java SHA256withECDSA.
    return sk.sign(preimage, ec.ECDSA(hashes.SHA256()))


def envelope_record(hlc, hash_, parent_hash, schema_hash, producer_fp, payload, signature):
    r = bytearray()
    r += bytes([1])  # version
    r += struct.pack(">q", hlc)
    r += hash_
    r += parent_hash
    r += schema_hash
    r += producer_fp
    r += struct.pack(">I", len(payload))
    r += payload
    r += struct.pack(">I", len(signature))
    r += signature
    r += struct.pack(">I", 0)  # intended_after_count = 0
    return bytes(r)


def frame(records):
    out = bytearray()
    for r in records:
        out += struct.pack(">I", len(r))
        out += r
    return bytes(out)


def make_honest_fixture(sk, fp):
    schema = b"\x01" * 32
    p1 = b"event-1"
    preimage_1 = build_preimage(b"\x00" * 32, 1, schema, fp, p1, [])
    h1 = hashlib.sha256(preimage_1).digest()  # canonical chain hash
    s1 = sign(sk, preimage_1)
    e1 = envelope_record(1, h1, b"\x00" * 32, schema, fp, p1, s1)
    # Event 2 chains from event 1 (its parent_hash = h1)
    p2 = b"event-2"
    preimage_2 = build_preimage(h1, 2, schema, fp, p2, [])
    h2 = hashlib.sha256(preimage_2).digest()
    s2 = sign(sk, preimage_2)
    e2 = envelope_record(2, h2, h1, schema, fp, p2, s2)
    return frame([e1, e2])


def make_tampered_fixture(sk, fp):
    schema = b"\x01" * 32
    p1 = b"event-1"
    preimage_1 = build_preimage(b"\x00" * 32, 1, schema, fp, p1, [])
    h1 = hashlib.sha256(preimage_1).digest()
    s1 = sign(sk, preimage_1)
    e1 = envelope_record(1, h1, b"\x00" * 32, schema, fp, p1, s1)
    # Event 2 chains from event 1 ; canonical hash + preimage are honest but
    # the producer_signature is GARBAGE.
    p2 = b"event-2"
    preimage_2 = build_preimage(h1, 2, schema, fp, p2, [])
    h2 = hashlib.sha256(preimage_2).digest()
    garbage_sig = b"\xAB" * 72
    e2 = envelope_record(2, h2, h1, schema, fp, p2, garbage_sig)
    return frame([e1, e2])


def run_java(events_bytes, pk_pem_path):
    cp = os.environ["JAVA_CP"]
    proc = subprocess.run(
        [
            "java",
            "-cp",
            cp,
            "com.carvetrace.verify.chain.ChainSignaturesHarnessMain",
            pk_pem_path,
        ],
        input=events_bytes,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Java harness exit={proc.returncode}, stderr={proc.stderr.decode(errors='replace')}"
        )
    return json.loads(proc.stdout.decode())


def run_wasm(events_bytes, pk_pem_str):
    runner = os.environ.get("WASM_CHAIN_SIG_RUNNER")
    if not runner:
        # default : sibling carvetrace-verify-wasm/harness/
        here = os.path.dirname(os.path.abspath(__file__))
        runner = os.path.normpath(
            os.path.join(
                here,
                "..",
                "..",
                "..",
                "carvetrace-verify-wasm",
                "harness",
                "chain_signatures_node_runner.mjs",
            )
        )
    proc = subprocess.run(
        ["node", runner, pk_pem_str],
        input=events_bytes,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"WASM runner exit={proc.returncode}, stderr={proc.stderr.decode(errors='replace')}"
        )
    return json.loads(proc.stdout.decode())


def main():
    if "JAVA_CP" not in os.environ or "CARVETRACE_WASM_NODE_PKG" not in os.environ:
        print("ERROR: JAVA_CP + CARVETRACE_WASM_NODE_PKG must be set", file=sys.stderr)
        return 2

    sk, sk_pem, pk_pem, fp = gen_keypair()
    with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as f:
        f.write(pk_pem)
        pk_pem_path = f.name
    pk_pem_str = pk_pem.decode()

    rows = []
    failures = []

    # ----- Fixture 1 : honest -----
    honest = make_honest_fixture(sk, fp)
    j = run_java(honest, pk_pem_path)
    w = run_wasm(honest, pk_pem_str)
    expected = {"events_authenticated": 2, "verdict": "VERIFIED"}
    ok = j == w == expected
    rows.append(("honest_chain", j, w, expected, ok))
    if not ok:
        failures.append("honest_chain")

    # ----- Fixture 2 : garbage signature on event 1 -----
    tampered = make_tampered_fixture(sk, fp)
    j = run_java(tampered, pk_pem_path)
    w = run_wasm(tampered, pk_pem_str)
    # Both MUST fail at chain_index=1 with a signature-related reason ; we don't
    # require the reason strings to be byte-identical (they come from different
    # crypto libraries), but the structural verdict + chain_index MUST match.
    structural_match = (
        j.get("verdict") == "FAILED"
        and w.get("verdict") == "FAILED"
        and j.get("chain_index") == w.get("chain_index") == 1
    )
    rows.append(
        (
            "garbage_sig_on_event_1",
            {k: j[k] for k in ("verdict", "chain_index") if k in j},
            {k: w[k] for k in ("verdict", "chain_index") if k in w},
            {"verdict": "FAILED", "chain_index": 1},
            structural_match,
        )
    )
    if not structural_match:
        failures.append("garbage_sig_on_event_1")

    print(
        "CARVETRACE.FORGEABILITY Phase A.5 — Java↔WASM chain-signature symmetry"
    )
    print("=" * 78)
    print(f"{'Fixture':<32} {'Java':<28} {'WASM':<28} {'Match'}")
    print("-" * 78)
    for name, jr, wr, expected, ok in rows:
        mark = "✓" if ok else "✗"
        print(
            f"{name:<32} {json.dumps(jr, sort_keys=True):<28} {json.dumps(wr, sort_keys=True):<28} {mark}"
        )

    if failures:
        print(
            f"\nFAIL : {len(failures)} fixture(s) disagree : {failures}",
            file=sys.stderr,
        )
        return 1

    print("\nPASS : Java and WASM agree on chain-signature authentication.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
