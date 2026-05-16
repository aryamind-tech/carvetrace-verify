#!/usr/bin/env python3
# Copyright (c) 2026 Aryamind SARL
# Apache License, Version 2.0
"""
Cross-impl byte-identity harness for the CTP envelope format-2 verdict JSON.

Slice B (Java-only): runs the Java verifier CLI against every fixture under
the supplied --fixtures-dir and diffs the verifier's stdout against the
paired <FIXTURE_ID>.expected.json file byte-for-byte.

Slices C and D will plug in their verifiers (Python and Rust/WASM) via the
--python-verifier and --wasm-verifier options below. The harness's job is
ONLY orchestration + byte-diff; verdict semantics are owned by the
verifiers themselves.

Hard rules from CTP_EVIDENCE_DESIGN:
  - Compare COMPACT verdict JSON (no whitespace, sorted keys).
  - Compare byte-for-byte. A trailing newline is a failure.
  - The Java implementation is the CANONICAL REFERENCE. Other verifiers
    must match Java's bytes. Disagreements are bugs in the other
    implementation, never in Java's emission (per design §6).

Usage:
  harness.py --fixtures-dir /path/to/evidence/v2 \\
             --java-jar    /path/to/carvetrace-verify-cli.jar \\
             [--signer-trust /path/to/signer-roots.pem] \\
             [--tsa-trust    /path/to/tsa-roots.pem]
"""

import argparse
import os
import pathlib
import subprocess
import sys


def run_java(args, fixture):
    """Invoke the Java CLI in --verdict-json mode and return its stdout bytes."""
    env = os.environ.copy()
    if args.signer_trust:
        env["CARVETRACE_SIGNER_TRUST"] = str(args.signer_trust)
    if args.tsa_trust:
        env["CARVETRACE_TSA_TRUST"] = str(args.tsa_trust)
    proc = subprocess.run(
        ["java", "-jar", str(args.java_jar), "--verdict-json", str(fixture)],
        capture_output=True,
        env=env,
        check=False,
    )
    return proc.stdout, proc.returncode, proc.stderr


def diff_fixture(args, fixture):
    """Verify one fixture; return (pass: bool, detail: str)."""
    expected_path = fixture.with_suffix(".expected.json")
    actual, rc, stderr = run_java(args, fixture)
    if not expected_path.exists():
        return False, f"missing expected JSON at {expected_path}"
    expected = expected_path.read_bytes()
    if actual != expected:
        # Trim long blobs for readability.
        return False, (
            f"byte mismatch\n"
            f"  expected ({len(expected)} bytes): {expected[:200]!r}\n"
            f"  actual   ({len(actual)} bytes):   {actual[:200]!r}\n"
            f"  rc={rc} stderr={stderr.decode(errors='replace')[:400]}"
        )
    return True, "ok"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixtures-dir", required=True, type=pathlib.Path)
    parser.add_argument("--java-jar", required=True, type=pathlib.Path)
    parser.add_argument("--signer-trust", type=pathlib.Path)
    parser.add_argument("--tsa-trust", type=pathlib.Path)
    args = parser.parse_args()
    if not args.fixtures_dir.is_dir():
        print(f"error: --fixtures-dir not found: {args.fixtures_dir}", file=sys.stderr)
        return 2
    if not args.java_jar.is_file():
        print(f"error: --java-jar not found: {args.java_jar}", file=sys.stderr)
        return 2

    fixtures = sorted(args.fixtures_dir.glob("*.ctp"))
    if not fixtures:
        print(f"error: no .ctp fixtures under {args.fixtures_dir}", file=sys.stderr)
        return 2

    failures = 0
    for f in fixtures:
        ok, detail = diff_fixture(args, f)
        if ok:
            print(f"PASS {f.name}")
        else:
            print(f"FAIL {f.name}")
            print(f"     {detail}")
            failures += 1
    print(f"\n{len(fixtures) - failures}/{len(fixtures)} fixtures passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
