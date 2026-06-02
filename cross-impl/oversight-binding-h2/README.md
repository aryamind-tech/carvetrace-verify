# Article 14 H2 cross-impl runtime gate — bespoke harness

Bare-minimum runtime cross-impl gate for the Article 14 oversight-binding verifier
(Piece 1 of the first-class binding chantier, 2026-06-02..03). Closes the runtime
gate the Piece 1 spec required without forcing a CTP-style fixture-corpus refactor.

## Why this lives outside `cross-impl/harness.py`

`cross-impl/harness.py` is the CTP envelope-format byte-identity harness — fixture
files paired with `.expected.json` verdicts, CLI flags per verifier, trust-store
env vars. Extending it for Article 14 binding would have meant :

- Defining `.events.proto` fixture file format + `.expected.json` pairs for 6 scenarios.
- Adding `--java-oversight-cli` / `--wasm-oversight-binary` flags + per-verifier
  invocation paths.
- Reusing the harness's per-verdict-axis comparison machinery (designed for CTP
  verdicts with 6 axis names — wrong shape for the binding verdict).
- A CI workflow extension to keep both harnesses in lockstep.

That's the right long-term move (H3 in the user's tranchage) — but it inflates
Piece 1's blast radius for marginal value over a focused bespoke harness when the
binding verifier has a clean, small surface and 6 well-bounded scenarios.

Per operator decision (2026-06-03) : **H2 now, H3 later**. When the
`cross-impl/harness.py` corpus is next touched for a different reason (e.g. a new
CTP fixture set), fold the 6 oversight-binding scenarios into the same corpus
mechanism and retire this directory. Track in **TD-CI-WASM-PARITY** :

> 2026-06-03 — H2 bespoke harness shipped at `cross-impl/oversight-binding-h2/`
> for Article 14 oversight-binding (Piece 1). Lives outside `harness.py` because
> the binding-verdict shape is different from the CTP axis-vector shape and the
> CTP fixture-file convention adds infrastructure the binding harness does not
> need today. Fold into `harness.py` when next that harness is opened for an
> unrelated change ; do NOT consolidate prematurely — the bespoke harness has
> proved the gate bites and is cheap to keep until then.

## What this harness asserts

For each of the 6 unit-test-mirror scenarios :

1. The orchestrator (Python) generates ONE byte stream programmatically.
2. The IDENTICAL bytes are piped to the Java wrapper AND the WASM Node wrapper.
3. Both wrappers emit canonical compact JSON verdicts with alphabetical key order.
4. The harness asserts the two JSON outputs are **byte-identical** AND match the
   scenario's expected verdict (verdict + failure_category + chain_index, or
   verdict + oversight_count).

A "Java agrees with WASM on PASS but disagrees on WHY they failed" outcome
**fails the gate** — `failure_category` is part of the byte-identity comparison.

## How to run

```bash
# 1. Build the Java fat CLI jar (carvetrace-verify).
cd carvetrace-verify
mvn -DskipTests=true package

# 2. Build the WASM Node target (carvetrace-verify-wasm).
cd ../carvetrace-verify-wasm
~/.cargo/bin/wasm-pack build --target nodejs --release --out-dir pkg-node -- --features wasm

# 3. Run the orchestrator.
cd ../carvetrace-verify
JAVA_CP="$(pwd)/target/carvetrace-verify-0.3.0-SNAPSHOT-cli.jar" \
WASM_RUNNER="$(pwd)/../carvetrace-verify-wasm/harness/oversight_binding_node_runner.mjs" \
CARVETRACE_WASM_NODE_PKG="$(pwd)/../carvetrace-verify-wasm/pkg-node" \
python3 cross-impl/oversight-binding-h2/orchestrator.py
```

Exit 0 + 6/6 PASS table → gate is green. Non-zero + per-scenario diff to stderr →
gate failed, fix the divergence before shipping.

## Deliberate-failure proof

The orchestrator's gate is meaningful only if it actually fails on real divergence.
The commit shipping this harness includes a deliberate-failure run (one wrapper's
output is perturbed in a scratch edit, the orchestrator exits non-zero with a
per-scenario diff to stderr, then the edit is reverted). See commit message for the
captured output.

## Out of scope

- Pieces 2 and 3 (Python SDK default binding + Article14Mapping audit).
- Per-event ECDSA chain-signature verification.
- eIDAS TSA / RFC 3161 token validation.
- Confidence-gating semantics.
- Integration with the broader CI workflow (`.github/workflows/cross-impl-harness.yml`).
- Multi-party envelopes (codec mode != NONE) — out of scope of the binding verifier
  per the verifier's own contract.
