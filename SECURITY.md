# Security Policy

## Supported versions

| Version | Status |
|---|---|
| 0.3.x | Full security support |
| 0.2.x | Security-only patches until v0.4 release |
| < 0.2 | End-of-life |

## Reporting a vulnerability

Email : `security@aryamind.com`

PGP key : https://aryamind.com/security (fingerprint published there)

We acknowledge reports within 48 hours. Triage + severity assignment +
fix-by date within 7 days. Public disclosure (CVE if applicable) 30
days after the fix release.

## Scope

`carvetrace-verify` is the **canonical Java verifier**. Together with
`carvetrace-verify-python` and `carvetrace-verify-wasm`, the three
verifiers produce byte-identical verdicts on the same input fixtures.

Vulnerabilities in this repo (signature verification bypass, Merkle
proof forgery acceptance, TSA token forgery acceptance, etc.) are
critical because they directly affect the *don't trust, verify* claim
that CarveTrace makes to compliance officers and external auditors.

Please report any byte-divergence between this verifier and the
Python / WASM verifiers — divergence violates the cross-impl integrity
guarantee.

## What we audit

See the canonical security overview at
https://github.com/aryamind-tech/carvetrace/blob/main/docs/security-overview.md
for the 5-axis internal audit methodology and current findings list.
