/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.bundle;

import java.util.List;

/**
 * CARVETRACE.V04.BUNDLE_EXPORT Phase 4a — bundle verification verdict.
 *
 * <p>{@code overallVerified=true} iff every check passed. The {@code checks} list carries per-step
 * success descriptions ; {@code failures} carries per-step failure descriptions.
 *
 * <p>CLI {@code verify-bundle} prints both lists then exits with 0 / 2 based on {@code
 * overallVerified}.
 */
public record BundleVerificationResult(
        boolean overallVerified, List<String> checks, List<String> failures) {

    public BundleVerificationResult {
        checks = List.copyOf(checks);
        failures = List.copyOf(failures);
    }

    public String renderSummary() {
        StringBuilder sb = new StringBuilder();
        for (String c : checks) sb.append("  ✓ ").append(c).append('\n');
        for (String f : failures) sb.append("  ✗ ").append(f).append('\n');
        sb.append('\n');
        sb.append("Overall : ").append(overallVerified ? "VERIFIED" : "FAILED").append('\n');
        if (overallVerified) {
            sb.append('\n');
            sb.append("Scope : the verifier validated\n");
            sb.append("  - the bundle envelope (manifest signature + every file's SHA-256), and\n");
            sb.append("  - the embedded report.proto attestation (same producer public key).\n");
            sb.append("\n");
            sb.append("Not yet verified by this tool (v0.5 work — the bundle still contains the\n");
            sb.append("underlying data) :\n");
            sb.append(
                    "  - per-event chain signatures in raw/events.proto (every CarveEvent carries\n");
            sb.append("    its own ECDSA signature ; the v0.4 verifier doesn't iterate them).\n");
            sb.append(
                    "  - per-TSA-anchor RFC 3161 token validation against the QTSP certificate\n");
            sb.append("    chain.\n");
            sb.append(
                    "  - Bitcoin OTS anchor cross-check against a public Bitcoin block explorer.\n");
            sb.append("\n");
            sb.append(
                    "To verify those layers today, extract the bundle and use the full verifier on\n");
            sb.append("the individual files :\n");
            sb.append("  java -jar carvetrace-verify-cli.jar verify extracted/report.pdf \\\n");
            sb.append("    --public-key extracted/verification/public-key.pem\n");
        }
        return sb.toString();
    }
}
