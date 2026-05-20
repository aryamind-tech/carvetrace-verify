/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12;

import com.carvetrace.protocol.report.proto.Article12CoverageReport;
import com.carvetrace.protocol.report.proto.Attestation;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Arrays;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Offline verifier for {@link Article12CoverageReport}. Mirrors the AnnexIvSupplement /
 * TamperReport verifier pattern : schema_version pin + canonical_hash match + signature match.
 *
 * <p>CARVETRACE.V04.REBRAND_TO_AI_EVIDENCE_PLATFORM : the verifier now accepts BOTH the v0.3 legacy
 * schema_version string ({@link #SCHEMA_VERSION_LEGACY_V03}) AND the v0.4 generic-naming string
 * ({@link #SCHEMA_VERSION_V04}). The two strings denote the SAME report shape ; the rebrand
 * preserves wire-format compatibility by giving the legacy and v0.4 messages identical field
 * numbers (see {@code carvetrace-protocol} test {@code
 * com.carvetrace.protocol.rebrand.RebrandWireEquivalenceTest}). Already-signed v0.3 reports MUST
 * continue to verify under v0.4 verifiers — touching the schema_version string would invalidate
 * every existing signed report, so both strings live in the {@link #SCHEMA_VERSIONS} allow-set
 * indefinitely.
 */
public final class AiEvidenceCoverageReportVerifier {

    /** v0.3 schema_version string ; emitted by every signed report produced before v0.4. */
    public static final String SCHEMA_VERSION_LEGACY_V03 = "carvetrace.article-12-coverage.v1";

    /** v0.4 schema_version string ; emitted by AiEvidenceCoverageReport-producing code paths. */
    public static final String SCHEMA_VERSION_V04 = "carvetrace.ai-evidence-coverage.v1";

    /** Backwards-compat alias for the legacy constant ; pre-v0.4 callers keep working. */
    @Deprecated(since = "0.4.0")
    public static final String SCHEMA_VERSION = SCHEMA_VERSION_LEGACY_V03;

    /**
     * Allow-set of schema_version strings the verifier treats as the COVERAGE report shape. Both
     * members denote the same wire layout (same field numbers). Frozen indefinitely — removing
     * either string would invalidate already-signed reports.
     */
    public static final Set<String> SCHEMA_VERSIONS =
            Set.of(SCHEMA_VERSION_LEGACY_V03, SCHEMA_VERSION_V04);

    /**
     * CARVETRACE.V04.REBRAND Phase 1 G3 patch — heuristic for distinguishing a "future CarveTrace
     * schema version this binary doesn't know yet" from a "forged or corrupted schema_version". A
     * string matching {@code carvetrace.<slug>.v<digits>} is treated as a plausible future
     * CarveTrace version (operator likely needs a newer verifier) ; anything else is treated as
     * suspicious (forgery / corruption). We deliberately avoid a KNOWN_FUTURE_VERSIONS table — it
     * would be empty in v0.4 (we don't know v0.5 strings) and would rot.
     */
    private static final Pattern CARVETRACE_SCHEMA_PATTERN =
            Pattern.compile("^carvetrace\\.[a-z0-9-]+\\.v\\d+$");

    public enum Reason {
        OK,
        SCHEMA_VERSION_UNKNOWN,
        /**
         * CARVETRACE.V04.REBRAND Phase 1 G3 — the {@code schema_version} string looks like a
         * legitimate CarveTrace version but is not in this verifier's allow-set. Operator likely
         * needs a newer verifier from Maven Central. Distinguished from {@link
         * #SCHEMA_VERSION_UNKNOWN} which suggests a forged or corrupted report.
         */
        SCHEMA_VERSION_NEWER_THAN_VERIFIER,
        ATTESTATION_MISSING,
        SIGNATURE_ALGORITHM_UNKNOWN,
        CANONICAL_HASH_MISMATCH,
        SIGNATURE_INVALID,
    }

    public record Result(boolean ok, Reason reason, String detail) {}

    private AiEvidenceCoverageReportVerifier() {}

    /**
     * CARVETRACE.V04.REBRAND patch P3.B + RICH_REPORTS Phase 3 (B1) — verify the v0.4 generic proto
     * type natively. Mirrors the legacy-typed path : same schema_version allow-set, same
     * canonical_hash recomputation, same signature check. Implemented natively (not via parseFrom
     * round-trip) since {@code AiEvidenceCoverageReportSerializer} / {@code Signer} now expose
     * v0.4-typed overloads.
     */
    public static Result verify(
            com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport report,
            PublicKey verifyingKey) {
        java.util.Objects.requireNonNull(report, "report");
        String observed = report.getSchemaVersion();
        if (!SCHEMA_VERSIONS.contains(observed)) {
            if (CARVETRACE_SCHEMA_PATTERN.matcher(observed).matches()) {
                return new Result(
                        false,
                        Reason.SCHEMA_VERSION_NEWER_THAN_VERIFIER,
                        "This report uses schema_version '"
                                + observed
                                + "' which is not recognised by this verifier (supports: "
                                + SCHEMA_VERSIONS
                                + "). The string looks like a CarveTrace future-version format ;"
                                + " download the latest verifier from Maven Central"
                                + " (groupId=ma.aryamind artifactId=carvetrace-verify).");
            }
            return new Result(
                    false,
                    Reason.SCHEMA_VERSION_UNKNOWN,
                    "Unknown schema_version '"
                            + observed
                            + "' (expected one of: "
                            + SCHEMA_VERSIONS
                            + "). This may indicate a forged or corrupted report.");
        }
        if (!report.hasAttestation()) {
            return new Result(false, Reason.ATTESTATION_MISSING, "no Attestation field");
        }
        Attestation att = report.getAttestation();
        String alg = att.getSignatureAlgorithm();
        if (alg == null || alg.isEmpty()) {
            return new Result(
                    false,
                    Reason.SIGNATURE_ALGORITHM_UNKNOWN,
                    "Attestation.signature_algorithm is empty — refusing to verify (VCP Axis 7)");
        }
        if (!"ECDSA-P256-SHA256".equals(alg)) {
            return new Result(
                    false,
                    Reason.SIGNATURE_ALGORITHM_UNKNOWN,
                    "unsupported signature_algorithm: " + alg);
        }
        byte[] recomputed = AiEvidenceCoverageReportSerializer.canonicalHash(report);
        if (!Arrays.equals(recomputed, att.getCanonicalHash().toByteArray())) {
            return new Result(
                    false,
                    Reason.CANONICAL_HASH_MISMATCH,
                    "Attestation.canonical_hash != SHA-256(serialised report \\ attestation)");
        }
        byte[] signedPayload = AiEvidenceCoverageReportSigner.signedPayload(recomputed, report);
        try {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initVerify(verifyingKey);
            s.update(signedPayload);
            if (!s.verify(att.getSignature().toByteArray())) {
                return new Result(
                        false, Reason.SIGNATURE_INVALID, "ECDSA verify rejected the signature");
            }
        } catch (Exception e) {
            return new Result(false, Reason.SIGNATURE_INVALID, e.getMessage());
        }
        return new Result(true, Reason.OK, "signature + canonical hash + algorithm pinned");
    }

    public static Result verify(Article12CoverageReport report, PublicKey verifyingKey) {
        String observed = report.getSchemaVersion();
        if (!SCHEMA_VERSIONS.contains(observed)) {
            if (CARVETRACE_SCHEMA_PATTERN.matcher(observed).matches()) {
                return new Result(
                        false,
                        Reason.SCHEMA_VERSION_NEWER_THAN_VERIFIER,
                        "This report uses schema_version '"
                                + observed
                                + "' which is not recognised by this verifier (supports: "
                                + SCHEMA_VERSIONS
                                + "). The string looks like a CarveTrace future-version format ;"
                                + " download the latest verifier from Maven Central"
                                + " (groupId=ma.aryamind artifactId=carvetrace-verify).");
            }
            return new Result(
                    false,
                    Reason.SCHEMA_VERSION_UNKNOWN,
                    "Unknown schema_version '"
                            + observed
                            + "' (expected one of: "
                            + SCHEMA_VERSIONS
                            + "). This may indicate a forged or corrupted report.");
        }
        if (!report.hasAttestation()) {
            return new Result(false, Reason.ATTESTATION_MISSING, "no Attestation field");
        }
        Attestation att = report.getAttestation();
        String alg = att.getSignatureAlgorithm();
        if (alg == null || alg.isEmpty()) {
            return new Result(
                    false,
                    Reason.SIGNATURE_ALGORITHM_UNKNOWN,
                    "Attestation.signature_algorithm is empty — refusing to verify (VCP Axis 7)");
        }
        if (!"ECDSA-P256-SHA256".equals(alg)) {
            return new Result(
                    false,
                    Reason.SIGNATURE_ALGORITHM_UNKNOWN,
                    "unsupported signature_algorithm: " + alg);
        }
        byte[] recomputed = AiEvidenceCoverageReportSerializer.canonicalHash(report);
        if (!Arrays.equals(recomputed, att.getCanonicalHash().toByteArray())) {
            return new Result(
                    false,
                    Reason.CANONICAL_HASH_MISMATCH,
                    "Attestation.canonical_hash != SHA-256(serialised report \\ attestation)");
        }
        byte[] signedPayload = AiEvidenceCoverageReportSigner.signedPayload(recomputed, report);
        try {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initVerify(verifyingKey);
            s.update(signedPayload);
            if (!s.verify(att.getSignature().toByteArray())) {
                return new Result(
                        false, Reason.SIGNATURE_INVALID, "ECDSA verify rejected the signature");
            }
        } catch (Exception e) {
            return new Result(false, Reason.SIGNATURE_INVALID, e.getMessage());
        }
        return new Result(true, Reason.OK, "signature + canonical hash + algorithm pinned");
    }
}
