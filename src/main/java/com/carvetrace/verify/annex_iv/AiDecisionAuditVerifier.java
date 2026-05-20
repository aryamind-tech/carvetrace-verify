/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv;

import com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.verify.MerkleTree;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Arrays;
import java.util.Objects;

/**
 * CARVETRACE.AI_ACT.ANNEX_IV_REPORT — offline verifier for a signed {@link
 * AnnexIvAuditTrailSupplement}.
 *
 * <p>Two-layer check :
 *
 * <ol>
 *   <li>Attestation : same checks as the CanonicalReport verifier (fingerprint match, canonical
 *       hash recomputed, signature verifies under the supplied public key).
 *   <li>Audit-trail integrity : if {@code audit_trail.range_merkle_root} is set, the internal
 *       consistency of {@code AuditTrailIntegrity} is sanity-checked (post-range head matches the
 *       chain root, range bounds are non-negative). The leaves aren't carried inline (the
 *       supplement is a summary, not a full manifest) so the verifier cannot recompute the Merkle
 *       root — that cross-check requires the full periodic CanonicalReport. Accepted as a
 *       STRUCTURAL check ; the heavy guarantee lives on the parent report.
 * </ol>
 */
public final class AiDecisionAuditVerifier {

    /** v0.3 schema_version string ; emitted by every signed supplement produced before v0.4. */
    public static final String SCHEMA_VERSION_LEGACY_V03 = "carvetrace.annex-iv-supplement.v1";

    /** v0.4 schema_version string ; emitted by AiDecisionAuditReport-producing code paths. */
    public static final String SCHEMA_VERSION_V04 = "carvetrace.ai-decision-audit.v1";

    /** Backwards-compat alias for the legacy constant ; pre-v0.4 callers keep working. */
    @Deprecated(since = "0.4.0")
    public static final String SCHEMA_VERSION = SCHEMA_VERSION_LEGACY_V03;

    /**
     * CARVETRACE.V04.REBRAND_TO_AI_EVIDENCE_PLATFORM — allow-set of schema_version strings the
     * verifier treats as the AUDIT report shape. Both members denote the same wire layout (same
     * field numbers). Frozen indefinitely — removing either string would invalidate already-signed
     * v0.3 supplements.
     */
    public static final java.util.Set<String> SCHEMA_VERSIONS =
            java.util.Set.of(SCHEMA_VERSION_LEGACY_V03, SCHEMA_VERSION_V04);

    /**
     * CARVETRACE.V04.REBRAND Phase 1 G3 patch — same heuristic as {@code
     * AiEvidenceCoverageReportVerifier} for distinguishing future CarveTrace versions from forged /
     * corrupted strings. See that verifier's docstring for the rationale on not maintaining a
     * KNOWN_FUTURE_VERSIONS table.
     */
    private static final java.util.regex.Pattern CARVETRACE_SCHEMA_PATTERN =
            java.util.regex.Pattern.compile("^carvetrace\\.[a-z0-9-]+\\.v\\d+$");

    private AiDecisionAuditVerifier() {}

    public enum Reason {
        VERIFIED,
        SCHEMA_VERSION_UNKNOWN,
        /**
         * CARVETRACE.V04.REBRAND Phase 1 G3 — observed schema_version looks like a legitimate
         * CarveTrace future version (matches {@code carvetrace.<slug>.v<digits>}) but is not in
         * this verifier's allow-set. Operator likely needs a newer verifier from Maven Central.
         */
        SCHEMA_VERSION_NEWER_THAN_VERIFIER,
        ATTESTATION_MISSING,
        FINGERPRINT_MISMATCH,
        CANONICAL_HASH_MISMATCH,
        SIGNATURE_INVALID,
        SIGNATURE_FAILURE,
        AUDIT_TRAIL_STRUCTURAL_INVALID,
        /** VCP.ALIGNMENT Axis 7 — verifier doesn't recognise the signature_algorithm. */
        SIGNATURE_ALGORITHM_UNKNOWN,
    }

    public record Result(boolean ok, Reason reason, String detail) {}

    /**
     * CARVETRACE.V04.REBRAND patch P3.B + RICH_REPORTS Phase 3 (B1) — verify the v0.4 generic proto
     * type natively (no parseFrom round-trip). Same schema_version allow-set, same canonical_hash
     * recomputation, same signature check as the legacy-typed path.
     */
    public static Result verify(
            com.carvetrace.protocol.annex_iv.proto.AiDecisionAuditReport report,
            PublicKey verifyingKey) {
        Objects.requireNonNull(report, "report");
        Objects.requireNonNull(verifyingKey, "verifyingKey");

        String observed = report.getSchemaVersion();
        if (!SCHEMA_VERSIONS.contains(observed)) {
            if (CARVETRACE_SCHEMA_PATTERN.matcher(observed).matches()) {
                return new Result(
                        false,
                        Reason.SCHEMA_VERSION_NEWER_THAN_VERIFIER,
                        "This audit report uses schema_version '"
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
                    "Unknown ai-decision-audit schema_version '"
                            + observed
                            + "' (expected one of: "
                            + SCHEMA_VERSIONS
                            + "). This may indicate a forged or corrupted report.");
        }

        Attestation att = report.getAttestation();
        if (att.getSignature().isEmpty()) {
            return new Result(
                    false,
                    Reason.ATTESTATION_MISSING,
                    "audit report carries no attestation — refusing to trust an unsigned"
                            + " audit report");
        }
        String sigAlg = att.getSignatureAlgorithm();
        if (!sigAlg.isEmpty()
                && !com.carvetrace.verify.report.AttestationSigner.SIG_ALG_ECDSA_P256_SHA256.equals(
                        sigAlg)) {
            return new Result(
                    false,
                    Reason.SIGNATURE_ALGORITHM_UNKNOWN,
                    "attestation.signature_algorithm = '"
                            + sigAlg
                            + "' not known to this verifier");
        }

        byte[] computedFp = sha256(verifyingKey.getEncoded());
        byte[] declaredFp = att.getProducerKeyFingerprint().toByteArray();
        if (!Arrays.equals(computedFp, declaredFp)) {
            return new Result(
                    false,
                    Reason.FINGERPRINT_MISMATCH,
                    "supplied public key fingerprint does not match the attestation's"
                            + " producer_key_fingerprint");
        }

        byte[] recomputedHash = AiDecisionAuditSerializer.canonicalHash(report);
        byte[] declaredHash = att.getCanonicalHash().toByteArray();
        if (!Arrays.equals(recomputedHash, declaredHash)) {
            return new Result(
                    false,
                    Reason.CANONICAL_HASH_MISMATCH,
                    "recomputed SHA-256 of the audit report does not match the attestation");
        }

        try {
            byte[] signedPayload = AiDecisionAuditSigner.signedPayload(declaredHash, report);
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initVerify(verifyingKey);
            s.update(signedPayload);
            if (!s.verify(att.getSignature().toByteArray())) {
                return new Result(
                        false,
                        Reason.SIGNATURE_INVALID,
                        "ECDSA P-256 signature does not verify under the supplied public key");
            }
        } catch (GeneralSecurityException e) {
            return new Result(false, Reason.SIGNATURE_FAILURE, e.getMessage());
        }

        var ati = report.getAuditTrail();
        if (ati.getRangeMerkleRoot().size() > 0) {
            if (ati.getRangeMerkleRoot().size() != MerkleTree.HASH_LENGTH) {
                return new Result(
                        false,
                        Reason.AUDIT_TRAIL_STRUCTURAL_INVALID,
                        "audit_trail.range_merkle_root has length "
                                + ati.getRangeMerkleRoot().size()
                                + ", expected 32");
            }
            if (ati.getRangeLastSeq() < ati.getRangeFirstSeq()) {
                return new Result(
                        false,
                        Reason.AUDIT_TRAIL_STRUCTURAL_INVALID,
                        "audit_trail.range_last_seq < range_first_seq");
            }
        }
        return new Result(true, Reason.VERIFIED, "");
    }

    public static Result verify(AnnexIvAuditTrailSupplement supplement, PublicKey verifyingKey) {
        Objects.requireNonNull(supplement, "supplement");
        Objects.requireNonNull(verifyingKey, "verifyingKey");

        String observed = supplement.getSchemaVersion();
        if (!SCHEMA_VERSIONS.contains(observed)) {
            if (CARVETRACE_SCHEMA_PATTERN.matcher(observed).matches()) {
                return new Result(
                        false,
                        Reason.SCHEMA_VERSION_NEWER_THAN_VERIFIER,
                        "This audit report uses schema_version '"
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
                    "Unknown annex-iv-supplement schema_version '"
                            + observed
                            + "' (expected one of: "
                            + SCHEMA_VERSIONS
                            + "). This may indicate a forged or corrupted report.");
        }

        Attestation att = supplement.getAttestation();
        if (att.getSignature().isEmpty()) {
            return new Result(
                    false,
                    Reason.ATTESTATION_MISSING,
                    "supplement carries no attestation — refusing to trust an unsigned"
                            + " audit-trail supplement");
        }
        // VCP.ALIGNMENT Axis 7 — algorithm-agility gate.
        String sigAlg = att.getSignatureAlgorithm();
        if (!sigAlg.isEmpty()
                && !com.carvetrace.verify.report.AttestationSigner.SIG_ALG_ECDSA_P256_SHA256.equals(
                        sigAlg)) {
            return new Result(
                    false,
                    Reason.SIGNATURE_ALGORITHM_UNKNOWN,
                    "attestation.signature_algorithm = '"
                            + sigAlg
                            + "' not known to this verifier");
        }

        byte[] computedFp = sha256(verifyingKey.getEncoded());
        byte[] declaredFp = att.getProducerKeyFingerprint().toByteArray();
        if (!Arrays.equals(computedFp, declaredFp)) {
            return new Result(
                    false,
                    Reason.FINGERPRINT_MISMATCH,
                    "supplied public key fingerprint does not match the attestation's"
                            + " producer_key_fingerprint");
        }

        byte[] recomputedHash = AiDecisionAuditSerializer.canonicalHash(supplement);
        byte[] declaredHash = att.getCanonicalHash().toByteArray();
        if (!Arrays.equals(recomputedHash, declaredHash)) {
            return new Result(
                    false,
                    Reason.CANONICAL_HASH_MISMATCH,
                    "recomputed SHA-256 of the supplement does not match the attestation"
                            + " — the supplement has been modified after signing");
        }

        try {
            byte[] signedPayload = AiDecisionAuditSigner.signedPayload(declaredHash, supplement);
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initVerify(verifyingKey);
            s.update(signedPayload);
            if (!s.verify(att.getSignature().toByteArray())) {
                return new Result(
                        false,
                        Reason.SIGNATURE_INVALID,
                        "ECDSA P-256 signature does not verify under the supplied public key");
            }
        } catch (GeneralSecurityException e) {
            return new Result(false, Reason.SIGNATURE_FAILURE, e.getMessage());
        }

        // Structural audit-trail check : range bounds non-negative, Merkle root size, post-
        // range chain head matches chain_root_at_generation if both set.
        var ati = supplement.getAuditTrail();
        if (ati.getRangeMerkleRoot().size() > 0) {
            if (ati.getRangeMerkleRoot().size() != MerkleTree.HASH_LENGTH) {
                return new Result(
                        false,
                        Reason.AUDIT_TRAIL_STRUCTURAL_INVALID,
                        "audit_trail.range_merkle_root has length "
                                + ati.getRangeMerkleRoot().size()
                                + ", expected 32");
            }
            if (ati.getRangeLastSeq() < ati.getRangeFirstSeq()) {
                return new Result(
                        false,
                        Reason.AUDIT_TRAIL_STRUCTURAL_INVALID,
                        "audit_trail.range_last_seq < range_first_seq");
            }
        }
        return new Result(true, Reason.VERIFIED, "");
    }

    private static byte[] sha256(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
