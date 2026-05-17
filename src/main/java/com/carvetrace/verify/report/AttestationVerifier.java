/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.report;

import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.CanonicalReport;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Arrays;
import java.util.Objects;

/**
 * Offline verifier for an {@link Attestation} embedded in a rendered report. CARVETRACE.V01.SHIP
 * Phase 2.2.
 *
 * <p>Returns a structured {@link Result} so callers can render rich verdicts (signature ok,
 * canonical hash mismatch, fingerprint mismatch).
 */
public final class AttestationVerifier {

    private AttestationVerifier() {}

    public enum Reason {
        VERIFIED,
        SCHEMA_VERSION_UNKNOWN,
        FINGERPRINT_MISMATCH,
        CANONICAL_HASH_MISMATCH,
        SIGNATURE_INVALID,
        SIGNATURE_FAILURE,
        /** VCP.ALIGNMENT Axis 7 — verifier doesn't recognise the signature_algorithm. */
        SIGNATURE_ALGORITHM_UNKNOWN
    }

    public record Result(boolean ok, Reason reason, String detail) {}

    /**
     * Verify an attestation against the report it was supposedly signed over and the producer's
     * public key.
     *
     * @param report the parsed CanonicalReport (recovered from the embedded blob)
     * @param attestation the parsed Attestation (recovered from the embedded blob)
     * @param verifyingKey the producer's public key (loaded from PEM by the caller)
     */
    public static Result verify(
            CanonicalReport report, Attestation attestation, PublicKey verifyingKey) {
        Objects.requireNonNull(report, "report");
        Objects.requireNonNull(attestation, "attestation");
        Objects.requireNonNull(verifyingKey, "verifyingKey");

        if (!CanonicalReportBuilder.SCHEMA_VERSION.equals(report.getSchemaVersion())) {
            return new Result(
                    false,
                    Reason.SCHEMA_VERSION_UNKNOWN,
                    "report schema_version is '"
                            + report.getSchemaVersion()
                            + "' ; this verifier knows '"
                            + CanonicalReportBuilder.SCHEMA_VERSION
                            + "'");
        }

        // VCP.ALIGNMENT Axis 7 — algorithm-agility : empty string means today's default
        // (ECDSA-P256-SHA256, for back-compat with pre-axis-7 attestations). Any value
        // we don't know is refused outright — a PQC migration must ship a verifier
        // upgrade BEFORE producers start signing with the new algorithm.
        String sigAlg = attestation.getSignatureAlgorithm();
        if (!sigAlg.isEmpty() && !AttestationSigner.SIG_ALG_ECDSA_P256_SHA256.equals(sigAlg)) {
            return new Result(
                    false,
                    Reason.SIGNATURE_ALGORITHM_UNKNOWN,
                    "attestation.signature_algorithm = '"
                            + sigAlg
                            + "' is not known to this verifier (knows only '' / '"
                            + AttestationSigner.SIG_ALG_ECDSA_P256_SHA256
                            + "')");
        }

        byte[] computedFp = AttestationSigner.fingerprintOf(verifyingKey);
        byte[] declaredFp = attestation.getProducerKeyFingerprint().toByteArray();
        if (!Arrays.equals(computedFp, declaredFp)) {
            return new Result(
                    false,
                    Reason.FINGERPRINT_MISMATCH,
                    "supplied public key fingerprint does not match the attestation's"
                            + " producer_key_fingerprint");
        }

        byte[] recomputedHash = CanonicalReportSerializer.canonicalHash(report);
        byte[] declaredHash = attestation.getCanonicalHash().toByteArray();
        if (!Arrays.equals(recomputedHash, declaredHash)) {
            return new Result(
                    false,
                    Reason.CANONICAL_HASH_MISMATCH,
                    "recomputed SHA-256 of the canonical report does not match the value the"
                            + " attestation says it signed — the report has been tampered with"
                            + " after signing");
        }

        try {
            byte[] signedPayload = AttestationSigner.signedPayload(declaredHash, report);
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initVerify(verifyingKey);
            s.update(signedPayload);
            boolean ok = s.verify(attestation.getSignature().toByteArray());
            if (!ok) {
                return new Result(
                        false,
                        Reason.SIGNATURE_INVALID,
                        "ECDSA P-256 signature does not verify under the supplied public key");
            }
        } catch (GeneralSecurityException e) {
            return new Result(
                    false,
                    Reason.SIGNATURE_FAILURE,
                    "ECDSA verification raised: " + e.getMessage());
        }

        return new Result(true, Reason.VERIFIED, "");
    }
}
