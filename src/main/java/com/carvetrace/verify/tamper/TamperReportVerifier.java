/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tamper;

import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.tamper.proto.TamperReport;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Arrays;
import java.util.Objects;

/**
 * USER.REPORT.UPGRADE.V2 Phase 3 — offline verifier for a signed {@link TamperReport}.
 *
 * <p>Mirrors {@code com.carvetrace.verify.report.AttestationVerifier}. A successful verification
 * proves :
 *
 * <ul>
 *   <li>the report was signed by the producer whose public key fingerprint matches the embedded
 *       attestation ;
 *   <li>the report has not been modified since signing (the recomputed canonical hash matches).
 * </ul>
 *
 * <p>It does NOT prove the original detection was correct — only that this signed alert is
 * authentic. Operators / regulators receive these as authoritative incident notices, much like RFC
 * 3161 timestamp tokens are authoritative time witnesses.
 */
public final class TamperReportVerifier {

    private TamperReportVerifier() {}

    public enum Reason {
        VERIFIED,
        SCHEMA_VERSION_UNKNOWN,
        ATTESTATION_MISSING,
        FINGERPRINT_MISMATCH,
        CANONICAL_HASH_MISMATCH,
        SIGNATURE_INVALID,
        SIGNATURE_FAILURE,
        /** VCP.ALIGNMENT Axis 7 — verifier doesn't recognise the signature_algorithm. */
        SIGNATURE_ALGORITHM_UNKNOWN,
    }

    public record Result(boolean ok, Reason reason, String detail) {}

    public static final String SCHEMA_VERSION = "carvetrace.tamper-report.v1";

    public static Result verify(TamperReport report, PublicKey verifyingKey) {
        Objects.requireNonNull(report, "report");
        Objects.requireNonNull(verifyingKey, "verifyingKey");

        if (!SCHEMA_VERSION.equals(report.getSchemaVersion())) {
            return new Result(
                    false,
                    Reason.SCHEMA_VERSION_UNKNOWN,
                    "tamper-report schema_version is '"
                            + report.getSchemaVersion()
                            + "' ; this verifier knows '"
                            + SCHEMA_VERSION
                            + "'");
        }

        Attestation att = report.getAttestation();
        if (att.getSignature().isEmpty()) {
            return new Result(
                    false,
                    Reason.ATTESTATION_MISSING,
                    "tamper-report carries no attestation — refusing to trust an unsigned alert");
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

        byte[] recomputedHash = TamperReportSerializer.canonicalHash(report);
        byte[] declaredHash = att.getCanonicalHash().toByteArray();
        if (!Arrays.equals(recomputedHash, declaredHash)) {
            return new Result(
                    false,
                    Reason.CANONICAL_HASH_MISMATCH,
                    "recomputed SHA-256 of the tamper-report does not match the value the"
                            + " attestation says it signed — the report has been modified"
                            + " after signing");
        }

        try {
            byte[] signedPayload = TamperReportSigner.signedPayload(declaredHash, report);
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
        return new Result(true, Reason.VERIFIED, "");
    }

    private static byte[] sha256(byte[] in) {
        try {
            return java.security.MessageDigest.getInstance("SHA-256").digest(in);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
