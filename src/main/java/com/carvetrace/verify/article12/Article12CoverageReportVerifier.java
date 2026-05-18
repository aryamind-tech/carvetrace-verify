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

/**
 * Offline verifier for {@link Article12CoverageReport}. Mirrors the AnnexIvSupplement /
 * TamperReport verifier pattern : schema_version pin + canonical_hash match + signature match.
 */
public final class Article12CoverageReportVerifier {

    public static final String SCHEMA_VERSION = "carvetrace.article-12-coverage.v1";

    public enum Reason {
        OK,
        SCHEMA_VERSION_UNKNOWN,
        ATTESTATION_MISSING,
        SIGNATURE_ALGORITHM_UNKNOWN,
        CANONICAL_HASH_MISMATCH,
        SIGNATURE_INVALID,
    }

    public record Result(boolean ok, Reason reason, String detail) {}

    private Article12CoverageReportVerifier() {}

    public static Result verify(Article12CoverageReport report, PublicKey verifyingKey) {
        if (!SCHEMA_VERSION.equals(report.getSchemaVersion())) {
            return new Result(
                    false,
                    Reason.SCHEMA_VERSION_UNKNOWN,
                    "expected " + SCHEMA_VERSION + " got " + report.getSchemaVersion());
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
        byte[] recomputed = Article12CoverageReportSerializer.canonicalHash(report);
        if (!Arrays.equals(recomputed, att.getCanonicalHash().toByteArray())) {
            return new Result(
                    false,
                    Reason.CANONICAL_HASH_MISMATCH,
                    "Attestation.canonical_hash != SHA-256(serialised report \\ attestation)");
        }
        byte[] signedPayload = Article12CoverageReportSigner.signedPayload(recomputed, report);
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
