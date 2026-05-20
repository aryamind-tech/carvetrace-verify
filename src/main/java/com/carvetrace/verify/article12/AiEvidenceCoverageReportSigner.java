/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12;

import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.carvetrace.protocol.report.proto.Article12CoverageReport;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.verify.report.AttestationSigner;
import com.google.protobuf.ByteString;
import java.io.ByteArrayOutputStream;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.Objects;

/**
 * CARVETRACE.UI.PROD_GRADE_ESSENTIAL — producer-side signer for the AI Evidence Coverage report
 * shape. Accepts both proto types ({@link Article12CoverageReport} legacy + {@link
 * AiEvidenceCoverageReport} v0.4) ; the signed payload is shape-agnostic since both messages share
 * field numbers for the signed fields.
 *
 * <p>Signs
 *
 * <pre>
 *   SHA-256(deterministic_proto(report \ attestation))
 *     || period_from_hlc (8-byte BE)
 *     || period_to_hlc   (8-byte BE)
 *     || generated_at_hlc (8-byte BE)
 * </pre>
 *
 * <p>The HLC suffix prevents tokenless substitution attacks (a malicious verifier-side actor cannot
 * swap two reports with the same canonical content but different periods).
 */
public final class AiEvidenceCoverageReportSigner {

    private AiEvidenceCoverageReportSigner() {}

    public static Attestation sign(
            AiEvidenceCoverageReport report,
            PrivateKey producerPrivateKey,
            byte[] producerKeyFingerprint)
            throws GeneralSecurityException {
        Objects.requireNonNull(report, "report");
        Objects.requireNonNull(producerPrivateKey, "producerPrivateKey");
        Objects.requireNonNull(producerKeyFingerprint, "producerKeyFingerprint");
        if (producerKeyFingerprint.length != 32) {
            throw new IllegalArgumentException("producerKeyFingerprint must be 32 bytes");
        }
        byte[] canonicalHash = AiEvidenceCoverageReportSerializer.canonicalHash(report);
        byte[] payload =
                signedPayload(
                        canonicalHash,
                        report.getPeriodFromHlc(),
                        report.getPeriodToHlc(),
                        report.getGeneratedAtHlc());
        byte[] sig = doSign(producerPrivateKey, payload);
        return Attestation.newBuilder()
                .setCanonicalHash(ByteString.copyFrom(canonicalHash))
                .setSignature(ByteString.copyFrom(sig))
                .setProducerKeyFingerprint(ByteString.copyFrom(producerKeyFingerprint))
                .setAttestationHlc(report.getGeneratedAtHlc())
                .setSignatureAlgorithm(AttestationSigner.SIG_ALG_ECDSA_P256_SHA256)
                .build();
    }

    public static Attestation sign(
            Article12CoverageReport report,
            PrivateKey producerPrivateKey,
            byte[] producerKeyFingerprint)
            throws GeneralSecurityException {
        Objects.requireNonNull(report, "report");
        Objects.requireNonNull(producerPrivateKey, "producerPrivateKey");
        Objects.requireNonNull(producerKeyFingerprint, "producerKeyFingerprint");
        if (producerKeyFingerprint.length != 32) {
            throw new IllegalArgumentException("producerKeyFingerprint must be 32 bytes");
        }
        byte[] canonicalHash = AiEvidenceCoverageReportSerializer.canonicalHash(report);
        byte[] payload =
                signedPayload(
                        canonicalHash,
                        report.getPeriodFromHlc(),
                        report.getPeriodToHlc(),
                        report.getGeneratedAtHlc());
        byte[] sig = doSign(producerPrivateKey, payload);
        return Attestation.newBuilder()
                .setCanonicalHash(ByteString.copyFrom(canonicalHash))
                .setSignature(ByteString.copyFrom(sig))
                .setProducerKeyFingerprint(ByteString.copyFrom(producerKeyFingerprint))
                .setAttestationHlc(report.getGeneratedAtHlc())
                .setSignatureAlgorithm(AttestationSigner.SIG_ALG_ECDSA_P256_SHA256)
                .build();
    }

    public static byte[] signedPayload(byte[] canonicalHash, Article12CoverageReport r) {
        return signedPayload(
                canonicalHash, r.getPeriodFromHlc(), r.getPeriodToHlc(), r.getGeneratedAtHlc());
    }

    public static byte[] signedPayload(byte[] canonicalHash, AiEvidenceCoverageReport r) {
        return signedPayload(
                canonicalHash, r.getPeriodFromHlc(), r.getPeriodToHlc(), r.getGeneratedAtHlc());
    }

    private static byte[] signedPayload(
            byte[] canonicalHash, long periodFromHlc, long periodToHlc, long generatedAtHlc) {
        Objects.requireNonNull(canonicalHash, "canonicalHash");
        ByteArrayOutputStream baos = new ByteArrayOutputStream(32 + 24);
        baos.write(canonicalHash, 0, canonicalHash.length);
        writeLongBE(baos, periodFromHlc);
        writeLongBE(baos, periodToHlc);
        writeLongBE(baos, generatedAtHlc);
        return baos.toByteArray();
    }

    private static byte[] doSign(PrivateKey producerPrivateKey, byte[] payload)
            throws GeneralSecurityException {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(producerPrivateKey);
        s.update(payload);
        return s.sign();
    }

    private static void writeLongBE(ByteArrayOutputStream baos, long v) {
        for (int i = 7; i >= 0; i--) {
            baos.write((int) (v >>> (i * 8)) & 0xff);
        }
    }
}
