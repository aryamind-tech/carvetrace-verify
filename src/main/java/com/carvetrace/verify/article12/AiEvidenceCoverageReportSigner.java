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
import com.google.protobuf.InvalidProtocolBufferException;
import java.io.ByteArrayOutputStream;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.Objects;

/**
 * CARVETRACE.UI.PROD_GRADE_ESSENTIAL — producer-side signer for {@link Article12CoverageReport}.
 *
 * <p>Mirrors {@code AiDecisionAuditSigner}. Signs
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

    /**
     * CARVETRACE.V04.REBRAND patch P3.A — overload accepting the v0.4 generic-name proto type. A
     * v0.4 customer constructing {@link AiEvidenceCoverageReport} via the generic builder can now
     * sign it directly. Implementation : parse the v0.4 bytes back into the legacy proto type
     * ({@link Article12CoverageReport}, retained as a deprecated alias with identical field numbers
     * per Phase 1) and delegate to the existing signer. The bytes are wire-equivalent so the
     * resulting Attestation is byte-identical.
     */
    public static Attestation sign(
            AiEvidenceCoverageReport report,
            PrivateKey producerPrivateKey,
            byte[] producerKeyFingerprint)
            throws GeneralSecurityException {
        Objects.requireNonNull(report, "report");
        try {
            Article12CoverageReport legacy =
                    Article12CoverageReport.parseFrom(report.toByteArray());
            return sign(legacy, producerPrivateKey, producerKeyFingerprint);
        } catch (InvalidProtocolBufferException e) {
            // The two proto types share field numbers (Phase 1 wire-compat invariant) ; a
            // parseFrom failure here would indicate a Phase 1 regression. Convert to a
            // GeneralSecurityException so the API signature stays consistent.
            throw new GeneralSecurityException(
                    "wire-compat parse failed — Phase 1 invariant regression?", e);
        }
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
        byte[] payload = signedPayload(canonicalHash, report);
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(producerPrivateKey);
        s.update(payload);
        byte[] sig = s.sign();
        return Attestation.newBuilder()
                .setCanonicalHash(ByteString.copyFrom(canonicalHash))
                .setSignature(ByteString.copyFrom(sig))
                .setProducerKeyFingerprint(ByteString.copyFrom(producerKeyFingerprint))
                .setAttestationHlc(report.getGeneratedAtHlc())
                .setSignatureAlgorithm(AttestationSigner.SIG_ALG_ECDSA_P256_SHA256)
                .build();
    }

    public static byte[] signedPayload(byte[] canonicalHash, Article12CoverageReport r) {
        Objects.requireNonNull(canonicalHash, "canonicalHash");
        Objects.requireNonNull(r, "report");
        ByteArrayOutputStream baos = new ByteArrayOutputStream(32 + 24);
        baos.write(canonicalHash, 0, canonicalHash.length);
        writeLongBE(baos, r.getPeriodFromHlc());
        writeLongBE(baos, r.getPeriodToHlc());
        writeLongBE(baos, r.getGeneratedAtHlc());
        return baos.toByteArray();
    }

    private static void writeLongBE(ByteArrayOutputStream baos, long v) {
        for (int i = 7; i >= 0; i--) {
            baos.write((int) (v >>> (i * 8)) & 0xff);
        }
    }
}
