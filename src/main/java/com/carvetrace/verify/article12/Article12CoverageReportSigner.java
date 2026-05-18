/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12;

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
 * CARVETRACE.UI.PROD_GRADE_ESSENTIAL — producer-side signer for {@link Article12CoverageReport}.
 *
 * <p>Mirrors {@code AnnexIvSupplementSigner}. Signs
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
public final class Article12CoverageReportSigner {

    private Article12CoverageReportSigner() {}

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
        byte[] canonicalHash = Article12CoverageReportSerializer.canonicalHash(report);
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
