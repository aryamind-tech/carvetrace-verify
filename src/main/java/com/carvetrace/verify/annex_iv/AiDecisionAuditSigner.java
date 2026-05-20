/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv;

import com.carvetrace.protocol.annex_iv.proto.AiDecisionAuditReport;
import com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement;
import com.carvetrace.protocol.report.proto.Attestation;
import com.google.protobuf.ByteString;
import java.io.ByteArrayOutputStream;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.Objects;

/**
 * CARVETRACE.AI_ACT.ANNEX_IV_REPORT — producer-side signer for the AI Decision Audit report shape.
 * Accepts both proto types ({@link AnnexIvAuditTrailSupplement} legacy + {@link
 * AiDecisionAuditReport} v0.4) ; canonical bytes are message-shape-agnostic since both messages
 * share field numbers for the signed fields.
 *
 * <p>Signs
 *
 * <pre>
 *   SHA-256(deterministic_proto(supplement \ attestation))
 *     || parent_canonical_hash  (32 zero bytes when standalone)
 *     || generated_at_hlc (8-byte big-endian)
 * </pre>
 *
 * with ECDSA P-256.
 */
public final class AiDecisionAuditSigner {

    private AiDecisionAuditSigner() {}

    public static Attestation sign(
            AiDecisionAuditReport report,
            PrivateKey producerPrivateKey,
            byte[] producerKeyFingerprint)
            throws GeneralSecurityException {
        Objects.requireNonNull(report, "report");
        Objects.requireNonNull(producerPrivateKey, "producerPrivateKey");
        Objects.requireNonNull(producerKeyFingerprint, "producerKeyFingerprint");
        if (producerKeyFingerprint.length != 32) {
            throw new IllegalArgumentException("producerKeyFingerprint must be 32 bytes");
        }
        byte[] canonicalHash = AiDecisionAuditSerializer.canonicalHash(report);
        byte[] payload =
                signedPayload(
                        canonicalHash,
                        report.getParentCanonicalHash().toByteArray(),
                        report.getGeneratedAtHlc());
        byte[] sig = doSign(producerPrivateKey, payload);
        return Attestation.newBuilder()
                .setCanonicalHash(ByteString.copyFrom(canonicalHash))
                .setSignature(ByteString.copyFrom(sig))
                .setProducerKeyFingerprint(ByteString.copyFrom(producerKeyFingerprint))
                .setAttestationHlc(report.getGeneratedAtHlc())
                .setSignatureAlgorithm(
                        com.carvetrace.verify.report.AttestationSigner.SIG_ALG_ECDSA_P256_SHA256)
                .build();
    }

    public static Attestation sign(
            AnnexIvAuditTrailSupplement supplement,
            PrivateKey producerPrivateKey,
            byte[] producerKeyFingerprint)
            throws GeneralSecurityException {
        Objects.requireNonNull(supplement, "supplement");
        Objects.requireNonNull(producerPrivateKey, "producerPrivateKey");
        Objects.requireNonNull(producerKeyFingerprint, "producerKeyFingerprint");
        if (producerKeyFingerprint.length != 32) {
            throw new IllegalArgumentException("producerKeyFingerprint must be 32 bytes");
        }
        byte[] canonicalHash = AiDecisionAuditSerializer.canonicalHash(supplement);
        byte[] payload =
                signedPayload(
                        canonicalHash,
                        supplement.getParentCanonicalHash().toByteArray(),
                        supplement.getGeneratedAtHlc());
        byte[] sig = doSign(producerPrivateKey, payload);
        return Attestation.newBuilder()
                .setCanonicalHash(ByteString.copyFrom(canonicalHash))
                .setSignature(ByteString.copyFrom(sig))
                .setProducerKeyFingerprint(ByteString.copyFrom(producerKeyFingerprint))
                .setAttestationHlc(supplement.getGeneratedAtHlc())
                .setSignatureAlgorithm(
                        com.carvetrace.verify.report.AttestationSigner.SIG_ALG_ECDSA_P256_SHA256)
                .build();
    }

    public static byte[] signedPayload(byte[] canonicalHash, AnnexIvAuditTrailSupplement s) {
        return signedPayload(
                canonicalHash, s.getParentCanonicalHash().toByteArray(), s.getGeneratedAtHlc());
    }

    public static byte[] signedPayload(byte[] canonicalHash, AiDecisionAuditReport s) {
        return signedPayload(
                canonicalHash, s.getParentCanonicalHash().toByteArray(), s.getGeneratedAtHlc());
    }

    private static byte[] signedPayload(byte[] canonicalHash, byte[] parent, long generatedAtHlc) {
        Objects.requireNonNull(canonicalHash, "canonicalHash");
        ByteArrayOutputStream baos = new ByteArrayOutputStream(32 + 32 + 8);
        baos.write(canonicalHash, 0, canonicalHash.length);
        if (parent != null && parent.length == 32) {
            baos.write(parent, 0, 32);
        } else {
            // Standalone supplement : pad to 32 zero bytes so the signed payload has a stable
            // fixed shape regardless of whether a parent CanonicalReport exists.
            baos.write(new byte[32], 0, 32);
        }
        for (int i = 7; i >= 0; i--) {
            baos.write((int) (generatedAtHlc >>> (i * 8)) & 0xff);
        }
        return baos.toByteArray();
    }

    private static byte[] doSign(PrivateKey privateKey, byte[] payload)
            throws GeneralSecurityException {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(privateKey);
        s.update(payload);
        return s.sign();
    }
}
