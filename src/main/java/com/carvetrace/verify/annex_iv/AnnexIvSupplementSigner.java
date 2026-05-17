/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv;

import com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement;
import com.carvetrace.protocol.report.proto.Attestation;
import com.google.protobuf.ByteString;
import java.io.ByteArrayOutputStream;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.Objects;

/**
 * CARVETRACE.AI_ACT.ANNEX_IV_REPORT — producer-side signer for {@link AnnexIvAuditTrailSupplement}.
 *
 * <p>Mirrors {@code AttestationSigner} + {@code TamperReportSigner}. Signs
 *
 * <pre>
 *   SHA-256(deterministic_proto(supplement \ attestation))
 *     || parent_canonical_hash  (32 zero bytes when standalone)
 *     || generated_at_hlc (8-byte big-endian)
 * </pre>
 *
 * with ECDSA P-256. The parent binding lets a verifier confirm the supplement was generated
 * alongside a specific periodic CanonicalReport (when both are produced together).
 */
public final class AnnexIvSupplementSigner {

    private AnnexIvSupplementSigner() {}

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
        byte[] canonicalHash = AnnexIvSupplementSerializer.canonicalHash(supplement);
        byte[] payload = signedPayload(canonicalHash, supplement);
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(producerPrivateKey);
        s.update(payload);
        byte[] sig = s.sign();
        return Attestation.newBuilder()
                .setCanonicalHash(ByteString.copyFrom(canonicalHash))
                .setSignature(ByteString.copyFrom(sig))
                .setProducerKeyFingerprint(ByteString.copyFrom(producerKeyFingerprint))
                .setAttestationHlc(supplement.getGeneratedAtHlc())
                // VCP.ALIGNMENT Axis 7 — algorithm-agility identifier.
                .setSignatureAlgorithm(
                        com.carvetrace.verify.report.AttestationSigner.SIG_ALG_ECDSA_P256_SHA256)
                .build();
    }

    /** The byte sequence the signature covers. Verifier mirrors this. */
    public static byte[] signedPayload(byte[] canonicalHash, AnnexIvAuditTrailSupplement s) {
        Objects.requireNonNull(canonicalHash, "canonicalHash");
        Objects.requireNonNull(s, "supplement");
        ByteArrayOutputStream baos = new ByteArrayOutputStream(32 + 32 + 8);
        baos.write(canonicalHash, 0, canonicalHash.length);
        byte[] parent = s.getParentCanonicalHash().toByteArray();
        if (parent.length == 32) {
            baos.write(parent, 0, 32);
        } else {
            // Standalone supplement : pad to 32 zero bytes so the signed payload has a stable
            // fixed shape regardless of whether a parent CanonicalReport exists.
            baos.write(new byte[32], 0, 32);
        }
        long hlc = s.getGeneratedAtHlc();
        for (int i = 7; i >= 0; i--) {
            baos.write((int) (hlc >>> (i * 8)) & 0xff);
        }
        return baos.toByteArray();
    }
}
