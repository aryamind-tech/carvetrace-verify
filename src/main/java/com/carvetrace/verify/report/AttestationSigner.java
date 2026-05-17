/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.report;

import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.google.protobuf.ByteString;
import java.io.ByteArrayOutputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Objects;

/**
 * Signs a {@link CanonicalReport} into an {@link Attestation}. CARVETRACE.V01.SHIP Phase 2.2.
 *
 * <p>Pattern :
 *
 * <ol>
 *   <li>{@code canonical_hash = SHA-256(deterministic-proto(canonical_report))}
 *   <li>{@code signed_payload = canonical_hash || chain_root || I64BE(generated_at_hlc)}
 *   <li>{@code signature = ECDSA_P256_SHA256_sign(producer_private_key, signed_payload)}
 *   <li>{@code attestation = Attestation{canonical_hash, signature, fingerprint, attestation_hlc}}
 * </ol>
 *
 * <p>The verifier (offline) reverses this : extract Attestation + CanonicalReport from the embedded
 * blob, recompute canonical_hash, reconstruct signed_payload, verify ECDSA signature.
 */
public final class AttestationSigner {

    private AttestationSigner() {}

    public static Attestation sign(
            CanonicalReport report,
            PrivateKey producerPrivateKey,
            byte[] producerKeyFingerprint,
            long attestationHlc)
            throws GeneralSecurityException {
        Objects.requireNonNull(report, "report");
        Objects.requireNonNull(producerPrivateKey, "producerPrivateKey");
        Objects.requireNonNull(producerKeyFingerprint, "producerKeyFingerprint");
        if (producerKeyFingerprint.length != 32) {
            throw new IllegalArgumentException("producerKeyFingerprint must be 32 bytes");
        }

        byte[] canonicalHash = CanonicalReportSerializer.canonicalHash(report);
        byte[] signedPayload = signedPayload(canonicalHash, report);

        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(producerPrivateKey);
        s.update(signedPayload);
        byte[] sig = s.sign();

        return Attestation.newBuilder()
                .setCanonicalHash(ByteString.copyFrom(canonicalHash))
                .setSignature(ByteString.copyFrom(sig))
                .setProducerKeyFingerprint(ByteString.copyFrom(producerKeyFingerprint))
                .setAttestationHlc(attestationHlc)
                // VCP.ALIGNMENT Axis 7 — algorithm-agility : pin the identifier so a
                // future PQC verifier knows which algorithm was used. Empty would also
                // mean ECDSA-P256-SHA256 (back-compat) ; explicit is preferred for new
                // signatures.
                .setSignatureAlgorithm(SIG_ALG_ECDSA_P256_SHA256)
                .build();
    }

    /** Canonical identifier for today's signing algorithm. */
    public static final String SIG_ALG_ECDSA_P256_SHA256 = "ECDSA-P256-SHA256";

    /**
     * Build the byte sequence that the signature covers. Exposed so the verifier can call the same
     * function and avoid the two paths drifting.
     */
    public static byte[] signedPayload(byte[] canonicalHash, CanonicalReport report) {
        Objects.requireNonNull(canonicalHash, "canonicalHash");
        Objects.requireNonNull(report, "report");
        ByteArrayOutputStream baos = new ByteArrayOutputStream(32 + 32 + 8);
        baos.write(canonicalHash, 0, canonicalHash.length);
        byte[] root = report.getChainRoot().toByteArray();
        baos.write(root, 0, root.length);
        long hlc = report.getGeneratedAtHlc();
        for (int i = 7; i >= 0; i--) {
            baos.write((int) (hlc >>> (i * 8)) & 0xff);
        }
        return baos.toByteArray();
    }

    @SuppressWarnings("unused")
    private static byte[] sha256(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Test-visible echo of the public-key path the verifier will use. */
    public static byte[] fingerprintOf(PublicKey publicKey) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(publicKey.getEncoded());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
