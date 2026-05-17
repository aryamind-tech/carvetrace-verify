/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tamper;

import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.tamper.proto.TamperReport;
import com.google.protobuf.ByteString;
import java.io.ByteArrayOutputStream;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.Objects;

/**
 * USER.REPORT.UPGRADE.V2 Phase 3 — producer-side signer for {@link TamperReport}.
 *
 * <p>Mirrors {@code com.carvetrace.verify.report.AttestationSigner} : signs
 * SHA-256(deterministic_proto(TamperReport without attestation)) || actual_parent_hash ||
 * generated_at_hlc with ECDSA P-256. The returned {@link Attestation} is the same message type the
 * report-side uses ; one verifier pipeline ({@link TamperReportVerifier} here, the report-side
 * AttestationVerifier elsewhere) covers both artefact families.
 */
public final class TamperReportSigner {

    private TamperReportSigner() {}

    public static Attestation sign(
            TamperReport report, PrivateKey producerPrivateKey, byte[] producerKeyFingerprint)
            throws GeneralSecurityException {
        Objects.requireNonNull(report, "report");
        Objects.requireNonNull(producerPrivateKey, "producerPrivateKey");
        Objects.requireNonNull(producerKeyFingerprint, "producerKeyFingerprint");
        if (producerKeyFingerprint.length != 32) {
            throw new IllegalArgumentException("producerKeyFingerprint must be 32 bytes");
        }
        byte[] canonicalHash = TamperReportSerializer.canonicalHash(report);
        byte[] signedPayload = signedPayload(canonicalHash, report);
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(producerPrivateKey);
        s.update(signedPayload);
        byte[] sig = s.sign();
        return Attestation.newBuilder()
                .setCanonicalHash(ByteString.copyFrom(canonicalHash))
                .setSignature(ByteString.copyFrom(sig))
                .setProducerKeyFingerprint(ByteString.copyFrom(producerKeyFingerprint))
                .setAttestationHlc(report.getGeneratedAtHlc())
                // VCP.ALIGNMENT Axis 7 — algorithm-agility identifier.
                .setSignatureAlgorithm(
                        com.carvetrace.verify.report.AttestationSigner.SIG_ALG_ECDSA_P256_SHA256)
                .build();
    }

    /**
     * The byte sequence the signature covers. Exported so the verifier can call the same function
     * and avoid the two paths drifting.
     */
    public static byte[] signedPayload(byte[] canonicalHash, TamperReport report) {
        Objects.requireNonNull(canonicalHash, "canonicalHash");
        Objects.requireNonNull(report, "report");
        ByteArrayOutputStream baos = new ByteArrayOutputStream(32 + 32 + 8);
        baos.write(canonicalHash, 0, canonicalHash.length);
        byte[] actualParent = report.getActualParentHash().toByteArray();
        // Pad to 32 bytes if the producer left the field empty (defensive — keeps the signed
        // payload a fixed shape across all TamperType variants, including those where
        // actual_parent_hash is not meaningful, like TAMPER_TSA_ANCHOR_INVALID).
        if (actualParent.length == 32) {
            baos.write(actualParent, 0, 32);
        } else {
            baos.write(new byte[32], 0, 32);
        }
        long hlc = report.getGeneratedAtHlc();
        for (int i = 7; i >= 0; i--) {
            baos.write((int) (hlc >>> (i * 8)) & 0xff);
        }
        return baos.toByteArray();
    }
}
