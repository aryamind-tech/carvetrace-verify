/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv;

import com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement;
import com.google.protobuf.CodedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Deterministic serializer + SHA-256 canonical hash for {@link AnnexIvAuditTrailSupplement}.
 *
 * <p>Mirrors {@code CanonicalReportSerializer} + {@code TamperReportSerializer}. The attestation
 * field is cleared before hashing so the signing payload doesn't include the signature being
 * computed.
 */
public final class AnnexIvSupplementSerializer {

    private AnnexIvSupplementSerializer() {}

    /** Serialize {@code s} via proto3 deterministic encoding, after clearing its attestation. */
    public static byte[] serializeForSigning(AnnexIvAuditTrailSupplement s) {
        AnnexIvAuditTrailSupplement noAttestation = s.toBuilder().clearAttestation().build();
        ByteArrayOutputStream baos = new ByteArrayOutputStream(noAttestation.getSerializedSize());
        CodedOutputStream cos = CodedOutputStream.newInstance(baos);
        cos.useDeterministicSerialization();
        try {
            noAttestation.writeTo(cos);
            cos.flush();
        } catch (IOException e) {
            throw new IllegalStateException("deterministic proto serialization failed", e);
        }
        return baos.toByteArray();
    }

    /** SHA-256 over {@link #serializeForSigning}. */
    public static byte[] canonicalHash(AnnexIvAuditTrailSupplement s) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(serializeForSigning(s));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
