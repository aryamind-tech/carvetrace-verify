/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12;

import com.carvetrace.protocol.report.proto.Article12CoverageReport;
import com.google.protobuf.CodedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Deterministic serializer + SHA-256 canonical hash for {@link Article12CoverageReport}. Mirrors
 * the AnnexIvSupplement / CanonicalReport serializer pattern. The {@code attestation} field is
 * cleared before hashing so the signing payload doesn't include the signature being computed.
 */
public final class AiEvidenceCoverageReportSerializer {

    private AiEvidenceCoverageReportSerializer() {}

    public static byte[] serializeForSigning(Article12CoverageReport r) {
        Article12CoverageReport noAttestation = r.toBuilder().clearAttestation().build();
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

    public static byte[] canonicalHash(Article12CoverageReport r) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(serializeForSigning(r));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
