/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12;

import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.carvetrace.protocol.report.proto.Article12CoverageReport;
import com.google.protobuf.CodedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Deterministic serializer + SHA-256 canonical hash for the AI Evidence Coverage report shape.
 * Mirrors the AiDecisionAudit / CanonicalReport serializer pattern. The {@code attestation} field
 * is cleared before hashing so the signing payload doesn't include the signature being computed.
 *
 * <p>Overloads accept BOTH proto types ({@link Article12CoverageReport} legacy + {@link
 * AiEvidenceCoverageReport} v0.4) since both share field numbers and a v0.4 report can be signed
 * directly. The canonical bytes are message-shape-agnostic — deterministic proto3 serialization
 * over the same field numbers + values yields the same hash regardless of which Java message type
 * holds the data.
 */
public final class AiEvidenceCoverageReportSerializer {

    private AiEvidenceCoverageReportSerializer() {}

    public static byte[] serializeForSigning(Article12CoverageReport r) {
        Article12CoverageReport noAttestation = r.toBuilder().clearAttestation().build();
        return deterministicBytes(noAttestation);
    }

    public static byte[] serializeForSigning(AiEvidenceCoverageReport r) {
        AiEvidenceCoverageReport noAttestation = r.toBuilder().clearAttestation().build();
        return deterministicBytes(noAttestation);
    }

    public static byte[] canonicalHash(Article12CoverageReport r) {
        return sha256(serializeForSigning(r));
    }

    public static byte[] canonicalHash(AiEvidenceCoverageReport r) {
        return sha256(serializeForSigning(r));
    }

    private static byte[] deterministicBytes(com.google.protobuf.Message m) {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(m.getSerializedSize());
        CodedOutputStream cos = CodedOutputStream.newInstance(baos);
        cos.useDeterministicSerialization();
        try {
            m.writeTo(cos);
            cos.flush();
        } catch (IOException e) {
            throw new IllegalStateException("deterministic proto serialization failed", e);
        }
        return baos.toByteArray();
    }

    private static byte[] sha256(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
