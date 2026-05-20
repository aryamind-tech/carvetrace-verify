/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv;

import com.carvetrace.protocol.annex_iv.proto.AiDecisionAuditReport;
import com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement;
import com.google.protobuf.CodedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Deterministic serializer + SHA-256 canonical hash for the AI Decision Audit report shape. Accepts
 * both proto types ({@link AnnexIvAuditTrailSupplement} legacy + {@link AiDecisionAuditReport}
 * v0.4) ; canonical bytes are message-shape-agnostic since both messages share field numbers.
 */
public final class AiDecisionAuditSerializer {

    private AiDecisionAuditSerializer() {}

    public static byte[] serializeForSigning(AnnexIvAuditTrailSupplement s) {
        AnnexIvAuditTrailSupplement noAttestation = s.toBuilder().clearAttestation().build();
        return deterministicBytes(noAttestation);
    }

    public static byte[] serializeForSigning(AiDecisionAuditReport s) {
        AiDecisionAuditReport noAttestation = s.toBuilder().clearAttestation().build();
        return deterministicBytes(noAttestation);
    }

    public static byte[] canonicalHash(AnnexIvAuditTrailSupplement s) {
        return sha256(serializeForSigning(s));
    }

    public static byte[] canonicalHash(AiDecisionAuditReport s) {
        return sha256(serializeForSigning(s));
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
