/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tamper;

import com.carvetrace.protocol.tamper.proto.TamperReport;
import com.google.protobuf.CodedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Deterministic serializer + SHA-256 canonical-hash computer for {@link TamperReport}.
 *
 * <p>Mirrors the report-side {@code CanonicalReportSerializer} so the signing pipeline is uniform :
 * producer-side {@link TamperReportSigner} signs SHA-256 of these bytes, verifier-side {@link
 * TamperReportVerifier} recomputes the same bytes + same hash and compares with the attached
 * attestation.
 *
 * <p>The attestation field itself is cleared before hashing — otherwise the signed bytes would
 * include the signature being computed (chicken-and-egg). The clear-then-hash discipline matches
 * the report-side convention.
 */
public final class TamperReportSerializer {

    private TamperReportSerializer() {}

    /** Serialize {@code r} with proto3 deterministic encoding, after clearing its attestation. */
    public static byte[] serializeForSigning(TamperReport r) {
        TamperReport withoutAttestation = r.toBuilder().clearAttestation().build();
        ByteArrayOutputStream baos =
                new ByteArrayOutputStream(withoutAttestation.getSerializedSize());
        CodedOutputStream cos = CodedOutputStream.newInstance(baos);
        cos.useDeterministicSerialization();
        try {
            withoutAttestation.writeTo(cos);
            cos.flush();
        } catch (IOException e) {
            throw new IllegalStateException("deterministic proto serialization failed", e);
        }
        return baos.toByteArray();
    }

    /** SHA-256 over {@link #serializeForSigning(TamperReport)}. */
    public static byte[] canonicalHash(TamperReport r) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(serializeForSigning(r));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
