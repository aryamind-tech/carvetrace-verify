/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.report;

import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.google.protobuf.CodedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;

/**
 * Deterministic proto3 serialization of {@link CanonicalReport}. CARVETRACE.V01.SHIP Phase 2.2.
 *
 * <p>Uses {@link CodedOutputStream#useDeterministicSerialization()} so map fields are emitted in
 * sorted-key order ; the rest of the proto3 wire format is already deterministic by tag-number
 * order. Two callers that build equivalent {@link CanonicalReport} messages must produce
 * byte-identical encodings ; this is the property the verifier relies on to recompute {@code
 * canonical_hash} and compare with the value in the {@link
 * com.carvetrace.protocol.report.proto.Attestation}.
 */
public final class CanonicalReportSerializer {

    private CanonicalReportSerializer() {}

    /** Serialize {@code report} deterministically. */
    public static byte[] serialize(CanonicalReport report) {
        Objects.requireNonNull(report, "report");
        ByteArrayOutputStream baos = new ByteArrayOutputStream(report.getSerializedSize());
        CodedOutputStream cos = CodedOutputStream.newInstance(baos);
        cos.useDeterministicSerialization();
        try {
            report.writeTo(cos);
            cos.flush();
        } catch (IOException e) {
            // ByteArrayOutputStream.write does not throw — anything that propagates here is
            // a JVM-level corruption.
            throw new IllegalStateException("deterministic proto serialization failed", e);
        }
        return baos.toByteArray();
    }

    /**
     * Convenience : serialize then SHA-256 — the value that will land in {@code canonical_hash}.
     */
    public static byte[] canonicalHash(CanonicalReport report) {
        byte[] bytes = serialize(report);
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 must be available on every JRE", e);
        }
    }
}
