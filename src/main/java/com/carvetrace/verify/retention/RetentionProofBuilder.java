/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.retention;

import com.carvetrace.protocol.lifecycle.proto.RetentionProof;
import com.google.protobuf.ByteString;
import java.io.ByteArrayOutputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.List;
import java.util.Objects;

/**
 * CARVETRACE.ARTICLE_12_3.RETENTION — fluent builder + signer for {@link RetentionProof}.
 *
 * <p>Pattern mirrors the existing AttestationSigner / TamperReportSigner : ECDSA P-256 over a
 * deterministic preimage. Here the preimage is built field-by-field (the proto carries its own
 * signature so it can't be the input to {@code deterministic_proto}). Verifier mirrors the same
 * preimage.
 */
public final class RetentionProofBuilder {

    /** Algorithm identifier shared with the rest of the CarveTrace signing pipeline. */
    public static final String SIG_ALG = "ECDSA-P256-SHA256";

    private long proofGeneratedAtHlc;
    private byte[] eventHash = new byte[32];
    private long eventHlc;
    private String eventType = "";
    private long retainedFromHlc;
    private long retainedUntilHlc;
    private String retentionDuration = "";
    private byte[] chainRootAtProof = new byte[32];
    private List<byte[]> inclusionPath = List.of();
    private long leafIndex;
    private byte[] firstAnchor = new byte[0];
    private byte[] lastAnchor = new byte[0];
    private byte[] producerKeyFingerprint = new byte[32];

    public RetentionProofBuilder proofGeneratedAtHlc(long v) {
        this.proofGeneratedAtHlc = v;
        return this;
    }

    public RetentionProofBuilder event(byte[] hash, long hlc, String type) {
        Objects.requireNonNull(hash);
        if (hash.length != 32) throw new IllegalArgumentException("event_hash must be 32 bytes");
        this.eventHash = hash.clone();
        this.eventHlc = hlc;
        this.eventType = Objects.requireNonNull(type);
        return this;
    }

    public RetentionProofBuilder retention(long fromHlc, long untilHlc, String iso) {
        this.retainedFromHlc = fromHlc;
        this.retainedUntilHlc = untilHlc;
        this.retentionDuration = Objects.requireNonNull(iso);
        return this;
    }

    public RetentionProofBuilder inclusion(byte[] chainRoot, List<byte[]> path, long leafIndex) {
        Objects.requireNonNull(chainRoot);
        if (chainRoot.length != 32)
            throw new IllegalArgumentException("chain_root must be 32 bytes");
        this.chainRootAtProof = chainRoot.clone();
        this.inclusionPath = List.copyOf(Objects.requireNonNull(path));
        this.leafIndex = leafIndex;
        return this;
    }

    public RetentionProofBuilder bracketingAnchors(byte[] firstDer, byte[] lastDer) {
        this.firstAnchor = firstDer == null ? new byte[0] : firstDer.clone();
        this.lastAnchor = lastDer == null ? new byte[0] : lastDer.clone();
        return this;
    }

    public RetentionProofBuilder producerKeyFingerprint(byte[] fp) {
        Objects.requireNonNull(fp);
        if (fp.length != 32)
            throw new IllegalArgumentException("producer_key_fingerprint must be 32 bytes");
        this.producerKeyFingerprint = fp.clone();
        return this;
    }

    /** Sign + return the fully-populated proof. */
    public RetentionProof signAndBuild(PrivateKey privateKey) throws GeneralSecurityException {
        Objects.requireNonNull(privateKey);
        byte[] preimage = preimage();
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(privateKey);
        s.update(preimage);
        byte[] sig = s.sign();
        return assemble(sig);
    }

    /** Build the proof WITHOUT signing — for cases where the caller signs externally. */
    public RetentionProof buildUnsigned() {
        return assemble(new byte[0]);
    }

    private RetentionProof assemble(byte[] signature) {
        RetentionProof.Builder b =
                RetentionProof.newBuilder()
                        .setProofGeneratedAtHlc(proofGeneratedAtHlc)
                        .setEventHash(ByteString.copyFrom(eventHash))
                        .setEventHlc(eventHlc)
                        .setEventType(eventType)
                        .setRetainedFromHlc(retainedFromHlc)
                        .setRetainedUntilHlc(retainedUntilHlc)
                        .setRetentionDuration(retentionDuration)
                        .setChainRootAtProof(ByteString.copyFrom(chainRootAtProof))
                        .setLeafIndex(leafIndex)
                        .setFirstAnchorDuringRetention(ByteString.copyFrom(firstAnchor))
                        .setLastAnchorDuringRetention(ByteString.copyFrom(lastAnchor))
                        .setAttestationSignature(ByteString.copyFrom(signature))
                        .setProducerKeyFingerprint(ByteString.copyFrom(producerKeyFingerprint));
        for (byte[] step : inclusionPath) b.addInclusionPath(ByteString.copyFrom(step));
        return b.build();
    }

    /** Canonical preimage the signature covers. Verifier reuses this. */
    public static byte[] preimage(RetentionProof p) {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        writeLong(baos, p.getProofGeneratedAtHlc());
        baos.write(p.getEventHash().toByteArray(), 0, p.getEventHash().size());
        writeLong(baos, p.getEventHlc());
        writeString(baos, p.getEventType());
        writeLong(baos, p.getRetainedFromHlc());
        writeLong(baos, p.getRetainedUntilHlc());
        writeString(baos, p.getRetentionDuration());
        byte[] cr = p.getChainRootAtProof().toByteArray();
        baos.write(cr, 0, cr.length);
        writeLong(baos, p.getLeafIndex());
        for (int i = 0; i < p.getInclusionPathCount(); i++) {
            byte[] step = p.getInclusionPath(i).toByteArray();
            baos.write(step, 0, step.length);
        }
        byte[] fa = p.getFirstAnchorDuringRetention().toByteArray();
        baos.write(fa, 0, fa.length);
        byte[] la = p.getLastAnchorDuringRetention().toByteArray();
        baos.write(la, 0, la.length);
        return sha256(baos.toByteArray());
    }

    private byte[] preimage() {
        // Build via the same wire layout the verifier will see.
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        writeLong(baos, proofGeneratedAtHlc);
        baos.write(eventHash, 0, eventHash.length);
        writeLong(baos, eventHlc);
        writeString(baos, eventType);
        writeLong(baos, retainedFromHlc);
        writeLong(baos, retainedUntilHlc);
        writeString(baos, retentionDuration);
        baos.write(chainRootAtProof, 0, chainRootAtProof.length);
        writeLong(baos, leafIndex);
        for (byte[] step : inclusionPath) {
            baos.write(step, 0, step.length);
        }
        baos.write(firstAnchor, 0, firstAnchor.length);
        baos.write(lastAnchor, 0, lastAnchor.length);
        return sha256(baos.toByteArray());
    }

    private static void writeLong(ByteArrayOutputStream baos, long v) {
        for (int i = 7; i >= 0; i--) baos.write((int) (v >>> (i * 8)) & 0xff);
    }

    private static void writeString(ByteArrayOutputStream baos, String s) {
        byte[] b = s.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        writeLong(baos, b.length);
        baos.write(b, 0, b.length);
    }

    private static byte[] sha256(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
