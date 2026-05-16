/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.spotlight;

import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.report.proto.SpotlightProof;
import com.carvetrace.verify.MerkleTree;
import com.google.protobuf.ByteString;
import java.util.List;
import java.util.Objects;

/**
 * Builds a {@link SpotlightProof} from a list of carved events + a target tx-id.
 * CARVETRACE.V01.SHIP Phase 3.1.
 */
public final class SpotlightProofBuilder {

    /** v0.1.1 schema discriminator for spotlight proofs. */
    public static final String SCHEMA_VERSION = "carvetrace.spotlight.v1";

    private SpotlightProofBuilder() {}

    public static SpotlightProof build(
            List<CarveEvent> chainSegment,
            int targetIndex,
            String txId,
            String txIdField,
            String carveDataSource,
            long generatedAtHlc) {
        Objects.requireNonNull(chainSegment, "chainSegment");
        if (chainSegment.isEmpty()) throw new IllegalArgumentException("chainSegment empty");
        if (targetIndex < 0 || targetIndex >= chainSegment.size()) {
            throw new IllegalArgumentException(
                    "targetIndex " + targetIndex + " out of [0, " + chainSegment.size() + ")");
        }

        CarveEvent target = chainSegment.get(targetIndex);
        // Compute leaf hashes : per CarvePackager / EventChainBuilder.leafHashFor, leaf =
        // SHA-256(payload).
        java.security.MessageDigest digest;
        try {
            digest = java.security.MessageDigest.getInstance("SHA-256");
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
        java.util.List<byte[]> leaves = new java.util.ArrayList<>(chainSegment.size());
        for (CarveEvent ev : chainSegment) {
            digest.reset();
            digest.update(ev.payload());
            leaves.add(digest.digest());
        }
        byte[] root = MerkleTree.computeRoot(leaves);
        byte[] path = MerkleInclusionProof.build(leaves, targetIndex);

        SpotlightProof.Builder b =
                SpotlightProof.newBuilder()
                        .setSchemaVersion(SCHEMA_VERSION)
                        .setGeneratedAtHlc(generatedAtHlc)
                        .setCarveDataSource(carveDataSource == null ? "" : carveDataSource)
                        .setTxId(txId == null ? "" : txId)
                        .setTxIdField(txIdField == null ? "" : txIdField)
                        .setEventPayload(ByteString.copyFrom(target.payload()))
                        .setEventHash(toBs(target.hash()))
                        .setParentHash(toBs(target.parentHash()))
                        .setEventHlc(target.hlc())
                        .setEventSignature(ByteString.copyFrom(target.producerSignature()))
                        .setProducerKeyFingerprint(
                                ByteString.copyFrom(target.producerKeyFingerprint()))
                        .setLeafIndex(targetIndex)
                        .setMerklePath(ByteString.copyFrom(path))
                        .setTotalLeaves(chainSegment.size())
                        .setChainRoot(ByteString.copyFrom(root));
        return b.build();
    }

    private static ByteString toBs(EventHash h) {
        return ByteString.copyFrom(h.toByteArray());
    }
}
