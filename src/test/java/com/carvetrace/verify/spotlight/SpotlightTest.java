/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.spotlight;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.report.proto.SpotlightProof;
import com.carvetrace.verify.MerkleTree;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class SpotlightTest {

    private static byte[] sha256(byte[] in) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(in);
    }

    private static CarveEvent dummyEvent(String payload) {
        try {
            byte[] hash = sha256(payload.getBytes());
            return new CarveEvent(
                    new EventHash(hash),
                    EventHash.GENESIS,
                    1L,
                    new byte[32],
                    new byte[32],
                    payload.getBytes(),
                    new byte[64],
                    List.of());
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static List<CarveEvent> buildSegment(int n) {
        List<CarveEvent> out = new ArrayList<>(n);
        for (int i = 0; i < n; i++) out.add(dummyEvent("event-" + i));
        return out;
    }

    // ---- MerkleInclusionProof core ----

    @Test
    void single_leaf_tree_has_empty_path_and_root_equals_leaf() throws Exception {
        byte[] leaf = sha256("only".getBytes());
        byte[] path = MerkleInclusionProof.build(List.of(leaf), 0);
        assertEquals(0, path.length, "single-leaf tree MUST have empty path");
        assertTrue(
                MerkleInclusionProof.verify(leaf, 0, path, leaf),
                "single-leaf root equals the leaf itself");
    }

    @Test
    void two_leaves_proof_is_one_sibling() throws Exception {
        byte[] a = sha256("a".getBytes());
        byte[] b = sha256("b".getBytes());
        byte[] root = MerkleTree.computeRoot(List.of(a, b));

        byte[] pathA = MerkleInclusionProof.build(List.of(a, b), 0);
        byte[] pathB = MerkleInclusionProof.build(List.of(a, b), 1);
        assertEquals(32, pathA.length);
        assertEquals(32, pathB.length);
        assertTrue(MerkleInclusionProof.verify(a, 0, pathA, root));
        assertTrue(MerkleInclusionProof.verify(b, 1, pathB, root));
    }

    @Test
    void odd_size_tree_duplicates_last_leaf_at_imbalance() throws Exception {
        // 3 leaves : last (index 2) gets paired with itself per CTP §5.2 duplicate-last-rule.
        byte[] a = sha256("a".getBytes());
        byte[] b = sha256("b".getBytes());
        byte[] c = sha256("c".getBytes());
        byte[] root = MerkleTree.computeRoot(List.of(a, b, c));
        for (int i = 0; i < 3; i++) {
            byte[] path = MerkleInclusionProof.build(List.of(a, b, c), i);
            byte[] leaf = i == 0 ? a : (i == 1 ? b : c);
            assertTrue(
                    MerkleInclusionProof.verify(leaf, i, path, root),
                    "leaf " + i + " MUST verify against root in 3-leaf tree");
        }
    }

    @Test
    void large_tree_every_leaf_verifies() throws Exception {
        int n = 50;
        List<byte[]> leaves = new ArrayList<>(n);
        for (int i = 0; i < n; i++) leaves.add(sha256(("e-" + i).getBytes()));
        byte[] root = MerkleTree.computeRoot(leaves);
        for (int i = 0; i < n; i++) {
            byte[] path = MerkleInclusionProof.build(leaves, i);
            assertTrue(
                    MerkleInclusionProof.verify(leaves.get(i), i, path, root),
                    "leaf " + i + " of " + n + " MUST verify");
        }
    }

    @Test
    void tampered_leaf_does_not_verify() throws Exception {
        byte[] a = sha256("a".getBytes());
        byte[] b = sha256("b".getBytes());
        byte[] root = MerkleTree.computeRoot(List.of(a, b));
        byte[] path = MerkleInclusionProof.build(List.of(a, b), 0);
        byte[] tampered = sha256("TAMPERED".getBytes());
        assertFalse(MerkleInclusionProof.verify(tampered, 0, path, root));
    }

    @Test
    void wrong_root_does_not_verify() throws Exception {
        byte[] a = sha256("a".getBytes());
        byte[] b = sha256("b".getBytes());
        byte[] path = MerkleInclusionProof.build(List.of(a, b), 0);
        byte[] wrongRoot = sha256("wrong-root".getBytes());
        assertFalse(MerkleInclusionProof.verify(a, 0, path, wrongRoot));
    }

    // ---- SpotlightProofBuilder + Verifier ----

    @Test
    void spotlight_for_middle_event_verifies() {
        List<CarveEvent> segment = buildSegment(7);
        SpotlightProof proof =
                SpotlightProofBuilder.build(
                        segment, 3, "tx-3", "tx_id", "/tmp/carve", 1715817600000L);
        SpotlightProofVerifier.Result res = SpotlightProofVerifier.verify(proof);
        assertTrue(res.ok(), () -> "spotlight MUST verify ; got: " + res);
    }

    @Test
    void spotlight_for_first_event_verifies() {
        List<CarveEvent> segment = buildSegment(10);
        SpotlightProof proof =
                SpotlightProofBuilder.build(
                        segment, 0, "tx-0", "tx_id", "/tmp/carve", 1715817600000L);
        assertTrue(SpotlightProofVerifier.verify(proof).ok());
    }

    @Test
    void spotlight_for_last_event_verifies() {
        List<CarveEvent> segment = buildSegment(10);
        SpotlightProof proof =
                SpotlightProofBuilder.build(
                        segment, 9, "tx-9", "tx_id", "/tmp/carve", 1715817600000L);
        assertTrue(SpotlightProofVerifier.verify(proof).ok());
    }

    @Test
    void spotlight_with_tampered_payload_does_not_verify() {
        List<CarveEvent> segment = buildSegment(5);
        SpotlightProof proof =
                SpotlightProofBuilder.build(
                        segment, 2, "tx-2", "tx_id", "/tmp/carve", 1715817600000L);
        SpotlightProof tampered =
                proof.toBuilder()
                        .setEventPayload(com.google.protobuf.ByteString.copyFromUtf8("TAMPERED"))
                        .build();
        SpotlightProofVerifier.Result res = SpotlightProofVerifier.verify(tampered);
        assertFalse(res.ok(), "tampered payload MUST fail verification");
        assertEquals(SpotlightProofVerifier.Reason.LEAF_NOT_IN_TREE, res.reason());
    }

    @Test
    void spotlight_unknown_schema_rejected() {
        List<CarveEvent> segment = buildSegment(3);
        SpotlightProof proof =
                SpotlightProofBuilder.build(
                        segment, 1, "tx-1", "tx_id", "/tmp/carve", 1715817600000L);
        SpotlightProof bad =
                proof.toBuilder().setSchemaVersion("carvetrace.spotlight.v999").build();
        SpotlightProofVerifier.Result res = SpotlightProofVerifier.verify(bad);
        assertFalse(res.ok());
        assertEquals(SpotlightProofVerifier.Reason.SCHEMA_VERSION_UNKNOWN, res.reason());
    }

    @Test
    void spotlight_carries_total_leaves_and_chain_root_correctly() {
        List<CarveEvent> segment = buildSegment(8);
        SpotlightProof proof =
                SpotlightProofBuilder.build(
                        segment, 4, "tx-4", "tx_id", "/tmp/carve", 1715817600000L);
        assertEquals(8, proof.getTotalLeaves());
        assertEquals(32, proof.getChainRoot().size());
    }
}
