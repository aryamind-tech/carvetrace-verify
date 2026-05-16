/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.spotlight;

import com.carvetrace.verify.MerkleTree;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Build sibling-only Merkle inclusion proofs over a list of leaf hashes. Phase 3.1.
 *
 * <p>Wire format used here : the proof is a single {@code byte[]} that concatenates the sibling
 * hashes from leaf level upward, 32 bytes each. The verifier reads them in order and uses the leaf
 * index parity (per {@link MerkleTree#verifyInclusion}) to decide LEFT vs RIGHT at each level. This
 * is intentionally simpler than the CTP §5.2 wire format used by .ctp Merkle paths (which carries
 * explicit 1-byte position prefixes per step) — the spotlight artefacts are a v0.1.1 surface on top
 * of the existing chain primitive, not part of the cross-impl harness.
 */
public final class MerkleInclusionProof {

    private MerkleInclusionProof() {}

    /** Build the sibling-only path bytes for the leaf at {@code targetIndex}. */
    public static byte[] build(List<byte[]> leafHashes, int targetIndex) {
        Objects.requireNonNull(leafHashes, "leafHashes");
        if (leafHashes.isEmpty()) throw new IllegalArgumentException("leafHashes empty");
        if (targetIndex < 0 || targetIndex >= leafHashes.size()) {
            throw new IllegalArgumentException(
                    "targetIndex " + targetIndex + " out of [0, " + leafHashes.size() + ")");
        }

        // Single-leaf tree : empty path.
        if (leafHashes.size() == 1) return new byte[0];

        // Build level-by-level, capturing the sibling at the current index at each level.
        List<byte[]> level = new ArrayList<>(leafHashes.size());
        for (byte[] h : leafHashes) level.add(h.clone());

        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        int idx = targetIndex;
        java.security.MessageDigest digest;
        try {
            digest = java.security.MessageDigest.getInstance("SHA-256");
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }

        while (level.size() > 1) {
            int siblingIdx = (idx & 1) == 0 ? idx + 1 : idx - 1;
            // Duplicate-last-rule per CTP §5.2 : the last unpaired node is paired with itself.
            if (siblingIdx >= level.size()) siblingIdx = idx;
            byte[] sibling = level.get(siblingIdx);
            out.write(sibling, 0, sibling.length);

            // Build the next level.
            List<byte[]> next = new ArrayList<>((level.size() + 1) / 2);
            for (int i = 0; i < level.size(); i += 2) {
                byte[] left = level.get(i);
                byte[] right = (i + 1 < level.size()) ? level.get(i + 1) : level.get(i);
                digest.reset();
                digest.update(left);
                digest.update(right);
                next.add(digest.digest());
            }
            level = next;
            idx >>>= 1;
        }
        return out.toByteArray();
    }

    /**
     * Verify a sibling-only proof byte string. Splits {@code path} into 32-byte siblings +
     * delegates to {@link MerkleTree#verifyInclusion}.
     */
    public static boolean verify(byte[] leafHash, int leafIndex, byte[] path, byte[] expectedRoot) {
        Objects.requireNonNull(path, "path");
        if (path.length % MerkleTree.HASH_LENGTH != 0) {
            throw new IllegalArgumentException(
                    "path length "
                            + path.length
                            + " is not a multiple of "
                            + MerkleTree.HASH_LENGTH);
        }
        List<byte[]> siblings = new ArrayList<>(path.length / MerkleTree.HASH_LENGTH);
        for (int off = 0; off < path.length; off += MerkleTree.HASH_LENGTH) {
            byte[] s = new byte[MerkleTree.HASH_LENGTH];
            System.arraycopy(path, off, s, 0, MerkleTree.HASH_LENGTH);
            siblings.add(s);
        }
        return MerkleTree.verifyInclusion(leafHash, leafIndex, siblings, expectedRoot);
    }
}
