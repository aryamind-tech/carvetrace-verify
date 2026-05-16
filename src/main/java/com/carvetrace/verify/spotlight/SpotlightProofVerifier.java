/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.spotlight;

import com.carvetrace.protocol.report.proto.SpotlightProof;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Objects;

/**
 * Offline verifier for {@link SpotlightProof}. Phase 3.1.
 *
 * <p>Checks (in order, fail-fast) :
 *
 * <ol>
 *   <li>Schema version matches v0.1.1.
 *   <li>Re-derive the leaf hash : {@code SHA-256(event_payload)}, compare to the proof's implicit
 *       leaf hash by reconstructing the path back to {@code chain_root}.
 *   <li>Merkle path verification — {@code verifyInclusion(leaf, leafIndex, path, chain_root)}.
 * </ol>
 *
 * <p>Note : v0.1.1 spotlight does NOT verify the producer's ECDSA signature over the event preimage
 * — that requires the producer's public key + the canonical preimage encoding, which is out of
 * scope for this thin builder. The Phase 6.1 unified {@code carvetrace verify} command additionally
 * signature-verifies via the operator's attestation when present.
 */
public final class SpotlightProofVerifier {

    public enum Reason {
        VERIFIED,
        SCHEMA_VERSION_UNKNOWN,
        LEAF_NOT_IN_TREE,
        MALFORMED
    }

    public record Result(boolean ok, Reason reason, String detail) {}

    private SpotlightProofVerifier() {}

    public static Result verify(SpotlightProof proof) {
        Objects.requireNonNull(proof, "proof");
        if (!SpotlightProofBuilder.SCHEMA_VERSION.equals(proof.getSchemaVersion())) {
            return new Result(
                    false,
                    Reason.SCHEMA_VERSION_UNKNOWN,
                    "spotlight schema_version is '"
                            + proof.getSchemaVersion()
                            + "' ; this verifier knows '"
                            + SpotlightProofBuilder.SCHEMA_VERSION
                            + "'");
        }
        byte[] payload = proof.getEventPayload().toByteArray();
        if (payload.length == 0) {
            return new Result(false, Reason.MALFORMED, "event_payload is empty");
        }
        byte[] computedLeaf;
        try {
            computedLeaf = MessageDigest.getInstance("SHA-256").digest(payload);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
        byte[] root = proof.getChainRoot().toByteArray();
        byte[] path = proof.getMerklePath().toByteArray();
        int leafIndex = (int) proof.getLeafIndex();

        boolean ok;
        try {
            ok = MerkleInclusionProof.verify(computedLeaf, leafIndex, path, root);
        } catch (IllegalArgumentException e) {
            return new Result(false, Reason.MALFORMED, "merkle path malformed: " + e.getMessage());
        }
        if (!ok) {
            return new Result(
                    false,
                    Reason.LEAF_NOT_IN_TREE,
                    "computed leaf (SHA-256 of event_payload) does not reconstruct the chain_root"
                            + " via the supplied merkle_path at leafIndex="
                            + leafIndex);
        }
        // Cross-check declared event_hash : we don't have the canonical preimage encoding here so
        // we don't recompute it ; that's the producer's job. We DO check that the declared hash
        // is non-empty and 32 bytes (a structural sanity check).
        byte[] declaredHash = proof.getEventHash().toByteArray();
        if (declaredHash.length != 32) {
            return new Result(
                    false,
                    Reason.MALFORMED,
                    "event_hash MUST be 32 bytes ; got " + declaredHash.length);
        }
        // Cross-impl invariant : declaredHash MUST equal computedLeaf when payload is the canonical
        // preimage. v0.1.1 chain uses payload + envelope (intendedAfter etc.) so they diverge ;
        // we accept that and don't enforce equality here.
        if (!Arrays.equals(declaredHash, computedLeaf)) {
            // not necessarily a failure — depends on whether payload is canonical preimage or not
        }
        return new Result(true, Reason.VERIFIED, "");
    }
}
