/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.retention;

import com.carvetrace.protocol.lifecycle.proto.RetentionProof;
import com.carvetrace.verify.MerkleTree;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * CARVETRACE.ARTICLE_12_3.RETENTION — offline verifier for a {@link RetentionProof}.
 *
 * <p>Checks :
 *
 * <ol>
 *   <li>Producer-key fingerprint matches the supplied public key
 *   <li>Signature verifies over the preimage (mirror of {@link
 *       RetentionProofBuilder#preimage(RetentionProof)})
 *   <li>Inclusion path reconstructs to {@code chain_root_at_proof} via {@link MerkleTree}
 *   <li>Retention duration ≥ AI Act Article 12.3 minimum (180 days) per {@link
 *       RetentionPolicyValidator#AI_ACT_MIN_RETENTION}
 * </ol>
 */
public final class RetentionProofVerifier {

    public enum Reason {
        VERIFIED,
        FINGERPRINT_MISMATCH,
        SIGNATURE_INVALID,
        SIGNATURE_FAILURE,
        INCLUSION_PROOF_INVALID,
        RETENTION_BELOW_MINIMUM,
    }

    public record Result(boolean ok, Reason reason, String detail) {}

    private RetentionProofVerifier() {}

    public static Result verify(RetentionProof proof, PublicKey verifyingKey) {
        Objects.requireNonNull(proof, "proof");
        Objects.requireNonNull(verifyingKey, "verifyingKey");

        // Step 1 — fingerprint match.
        byte[] computedFp = sha256(verifyingKey.getEncoded());
        byte[] declaredFp = proof.getProducerKeyFingerprint().toByteArray();
        if (!Arrays.equals(computedFp, declaredFp)) {
            return new Result(
                    false,
                    Reason.FINGERPRINT_MISMATCH,
                    "supplied public key fingerprint does not match the proof's"
                            + " producer_key_fingerprint");
        }

        // Step 2 — signature verifies over the preimage.
        byte[] preimage = RetentionProofBuilder.preimage(proof);
        try {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initVerify(verifyingKey);
            s.update(preimage);
            if (!s.verify(proof.getAttestationSignature().toByteArray())) {
                return new Result(
                        false,
                        Reason.SIGNATURE_INVALID,
                        "ECDSA P-256 signature does not verify under the supplied public key");
            }
        } catch (GeneralSecurityException e) {
            return new Result(false, Reason.SIGNATURE_FAILURE, e.getMessage());
        }

        // Step 3 — inclusion path reconstructs to chain_root.
        List<byte[]> path = new ArrayList<>(proof.getInclusionPathCount());
        for (int i = 0; i < proof.getInclusionPathCount(); i++) {
            path.add(proof.getInclusionPath(i).toByteArray());
        }
        byte[] expectedRoot = proof.getChainRootAtProof().toByteArray();
        byte[] eventHash = proof.getEventHash().toByteArray();
        if (eventHash.length != 32 || expectedRoot.length != 32) {
            return new Result(
                    false,
                    Reason.INCLUSION_PROOF_INVALID,
                    "event_hash or chain_root_at_proof has wrong length");
        }
        if (!MerkleTree.verifyInclusion(
                eventHash, (int) proof.getLeafIndex(), path, expectedRoot)) {
            return new Result(
                    false,
                    Reason.INCLUSION_PROOF_INVALID,
                    "Merkle inclusion path does not reconstruct to chain_root_at_proof");
        }

        // Step 4 — retention duration ≥ AI Act minimum.
        try {
            Duration d = RetentionPolicyValidator.parseIso8601(proof.getRetentionDuration());
            if (d.compareTo(RetentionPolicyValidator.AI_ACT_MIN_RETENTION) < 0) {
                return new Result(
                        false,
                        Reason.RETENTION_BELOW_MINIMUM,
                        "retention_duration "
                                + proof.getRetentionDuration()
                                + " < AI Act Article 12.3 minimum (180 days)");
            }
        } catch (Exception e) {
            return new Result(
                    false,
                    Reason.RETENTION_BELOW_MINIMUM,
                    "could not parse retention_duration '"
                            + proof.getRetentionDuration()
                            + "' : "
                            + e.getMessage());
        }

        return new Result(true, Reason.VERIFIED, "");
    }

    private static byte[] sha256(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
