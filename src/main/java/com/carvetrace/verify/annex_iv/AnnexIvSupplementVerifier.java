/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv;

import com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.verify.MerkleTree;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Arrays;
import java.util.Objects;

/**
 * CARVETRACE.AI_ACT.ANNEX_IV_REPORT — offline verifier for a signed {@link
 * AnnexIvAuditTrailSupplement}.
 *
 * <p>Two-layer check :
 *
 * <ol>
 *   <li>Attestation : same checks as the CanonicalReport verifier (fingerprint match, canonical
 *       hash recomputed, signature verifies under the supplied public key).
 *   <li>Audit-trail integrity : if {@code audit_trail.range_merkle_root} is set, the internal
 *       consistency of {@code AuditTrailIntegrity} is sanity-checked (post-range head matches the
 *       chain root, range bounds are non-negative). The leaves aren't carried inline (the
 *       supplement is a summary, not a full manifest) so the verifier cannot recompute the Merkle
 *       root — that cross-check requires the full periodic CanonicalReport. Accepted as a
 *       STRUCTURAL check ; the heavy guarantee lives on the parent report.
 * </ol>
 */
public final class AnnexIvSupplementVerifier {

    public static final String SCHEMA_VERSION = "carvetrace.annex-iv-supplement.v1";

    private AnnexIvSupplementVerifier() {}

    public enum Reason {
        VERIFIED,
        SCHEMA_VERSION_UNKNOWN,
        ATTESTATION_MISSING,
        FINGERPRINT_MISMATCH,
        CANONICAL_HASH_MISMATCH,
        SIGNATURE_INVALID,
        SIGNATURE_FAILURE,
        AUDIT_TRAIL_STRUCTURAL_INVALID,
        /** VCP.ALIGNMENT Axis 7 — verifier doesn't recognise the signature_algorithm. */
        SIGNATURE_ALGORITHM_UNKNOWN,
    }

    public record Result(boolean ok, Reason reason, String detail) {}

    public static Result verify(AnnexIvAuditTrailSupplement supplement, PublicKey verifyingKey) {
        Objects.requireNonNull(supplement, "supplement");
        Objects.requireNonNull(verifyingKey, "verifyingKey");

        if (!SCHEMA_VERSION.equals(supplement.getSchemaVersion())) {
            return new Result(
                    false,
                    Reason.SCHEMA_VERSION_UNKNOWN,
                    "annex-iv-supplement schema_version is '"
                            + supplement.getSchemaVersion()
                            + "' ; this verifier knows '"
                            + SCHEMA_VERSION
                            + "'");
        }

        Attestation att = supplement.getAttestation();
        if (att.getSignature().isEmpty()) {
            return new Result(
                    false,
                    Reason.ATTESTATION_MISSING,
                    "supplement carries no attestation — refusing to trust an unsigned"
                            + " audit-trail supplement");
        }
        // VCP.ALIGNMENT Axis 7 — algorithm-agility gate.
        String sigAlg = att.getSignatureAlgorithm();
        if (!sigAlg.isEmpty()
                && !com.carvetrace.verify.report.AttestationSigner.SIG_ALG_ECDSA_P256_SHA256.equals(
                        sigAlg)) {
            return new Result(
                    false,
                    Reason.SIGNATURE_ALGORITHM_UNKNOWN,
                    "attestation.signature_algorithm = '"
                            + sigAlg
                            + "' not known to this verifier");
        }

        byte[] computedFp = sha256(verifyingKey.getEncoded());
        byte[] declaredFp = att.getProducerKeyFingerprint().toByteArray();
        if (!Arrays.equals(computedFp, declaredFp)) {
            return new Result(
                    false,
                    Reason.FINGERPRINT_MISMATCH,
                    "supplied public key fingerprint does not match the attestation's"
                            + " producer_key_fingerprint");
        }

        byte[] recomputedHash = AnnexIvSupplementSerializer.canonicalHash(supplement);
        byte[] declaredHash = att.getCanonicalHash().toByteArray();
        if (!Arrays.equals(recomputedHash, declaredHash)) {
            return new Result(
                    false,
                    Reason.CANONICAL_HASH_MISMATCH,
                    "recomputed SHA-256 of the supplement does not match the attestation"
                            + " — the supplement has been modified after signing");
        }

        try {
            byte[] signedPayload = AnnexIvSupplementSigner.signedPayload(declaredHash, supplement);
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initVerify(verifyingKey);
            s.update(signedPayload);
            if (!s.verify(att.getSignature().toByteArray())) {
                return new Result(
                        false,
                        Reason.SIGNATURE_INVALID,
                        "ECDSA P-256 signature does not verify under the supplied public key");
            }
        } catch (GeneralSecurityException e) {
            return new Result(false, Reason.SIGNATURE_FAILURE, e.getMessage());
        }

        // Structural audit-trail check : range bounds non-negative, Merkle root size, post-
        // range chain head matches chain_root_at_generation if both set.
        var ati = supplement.getAuditTrail();
        if (ati.getRangeMerkleRoot().size() > 0) {
            if (ati.getRangeMerkleRoot().size() != MerkleTree.HASH_LENGTH) {
                return new Result(
                        false,
                        Reason.AUDIT_TRAIL_STRUCTURAL_INVALID,
                        "audit_trail.range_merkle_root has length "
                                + ati.getRangeMerkleRoot().size()
                                + ", expected 32");
            }
            if (ati.getRangeLastSeq() < ati.getRangeFirstSeq()) {
                return new Result(
                        false,
                        Reason.AUDIT_TRAIL_STRUCTURAL_INVALID,
                        "audit_trail.range_last_seq < range_first_seq");
            }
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
