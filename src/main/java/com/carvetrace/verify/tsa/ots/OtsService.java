/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tsa.ots;

/**
 * CARVETRACE.OTS.COMPLETE_ROUNDTRIP — Bitcoin-upgrade and verify primitives over the partial
 * OpenTimestamps proof bytes stored in {@code TsaAnchor.tsa_token_der}.
 *
 * <p>v0.3 implementation wraps {@code com.eternitywall:java-opentimestamps:1.20}. The library
 * performs its own 2-explorer cross-check inside {@code OpenTimestamps.verify(...)} ; per operator
 * decision B2 we trust that for v0.3 and document the non-configurability in {@code
 * security-known-limitations.md}. Operator-configurable explorer lists land in v0.4 if a prospect
 * asks.
 *
 * <p>The interface is intentionally narrow so the library can be swapped (e.g., for an Apache-2.0
 * reimplementation in v0.5) without touching every call-site.
 */
public interface OtsService {

    /**
     * Attempt to upgrade a partial proof against the OTS calendars and Bitcoin. Returns the
     * possibly-updated serialized proof bytes plus an honest status summary.
     *
     * @param partialProofBytes the bytes previously stored in {@code TsaAnchor.tsa_token_der}
     * @param originalDigest the 32-byte digest the proof commits to (i.e. {@code
     *     TsaAnchor.chain_head_at_anchor})
     */
    UpgradeOutcome upgrade(byte[] partialProofBytes, byte[] originalDigest);

    /**
     * Verify a (possibly upgraded) proof. Returns {@code bitcoinAnchored=false} for a proof whose
     * timestamp graph still lacks a Bitcoin attestation — this is the "pending" state, not a
     * failure.
     */
    VerifyOutcome verify(byte[] proofBytes, byte[] originalDigest);

    /** Honest outcome of an {@link #upgrade} attempt. */
    record UpgradeOutcome(
            byte[] newProofBytes,
            boolean upgraded,
            long btcBlockHeight,
            long btcBlockTimeUnix,
            String statusMessage) {}

    /** Honest outcome of a {@link #verify} attempt. */
    record VerifyOutcome(
            boolean bitcoinAnchored, long btcBlockHeight, long btcBlockTimeUnix, String details) {}
}
