/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tsa.ots;

import java.io.IOException;

/**
 * Resolves a Bitcoin block height to its canonical block hash, cross-checked across at least two
 * independent block explorers. The default implementation queries Blockstream.info and
 * Mempool.space and requires both to agree before returning a value ; disagreement and any network
 * failure produce {@link IOException}.
 *
 * <p>v0.3 introduces this service because the bundled {@code java-opentimestamps:1.20} library's
 * {@link com.eternitywall.ots.VerifyResult} carries the block height and time but NOT the block
 * hash. {@code tsa-upgrade-ots --write} needs the hash so it can be embedded in the signed {@link
 * com.carvetrace.protocol.report.proto.TsaAnchor} and surfaced to operators for out-of-band
 * explorer cross-check.
 *
 * <p>Per operator decision B2 (recorded in {@code docs/security-known-limitations.md} SEC-009), the
 * explorer list is hard-coded in v0.3. Operator-configurable explorers land in v0.4 if a prospect
 * asks.
 */
public interface BitcoinBlockHashResolver {

    /**
     * Returns the 64-character lowercase hex Bitcoin block hash for the given height.
     *
     * @throws DisagreementException if at least two explorers responded but disagreed on the hash
     * @throws IOException if the explorers were unreachable, returned non-2xx, or produced a body
     *     that does not look like a Bitcoin block hash
     */
    String resolveBlockHash(long blockHeight) throws IOException;

    /** Cross-check returned different hashes from different explorers. Hard failure. */
    final class DisagreementException extends IOException {
        public DisagreementException(String message) {
            super(message);
        }
    }
}
