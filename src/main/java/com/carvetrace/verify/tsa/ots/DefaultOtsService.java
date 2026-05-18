/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tsa.ots;

import com.eternitywall.ots.OpenTimestamps;
import com.eternitywall.ots.Timestamp;
import com.eternitywall.ots.VerifyResult;
import java.util.HashMap;
import java.util.Objects;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * v0.3 default {@link OtsService} backed by {@code com.eternitywall:java-opentimestamps:1.20}.
 *
 * <p>Storage contract for partial proofs : {@code TsaAnchor.tsa_token_der} holds the bytes returned
 * by an OTS calendar's {@code POST /digest} endpoint (the {@link Timestamp} graph for the 32-byte
 * chain-head digest). {@code chain_head_at_anchor} is the digest itself. This service reconstructs
 * a {@link Timestamp} from {@code (proofBytes, digest)}, delegates {@code upgrade} / {@code verify}
 * to {@link OpenTimestamps}, and translates the result into the honest CarveTrace {@link
 * UpgradeOutcome} / {@link VerifyOutcome} records.
 */
public final class DefaultOtsService implements OtsService {

    private static final Logger LOG = Logger.getLogger(DefaultOtsService.class.getName());

    @Override
    public UpgradeOutcome upgrade(byte[] partialProofBytes, byte[] originalDigest) {
        Objects.requireNonNull(partialProofBytes, "partialProofBytes");
        Objects.requireNonNull(originalDigest, "originalDigest");
        if (originalDigest.length != 32) {
            return new UpgradeOutcome(partialProofBytes, false, 0L, 0L, "invalid_digest_length");
        }
        Timestamp ts;
        try {
            ts = Timestamp.deserialize(partialProofBytes, originalDigest);
        } catch (Exception e) {
            return new UpgradeOutcome(
                    partialProofBytes, false, 0L, 0L, "deserialize_failed: " + safeMsg(e));
        }
        // OpenTimestamps.upgrade returns true iff any new attestation landed.
        boolean changed;
        try {
            changed = OpenTimestamps.upgrade(ts);
        } catch (Exception e) {
            LOG.log(Level.FINE, "OTS upgrade attempt failed", e);
            return new UpgradeOutcome(
                    partialProofBytes, false, 0L, 0L, "calendar_unreachable: " + safeMsg(e));
        }
        byte[] newBytes;
        try {
            newBytes = ts.serialize();
        } catch (Exception e) {
            return new UpgradeOutcome(
                    partialProofBytes, false, 0L, 0L, "reserialize_failed: " + safeMsg(e));
        }
        // After upgrade, ask verify() whether Bitcoin is now in the graph. verify() does
        // the 2-explorer cross-check internally ; we just read the result.
        BtcVerdict btc = checkBitcoin(ts);
        if (btc.anchored()) {
            return new UpgradeOutcome(
                    newBytes, true, btc.height(), btc.timeUnix(), "ok via blockstream+mempool");
        }
        // Library upgraded the graph (e.g., calendar attestations landed) but Bitcoin block
        // attestation isn't in it yet. Still "pending" — honest.
        return new UpgradeOutcome(
                newBytes, changed, 0L, 0L, changed ? "pending" : "pending_no_progress");
    }

    @Override
    public VerifyOutcome verify(byte[] proofBytes, byte[] originalDigest) {
        Objects.requireNonNull(proofBytes, "proofBytes");
        Objects.requireNonNull(originalDigest, "originalDigest");
        if (originalDigest.length != 32) {
            return new VerifyOutcome(false, 0L, 0L, "invalid_digest_length");
        }
        Timestamp ts;
        try {
            ts = Timestamp.deserialize(proofBytes, originalDigest);
        } catch (Exception e) {
            return new VerifyOutcome(false, 0L, 0L, "deserialize_failed: " + safeMsg(e));
        }
        BtcVerdict btc = checkBitcoin(ts);
        if (btc.anchored()) {
            return new VerifyOutcome(
                    true, btc.height(), btc.timeUnix(), "ok via blockstream+mempool");
        }
        return new VerifyOutcome(false, 0L, 0L, "pending_bitcoin_confirmation");
    }

    private static BtcVerdict checkBitcoin(Timestamp ts) {
        try {
            HashMap<VerifyResult.Chains, VerifyResult> result = OpenTimestamps.verify(ts);
            if (result == null) {
                return BtcVerdict.NOT_ANCHORED;
            }
            VerifyResult btc = result.get(VerifyResult.Chains.BITCOIN);
            if (btc == null) {
                return BtcVerdict.NOT_ANCHORED;
            }
            // VerifyResult.timestamp is Bitcoin block nTime in seconds since epoch ;
            // height is the block height. Both populated only when the explorer
            // cross-check passed inside OpenTimestamps.verify().
            long heightLong = (long) btc.height;
            long timeUnix = btc.timestamp == null ? 0L : btc.timestamp;
            if (heightLong <= 0 || timeUnix <= 0) {
                return BtcVerdict.NOT_ANCHORED;
            }
            return new BtcVerdict(true, heightLong, timeUnix);
        } catch (Exception e) {
            LOG.log(Level.FINE, "OTS verify against Bitcoin failed", e);
            return BtcVerdict.NOT_ANCHORED;
        }
    }

    private static String safeMsg(Throwable t) {
        String m = t.getMessage();
        return m == null ? t.getClass().getSimpleName() : m;
    }

    /** Internal verdict from a Bitcoin-attestation check. */
    private record BtcVerdict(boolean anchored, long height, long timeUnix) {
        static final BtcVerdict NOT_ANCHORED = new BtcVerdict(false, 0L, 0L);
    }
}
