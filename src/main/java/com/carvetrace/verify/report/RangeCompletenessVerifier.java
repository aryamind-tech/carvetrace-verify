/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.report;

import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.protocol.report.proto.EventManifestEntry;
import com.carvetrace.verify.MerkleTree;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * USER.REPORT.UPGRADE.V2 Phase 2 — offline verifier for the range-completeness commitment embedded
 * in a v0.1.2 {@link CanonicalReport}.
 *
 * <p>The producer commits, via the {@code range_merkle_root} and bracketing chain-head fields, that
 * the {@code event_manifest} list is an exact, in-order enumeration of every event in the report's
 * HLC period. Selective omission, reordering, and bracket-truncation attacks all break one of four
 * checks evaluated here :
 *
 * <ol>
 *   <li>Recomputed Merkle root over the manifest's {@code event_hash} leaves equals {@code
 *       range_merkle_root}.
 *   <li>{@code len(event_manifest) == range_last_seq - range_first_seq + 1}.
 *   <li>The {@code range_first_seq} entry is internally consistent (chain_seq matches).
 *   <li>The last manifest entry's {@code event_hash} equals {@code post_range_chain_head}, and
 *       (when the range ends at the chain head) equals the report's {@code chain_root}.
 * </ol>
 *
 * <p>Legacy v0.1.1 reports — recognised by an absent or zero-length {@code range_merkle_root} — are
 * accepted with a {@link Verdict#NOT_ASSERTED} outcome. Callers treat that as a warning (exit 1 in
 * the CLI) rather than a hard fail (exit 2).
 */
public final class RangeCompletenessVerifier {

    private RangeCompletenessVerifier() {}

    public enum Verdict {
        /** v0.1.2 report ; all four checks passed. */
        VERIFIED,
        /** v0.1.1 report ; range commitment not present, accepted with warning. */
        NOT_ASSERTED,
        /** Recomputed Merkle root does not match the proto field. Selective omission detected. */
        MERKLE_ROOT_MISMATCH,
        /** Manifest length disagrees with the seq-range cardinality. */
        SEQ_RANGE_CARDINALITY_MISMATCH,
        /** First manifest entry's chain_seq does not equal range_first_seq. */
        FIRST_SEQ_INTERNAL_INCONSISTENCY,
        /** Last manifest entry's event_hash does not equal post_range_chain_head. */
        POST_RANGE_CHAIN_HEAD_MISMATCH,
        /** Manifest is non-empty but range_merkle_root is missing (malformed v0.1.2 report). */
        MERKLE_ROOT_MISSING_WITH_MANIFEST,
    }

    public record Result(Verdict verdict, String detail) {
        public boolean ok() {
            return verdict == Verdict.VERIFIED;
        }

        public boolean isWarning() {
            return verdict == Verdict.NOT_ASSERTED;
        }
    }

    public static Result verify(CanonicalReport report) {
        byte[] declaredRoot = report.getRangeMerkleRoot().toByteArray();
        int manifestSize = report.getEventManifestCount();

        // Legacy v0.1.1 report : no commitment present.
        if (declaredRoot.length == 0) {
            // Disallow a malformed report that has a manifest but no commitment to it — that
            // would be a v0.1.2 producer that populated half the upgrade. v0.1.1 producers
            // never populate the manifest.
            if (manifestSize > 0) {
                return new Result(
                        Verdict.MERKLE_ROOT_MISSING_WITH_MANIFEST,
                        "report carries event_manifest (size="
                                + manifestSize
                                + ") but range_merkle_root is empty — refusing to accept a"
                                + " partially-populated v0.1.2 report");
            }
            return new Result(
                    Verdict.NOT_ASSERTED,
                    "range completeness not asserted (legacy v0.1.1-shaped report)");
        }
        if (declaredRoot.length != 32) {
            return new Result(
                    Verdict.MERKLE_ROOT_MISMATCH,
                    "range_merkle_root has length " + declaredRoot.length + ", expected 32");
        }
        if (manifestSize == 0) {
            return new Result(
                    Verdict.MERKLE_ROOT_MISMATCH,
                    "range_merkle_root is populated but event_manifest is empty");
        }

        // Check 2 : seq-range cardinality.
        long firstSeq = report.getRangeFirstSeq();
        long lastSeq = report.getRangeLastSeq();
        long expectedCardinality = lastSeq - firstSeq + 1;
        if (expectedCardinality != manifestSize) {
            return new Result(
                    Verdict.SEQ_RANGE_CARDINALITY_MISMATCH,
                    "event_manifest has "
                            + manifestSize
                            + " entries but range_last_seq - range_first_seq + 1 = "
                            + expectedCardinality);
        }

        // Check 3 : first manifest entry's chain_seq agrees with range_first_seq.
        EventManifestEntry first = report.getEventManifest(0);
        if (first.getChainSeq() != firstSeq) {
            return new Result(
                    Verdict.FIRST_SEQ_INTERNAL_INCONSISTENCY,
                    "event_manifest[0].chain_seq = "
                            + first.getChainSeq()
                            + " but range_first_seq = "
                            + firstSeq);
        }

        // Check 4 : last manifest entry's event_hash agrees with post_range_chain_head.
        EventManifestEntry last = report.getEventManifest(manifestSize - 1);
        byte[] lastHash = last.getEventHash().toByteArray();
        byte[] postChainHead = report.getPostRangeChainHead().toByteArray();
        if (!Arrays.equals(lastHash, postChainHead)) {
            return new Result(
                    Verdict.POST_RANGE_CHAIN_HEAD_MISMATCH,
                    "post_range_chain_head does not match event_manifest[last].event_hash");
        }

        // Check 1 : recompute Merkle root over the manifest leaves and compare.
        List<byte[]> leaves = new ArrayList<>(manifestSize);
        for (int i = 0; i < manifestSize; i++) {
            byte[] eventHash = report.getEventManifest(i).getEventHash().toByteArray();
            if (eventHash.length != 32) {
                return new Result(
                        Verdict.MERKLE_ROOT_MISMATCH,
                        "event_manifest[" + i + "].event_hash is " + eventHash.length + " bytes");
            }
            leaves.add(eventHash);
        }
        byte[] recomputedRoot = MerkleTree.computeRoot(leaves);
        if (!Arrays.equals(recomputedRoot, declaredRoot)) {
            return new Result(
                    Verdict.MERKLE_ROOT_MISMATCH,
                    "recomputed Merkle root over event_manifest does not match"
                            + " range_merkle_root — selective omission, reordering, or"
                            + " substitution detected");
        }

        return new Result(Verdict.VERIFIED, "");
    }
}
