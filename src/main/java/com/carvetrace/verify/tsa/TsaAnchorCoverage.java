/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tsa;

import com.carvetrace.protocol.report.proto.TsaAnchor;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * CARVETRACE.V04.TSA_CADENCE_REFACTOR Phase 6 — informational transparency utility for the
 * report-level "what fraction of the chain_seq period is covered by at least one TSA anchor"
 * metric.
 *
 * <p><b>Why this is informational, not a hard verification gate</b> :
 *
 * <ul>
 *   <li>Legacy v0.3 reports carry a single anchor with no explicit {@code covers_chain_seq} range —
 *       by the proto-comment convention the range is "implicitly the chain head at anchoring time"
 *       and the coverage fraction is 100% by construction. A strict gap-check would falsely fail
 *       every v0.3 report against a v0.4 verifier.
 *   <li>For v0.4 scheduler-emitted reports, gaps in coverage are an operational signal (QTSP
 *       outages, mis-set cadence) that the operator should see, but they are not
 *       cryptographic-integrity failures. The chain itself remains tamper-evident regardless.
 * </ul>
 *
 * <p>This utility computes one number — {@code coverage_fraction} ∈ [0.0, 1.0] — that renderers,
 * dashboards, and the Phase 03 widgets surface to the operator. The verifier itself is unchanged ;
 * it continues to accept reports with 0+ anchors.
 */
public final class TsaAnchorCoverage {

    private TsaAnchorCoverage() {}

    /**
     * Compute the fraction of {@code [fromSeq, toSeq]} covered by at least one anchor's range,
     * inclusive on both ends. Returns 1.0 for empty ranges (vacuous truth) and 0.0 when the anchor
     * list is empty AND the range is non-trivial.
     *
     * <p>An anchor with {@code covers_chain_seq_from == 0 && covers_chain_seq_to == 0} is treated
     * as a legacy v0.3 anchor with no explicit range — and conservatively counted as covering the
     * FULL requested range (matches the "implicit coverage" convention documented on the proto
     * field). This guarantees a v0.3 single-anchor report scores 1.0 even when recomputed by a v0.4
     * verifier.
     */
    public static double computeCoverageFraction(
            long fromSeq, long toSeq, List<TsaAnchor> anchors) {
        if (fromSeq > toSeq) {
            return 1.0; // vacuous : empty range covered by definition
        }
        long total = toSeq - fromSeq + 1L;
        if (anchors == null || anchors.isEmpty()) {
            return 0.0;
        }
        // Short-circuit on legacy implicit-coverage anchors.
        for (TsaAnchor a : anchors) {
            if (a.getCoversChainSeqFrom() == 0L && a.getCoversChainSeqTo() == 0L) {
                return 1.0;
            }
        }
        // Sort anchors by from-seq, then merge overlapping intervals + clip to [fromSeq, toSeq].
        List<long[]> intervals = new ArrayList<>(anchors.size());
        for (TsaAnchor a : anchors) {
            long af = Math.max(fromSeq, a.getCoversChainSeqFrom());
            long at = Math.min(toSeq, a.getCoversChainSeqTo());
            if (af <= at) intervals.add(new long[] {af, at});
        }
        if (intervals.isEmpty()) return 0.0;
        intervals.sort(Comparator.comparingLong(p -> p[0]));
        long covered = 0L;
        long curFrom = intervals.get(0)[0];
        long curTo = intervals.get(0)[1];
        for (int i = 1; i < intervals.size(); i++) {
            long[] iv = intervals.get(i);
            if (iv[0] <= curTo + 1L) {
                // overlap or contiguous — extend
                if (iv[1] > curTo) curTo = iv[1];
            } else {
                covered += (curTo - curFrom + 1L);
                curFrom = iv[0];
                curTo = iv[1];
            }
        }
        covered += (curTo - curFrom + 1L);
        double fraction = (double) covered / (double) total;
        // Clamp against floating-point round-off.
        return Math.max(0.0, Math.min(1.0, fraction));
    }

    /** Return true when the coverage_fraction is < 1.0 (used by renderers to surface a warning). */
    public static boolean hasGap(long fromSeq, long toSeq, List<TsaAnchor> anchors) {
        return computeCoverageFraction(fromSeq, toSeq, anchors) < 1.0;
    }
}
