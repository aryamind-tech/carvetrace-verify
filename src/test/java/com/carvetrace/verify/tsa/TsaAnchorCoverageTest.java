/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tsa;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.report.proto.TsaAnchor;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * CARVETRACE.V04.TSA_CADENCE_REFACTOR Phase 6 — {@link TsaAnchorCoverage} computation tests.
 *
 * <p>Pins the documented semantics : empty range → 1.0, empty anchors over non-empty range → 0.0,
 * single legacy v0.3 anchor (covers_chain_seq_{from,to} == 0) → implicit full coverage, overlapping
 * anchor intervals merged correctly, partial coverage produces fractions in (0, 1).
 */
class TsaAnchorCoverageTest {

    @Test
    void empty_range_is_vacuously_covered() {
        assertEquals(1.0, TsaAnchorCoverage.computeCoverageFraction(100L, 50L, List.of()));
    }

    @Test
    void empty_anchor_list_over_non_empty_range_is_zero_coverage() {
        assertEquals(0.0, TsaAnchorCoverage.computeCoverageFraction(0L, 99L, List.of()));
        assertEquals(0.0, TsaAnchorCoverage.computeCoverageFraction(0L, 99L, null));
    }

    @Test
    void legacy_v03_anchor_with_zero_zero_range_is_treated_as_full_coverage() {
        // A v0.3 anchor with no explicit range is implicitly assumed to cover everything up
        // to the chain head at anchoring time ; for the fraction we count it as 1.0.
        TsaAnchor legacy = TsaAnchor.newBuilder().setTsaProvider("DigiCert").build();
        assertEquals(1.0, TsaAnchorCoverage.computeCoverageFraction(0L, 1000L, List.of(legacy)));
    }

    @Test
    void single_anchor_full_overlap_scores_one() {
        TsaAnchor a = anchor(0L, 99L);
        assertEquals(1.0, TsaAnchorCoverage.computeCoverageFraction(0L, 99L, List.of(a)));
    }

    @Test
    void single_anchor_half_overlap_scores_half() {
        TsaAnchor a = anchor(0L, 49L); // covers 0..49
        double fraction = TsaAnchorCoverage.computeCoverageFraction(0L, 99L, List.of(a));
        assertEquals(0.5, fraction);
    }

    @Test
    void contiguous_anchors_merge_to_full_coverage() {
        TsaAnchor a = anchor(0L, 49L);
        TsaAnchor b = anchor(50L, 99L);
        assertEquals(1.0, TsaAnchorCoverage.computeCoverageFraction(0L, 99L, List.of(a, b)));
    }

    @Test
    void overlapping_anchors_dont_double_count() {
        TsaAnchor a = anchor(0L, 60L);
        TsaAnchor b = anchor(40L, 99L);
        assertEquals(1.0, TsaAnchorCoverage.computeCoverageFraction(0L, 99L, List.of(a, b)));
    }

    @Test
    void gap_between_anchors_reduces_coverage() {
        TsaAnchor a = anchor(0L, 39L);
        TsaAnchor b = anchor(50L, 99L);
        // Gap 40..49 = 10 events out of 100 → 0.9 covered.
        double fraction = TsaAnchorCoverage.computeCoverageFraction(0L, 99L, List.of(a, b));
        assertEquals(0.9, fraction);
        assertTrue(TsaAnchorCoverage.hasGap(0L, 99L, List.of(a, b)));
    }

    @Test
    void anchors_outside_range_are_clipped() {
        TsaAnchor a = anchor(-1000L, 1_000_000L);
        assertEquals(1.0, TsaAnchorCoverage.computeCoverageFraction(100L, 199L, List.of(a)));
    }

    @Test
    void has_gap_returns_true_when_coverage_under_one() {
        TsaAnchor partial = anchor(0L, 49L);
        assertTrue(TsaAnchorCoverage.hasGap(0L, 99L, List.of(partial)));
        TsaAnchor full = anchor(0L, 99L);
        assertFalse(TsaAnchorCoverage.hasGap(0L, 99L, List.of(full)));
    }

    private static TsaAnchor anchor(long fromSeq, long toSeq) {
        return TsaAnchor.newBuilder()
                .setTsaProvider("DigiCert")
                .setCoversChainSeqFrom(fromSeq)
                .setCoversChainSeqTo(toSeq)
                .build();
    }
}
