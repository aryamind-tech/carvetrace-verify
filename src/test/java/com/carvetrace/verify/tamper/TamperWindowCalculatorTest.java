/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tamper;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.google.protobuf.ByteString;
import java.util.List;
import org.junit.jupiter.api.Test;

class TamperWindowCalculatorTest {

    private static TsaAnchor anchorAt(long hlc, String provider) {
        return TsaAnchor.newBuilder()
                .setAnchorTimeHlc(hlc)
                .setChainHeadAtAnchor(ByteString.copyFrom(new byte[32]))
                .setTsaTokenDer(ByteString.EMPTY)
                .setTsaProvider(provider)
                .build();
    }

    @Test
    void brackets_with_both_pre_and_post_anchors() {
        TsaAnchor a1 = anchorAt(100, "DigiCert");
        TsaAnchor a2 = anchorAt(200, "Sectigo");
        TsaAnchor a3 = anchorAt(300, "DigiCert");
        TsaWindow w = window(List.of(a1, a2, a3), 250);
        assertEquals(200, w.preHlc);
        assertEquals(300, w.postHlc);
        assertTrue(w.text.startsWith("between "));
        assertTrue(w.text.contains(" and "));
    }

    @Test
    void picks_most_recent_pre_and_oldest_post() {
        TsaAnchor a1 = anchorAt(50, "p");
        TsaAnchor a2 = anchorAt(80, "p");
        TsaAnchor a3 = anchorAt(150, "p");
        TsaAnchor a4 = anchorAt(200, "p");
        TsaWindow w = window(List.of(a1, a2, a3, a4), 100);
        assertEquals(80, w.preHlc, "most recent pre is 80, not 50");
        assertEquals(150, w.postHlc, "oldest post is 150, not 200");
    }

    @Test
    void pre_only_when_no_post_exists() {
        TsaWindow w = window(List.of(anchorAt(50, "p")), 100);
        assertEquals(50, w.preHlc);
        assertEquals(-1, w.postHlc);
        assertTrue(w.text.startsWith("after "));
    }

    @Test
    void post_only_when_no_pre_exists() {
        TsaWindow w = window(List.of(anchorAt(200, "p")), 100);
        assertEquals(-1, w.preHlc);
        assertEquals(200, w.postHlc);
        assertTrue(w.text.startsWith("before "));
    }

    @Test
    void no_anchors_gives_unknown_window() {
        TsaWindow w = window(List.of(), 100);
        assertEquals(-1, w.preHlc);
        assertEquals(-1, w.postHlc);
        assertEquals("unknown (no TSA anchors configured)", w.text);
    }

    @Test
    void anchor_exactly_at_divergence_is_excluded_from_both_sides() {
        // Strict-inequality boundaries — an anchor at divergenceHlc could be either pre or post,
        // so we exclude it from both rather than guess.
        TsaWindow w = window(List.of(anchorAt(100, "p")), 100);
        assertEquals(-1, w.preHlc);
        assertEquals(-1, w.postHlc);
        assertFalse(w.text.startsWith("between "));
    }

    private record TsaWindow(long preHlc, long postHlc, String text) {}

    private static TsaWindow window(List<TsaAnchor> anchors, long div) {
        TamperWindowCalculator.Window w = TamperWindowCalculator.compute(anchors, div);
        return new TsaWindow(
                w.preDivergenceAnchor().map(TsaAnchor::getAnchorTimeHlc).orElse(-1L),
                w.postDivergenceAnchor().map(TsaAnchor::getAnchorTimeHlc).orElse(-1L),
                w.windowText());
    }
}
