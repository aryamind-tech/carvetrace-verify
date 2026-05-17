/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tamper;

import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.verify.tsa.TsaClient;
import com.carvetrace.verify.tsa.TsaException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * USER.REPORT.UPGRADE.V2 Phase 3 — bracket a tamper-detection event with the most-recent valid TSA
 * anchor before it and the oldest valid TSA anchor after it.
 *
 * <p>Combined with the producer-side ChainIntegrityChecker's "first divergence HLC", this gives a
 * human-readable temporal window during which the tamper could have occurred — closing G10
 * (TSA-derived temporal bounds on incidents).
 *
 * <p>The eligibility decision uses {@code anchor_time_hlc} ; deriving the wire-format TSA timestamp
 * from the embedded RFC 3161 token (preferred for regulators) is delegated to {@link
 * TsaClient#tokenGenTime(byte[])} so the calculator stays narrow.
 */
public final class TamperWindowCalculator {

    private TamperWindowCalculator() {}

    public record Window(
            Optional<TsaAnchor> preDivergenceAnchor,
            Optional<TsaAnchor> postDivergenceAnchor,
            String windowText) {}

    /**
     * Compute the bracket window for a divergence detected at {@code divergenceHlc}.
     *
     * @param anchors available TSA anchors (any order — the calculator sorts internally)
     * @param divergenceHlc the HLC of the first divergent event
     */
    public static Window compute(List<TsaAnchor> anchors, long divergenceHlc) {
        Objects.requireNonNull(anchors, "anchors");
        TsaAnchor preAnchor = null;
        TsaAnchor postAnchor = null;
        for (TsaAnchor a : anchors) {
            long t = a.getAnchorTimeHlc();
            if (t < divergenceHlc) {
                // Keep the most recent pre-divergence anchor.
                if (preAnchor == null || t > preAnchor.getAnchorTimeHlc()) {
                    preAnchor = a;
                }
            } else if (t > divergenceHlc) {
                // Keep the oldest post-divergence anchor.
                if (postAnchor == null || t < postAnchor.getAnchorTimeHlc()) {
                    postAnchor = a;
                }
            }
        }
        Optional<TsaAnchor> pre = Optional.ofNullable(preAnchor);
        Optional<TsaAnchor> post = Optional.ofNullable(postAnchor);
        String text;
        if (pre.isPresent() && post.isPresent()) {
            text =
                    "between "
                            + utc(pre.get().getAnchorTimeHlc())
                            + " and "
                            + utc(post.get().getAnchorTimeHlc());
        } else if (pre.isPresent()) {
            text = "after " + utc(pre.get().getAnchorTimeHlc());
        } else if (post.isPresent()) {
            text = "before " + utc(post.get().getAnchorTimeHlc());
        } else {
            text = "unknown (no TSA anchors configured)";
        }
        return new Window(pre, post, text);
    }

    /**
     * Prefer the cryptographically-witnessed TSA token time over the HLC self-report when an
     * anchor's RFC 3161 token is available. Falls back to the HLC mirror on token decode failure.
     */
    public static String preferTokenTimeUtc(TsaAnchor a) {
        if (a == null || a.getTsaTokenDer().isEmpty()) {
            return utc(a == null ? 0L : a.getAnchorTimeHlc());
        }
        try {
            Instant tokenTime = TsaClient.tokenGenTime(a.getTsaTokenDer().toByteArray());
            return DateTimeFormatter.ISO_INSTANT.format(tokenTime);
        } catch (TsaException ignored) {
            return utc(a.getAnchorTimeHlc());
        }
    }

    private static String utc(long hlcMillis) {
        return DateTimeFormatter.ISO_INSTANT
                .withZone(ZoneOffset.UTC)
                .format(Instant.ofEpochMilli(hlcMillis));
    }
}
