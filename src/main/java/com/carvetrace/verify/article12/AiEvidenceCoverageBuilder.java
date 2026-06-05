/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12;

import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.carvetrace.protocol.report.proto.ArticleVerdict;
import com.carvetrace.protocol.report.proto.FrameworkMapping;
import com.carvetrace.protocol.report.proto.OperationalSummary;
import com.carvetrace.protocol.report.proto.RepresentativeSample;
import com.carvetrace.protocol.report.proto.TsaCoverage;
import com.google.protobuf.ByteString;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;

/**
 * Fluent builder for {@link AiEvidenceCoverageReport} (v0.4 generic-naming proto). The caller
 * assembles the per-article verdicts (via the higher-level {@code AiEvidenceAuditService} walking
 * the chain) ; this builder produces the proto envelope ready for {@code
 * AiEvidenceCoverageReportSigner}.
 *
 * <p><b>CARVETRACE.V04.RICH_REPORTS Phase 3 (B1 decision)</b> : {@link #build()} now returns {@link
 * AiEvidenceCoverageReport} (the v0.4 type) instead of {@code Article12CoverageReport} (the
 * deprecated legacy type). The schema_version string flips from {@code
 * carvetrace.article-12-coverage.v1} to {@code carvetrace.ai-evidence-coverage.v1}. Verifiers
 * accept both strings (allow-set established in REBRAND Phase 01) so already-signed v0.3 reports
 * continue to verify.
 *
 * <p>The builder remains <b>data-plumbing only</b> — it does NOT walk the chain. Rich-report
 * payload fields ({@code operationalSummary}, {@code representativeSample}, {@code tsaCoverage},
 * {@code privacyMode}) are passed in via setters ; the upstream computer (typically {@code
 * RichReportComputer} in {@code carvetrace-verify} fed by a CLI-side {@code ChainEventCursor})
 * produces them.
 */
public class AiEvidenceCoverageBuilder {

    /**
     * All article references in the order an auditor reads them. Post-U2 (2026-06-04) includes
     * {@code "14"} (binding-gated human oversight) so the HTTP audit's default article filter + the
     * dashboard UI's toggle list stay in sync with {@code Article12VerdictComputer}.
     */
    public static final List<String> ALL_ARTICLES =
            List.of("12.1", "12.2a", "12.2b", "12.2c", "12.2d", "12.3", "12.4", "14");

    private final List<ArticleVerdict> verdicts = new ArrayList<>();
    private long generatedAtHlc = System.currentTimeMillis();
    private long periodFromHlc;
    private long periodToHlc;
    private String producerId = "";
    private byte[] producerKeyFingerprint = new byte[32];
    private String generatedByOperatorPseudonym = "";

    // Phase 2 / Phase 3 rich-report extension fields. All optional ; unset = byte-equivalent
    // wire-shape to a v0.3 / pre-rich v0.4 report.
    private FrameworkMapping frameworkMapping;
    private OperationalSummary operationalSummary;
    private RepresentativeSample representativeSample;
    private TsaCoverage tsaCoverage;
    private String privacyMode = "";

    public AiEvidenceCoverageBuilder generatedAtHlc(long hlc) {
        this.generatedAtHlc = hlc;
        return this;
    }

    public AiEvidenceCoverageBuilder period(long fromHlc, long toHlc) {
        this.periodFromHlc = fromHlc;
        this.periodToHlc = toHlc;
        return this;
    }

    public AiEvidenceCoverageBuilder producerId(String id) {
        this.producerId = id == null ? "" : id;
        return this;
    }

    public AiEvidenceCoverageBuilder producerKeyFingerprint(byte[] fp) {
        if (fp == null || fp.length != 32) {
            throw new IllegalArgumentException("producerKeyFingerprint must be 32 bytes");
        }
        this.producerKeyFingerprint = fp.clone();
        return this;
    }

    public AiEvidenceCoverageBuilder generatedByOperatorPseudonym(String hex) {
        this.generatedByOperatorPseudonym = hex == null ? "" : hex;
        return this;
    }

    public AiEvidenceCoverageBuilder verdict(ArticleVerdict v) {
        this.verdicts.add(v);
        return this;
    }

    /** Phase 2 — generic FrameworkMapping (Article 12 / NIST / ISO ...). Optional. */
    public AiEvidenceCoverageBuilder frameworkMapping(FrameworkMapping fm) {
        this.frameworkMapping = fm;
        return this;
    }

    /** Phase 3 — Layer 2 operational summary (counts, distributions, oversight rate). Optional. */
    public AiEvidenceCoverageBuilder operationalSummary(OperationalSummary os) {
        this.operationalSummary = os;
        return this;
    }

    /** Phase 3 — Layer 3 representative decoded decisions sample. Optional. */
    public AiEvidenceCoverageBuilder representativeSample(RepresentativeSample rs) {
        this.representativeSample = rs;
        return this;
    }

    /** Phase 3 — Layer 1.5 TSA coverage transparency (anchor count, cadence, gap). Optional. */
    public AiEvidenceCoverageBuilder tsaCoverage(TsaCoverage tc) {
        this.tsaCoverage = tc;
        return this;
    }

    /** Phase 3 — privacy mode wire string ("internal" / "auditor" / "regulator" / "public"). */
    public AiEvidenceCoverageBuilder privacyMode(String mode) {
        this.privacyMode = mode == null ? "" : mode;
        return this;
    }

    public AiEvidenceCoverageReport build() {
        int covered = (int) verdicts.stream().filter(v -> "COVERED".equals(v.getVerdict())).count();
        // CARVETRACE.LAW_INDEPENDENCE Phase D3 — roll-up bug fix. Pre-D3 the builder set
        // overall = "GAP" whenever ANY capability returned GAP, even with 6/8 covered. That
        // produced a header saying "no declared capability earned chain-resolved evidence" on
        // a chain that DID earn evidence for 6 of 8 capabilities — a hard contradiction
        // between the headline and the body table.
        //
        // Post-D3 :  none covered → GAP  ;  all covered → COVERED  ;  mixed → PARTIAL.
        // Same shape as the reconciliation aggregator's all-VERIFIED / PASSED_WITH_GAPS split.
        String overall;
        if (verdicts.isEmpty()) {
            overall = "GAP";
        } else if (covered == verdicts.size()) {
            overall = "COVERED";
        } else if (covered == 0) {
            overall = "GAP";
        } else {
            overall = "PARTIAL";
        }
        String iso = DateTimeFormatter.ISO_INSTANT.format(Instant.ofEpochMilli(generatedAtHlc));
        AiEvidenceCoverageReport.Builder b =
                AiEvidenceCoverageReport.newBuilder()
                        .setSchemaVersion(AiEvidenceCoverageReportVerifier.SCHEMA_VERSION_V04)
                        .setGeneratedAtHlc(generatedAtHlc)
                        .setGeneratedAtUtc(iso)
                        .setPeriodFromHlc(periodFromHlc)
                        .setPeriodToHlc(periodToHlc)
                        .setProducerId(producerId)
                        .setProducerKeyFingerprint(ByteString.copyFrom(producerKeyFingerprint))
                        .setGeneratedByOperatorPseudonym(generatedByOperatorPseudonym)
                        .addAllArticleVerdicts(verdicts)
                        .setOverallStatus(overall)
                        .setArticlesCoveredCount(covered)
                        .setArticlesTotalCount(verdicts.size())
                        .setPrivacyMode(privacyMode);
        if (frameworkMapping != null) b.setFrameworkMapping(frameworkMapping);
        if (operationalSummary != null) b.setOperationalSummary(operationalSummary);
        if (representativeSample != null) b.setRepresentativeSample(representativeSample);
        if (tsaCoverage != null) b.setTsaCoverage(tsaCoverage);
        return b.build();
    }
}
