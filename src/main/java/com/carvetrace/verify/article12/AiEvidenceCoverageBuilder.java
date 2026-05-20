/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12;

import com.carvetrace.protocol.report.proto.Article12CoverageReport;
import com.carvetrace.protocol.report.proto.ArticleVerdict;
import com.google.protobuf.ByteString;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;

/**
 * Fluent builder for {@link Article12CoverageReport}. The caller assembles the per-article verdicts
 * (via the higher-level AiEvidenceAuditService walking the chain) ; this builder produces the proto
 * envelope ready for {@link AiEvidenceCoverageReportSigner}.
 */
public class AiEvidenceCoverageBuilder {

    /** All 7 article references in the order an auditor reads them. */
    public static final List<String> ALL_ARTICLES =
            List.of("12.1", "12.2a", "12.2b", "12.2c", "12.2d", "12.3", "12.4");

    private final List<ArticleVerdict> verdicts = new ArrayList<>();
    private long generatedAtHlc = System.currentTimeMillis();
    private long periodFromHlc;
    private long periodToHlc;
    private String producerId = "";
    private byte[] producerKeyFingerprint = new byte[32];
    private String generatedByOperatorPseudonym = "";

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

    public Article12CoverageReport build() {
        int covered = (int) verdicts.stream().filter(v -> "COVERED".equals(v.getVerdict())).count();
        String overall;
        if (covered == verdicts.size() && !verdicts.isEmpty()) {
            overall = "COVERED";
        } else if (verdicts.stream().anyMatch(v -> "GAP".equals(v.getVerdict()))) {
            overall = "GAP";
        } else {
            overall = "PARTIAL";
        }
        String iso = DateTimeFormatter.ISO_INSTANT.format(Instant.ofEpochMilli(generatedAtHlc));
        return Article12CoverageReport.newBuilder()
                .setSchemaVersion(AiEvidenceCoverageReportVerifier.SCHEMA_VERSION)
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
                .build();
    }
}
