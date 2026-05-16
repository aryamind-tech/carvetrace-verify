/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.report;

import com.carvetrace.protocol.report.proto.Anomaly;
import com.carvetrace.protocol.report.proto.Article12Coverage;
import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.protocol.report.proto.Methodology;
import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.google.protobuf.ByteString;
import java.util.List;
import java.util.Objects;

/**
 * Builder for {@link CanonicalReport}. CARVETRACE.V01.SHIP Phase 2.2.
 *
 * <p>Lives in {@code carvetrace-verify} so any caller (the cli reconcile path, the cli standalone
 * report path, the cli spotlight path) can assemble a canonical report without re-implementing the
 * layout. Domain-specific mapping (e.g. translating the cli's {@code
 * ReconcileReport.TamperingEntry} into a {@link Anomaly}) lives in the caller.
 */
public final class CanonicalReportBuilder {

    /** v0.1.1 schema discriminator ; verifiers refuse anything they don't know. */
    public static final String SCHEMA_VERSION = "carvetrace.report.v1";

    private long generatedAtHlc;
    private CanonicalReport.Verdict verdict = CanonicalReport.Verdict.VERDICT_UNSPECIFIED;
    private String carveDataSource = "";
    private String externalSource = "";
    private String sourceType = "";
    private long periodFromHlc;
    private long periodToHlc;
    private long eventsCount;
    private long sourceRowsCount;
    private long matchedCount;
    private List<Anomaly> anomalies = List.of();
    private Article12Coverage article12 = Article12Coverage.getDefaultInstance();
    private Methodology methodology = Methodology.getDefaultInstance();
    private byte[] chainRoot = new byte[32];
    private byte[] producerKeyFingerprint = new byte[32];
    private List<TsaAnchor> tsaAnchors = List.of();

    public CanonicalReportBuilder generatedAtHlc(long hlc) {
        this.generatedAtHlc = hlc;
        return this;
    }

    public CanonicalReportBuilder verdict(CanonicalReport.Verdict v) {
        this.verdict = Objects.requireNonNull(v);
        return this;
    }

    public CanonicalReportBuilder carveDataSource(String s) {
        this.carveDataSource = Objects.requireNonNull(s);
        return this;
    }

    public CanonicalReportBuilder externalSource(String s) {
        this.externalSource = Objects.requireNonNull(s);
        return this;
    }

    public CanonicalReportBuilder sourceType(String s) {
        this.sourceType = Objects.requireNonNull(s);
        return this;
    }

    public CanonicalReportBuilder period(long fromHlc, long toHlc) {
        this.periodFromHlc = fromHlc;
        this.periodToHlc = toHlc;
        return this;
    }

    public CanonicalReportBuilder counts(long events, long sourceRows, long matched) {
        this.eventsCount = events;
        this.sourceRowsCount = sourceRows;
        this.matchedCount = matched;
        return this;
    }

    public CanonicalReportBuilder anomalies(List<Anomaly> as) {
        this.anomalies = List.copyOf(Objects.requireNonNull(as));
        return this;
    }

    public CanonicalReportBuilder article12Mapping(Article12Coverage cov) {
        this.article12 = Objects.requireNonNull(cov);
        return this;
    }

    public CanonicalReportBuilder methodology(Methodology m) {
        this.methodology = Objects.requireNonNull(m);
        return this;
    }

    public CanonicalReportBuilder chainRoot(byte[] root) {
        Objects.requireNonNull(root, "root");
        if (root.length != 32) throw new IllegalArgumentException("chainRoot must be 32 bytes");
        this.chainRoot = root.clone();
        return this;
    }

    public CanonicalReportBuilder producerKeyFingerprint(byte[] fp) {
        Objects.requireNonNull(fp, "fp");
        if (fp.length != 32) throw new IllegalArgumentException("fingerprint must be 32 bytes");
        this.producerKeyFingerprint = fp.clone();
        return this;
    }

    public CanonicalReportBuilder tsaAnchors(List<TsaAnchor> as) {
        this.tsaAnchors = List.copyOf(Objects.requireNonNull(as));
        return this;
    }

    public CanonicalReport build() {
        CanonicalReport.Builder b =
                CanonicalReport.newBuilder()
                        .setSchemaVersion(SCHEMA_VERSION)
                        .setGeneratedAtHlc(generatedAtHlc)
                        .setVerdict(verdict)
                        .setCarveDataSource(carveDataSource)
                        .setExternalSource(externalSource)
                        .setSourceType(sourceType)
                        .setPeriodFromHlc(periodFromHlc)
                        .setPeriodToHlc(periodToHlc)
                        .setEventsCount(eventsCount)
                        .setSourceRowsCount(sourceRowsCount)
                        .setMatchedCount(matchedCount)
                        .setArticle12Mapping(article12)
                        .setMethodology(methodology)
                        .setChainRoot(ByteString.copyFrom(chainRoot))
                        .setProducerKeyFingerprint(ByteString.copyFrom(producerKeyFingerprint));
        for (Anomaly a : anomalies) b.addAnomalies(a);
        for (TsaAnchor t : tsaAnchors) b.addTsaAnchors(t);
        return b.build();
    }
}
