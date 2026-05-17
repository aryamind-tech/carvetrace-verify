/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.report;

import com.carvetrace.protocol.report.proto.Anomaly;
import com.carvetrace.protocol.report.proto.Article12Coverage;
import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.protocol.report.proto.EventManifestEntry;
import com.carvetrace.protocol.report.proto.HumanOversightReference;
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

    // v0.1.2 additive (USER.REPORT.UPGRADE.V2 Phase 1). Default to empty
    // strings / empty lists so legacy callers keep producing v0.1.1-shaped
    // reports until they opt in.
    private String producerId = "";
    private String producerDisplayName = "";
    private int producerShardId = 0;
    private String sourceName = "";
    private String periodFromUtc = "";
    private String periodToUtc = "";
    private String generatedAtUtc = "";
    private List<EventManifestEntry> eventManifest = List.of();
    private List<HumanOversightReference> oversightReferences = List.of();

    // v0.1.2 range completeness commitment (USER.REPORT.UPGRADE.V2 Phase 2).
    // Default to zero/empty so legacy callers stay byte-identical to v0.1.1.
    private byte[] rangeMerkleRoot = new byte[0];
    private long rangeFirstSeq = 0;
    private long rangeLastSeq = 0;
    private byte[] preRangeChainHead = new byte[0];
    private byte[] postRangeChainHead = new byte[0];

    // v0.1.2 TSA auto-anchor flags (USER.REPORT.UPGRADE.V2 Phase 4).
    private boolean tsaAnchorNowAttempted = false;
    private boolean tsaAnchorNowSucceeded = false;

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

    // --- v0.1.2 additive setters (USER.REPORT.UPGRADE.V2 Phase 1) ---

    public CanonicalReportBuilder producerId(String s) {
        this.producerId = Objects.requireNonNull(s);
        return this;
    }

    public CanonicalReportBuilder producerDisplayName(String s) {
        this.producerDisplayName = Objects.requireNonNull(s);
        return this;
    }

    public CanonicalReportBuilder producerShardId(int id) {
        this.producerShardId = id;
        return this;
    }

    public CanonicalReportBuilder sourceName(String s) {
        this.sourceName = Objects.requireNonNull(s);
        return this;
    }

    public CanonicalReportBuilder periodUtc(String fromUtc, String toUtc) {
        this.periodFromUtc = Objects.requireNonNull(fromUtc);
        this.periodToUtc = Objects.requireNonNull(toUtc);
        return this;
    }

    public CanonicalReportBuilder generatedAtUtc(String utc) {
        this.generatedAtUtc = Objects.requireNonNull(utc);
        return this;
    }

    public CanonicalReportBuilder eventManifest(List<EventManifestEntry> entries) {
        this.eventManifest = List.copyOf(Objects.requireNonNull(entries));
        return this;
    }

    public CanonicalReportBuilder oversightReferences(List<HumanOversightReference> refs) {
        this.oversightReferences = List.copyOf(Objects.requireNonNull(refs));
        return this;
    }

    // --- v0.1.2 range completeness setters (USER.REPORT.UPGRADE.V2 Phase 2) ---

    /**
     * Populate the range completeness commitment in one shot. Pass the recomputed Merkle root over
     * the event_manifest leaves (32 bytes, see {@code com.carvetrace.verify.MerkleTree}), the
     * 0-based sequence bounds, and the chain-link bounds. {@code preRangeChainHead} is the
     * parent_hash of the first manifest event (or the 32-zero genesis sentinel) ; {@code
     * postRangeChainHead} is the event_hash of the last manifest event.
     */
    public CanonicalReportBuilder rangeCompleteness(
            byte[] root, long firstSeq, long lastSeq, byte[] preChainHead, byte[] postChainHead) {
        Objects.requireNonNull(root, "root");
        Objects.requireNonNull(preChainHead, "preChainHead");
        Objects.requireNonNull(postChainHead, "postChainHead");
        if (root.length != 32) {
            throw new IllegalArgumentException("range_merkle_root must be 32 bytes");
        }
        if (preChainHead.length != 32) {
            throw new IllegalArgumentException("pre_range_chain_head must be 32 bytes");
        }
        if (postChainHead.length != 32) {
            throw new IllegalArgumentException("post_range_chain_head must be 32 bytes");
        }
        this.rangeMerkleRoot = root.clone();
        this.rangeFirstSeq = firstSeq;
        this.rangeLastSeq = lastSeq;
        this.preRangeChainHead = preChainHead.clone();
        this.postRangeChainHead = postChainHead.clone();
        return this;
    }

    /** Phase 4 — record the outcome of a {@code --tsa-anchor-now} attempt. */
    public CanonicalReportBuilder tsaAnchorNow(boolean attempted, boolean succeeded) {
        this.tsaAnchorNowAttempted = attempted;
        this.tsaAnchorNowSucceeded = succeeded;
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
        // v0.1.2 additive fields. Empty strings / empty lists are the
        // backward-compat default and produce the same bytes as a v0.1.1
        // report (proto3 omits zero-valued scalars and empty repeats from
        // the wire form).
        b.setProducerId(producerId)
                .setProducerDisplayName(producerDisplayName)
                .setProducerShardId(producerShardId)
                .setSourceName(sourceName)
                .setPeriodFromUtc(periodFromUtc)
                .setPeriodToUtc(periodToUtc)
                .setGeneratedAtUtc(generatedAtUtc);
        for (EventManifestEntry e : eventManifest) b.addEventManifest(e);
        for (HumanOversightReference r : oversightReferences) b.addOversightReferences(r);
        // v0.1.2 range-completeness commitment. When the caller has not set
        // these, the byte arrays are empty (length 0) — we emit them as the
        // proto default (empty ByteString) so legacy reports keep
        // byte-identical wire encoding to v0.1.1.
        if (rangeMerkleRoot.length == 32) {
            b.setRangeMerkleRoot(ByteString.copyFrom(rangeMerkleRoot))
                    .setRangeFirstSeq(rangeFirstSeq)
                    .setRangeLastSeq(rangeLastSeq)
                    .setPreRangeChainHead(ByteString.copyFrom(preRangeChainHead))
                    .setPostRangeChainHead(ByteString.copyFrom(postRangeChainHead));
        }
        b.setTsaAnchorNowAttempted(tsaAnchorNowAttempted)
                .setTsaAnchorNowSucceeded(tsaAnchorNowSucceeded);
        return b.build();
    }
}
