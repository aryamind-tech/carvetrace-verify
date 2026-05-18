/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv;

import com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement;
import com.carvetrace.protocol.annex_iv.proto.AuditTrailIntegrity;
import com.carvetrace.protocol.annex_iv.proto.BiasMonitoringSummary;
import com.carvetrace.protocol.annex_iv.proto.DatasetReferenceSummary;
import com.carvetrace.protocol.annex_iv.proto.HumanOversightStatistics;
import com.carvetrace.protocol.annex_iv.proto.InferenceStatistics;
import com.carvetrace.protocol.annex_iv.proto.ModelRegistrationSummary;
import com.carvetrace.protocol.annex_iv.proto.TamperingObservation;
import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.google.protobuf.ByteString;
import java.util.List;
import java.util.Objects;

/**
 * CARVETRACE.AI_ACT.ANNEX_IV_REPORT — fluent builder for {@link AnnexIvAuditTrailSupplement}.
 *
 * <p>The builder is data-plumbing only — it does NOT compose the supplement from raw events. The
 * CLI side ({@code carvetrace ai-act-report}) walks the producer's chain, filters by event type,
 * computes the summaries, and feeds them here. Splitting the responsibility keeps {@code
 * carvetrace-verify} chain-free (no RocksDB dependency) and parallel to the {@code
 * CanonicalReportBuilder} design.
 */
public final class AnnexIvSupplementBuilder {

    public static final String SCHEMA_VERSION = "carvetrace.annex-iv-supplement.v1";

    private String supplementId = "";
    private long generatedAtHlc;
    private String generatedAtUtc = "";

    private long periodFromHlc;
    private long periodToHlc;
    private String periodFromUtc = "";
    private String periodToUtc = "";

    private String producerId = "";
    private String producerDisplayName = "";
    private String operatorOrgId = "";
    private int producerShardId;
    private byte[] producerKeyFingerprint = new byte[32];
    private String sourceName = "";

    private List<ModelRegistrationSummary> modelsInPeriod = List.of();
    private List<DatasetReferenceSummary> datasetsInPeriod = List.of();
    private List<BiasMonitoringSummary> biasObservations = List.of();
    private List<TamperingObservation> tamperingObservations = List.of();
    private HumanOversightStatistics oversightStats = HumanOversightStatistics.getDefaultInstance();
    private AuditTrailIntegrity auditTrail = AuditTrailIntegrity.getDefaultInstance();
    private InferenceStatistics inferenceStats = InferenceStatistics.getDefaultInstance();
    private List<TsaAnchor> tsaAnchors = List.of();

    private byte[] parentCanonicalHash = new byte[0];

    public AnnexIvSupplementBuilder supplementId(String s) {
        this.supplementId = Objects.requireNonNull(s);
        return this;
    }

    public AnnexIvSupplementBuilder generatedAt(long hlc, String utc) {
        this.generatedAtHlc = hlc;
        this.generatedAtUtc = Objects.requireNonNull(utc);
        return this;
    }

    public AnnexIvSupplementBuilder period(long fromHlc, long toHlc, String fromUtc, String toUtc) {
        this.periodFromHlc = fromHlc;
        this.periodToHlc = toHlc;
        this.periodFromUtc = Objects.requireNonNull(fromUtc);
        this.periodToUtc = Objects.requireNonNull(toUtc);
        return this;
    }

    public AnnexIvSupplementBuilder producerContext(
            String producerId,
            String producerDisplayName,
            String operatorOrgId,
            int shardId,
            byte[] producerKeyFingerprint,
            String sourceName) {
        this.producerId = Objects.requireNonNull(producerId);
        this.producerDisplayName = Objects.requireNonNull(producerDisplayName);
        this.operatorOrgId = Objects.requireNonNull(operatorOrgId);
        this.producerShardId = shardId;
        Objects.requireNonNull(producerKeyFingerprint);
        if (producerKeyFingerprint.length != 32) {
            throw new IllegalArgumentException("producerKeyFingerprint must be 32 bytes");
        }
        this.producerKeyFingerprint = producerKeyFingerprint.clone();
        this.sourceName = Objects.requireNonNull(sourceName);
        return this;
    }

    public AnnexIvSupplementBuilder modelsInPeriod(List<ModelRegistrationSummary> list) {
        this.modelsInPeriod = List.copyOf(Objects.requireNonNull(list));
        return this;
    }

    public AnnexIvSupplementBuilder datasetsInPeriod(List<DatasetReferenceSummary> list) {
        this.datasetsInPeriod = List.copyOf(Objects.requireNonNull(list));
        return this;
    }

    public AnnexIvSupplementBuilder biasObservations(List<BiasMonitoringSummary> list) {
        this.biasObservations = List.copyOf(Objects.requireNonNull(list));
        return this;
    }

    public AnnexIvSupplementBuilder tamperingObservations(List<TamperingObservation> list) {
        this.tamperingObservations = List.copyOf(Objects.requireNonNull(list));
        return this;
    }

    public AnnexIvSupplementBuilder oversightStats(HumanOversightStatistics stats) {
        this.oversightStats = Objects.requireNonNull(stats);
        return this;
    }

    public AnnexIvSupplementBuilder auditTrail(AuditTrailIntegrity ati) {
        this.auditTrail = Objects.requireNonNull(ati);
        return this;
    }

    public AnnexIvSupplementBuilder inferenceStats(InferenceStatistics is) {
        this.inferenceStats = Objects.requireNonNull(is);
        return this;
    }

    private com.carvetrace.protocol.annex_iv.proto.BiometricMatchStatistics biometricStats;
    private com.carvetrace.protocol.annex_iv.proto.OperatorActivityStatistics operatorStats;

    public AnnexIvSupplementBuilder biometricStats(
            com.carvetrace.protocol.annex_iv.proto.BiometricMatchStatistics s) {
        this.biometricStats = s;
        return this;
    }

    public AnnexIvSupplementBuilder operatorStats(
            com.carvetrace.protocol.annex_iv.proto.OperatorActivityStatistics s) {
        this.operatorStats = s;
        return this;
    }

    public AnnexIvSupplementBuilder tsaAnchors(List<TsaAnchor> anchors) {
        this.tsaAnchors = List.copyOf(Objects.requireNonNull(anchors));
        return this;
    }

    /** Optional binding to a parent CanonicalReport via its canonical hash. */
    public AnnexIvSupplementBuilder parentCanonicalHash(byte[] hash) {
        Objects.requireNonNull(hash);
        if (hash.length != 0 && hash.length != 32) {
            throw new IllegalArgumentException("parentCanonicalHash must be 0 or 32 bytes");
        }
        this.parentCanonicalHash = hash.clone();
        return this;
    }

    public AnnexIvAuditTrailSupplement build() {
        AnnexIvAuditTrailSupplement.Builder b =
                AnnexIvAuditTrailSupplement.newBuilder()
                        .setSchemaVersion(SCHEMA_VERSION)
                        .setSupplementId(supplementId)
                        .setGeneratedAtHlc(generatedAtHlc)
                        .setGeneratedAtUtc(generatedAtUtc)
                        .setPeriodFromHlc(periodFromHlc)
                        .setPeriodToHlc(periodToHlc)
                        .setPeriodFromUtc(periodFromUtc)
                        .setPeriodToUtc(periodToUtc)
                        .setProducerId(producerId)
                        .setProducerDisplayName(producerDisplayName)
                        .setOperatorOrgId(operatorOrgId)
                        .setProducerShardId(producerShardId)
                        .setProducerKeyFingerprint(ByteString.copyFrom(producerKeyFingerprint))
                        .setSourceName(sourceName)
                        .setOversightStats(oversightStats)
                        .setAuditTrail(auditTrail)
                        .setInferenceStats(inferenceStats);
        for (ModelRegistrationSummary m : modelsInPeriod) b.addModelsInPeriod(m);
        for (DatasetReferenceSummary d : datasetsInPeriod) b.addDatasetsInPeriod(d);
        for (BiasMonitoringSummary bm : biasObservations) b.addBiasObservations(bm);
        for (TamperingObservation t : tamperingObservations) b.addTamperingObservations(t);
        for (TsaAnchor a : tsaAnchors) b.addTsaAnchors(a);
        if (biometricStats != null) b.setBiometricStats(biometricStats);
        if (operatorStats != null) b.setOperatorStats(operatorStats);
        if (parentCanonicalHash.length == 32) {
            b.setParentCanonicalHash(ByteString.copyFrom(parentCanonicalHash));
        }
        return b.build();
    }
}
