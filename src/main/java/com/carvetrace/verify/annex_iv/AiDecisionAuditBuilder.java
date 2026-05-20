/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv;

import com.carvetrace.protocol.annex_iv.proto.AiDecisionAuditReport;
import com.carvetrace.protocol.annex_iv.proto.AuditTrailIntegrity;
import com.carvetrace.protocol.annex_iv.proto.BiasMonitoringSummary;
import com.carvetrace.protocol.annex_iv.proto.DatasetReferenceSummary;
import com.carvetrace.protocol.annex_iv.proto.HumanOversightStatistics;
import com.carvetrace.protocol.annex_iv.proto.InferenceStatistics;
import com.carvetrace.protocol.annex_iv.proto.ModelRegistrationSummary;
import com.carvetrace.protocol.annex_iv.proto.TamperingObservation;
import com.carvetrace.protocol.report.proto.FrameworkMapping;
import com.carvetrace.protocol.report.proto.OperationalSummary;
import com.carvetrace.protocol.report.proto.RepresentativeSample;
import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.protocol.report.proto.TsaCoverage;
import com.google.protobuf.ByteString;
import java.util.List;
import java.util.Objects;

/**
 * CARVETRACE.AI_ACT.ANNEX_IV_REPORT — fluent builder for {@link AiDecisionAuditReport} (v0.4
 * generic-naming proto, renamed from {@code AnnexIvAuditTrailSupplement}).
 *
 * <p><b>CARVETRACE.V04.RICH_REPORTS Phase 3 (B1 decision)</b> : {@link #build()} returns the v0.4
 * proto type with schema_version {@code carvetrace.ai-decision-audit.v1}. Verifiers accept both the
 * new and legacy strings (allow-set established in REBRAND Phase 01) so v0.3 supplements continue
 * to verify.
 *
 * <p>The builder is data-plumbing only — it does NOT compose the audit from raw events. The CLI
 * side ({@code carvetrace decision-audit-report}) walks the chain, decodes via {@code
 * RichReportComputer}, and feeds the resulting {@code OperationalSummary} / {@code
 * RepresentativeSample} / {@code TsaCoverage} into this builder via the pass-through setters.
 * Splitting the responsibility preserves {@code carvetrace-verify}'s chain-free invariant (no
 * RocksDB dependency).
 */
public class AiDecisionAuditBuilder {

    /** v0.4 default. The verifier also accepts the legacy v0.3 string. */
    public static final String SCHEMA_VERSION = "carvetrace.ai-decision-audit.v1";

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

    private com.carvetrace.protocol.annex_iv.proto.BiometricMatchStatistics biometricStats;
    private com.carvetrace.protocol.annex_iv.proto.OperatorActivityStatistics operatorStats;

    // Phase 2 / Phase 3 rich-report extension fields.
    private FrameworkMapping frameworkMapping;
    private OperationalSummary operationalSummary;
    private RepresentativeSample representativeSample;
    private TsaCoverage tsaCoverage;
    private String privacyMode = "";

    public AiDecisionAuditBuilder supplementId(String s) {
        this.supplementId = Objects.requireNonNull(s);
        return this;
    }

    public AiDecisionAuditBuilder generatedAt(long hlc, String utc) {
        this.generatedAtHlc = hlc;
        this.generatedAtUtc = Objects.requireNonNull(utc);
        return this;
    }

    public AiDecisionAuditBuilder period(long fromHlc, long toHlc, String fromUtc, String toUtc) {
        this.periodFromHlc = fromHlc;
        this.periodToHlc = toHlc;
        this.periodFromUtc = Objects.requireNonNull(fromUtc);
        this.periodToUtc = Objects.requireNonNull(toUtc);
        return this;
    }

    public AiDecisionAuditBuilder producerContext(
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

    public AiDecisionAuditBuilder modelsInPeriod(List<ModelRegistrationSummary> list) {
        this.modelsInPeriod = List.copyOf(Objects.requireNonNull(list));
        return this;
    }

    public AiDecisionAuditBuilder datasetsInPeriod(List<DatasetReferenceSummary> list) {
        this.datasetsInPeriod = List.copyOf(Objects.requireNonNull(list));
        return this;
    }

    public AiDecisionAuditBuilder biasObservations(List<BiasMonitoringSummary> list) {
        this.biasObservations = List.copyOf(Objects.requireNonNull(list));
        return this;
    }

    public AiDecisionAuditBuilder tamperingObservations(List<TamperingObservation> list) {
        this.tamperingObservations = List.copyOf(Objects.requireNonNull(list));
        return this;
    }

    public AiDecisionAuditBuilder oversightStats(HumanOversightStatistics stats) {
        this.oversightStats = Objects.requireNonNull(stats);
        return this;
    }

    public AiDecisionAuditBuilder auditTrail(AuditTrailIntegrity ati) {
        this.auditTrail = Objects.requireNonNull(ati);
        return this;
    }

    public AiDecisionAuditBuilder inferenceStats(InferenceStatistics is) {
        this.inferenceStats = Objects.requireNonNull(is);
        return this;
    }

    public AiDecisionAuditBuilder biometricStats(
            com.carvetrace.protocol.annex_iv.proto.BiometricMatchStatistics s) {
        this.biometricStats = s;
        return this;
    }

    public AiDecisionAuditBuilder operatorStats(
            com.carvetrace.protocol.annex_iv.proto.OperatorActivityStatistics s) {
        this.operatorStats = s;
        return this;
    }

    public AiDecisionAuditBuilder tsaAnchors(List<TsaAnchor> anchors) {
        this.tsaAnchors = List.copyOf(Objects.requireNonNull(anchors));
        return this;
    }

    /** Optional binding to a parent CanonicalReport via its canonical hash. */
    public AiDecisionAuditBuilder parentCanonicalHash(byte[] hash) {
        Objects.requireNonNull(hash);
        if (hash.length != 0 && hash.length != 32) {
            throw new IllegalArgumentException("parentCanonicalHash must be 0 or 32 bytes");
        }
        this.parentCanonicalHash = hash.clone();
        return this;
    }

    /** Phase 2 — generic FrameworkMapping. Optional. */
    public AiDecisionAuditBuilder frameworkMapping(FrameworkMapping fm) {
        this.frameworkMapping = fm;
        return this;
    }

    /** Phase 3 — Layer 2 operational summary. Optional. */
    public AiDecisionAuditBuilder operationalSummary(OperationalSummary os) {
        this.operationalSummary = os;
        return this;
    }

    /** Phase 3 — Layer 3 representative decoded decisions sample. Optional. */
    public AiDecisionAuditBuilder representativeSample(RepresentativeSample rs) {
        this.representativeSample = rs;
        return this;
    }

    /** Phase 3 — Layer 1.5 TSA coverage transparency. Optional. */
    public AiDecisionAuditBuilder tsaCoverage(TsaCoverage tc) {
        this.tsaCoverage = tc;
        return this;
    }

    /** Phase 3 — privacy mode wire string. */
    public AiDecisionAuditBuilder privacyMode(String mode) {
        this.privacyMode = mode == null ? "" : mode;
        return this;
    }

    public AiDecisionAuditReport build() {
        AiDecisionAuditReport.Builder b =
                AiDecisionAuditReport.newBuilder()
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
                        .setInferenceStats(inferenceStats)
                        .setPrivacyMode(privacyMode);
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
        if (frameworkMapping != null) b.setFrameworkMapping(frameworkMapping);
        if (operationalSummary != null) b.setOperationalSummary(operationalSummary);
        if (representativeSample != null) b.setRepresentativeSample(representativeSample);
        if (tsaCoverage != null) b.setTsaCoverage(tsaCoverage);
        return b.build();
    }
}
