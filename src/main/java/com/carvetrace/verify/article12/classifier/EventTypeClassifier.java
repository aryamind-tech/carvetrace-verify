/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12.classifier;

import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import java.util.Objects;

/**
 * Single-strategy event-type classifier for {@code EventManifestEntry.event_type}.
 *
 * <p><b>CARVETRACE.FORGEABILITY Phase N4 (2026-06-04) — autoDetect removed.</b> The classifier now
 * resolves in exactly one step :
 *
 * <ol>
 *   <li>Registry hit (hex of the signed {@code schema_hash} → event_type string). Seeded from
 *       {@link com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes} ; operators may supply
 *       their own at construction.
 *   <li>Otherwise, empty string (renderer shows {@code "—"}). The event is UNRECOGNIZED.
 * </ol>
 *
 * <p>Pre-N4 the classifier had a binary-fallback {@code autoDetectProto} step that parsed payload
 * bytes against known proto types and picked one based on multi-field invariants. The fallback was
 * preserved for "legacy zero-schema_hash events" — but the FINAL_AUDIT (2026-06-04) + gate-0 RECON
 * found NO relied-upon chain emits zero-schema_hash events :
 *
 * <ul>
 *   <li>SCHEMA_INTEGRITY Phase 1 (typed payload(Message)) DERIVES the schema_hash from the proto
 *       descriptor — every typed write stamps a non-zero hash.
 *   <li>Phase N3 (this chantier) refuses {@code payload(byte[])} without an explicit PII posture,
 *       and the documented byte[] callers (CarveSession, CarveBridge, AggregationProducerProcessor)
 *       either migrated to typed payload or explicitly set {@code .schemaHash(...)}.
 *   <li>No production caller of {@code EventTypeClassifier.classify} (OversightBindingVerifier,
 *       DashboardMetricsService, EventQueryService, ReportEventManifestBuilder) passes a null
 *       schema_hash ; they all read from chain envelopes.
 * </ul>
 *
 * <p>Removing autoDetect tightens the invariant : <b>event type is determined by the signed
 * schema_hash, never by content — plaintext OR binary</b>. Pre-N4 a forgeable wire-pattern could
 * still trip the binary fallback when schema_hash was zero ; post-N4 that whole code path is gone,
 * mirroring the Piece 0 follow-up that removed the text-prefix heuristic.
 *
 * <p>Lives in {@code carvetrace-verify} so the renderers (HTML/PDF/MD/JSON/XML) can resolve label
 * strings from the proto's hash-keyed {@code OperationalSummary.counts_by_event_type} at render
 * time, without requiring callers to pre-resolve them at signing time. File-loading of
 * operator-supplied registries lives in cli's {@code EventTypeClassifierFileLoader}.
 */
public final class EventTypeClassifier {

    private static final HexFormat HEX = HexFormat.of();

    /**
     * Out-of-the-box registry seeded with the {@link
     * com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes} mapping for every AI Act lifecycle
     * event type CarveTrace emits today. Operators that supply their own registry override / extend
     * this list ; out-of-the-box, every chain-emitted lifecycle event surfaces with its canonical
     * label without operator configuration.
     */
    public static final EventTypeClassifier DEFAULT = new EventTypeClassifier(seedRegistry());

    private static Map<String, String> seedRegistry() {
        Map<String, String> m = new HashMap<>();
        m.put(
                HEX.formatHex(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.MODEL_REGISTRATION),
                "ai.model.registration");
        m.put(
                HEX.formatHex(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.DATASET_REFERENCE),
                "ai.dataset.reference");
        m.put(
                HEX.formatHex(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.BIAS_MONITORING),
                "ai.bias.monitoring");
        m.put(
                HEX.formatHex(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.BIOMETRIC_MATCH),
                "ai.biometric.match");
        m.put(
                HEX.formatHex(com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.AI_INFERENCE),
                "ai.inference");
        m.put(
                HEX.formatHex(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.HUMAN_OVERSIGHT),
                "ai.oversight");
        m.put(
                HEX.formatHex(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.AI_SESSION_EVENT),
                "ai.session.started");
        m.put(
                HEX.formatHex(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes
                                .RETENTION_POLICY_DECLARATION),
                "lifecycle.retention.policy.declaration");
        m.put(
                HEX.formatHex(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes
                                .RETENTION_ENFORCEMENT),
                "lifecycle.retention.enforcement");
        m.put(
                HEX.formatHex(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.RETENTION_PROOF),
                "lifecycle.retention.proof");
        m.put(
                HEX.formatHex(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes
                                .SUBJECT_KEY_REVOCATION),
                "lifecycle.subject.key.revocation");
        return m;
    }

    private final Map<String, String> schemaHashToType;

    public EventTypeClassifier(Map<String, String> schemaHashToType) {
        Objects.requireNonNull(schemaHashToType, "schemaHashToType");
        // Lowercase keys so callers can pass any case.
        Map<String, String> normalised = new HashMap<>(schemaHashToType.size());
        for (Map.Entry<String, String> e : schemaHashToType.entrySet()) {
            normalised.put(e.getKey().toLowerCase(), e.getValue());
        }
        this.schemaHashToType = Map.copyOf(normalised);
    }

    /**
     * Classify an event by its signed {@code schema_hash}. Registry hit → typed label ; miss →
     * empty string ("UNRECOGNIZED"). Payload bytes are NOT inspected — see the class javadoc for
     * the N4 rationale.
     */
    public String classify(byte[] schemaHash, byte[] payload) {
        if (schemaHash != null && schemaHash.length > 0) {
            String registered = schemaHashToType.get(HEX.formatHex(schemaHash));
            if (registered != null) {
                return registered;
            }
        }
        return "";
    }

    /**
     * Resolve a hex schema_hash key to its label without inspecting payload. Convenience for
     * renderers that consume {@code OperationalSummary.counts_by_event_type} (keyed by hash hex)
     * and need to display readable labels. Returns the input unchanged when the hash isn't in the
     * registry — faithful representation of an unknown type.
     */
    public String resolveHexLabel(String schemaHashHex) {
        if (schemaHashHex == null || schemaHashHex.length() != 64) return schemaHashHex;
        String label = schemaHashToType.get(schemaHashHex.toLowerCase());
        return label == null ? schemaHashHex : label;
    }
}
