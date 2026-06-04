/*
 * Copyright (c) 2026 Aryamind SARL
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.carvetrace.verify.model;

import com.carvetrace.protocol.ai.proto.AiInferenceEvent;
import com.carvetrace.protocol.ai.proto.BiasMonitoringEvent;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.evidence_ai.proto.ModelRegistrationEvent;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.verify.article12.classifier.EventTypeClassifier;
import com.carvetrace.verify.chain.ChainReferenceResolver;
import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.Objects;
import java.util.function.Predicate;

/**
 * CARVETRACE.FORGEABILITY Phase B (2026-06-04) — first-class binding-gated coverage audit for Annex
 * IV "model registered before reference" claim.
 *
 * <p>Mirrors the shape of {@link com.carvetrace.verify.article14.Article14Audit} : walks the chain
 * once, gathers every {@code AiInferenceEvent} and {@code BiasMonitoringEvent}, and for each one
 * resolves its {@code model_version_hash} against the chain by finding a {@code
 * ModelRegistrationEvent} whose {@code model_hash} payload field byte-equals the reference. The
 * lookup goes through {@link ChainReferenceResolver#findReferent} so the classifier (the same
 * single source of truth used by the dashboard / coverage report) gates the type check ; a
 * registration that classifies as something else is enumerated as a WRONG_TYPE_REFERENT gap, not
 * coverage.
 *
 * <h2>Why this matters</h2>
 *
 * <p>Pre-Phase-B the audit chain accepted any 32-byte string in {@code
 * AiInferenceEvent.model_version_hash} / {@code BiasMonitoringEvent.model_version_hash} ; no
 * verifier resolved it back to a {@code ModelRegistrationEvent} on the chain. The Annex IV
 * narrative "model X v Y was registered before this inference" was a producer-asserted claim, not a
 * verified one. This audit closes the gap by gating COVERAGE on cryptographic resolution —
 * presence-of-32-bytes is necessary but not sufficient.
 *
 * <h2>Subsections (descriptive, NOT legal opinion)</h2>
 *
 * <p>Same descriptive-not-legal-opinion contract as the existing {@code Article12Mapping}
 * (carve_report.proto:274-277). For Annex IV the audit reports two findings :
 *
 * <ul>
 *   <li>{@link Item#INFERENCE_REFERENCES_RESOLVE} — every {@code AiInferenceEvent} on the chain
 *       references a {@code ModelRegistrationEvent} that exists, has the right classifier label,
 *       and is reachable via {@code model_hash} byte-equality.
 *   <li>{@link Item#BIAS_REFERENCES_RESOLVE} — same contract for {@code
 *       BiasMonitoringEvent.model_version_hash}.
 * </ul>
 *
 * <p>When either inference or bias is absent on the chain (no events to resolve), the corresponding
 * finding is reported {@code ok=true} with detail {@code "n/a (no events)"} — absence-of-events is
 * not a gap.
 */
public final class ModelRegistrationCoverageAudit {

    private ModelRegistrationCoverageAudit() {}

    public enum Item {
        /**
         * Every {@code AiInferenceEvent.model_version_hash} on the chain resolves to a {@code
         * ModelRegistrationEvent} of the right type.
         */
        INFERENCE_REFERENCES_RESOLVE,
        /** Same for {@code BiasMonitoringEvent.model_version_hash}. */
        BIAS_REFERENCES_RESOLVE,
    }

    public record Finding(Item item, boolean ok, String detail) {}

    public record Verdict(
            boolean ok,
            List<Finding> findings,
            int inferenceEventsObserved,
            int inferenceEventsResolved,
            int biasEventsObserved,
            int biasEventsResolved,
            String summary) {}

    public static Verdict audit(Iterator<CarveEvent> events) {
        return audit(events, EventTypeClassifier.DEFAULT);
    }

    public static Verdict audit(Iterator<CarveEvent> events, EventTypeClassifier classifier) {
        Objects.requireNonNull(events, "events");
        Objects.requireNonNull(classifier, "classifier");

        // Pass 1 : drain into a list so the resolver can walk it for every reference.
        List<CarveEvent> chain = new ArrayList<>();
        while (events.hasNext()) {
            CarveEvent e = events.next();
            if (e != null) chain.add(e);
        }

        // Pass 2 : per AiInferenceEvent, resolve model_version_hash → ModelRegistrationEvent.
        int inferenceObserved = 0;
        int inferenceResolved = 0;
        List<String> inferenceGapDetails = new ArrayList<>();
        for (CarveEvent e : chain) {
            if (!Arrays.equals(e.schemaHash(), LifecycleSchemaHashes.AI_INFERENCE)) continue;
            inferenceObserved++;
            AiInferenceEvent payload;
            try {
                payload = AiInferenceEvent.parseFrom(e.payload());
            } catch (InvalidProtocolBufferException ex) {
                inferenceGapDetails.add("inference event payload malformed : " + ex.getMessage());
                continue;
            }
            ByteString ref = payload.getModelVersionHash();
            if (ref.size() != 32) {
                inferenceGapDetails.add(
                        "inference event has empty or wrong-width model_version_hash ("
                                + ref.size()
                                + " bytes, expected 32)");
                continue;
            }
            // CARVETRACE.FORGEABILITY Phase B.1 (2026-06-04) — Annex IV "model registered
            // BEFORE use" claim. The referent registration must temporally precede the
            // referencing event ; HLC is the authenticated ordering signal (in the canonical
            // preimage at HashComputer.java:44, signed at write, verified post-Phase-A).
            ChainReferenceResolver.Outcome outcome =
                    ChainReferenceResolver.findReferentBefore(
                            chain,
                            classifier,
                            "ai.model.registration",
                            modelHashMatcher(ref),
                            e.hlc());
            if (outcome instanceof ChainReferenceResolver.Outcome.Bound) {
                inferenceResolved++;
            } else if (outcome instanceof ChainReferenceResolver.Outcome.Dangling) {
                inferenceGapDetails.add(
                        "model_version_hash "
                                + toShortHex(ref.toByteArray())
                                + " does not resolve to any ai.model.registration on this chain");
            } else if (outcome instanceof ChainReferenceResolver.Outcome.WrongType wt) {
                inferenceGapDetails.add(
                        "model_version_hash "
                                + toShortHex(ref.toByteArray())
                                + " resolves to event of type '"
                                + (wt.actualLabel().isEmpty() ? "(unknown)" : wt.actualLabel())
                                + "', not ai.model.registration");
            } else if (outcome instanceof ChainReferenceResolver.Outcome.OutOfOrder oo) {
                inferenceGapDetails.add(
                        "model_version_hash "
                                + toShortHex(ref.toByteArray())
                                + " resolves to ai.model.registration with hlc="
                                + oo.referentHlc()
                                + " — NOT BEFORE inference hlc="
                                + oo.maxHlcExclusive()
                                + " (model 'registered before use' contract violated)");
            }
        }

        // Pass 3 : per BiasMonitoringEvent, same contract.
        int biasObserved = 0;
        int biasResolved = 0;
        List<String> biasGapDetails = new ArrayList<>();
        for (CarveEvent e : chain) {
            if (!Arrays.equals(e.schemaHash(), LifecycleSchemaHashes.BIAS_MONITORING)) continue;
            biasObserved++;
            BiasMonitoringEvent payload;
            try {
                payload = BiasMonitoringEvent.parseFrom(e.payload());
            } catch (InvalidProtocolBufferException ex) {
                biasGapDetails.add("bias event payload malformed : " + ex.getMessage());
                continue;
            }
            ByteString ref = payload.getModelVersionHash();
            if (ref.size() != 32) {
                biasGapDetails.add(
                        "bias event has empty or wrong-width model_version_hash ("
                                + ref.size()
                                + " bytes, expected 32)");
                continue;
            }
            // CARVETRACE.FORGEABILITY Phase B.1 (2026-06-04) — Annex IV "model registered
            // BEFORE use" claim. The referent registration must temporally precede the
            // referencing event ; HLC is the authenticated ordering signal (in the canonical
            // preimage at HashComputer.java:44, signed at write, verified post-Phase-A).
            ChainReferenceResolver.Outcome outcome =
                    ChainReferenceResolver.findReferentBefore(
                            chain,
                            classifier,
                            "ai.model.registration",
                            modelHashMatcher(ref),
                            e.hlc());
            if (outcome instanceof ChainReferenceResolver.Outcome.Bound) {
                biasResolved++;
            } else if (outcome instanceof ChainReferenceResolver.Outcome.Dangling) {
                biasGapDetails.add(
                        "model_version_hash "
                                + toShortHex(ref.toByteArray())
                                + " does not resolve to any ai.model.registration on this chain");
            } else if (outcome instanceof ChainReferenceResolver.Outcome.WrongType wt) {
                biasGapDetails.add(
                        "model_version_hash "
                                + toShortHex(ref.toByteArray())
                                + " resolves to event of type '"
                                + (wt.actualLabel().isEmpty() ? "(unknown)" : wt.actualLabel())
                                + "', not ai.model.registration");
            } else if (outcome instanceof ChainReferenceResolver.Outcome.OutOfOrder oo) {
                biasGapDetails.add(
                        "model_version_hash "
                                + toShortHex(ref.toByteArray())
                                + " resolves to ai.model.registration with hlc="
                                + oo.referentHlc()
                                + " — NOT BEFORE bias-monitoring hlc="
                                + oo.maxHlcExclusive()
                                + " (model must be registered before bias monitoring)");
            }
        }

        List<Finding> findings = new ArrayList<>();
        boolean inferenceOk = inferenceObserved == 0 || inferenceGapDetails.isEmpty();
        findings.add(
                new Finding(
                        Item.INFERENCE_REFERENCES_RESOLVE,
                        inferenceOk,
                        inferenceObserved == 0
                                ? "n/a (no AiInferenceEvent on chain)"
                                : inferenceGapDetails.isEmpty()
                                        ? inferenceResolved
                                                + " inference(s) resolve their model_version_hash"
                                                + " to a registered ai.model.registration"
                                        : inferenceGapDetails.size()
                                                + " inference(s) FAIL to resolve : "
                                                + String.join(" ; ", inferenceGapDetails)));
        boolean biasOk = biasObserved == 0 || biasGapDetails.isEmpty();
        findings.add(
                new Finding(
                        Item.BIAS_REFERENCES_RESOLVE,
                        biasOk,
                        biasObserved == 0
                                ? "n/a (no BiasMonitoringEvent on chain)"
                                : biasGapDetails.isEmpty()
                                        ? biasResolved
                                                + " bias-monitoring event(s) resolve their"
                                                + " model_version_hash to a registered"
                                                + " ai.model.registration"
                                        : biasGapDetails.size()
                                                + " bias-monitoring event(s) FAIL to resolve : "
                                                + String.join(" ; ", biasGapDetails)));

        boolean allOk = findings.stream().allMatch(Finding::ok);
        String summary =
                allOk
                        ? "every model_version_hash reference on this chain resolves to a"
                                + " registered ai.model.registration"
                        : (inferenceGapDetails.size() + biasGapDetails.size())
                                + " unresolved model_version_hash reference(s) — gap, not"
                                + " coverage";
        return new Verdict(
                allOk,
                findings,
                inferenceObserved,
                inferenceResolved,
                biasObserved,
                biasResolved,
                summary);
    }

    /**
     * Predicate matching events whose payload is a {@link ModelRegistrationEvent} with {@code
     * model_hash} byte-equal to the reference. The classifier-typed gate ({@code
     * "ai.model.registration"}) is applied separately by {@link ChainReferenceResolver} after the
     * predicate fires.
     */
    private static Predicate<CarveEvent> modelHashMatcher(ByteString reference) {
        return e -> {
            if (!Arrays.equals(e.schemaHash(), LifecycleSchemaHashes.MODEL_REGISTRATION)) {
                return false;
            }
            try {
                ModelRegistrationEvent reg = ModelRegistrationEvent.parseFrom(e.payload());
                return reg.getModelHash().equals(reference);
            } catch (InvalidProtocolBufferException ex) {
                return false;
            }
        };
    }

    private static String toShortHex(byte[] b) {
        int n = Math.min(8, b.length);
        StringBuilder s = new StringBuilder(2 * n + 1);
        for (int i = 0; i < n; i++) s.append(String.format("%02x", b[i] & 0xff));
        if (b.length > n) s.append('…');
        return s.toString();
    }
}
