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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.ai.proto.AiInferenceEvent;
import com.carvetrace.protocol.ai.proto.BiasMonitoringEvent;
import com.carvetrace.protocol.ai.proto.FairnessMetric;
import com.carvetrace.protocol.chain.HashComputer;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.evidence_ai.proto.ModelRegistrationEvent;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.google.protobuf.ByteString;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class ModelRegistrationCoverageAuditTest {

    private static final byte[] PRODUCER_KEY_FP = new byte[32];
    private static final byte[] EMPTY_SIG = new byte[0];

    private static CarveEvent buildEvent(
            EventHash parent, long hlc, byte[] schemaHash, byte[] payload) {
        EventHash hash =
                HashComputer.computeHash(
                        parent, hlc, schemaHash, PRODUCER_KEY_FP, payload, List.of());
        return new CarveEvent(
                hash,
                parent,
                hlc,
                schemaHash,
                PRODUCER_KEY_FP,
                payload,
                EMPTY_SIG,
                new ArrayList<>());
    }

    private static byte[] fill32(byte b) {
        byte[] out = new byte[32];
        java.util.Arrays.fill(out, b);
        return out;
    }

    @Test
    void inference_bound_to_registered_model_is_covered() {
        // Registration on chain; inference references its model_hash.
        byte[] modelHash = fill32((byte) 0xAA);
        ModelRegistrationEvent reg =
                ModelRegistrationEvent.newBuilder()
                        .setModelId("m")
                        .setModelHash(ByteString.copyFrom(modelHash))
                        .setVersion("1.0")
                        .build();
        CarveEvent regEvent =
                buildEvent(
                        EventHash.GENESIS,
                        0,
                        LifecycleSchemaHashes.MODEL_REGISTRATION,
                        reg.toByteArray());

        AiInferenceEvent inf =
                AiInferenceEvent.newBuilder()
                        .setModelId("m")
                        .setModelVersionHash(ByteString.copyFrom(modelHash))
                        .build();
        CarveEvent infEvent =
                buildEvent(
                        regEvent.hash(), 1, LifecycleSchemaHashes.AI_INFERENCE, inf.toByteArray());

        ModelRegistrationCoverageAudit.Verdict v =
                ModelRegistrationCoverageAudit.audit(List.of(regEvent, infEvent).iterator());
        assertTrue(v.ok(), () -> "expected verified, got " + v.summary());
        assertEquals(1, v.inferenceEventsResolved());
        assertEquals(1, v.inferenceEventsObserved());
    }

    @Test
    void inference_with_dangling_model_version_hash_is_a_gap() {
        // No registration on chain ; inference's model_version_hash resolves to nothing.
        byte[] modelHash = fill32((byte) 0xBB);
        AiInferenceEvent inf =
                AiInferenceEvent.newBuilder()
                        .setModelId("m")
                        .setModelVersionHash(ByteString.copyFrom(modelHash))
                        .build();
        CarveEvent infEvent =
                buildEvent(
                        EventHash.GENESIS,
                        0,
                        LifecycleSchemaHashes.AI_INFERENCE,
                        inf.toByteArray());

        ModelRegistrationCoverageAudit.Verdict v =
                ModelRegistrationCoverageAudit.audit(List.of(infEvent).iterator());
        assertFalse(v.ok(), "dangling model_version_hash MUST surface as a gap");
        assertEquals(1, v.inferenceEventsObserved());
        assertEquals(0, v.inferenceEventsResolved());
        // The detail explicitly names "does not resolve" — auditor visibility.
        boolean hasDanglingDetail =
                v.findings().stream()
                        .anyMatch(
                                f ->
                                        f.item()
                                                        == ModelRegistrationCoverageAudit.Item
                                                                .INFERENCE_REFERENCES_RESOLVE
                                                && !f.ok()
                                                && f.detail().contains("does not resolve"));
        assertTrue(hasDanglingDetail, "must surface 'does not resolve' detail");
    }

    @Test
    void bias_bound_to_registered_model_is_covered() {
        // Symmetric to the inference happy path, exercising BIAS_REFERENCES_RESOLVE.
        byte[] modelHash = fill32((byte) 0xCC);
        ModelRegistrationEvent reg =
                ModelRegistrationEvent.newBuilder()
                        .setModelId("m")
                        .setModelHash(ByteString.copyFrom(modelHash))
                        .setVersion("1.0")
                        .build();
        CarveEvent regEvent =
                buildEvent(
                        EventHash.GENESIS,
                        0,
                        LifecycleSchemaHashes.MODEL_REGISTRATION,
                        reg.toByteArray());

        BiasMonitoringEvent bias =
                BiasMonitoringEvent.newBuilder()
                        .setModelId("m")
                        .setModelVersionHash(ByteString.copyFrom(modelHash))
                        .addMetrics(
                                FairnessMetric.newBuilder()
                                        .setMetricName("demographic_parity")
                                        .setValue(0.95)
                                        .setWithinThreshold(true)
                                        .build())
                        .build();
        CarveEvent biasEvent =
                buildEvent(
                        regEvent.hash(),
                        1,
                        LifecycleSchemaHashes.BIAS_MONITORING,
                        bias.toByteArray());

        ModelRegistrationCoverageAudit.Verdict v =
                ModelRegistrationCoverageAudit.audit(List.of(regEvent, biasEvent).iterator());
        assertTrue(v.ok(), () -> "expected verified, got " + v.summary());
        assertEquals(1, v.biasEventsResolved());
    }

    @Test
    void bias_with_dangling_model_version_hash_is_a_gap() {
        byte[] modelHash = fill32((byte) 0xDD);
        BiasMonitoringEvent bias =
                BiasMonitoringEvent.newBuilder()
                        .setModelId("m")
                        .setModelVersionHash(ByteString.copyFrom(modelHash))
                        .addMetrics(
                                FairnessMetric.newBuilder()
                                        .setMetricName("eq_opportunity")
                                        .setValue(0.5)
                                        .setWithinThreshold(false)
                                        .build())
                        .build();
        CarveEvent biasEvent =
                buildEvent(
                        EventHash.GENESIS,
                        0,
                        LifecycleSchemaHashes.BIAS_MONITORING,
                        bias.toByteArray());

        ModelRegistrationCoverageAudit.Verdict v =
                ModelRegistrationCoverageAudit.audit(List.of(biasEvent).iterator());
        assertFalse(v.ok(), "dangling bias model_version_hash MUST surface as a gap");
        assertEquals(0, v.biasEventsResolved());
    }

    @Test
    void inference_bound_to_model_registered_AFTER_inference_is_a_GAP() {
        // CARVETRACE.FORGEABILITY Phase B.1 — Annex IV "model registered BEFORE
        // inference" claim. A chain where the inference is emitted FIRST (hlc=1) and
        // the matching ModelRegistrationEvent is emitted LATER (hlc=2) must NOT count
        // as coverage. Pre-B.1 the resolver returned Bound regardless of order ; post-B.1
        // it returns OutOfOrder and the audit enumerates a gap with the violated
        // ordering in the detail line.
        byte[] modelHash = fill32((byte) 0xEE);

        // INFERENCE FIRST at hlc=1, referencing a model_version_hash that doesn't exist yet.
        AiInferenceEvent inf =
                AiInferenceEvent.newBuilder()
                        .setModelId("m")
                        .setModelVersionHash(ByteString.copyFrom(modelHash))
                        .build();
        CarveEvent infEvent =
                buildEvent(
                        EventHash.GENESIS,
                        1, // hlc=1
                        LifecycleSchemaHashes.AI_INFERENCE,
                        inf.toByteArray());

        // REGISTRATION SECOND at hlc=2 — matches the inference's model_version_hash but
        // is temporally AFTER the inference. "Registered before use" is violated.
        ModelRegistrationEvent reg =
                ModelRegistrationEvent.newBuilder()
                        .setModelId("m")
                        .setModelHash(ByteString.copyFrom(modelHash))
                        .setVersion("1.0")
                        .build();
        CarveEvent regEvent =
                buildEvent(
                        infEvent.hash(),
                        2, // hlc=2 > inference.hlc=1
                        LifecycleSchemaHashes.MODEL_REGISTRATION,
                        reg.toByteArray());

        ModelRegistrationCoverageAudit.Verdict v =
                ModelRegistrationCoverageAudit.audit(List.of(infEvent, regEvent).iterator());
        assertFalse(
                v.ok(),
                "inference referencing a model registered AFTER it MUST be a coverage GAP,"
                        + " not COVERED — pre-B.1 this passed because the resolver ignored"
                        + " ordering");
        assertEquals(1, v.inferenceEventsObserved());
        assertEquals(
                0,
                v.inferenceEventsResolved(),
                "no inference resolves when the matching registration is temporally AFTER");
        boolean hasNotBeforeDetail =
                v.findings().stream()
                        .anyMatch(
                                f ->
                                        f.item()
                                                        == ModelRegistrationCoverageAudit.Item
                                                                .INFERENCE_REFERENCES_RESOLVE
                                                && !f.ok()
                                                && f.detail().contains("NOT BEFORE"));
        assertTrue(
                hasNotBeforeDetail,
                "detail MUST surface 'NOT BEFORE inference hlc=...' for auditor visibility");
    }

    @Test
    void bias_bound_to_model_registered_AFTER_bias_is_a_GAP() {
        // Phase B.1 — symmetric ordering check for bias monitoring.
        byte[] modelHash = fill32((byte) 0xFF);
        BiasMonitoringEvent bias =
                BiasMonitoringEvent.newBuilder()
                        .setModelId("m")
                        .setModelVersionHash(ByteString.copyFrom(modelHash))
                        .addMetrics(
                                FairnessMetric.newBuilder()
                                        .setMetricName("dp")
                                        .setValue(0.9)
                                        .setWithinThreshold(true)
                                        .build())
                        .build();
        CarveEvent biasEvent =
                buildEvent(
                        EventHash.GENESIS,
                        1,
                        LifecycleSchemaHashes.BIAS_MONITORING,
                        bias.toByteArray());

        ModelRegistrationEvent reg =
                ModelRegistrationEvent.newBuilder()
                        .setModelId("m")
                        .setModelHash(ByteString.copyFrom(modelHash))
                        .setVersion("1.0")
                        .build();
        CarveEvent regEvent =
                buildEvent(
                        biasEvent.hash(),
                        2,
                        LifecycleSchemaHashes.MODEL_REGISTRATION,
                        reg.toByteArray());

        ModelRegistrationCoverageAudit.Verdict v =
                ModelRegistrationCoverageAudit.audit(List.of(biasEvent, regEvent).iterator());
        assertFalse(v.ok());
        assertEquals(0, v.biasEventsResolved());
    }

    @Test
    void no_events_at_all_yields_ok_n_a() {
        ModelRegistrationCoverageAudit.Verdict v =
                ModelRegistrationCoverageAudit.audit(List.<CarveEvent>of().iterator());
        assertTrue(v.ok(), "absence-of-events is not a gap");
        assertEquals(0, v.inferenceEventsObserved());
        assertEquals(0, v.biasEventsObserved());
    }
}
