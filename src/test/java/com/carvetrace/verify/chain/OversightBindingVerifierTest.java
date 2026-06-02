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
package com.carvetrace.verify.chain;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.ai.proto.AiInferenceEvent;
import com.carvetrace.protocol.ai.proto.HumanOversightEvent;
import com.carvetrace.protocol.chain.HashComputer;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.google.protobuf.ByteString;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class OversightBindingVerifierTest {

    private static final byte[] PRODUCER_KEY_FP =
            new byte[HashComputer.PRODUCER_KEY_FINGERPRINT_LENGTH];
    private static final byte[] EMPTY_SIG = new byte[0];

    @Test
    void valid_binding_inference_then_oversight_verifies() {
        // Build a chain : 1 ai.inference event, 1 ai.oversight event referencing the inference's
        // hash. The binding verifier must walk the chain, identify the oversight, look up the
        // referent, classify it as ai.inference, and emit Verified(1).
        AiInferenceEvent inference =
                AiInferenceEvent.newBuilder()
                        .setModelId("test-model")
                        .setModelVersionHash(ByteString.copyFrom(new byte[32]))
                        .build();
        CarveEvent inferenceEvent =
                buildEvent(
                        EventHash.GENESIS,
                        0,
                        LifecycleSchemaHashes.AI_INFERENCE,
                        inference.toByteArray());

        HumanOversightEvent oversight =
                HumanOversightEvent.newBuilder()
                        .setInferenceEventHash(
                                ByteString.copyFrom(inferenceEvent.hash().toByteArray()))
                        .setReviewerKeyFingerprint(ByteString.copyFrom(new byte[32]))
                        .build();
        CarveEvent oversightEvent =
                buildEvent(
                        inferenceEvent.hash(),
                        1,
                        LifecycleSchemaHashes.HUMAN_OVERSIGHT,
                        oversight.toByteArray());

        OversightBindingResult result =
                OversightBindingVerifier.verify(List.of(inferenceEvent, oversightEvent).iterator());

        assertTrue(result.isVerified(), () -> "expected verified, got " + result);
        OversightBindingResult.Verified ok =
                assertInstanceOf(OversightBindingResult.Verified.class, result);
        assertEquals(1L, ok.oversightCount());
    }

    @Test
    void dangling_hash_fails_with_legible_message() {
        // Build an oversight that references a hash NOT present on the chain.
        byte[] dangling = new byte[32];
        for (int i = 0; i < 32; i++) dangling[i] = (byte) 0xAB;
        HumanOversightEvent oversight =
                HumanOversightEvent.newBuilder()
                        .setInferenceEventHash(ByteString.copyFrom(dangling))
                        .setReviewerKeyFingerprint(ByteString.copyFrom(new byte[32]))
                        .build();
        CarveEvent oversightEvent =
                buildEvent(
                        EventHash.GENESIS,
                        0,
                        LifecycleSchemaHashes.HUMAN_OVERSIGHT,
                        oversight.toByteArray());

        OversightBindingResult result =
                OversightBindingVerifier.verify(List.of(oversightEvent).iterator());

        OversightBindingResult.Failed fail =
                assertInstanceOf(OversightBindingResult.Failed.class, result);
        assertEquals(0L, fail.chainIndex());
        assertTrue(
                fail.reason().contains("not present on this chain")
                        && fail.reason().contains("dangling"),
                () -> "expected 'dangling binding' message, got: " + fail.reason());
    }

    @Test
    void empty_inference_event_hash_fails() {
        // Oversight with the proto3 default empty bytes for inference_event_hash. The Python SDK
        // v0.4 default did exactly this (oversight.py:48 `inference_event_hash: bytes = b""`) ;
        // the binding verifier must reject the unbound case rather than silently accepting it.
        HumanOversightEvent oversight =
                HumanOversightEvent.newBuilder()
                        .setReviewerKeyFingerprint(ByteString.copyFrom(new byte[32]))
                        // inference_event_hash deliberately unset
                        .build();
        CarveEvent oversightEvent =
                buildEvent(
                        EventHash.GENESIS,
                        0,
                        LifecycleSchemaHashes.HUMAN_OVERSIGHT,
                        oversight.toByteArray());

        OversightBindingResult result =
                OversightBindingVerifier.verify(List.of(oversightEvent).iterator());

        OversightBindingResult.Failed fail =
                assertInstanceOf(OversightBindingResult.Failed.class, result);
        assertTrue(
                fail.reason().contains("empty or malformed inference_event_hash"),
                () -> "expected 'empty inference_event_hash' message, got: " + fail.reason());
    }

    @Test
    void wrong_type_referent_fails_with_classifier_label() {
        // Oversight references an event that IS on the chain but is NOT an ai.inference (it's a
        // DatasetReferenceEvent — schema_hash for DATASET_REFERENCE). The classifier returns
        // 'ai.dataset.reference' ; the verifier must reject with a message that names the wrong
        // type honestly.
        CarveEvent datasetEvent =
                buildEvent(
                        EventHash.GENESIS,
                        0,
                        LifecycleSchemaHashes.DATASET_REFERENCE,
                        new byte[] {0x01, 0x02, 0x03});

        HumanOversightEvent oversight =
                HumanOversightEvent.newBuilder()
                        .setInferenceEventHash(
                                ByteString.copyFrom(datasetEvent.hash().toByteArray()))
                        .setReviewerKeyFingerprint(ByteString.copyFrom(new byte[32]))
                        .build();
        CarveEvent oversightEvent =
                buildEvent(
                        datasetEvent.hash(),
                        1,
                        LifecycleSchemaHashes.HUMAN_OVERSIGHT,
                        oversight.toByteArray());

        OversightBindingResult result =
                OversightBindingVerifier.verify(List.of(datasetEvent, oversightEvent).iterator());

        OversightBindingResult.Failed fail =
                assertInstanceOf(OversightBindingResult.Failed.class, result);
        assertEquals(1L, fail.chainIndex());
        assertTrue(
                fail.reason().contains("not ai.inference"),
                () -> "expected 'not ai.inference' message, got: " + fail.reason());
    }

    @Test
    void multiple_oversights_one_bad_reports_first_failure() {
        // Two oversight events ; the first binds correctly, the second is dangling. The verifier
        // mirrors ChainVerifier and stops at first failure ; chainIndex must point at the
        // SECOND oversight (its position in the chain), not the first.
        AiInferenceEvent inference =
                AiInferenceEvent.newBuilder()
                        .setModelId("m")
                        .setModelVersionHash(ByteString.copyFrom(new byte[32]))
                        .build();
        CarveEvent inferenceEvent =
                buildEvent(
                        EventHash.GENESIS,
                        0,
                        LifecycleSchemaHashes.AI_INFERENCE,
                        inference.toByteArray());

        HumanOversightEvent goodOversight =
                HumanOversightEvent.newBuilder()
                        .setInferenceEventHash(
                                ByteString.copyFrom(inferenceEvent.hash().toByteArray()))
                        .setReviewerKeyFingerprint(ByteString.copyFrom(new byte[32]))
                        .build();
        CarveEvent goodOversightEvent =
                buildEvent(
                        inferenceEvent.hash(),
                        1,
                        LifecycleSchemaHashes.HUMAN_OVERSIGHT,
                        goodOversight.toByteArray());

        byte[] dangling = new byte[32];
        for (int i = 0; i < 32; i++) dangling[i] = (byte) 0x99;
        HumanOversightEvent badOversight =
                HumanOversightEvent.newBuilder()
                        .setInferenceEventHash(ByteString.copyFrom(dangling))
                        .setReviewerKeyFingerprint(ByteString.copyFrom(new byte[32]))
                        .build();
        CarveEvent badOversightEvent =
                buildEvent(
                        goodOversightEvent.hash(),
                        2,
                        LifecycleSchemaHashes.HUMAN_OVERSIGHT,
                        badOversight.toByteArray());

        OversightBindingResult result =
                OversightBindingVerifier.verify(
                        List.of(inferenceEvent, goodOversightEvent, badOversightEvent).iterator());

        OversightBindingResult.Failed fail =
                assertInstanceOf(OversightBindingResult.Failed.class, result);
        assertEquals(
                2L, fail.chainIndex(), "chainIndex points at the bad oversight, not the good one");
        assertTrue(
                fail.reason().contains("not present on this chain"),
                () -> "expected dangling message: " + fail.reason());
    }

    @Test
    void chain_with_no_oversights_verifies_with_count_zero() {
        // No oversight events at all → trivially verified, oversightCount = 0.
        AiInferenceEvent inference =
                AiInferenceEvent.newBuilder()
                        .setModelId("m")
                        .setModelVersionHash(ByteString.copyFrom(new byte[32]))
                        .build();
        CarveEvent inferenceEvent =
                buildEvent(
                        EventHash.GENESIS,
                        0,
                        LifecycleSchemaHashes.AI_INFERENCE,
                        inference.toByteArray());

        OversightBindingResult result =
                OversightBindingVerifier.verify(List.of(inferenceEvent).iterator());

        OversightBindingResult.Verified ok =
                assertInstanceOf(OversightBindingResult.Verified.class, result);
        assertEquals(0L, ok.oversightCount());
    }

    // ----------------------------------------------------------------------
    // Helpers
    // ----------------------------------------------------------------------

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
}
