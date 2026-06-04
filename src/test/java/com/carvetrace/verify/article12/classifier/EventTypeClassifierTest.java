/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12.classifier;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.carvetrace.protocol.ai.proto.AiInferenceEvent;
import com.carvetrace.protocol.ai.proto.HumanOversightEvent;
import com.google.protobuf.ByteString;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.junit.jupiter.api.Test;

class EventTypeClassifierTest {

    @Test
    void registry_match_wins_over_proto_and_heuristic() {
        byte[] hash = new byte[32];
        hash[0] = 1;
        EventTypeClassifier c =
                new EventTypeClassifier(
                        Map.of(
                                "0100000000000000000000000000000000000000000000000000000000000000",
                                "payment.processed.v1"));
        // Heuristic would say "ai.oversight.review" ; registry wins.
        String result =
                c.classify(hash, "inference_event_hash=abc".getBytes(StandardCharsets.UTF_8));
        assertEquals("payment.processed.v1", result);
    }

    @Test
    void null_schema_hash_returns_empty_post_N4_no_content_guess() {
        // CARVETRACE.FORGEABILITY Phase N4 (2026-06-04) — autoDetectProto removed.
        // Pre-N4 this returned "ai.inference" via content-guessing ; post-N4 the
        // signed schema_hash is the only type discriminator, so a null/zero hash
        // returns "" regardless of what the payload bytes look like.
        AiInferenceEvent ev =
                AiInferenceEvent.newBuilder()
                        .setModelId("credit-scoring-v3.4.1")
                        .setModelVersionHash(ByteString.copyFrom(new byte[32]))
                        .build();
        String result = EventTypeClassifier.DEFAULT.classify(null, ev.toByteArray());
        assertEquals("", result, "no content-guessing post-N4 ; type by signed schema_hash only");
    }

    @Test
    void null_schema_hash_for_oversight_payload_also_returns_empty_post_N4() {
        HumanOversightEvent ev =
                HumanOversightEvent.newBuilder()
                        .setInferenceEventHash(ByteString.copyFrom(new byte[32]))
                        .setReviewerKeyFingerprint(ByteString.copyFrom(new byte[32]))
                        .build();
        String result = EventTypeClassifier.DEFAULT.classify(null, ev.toByteArray());
        assertEquals("", result, "no content-guessing post-N4 ; same as for inference bytes");
    }

    @Test
    void text_format_payload_NO_LONGER_classified_as_oversight() {
        // CARVETRACE.SCHEMA_INTEGRITY Piece 0 follow-up (2026-06-03) — the text-prefix
        // heuristic was removed (it was the only forgeable type-determination vector).
        // The historical OversightEmitter text-format payload no longer classifies as
        // oversight ; the only legitimate oversight discriminator is the signed
        // HUMAN_OVERSIGHT schema_hash. See
        // EventTypeIsDeterminedBySignedSchemaHashOnlyTest for the new invariant.
        String payload = "inference_event_hash=deadbeef\naction=APPROVE\n";
        String result =
                EventTypeClassifier.DEFAULT.classify(
                        null, payload.getBytes(StandardCharsets.UTF_8));
        assertEquals(
                "",
                result,
                "text-format payload MUST NOT classify as oversight after the Piece 0"
                        + " follow-up — type by signed schema_hash only");
    }

    @Test
    void unrecognised_payload_returns_empty_string() {
        String result =
                EventTypeClassifier.DEFAULT.classify(null, "totally random data".getBytes());
        assertEquals("", result);
    }

    @Test
    void default_registry_classifies_retention_events_by_schema_hash() {
        // RetentionPolicyDeclaration, RetentionEnforcement, RetentionProof, SubjectKeyRevocation
        // are seeded in DEFAULT from LifecycleSchemaHashes, so emitting them with their
        // schema_hash classifies out-of-the-box (no operator registry JSON required).
        EventTypeClassifier c = EventTypeClassifier.DEFAULT;
        assertEquals(
                "lifecycle.retention.policy.declaration",
                c.classify(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes
                                .RETENTION_POLICY_DECLARATION,
                        new byte[0]));
        assertEquals(
                "lifecycle.retention.enforcement",
                c.classify(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes
                                .RETENTION_ENFORCEMENT,
                        new byte[0]));
        assertEquals(
                "lifecycle.retention.proof",
                c.classify(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.RETENTION_PROOF,
                        new byte[0]));
        assertEquals(
                "lifecycle.subject.key.revocation",
                c.classify(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes
                                .SUBJECT_KEY_REVOCATION,
                        new byte[0]));
    }

    @Test
    void default_registry_classifies_ai_act_lifecycle_events_by_schema_hash() {
        EventTypeClassifier c = EventTypeClassifier.DEFAULT;
        assertEquals(
                "ai.model.registration",
                c.classify(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.MODEL_REGISTRATION,
                        new byte[0]));
        assertEquals(
                "ai.dataset.reference",
                c.classify(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.DATASET_REFERENCE,
                        new byte[0]));
        assertEquals(
                "ai.bias.monitoring",
                c.classify(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.BIAS_MONITORING,
                        new byte[0]));
        assertEquals(
                "ai.biometric.match",
                c.classify(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.BIOMETRIC_MATCH,
                        new byte[0]));
    }

    @Test
    void unregistered_schema_hash_returns_empty_post_N4_even_for_known_proto_bytes() {
        // Post-N4 : an unregistered schema_hash (hash[0]=7) returns "" even when the
        // payload bytes are a valid BiometricMatchEvent. Pre-N4 the autoDetect fallback
        // would have returned "ai.biometric.match". The N4 invariant : type is determined
        // by the SIGNED schema_hash, never by content. An operator who wants this hash
        // recognised must register it on a custom EventTypeClassifier.
        com.carvetrace.protocol.ai.proto.BiometricMatchEvent ev =
                com.carvetrace.protocol.ai.proto.BiometricMatchEvent.newBuilder()
                        .setMatchSessionId("airport-gate-A12")
                        .setMatchHlc(1715817600000L)
                        .setMatchPurpose("verification")
                        .setModelId("face-matcher-v2")
                        .setModelVersion("2.0.0")
                        .setModelVersionHash(ByteString.copyFrom(new byte[32]))
                        .setReferenceDatabaseEventHash(ByteString.copyFrom(new byte[32]))
                        .setReferenceDatabaseId("schengen-watchlist")
                        .setReferenceDatabaseSnapshotHash(ByteString.copyFrom(new byte[32]))
                        .setInputTemplateHash(ByteString.copyFrom(new byte[32]))
                        .setInputModality("face")
                        .setInputCaptureDeviceId("cam-12")
                        .build();
        EventTypeClassifier c = EventTypeClassifier.DEFAULT;
        byte[] unregisteredHash = new byte[32];
        unregisteredHash[0] = 7;
        assertEquals(
                "",
                c.classify(unregisteredHash, ev.toByteArray()),
                "unregistered hash + biometric payload : no content-guessing post-N4");
        // Sanity : the REGISTERED hash for biometric still classifies correctly via
        // the registry path (unchanged by N4).
        assertEquals(
                "ai.biometric.match",
                c.classify(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.BIOMETRIC_MATCH,
                        ev.toByteArray()));
    }

    @Test
    void registry_lookup_is_case_insensitive() {
        EventTypeClassifier c =
                new EventTypeClassifier(
                        Map.of(
                                "ABCDEF0000000000000000000000000000000000000000000000000000000000",
                                "mixed-case.v1"));
        byte[] hash = new byte[32];
        hash[0] = (byte) 0xab;
        hash[1] = (byte) 0xcd;
        hash[2] = (byte) 0xef;
        assertEquals("mixed-case.v1", c.classify(hash, new byte[0]));
    }
}
