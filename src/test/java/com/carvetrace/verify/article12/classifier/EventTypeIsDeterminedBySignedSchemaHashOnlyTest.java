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
package com.carvetrace.verify.article12.classifier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import com.carvetrace.protocol.ai.proto.HumanOversightEvent;
import com.carvetrace.protocol.ai.proto.OversightAction;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.google.protobuf.ByteString;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

/**
 * CARVETRACE.SCHEMA_INTEGRITY Piece 0 follow-up INVARIANT (2026-06-03) —
 *
 * <p><b>Event type is determined by signed schema_hash, NEVER by payload plaintext.</b>
 *
 * <p>This test exists to prevent the forgeable text-prefix heuristic from growing back. Before the
 * Piece 0 follow-up, {@link EventTypeClassifier} carried a fallback that returned {@code
 * "ai.oversight.review"} for any payload whose first 21 UTF-8 bytes were the literal string {@code
 * "inference_event_hash="} — regardless of the event's signed schema_hash. That heuristic made the
 * spine of the Article 14 claim forgeable : an attacker could stamp arbitrary bytes with a wrong
 * schema_hash (or no schema_hash) and the classifier would label them as oversight purely from the
 * payload content.
 *
 * <p>The fallback is gone. The classifier reads the signed schema_hash via its registry, falls back
 * to binary proto auto-detection if no registry hit, and otherwise returns the empty string. NO
 * text-prefix path remains.
 *
 * <p>The four cases below pin :
 *
 * <ol>
 *   <li>Forgeable plaintext + WRONG schema_hash → empty (NOT oversight). The attack vector.
 *   <li>Forgeable plaintext + NO schema_hash → empty (NOT oversight). Same attack, no hash.
 *   <li>Typed HumanOversightEvent + CORRECT signed schema_hash → "ai.oversight". The honest path is
 *       unchanged.
 *   <li>Typed HumanOversightEvent + WRONG schema_hash → not "ai.oversight" (the wrong-hash registry
 *       hit wins, never the proto content). Defensive : even a real proto can't claim to be
 *       oversight under a different stamp.
 * </ol>
 */
class EventTypeIsDeterminedBySignedSchemaHashOnlyTest {

    /** The text payload the pre-Piece-0 forgeable heuristic accepted. */
    private static final byte[] FORGEABLE_PLAINTEXT =
            ("inference_event_hash=" + "ab".repeat(32) + "\nreviewer_id=eve\naction=APPROVE\n")
                    .getBytes(StandardCharsets.UTF_8);

    @Test
    void forgeable_plaintext_with_wrong_schema_hash_MUST_NOT_classify_as_oversight() {
        // Attack vector : the payload starts with "inference_event_hash=" but is stamped with
        // AI_INFERENCE's schema_hash. The classifier MUST NOT return any oversight label.
        String label =
                EventTypeClassifier.DEFAULT.classify(
                        LifecycleSchemaHashes.AI_INFERENCE, FORGEABLE_PLAINTEXT);
        assertNotEquals(
                "ai.oversight",
                label,
                "forgeable plaintext + wrong schema_hash classifies as oversight — the text"
                        + " heuristic has grown back. The invariant is : type by signed"
                        + " schema_hash only.");
        assertNotEquals(
                "ai.oversight.review",
                label,
                "the legacy label is also forbidden via the forgeable plaintext path");
        // Registry path returns the WRONG label (ai.inference) because of the stamp ; that's
        // the correct outcome — the classifier trusts the SIGNED discriminator.
        assertEquals("ai.inference", label);
    }

    @Test
    void forgeable_plaintext_with_NO_schema_hash_MUST_NOT_classify_as_oversight() {
        // Same attack with zero schema_hash (32 zero bytes — the pre-Piece-0
        // EMPTY_SCHEMA_HASH default). Registry misses ; auto-detect fails (the plaintext is
        // not valid HumanOversightEvent proto wire-format) ; classifier must return empty
        // string, NOT oversight.
        String label = EventTypeClassifier.DEFAULT.classify(new byte[32], FORGEABLE_PLAINTEXT);
        assertNotEquals(
                "ai.oversight",
                label,
                "forgeable plaintext + zero schema_hash classifies as oversight — the text"
                        + " heuristic has grown back.");
        assertNotEquals(
                "ai.oversight.review",
                label,
                "the legacy label is also forbidden via the forgeable plaintext path");
        assertEquals(
                "",
                label,
                "empty string is the correct outcome — the classifier refuses to guess the"
                        + " type from plaintext content");
    }

    @Test
    void typed_oversight_proto_with_correct_signed_schema_hash_classifies_as_ai_oversight() {
        // Honest path : a real HumanOversightEvent payload stamped with the real schema_hash.
        // The classifier MUST return "ai.oversight" (the registered label for HUMAN_OVERSIGHT).
        byte[] payload =
                HumanOversightEvent.newBuilder()
                        .setInferenceEventHash(ByteString.copyFrom(new byte[32]))
                        .setReviewerKeyFingerprint(ByteString.copyFrom(new byte[32]))
                        .setAction(OversightAction.APPROVE)
                        .setRationale("audited")
                        .build()
                        .toByteArray();
        String label =
                EventTypeClassifier.DEFAULT.classify(
                        LifecycleSchemaHashes.HUMAN_OVERSIGHT, payload);
        assertEquals("ai.oversight", label);
    }

    @Test
    void typed_oversight_proto_with_WRONG_schema_hash_classifies_by_the_signed_stamp_not_content() {
        // Defensive : even a perfectly-formed HumanOversightEvent payload, when stamped with
        // a DIFFERENT schema_hash, must classify by the stamp (not by re-reading content).
        // The registry path wins ; the type discriminator is the signed hash.
        byte[] payload =
                HumanOversightEvent.newBuilder()
                        .setInferenceEventHash(ByteString.copyFrom(new byte[32]))
                        .setReviewerKeyFingerprint(ByteString.copyFrom(new byte[32]))
                        .setAction(OversightAction.APPROVE)
                        .build()
                        .toByteArray();
        String label =
                EventTypeClassifier.DEFAULT.classify(LifecycleSchemaHashes.AI_INFERENCE, payload);
        assertEquals(
                "ai.inference",
                label,
                "an oversight proto stamped with AI_INFERENCE's schema_hash classifies as"
                        + " ai.inference — the signed stamp is the only type discriminator,"
                        + " content is never consulted in step 1");
    }
}
