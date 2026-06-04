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
package com.carvetrace.verify.article14;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.ai.proto.AiInferenceEvent;
import com.carvetrace.protocol.ai.proto.HumanOversightEvent;
import com.carvetrace.protocol.ai.proto.OversightAction;
import com.carvetrace.protocol.chain.HashComputer;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.protocol.report.proto.FrameworkMapping;
import com.google.protobuf.ByteString;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class Article14AuditTest {

    private static final byte[] PRODUCER_KEY_FP =
            new byte[HashComputer.PRODUCER_KEY_FINGERPRINT_LENGTH];
    private static final byte[] EMPTY_SIG = new byte[0];

    @Test
    void presence_of_oversight_alone_does_NOT_count_as_coverage_when_unbound() {
        // The Piece 3 KEYSTONE smoke. Two oversights : one bound-verified (binds to a
        // real ai.inference on the chain), one UNBOUND (empty inference_event_hash —
        // the legacy soft-correlation shape). The audit MUST report only the bound
        // one as coverage ; the unbound one MUST be enumerated as a gap.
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

        // Bound oversight — names the inference's real hash.
        HumanOversightEvent bound =
                HumanOversightEvent.newBuilder()
                        .setInferenceEventHash(
                                ByteString.copyFrom(inferenceEvent.hash().toByteArray()))
                        .setReviewerKeyFingerprint(ByteString.copyFrom(new byte[32]))
                        .setRationale("audited the inputs, decision is reasonable")
                        .setAction(OversightAction.APPROVE)
                        .build();
        CarveEvent boundOversight =
                buildEvent(
                        inferenceEvent.hash(),
                        1,
                        LifecycleSchemaHashes.HUMAN_OVERSIGHT,
                        bound.toByteArray());

        // Unbound oversight — empty inference_event_hash (the v0.4 default before Piece 2).
        HumanOversightEvent unbound =
                HumanOversightEvent.newBuilder()
                        // inference_event_hash deliberately unset
                        .setReviewerKeyFingerprint(ByteString.copyFrom(new byte[32]))
                        .setRationale("rationale text but no binding")
                        .build();
        CarveEvent unboundOversight =
                buildEvent(
                        boundOversight.hash(),
                        2,
                        LifecycleSchemaHashes.HUMAN_OVERSIGHT,
                        unbound.toByteArray());

        Article14Audit.Verdict v =
                Article14Audit.audit(
                        List.of(inferenceEvent, boundOversight, unboundOversight).iterator());

        // Coverage : only the bound one counts. oversight-bound covered with exactly 1 event.
        FrameworkMapping.Article14Mapping mapping = v.mapping();
        assertEquals(
                1,
                mapping.getEventsPerSubsection(0),
                "oversight-bound MUST count only the bound oversight, not the unbound one");
        assertEquals("oversight-bound", mapping.getSubsectionsCovered(0));
        assertEquals(
                1,
                mapping.getUnboundOversightCount(),
                "the unbound oversight MUST be tallied as a GAP, not coverage");
        // Evidence hash for oversight-bound MUST be exactly the bound oversight's chain hash.
        assertEquals(
                ByteString.copyFrom(boundOversight.hash().toByteArray()),
                mapping.getPerSubsectionEvidence(0).getOversightEventHashes(0),
                "evidence hash MUST point at the bound oversight — the prospect spot-checks here");
        // Top-level verdict : one finding failed (BOUND_OVERSIGHT — not all bound).
        assertFalse(v.ok(), "presence of any unbound oversight MUST fail the audit verdict");
        boolean bindingFindingFailed =
                v.findings().stream()
                        .anyMatch(f -> f.item() == Article14Audit.Item.BOUND_OVERSIGHT && !f.ok());
        assertTrue(
                bindingFindingFailed,
                "BOUND_OVERSIGHT finding MUST fail when any oversight is unbound");
    }

    @Test
    void all_bound_with_override_covers_all_three_subsections() {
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

        HumanOversightEvent oversight =
                HumanOversightEvent.newBuilder()
                        .setInferenceEventHash(
                                ByteString.copyFrom(inferenceEvent.hash().toByteArray()))
                        .setReviewerKeyFingerprint(ByteString.copyFrom(new byte[32]))
                        .setRationale("overriding because risk threshold breached")
                        .setAction(OversightAction.OVERRIDE)
                        .setOverrideDecision("REJECT")
                        .build();
        CarveEvent oversightEvent =
                buildEvent(
                        inferenceEvent.hash(),
                        1,
                        LifecycleSchemaHashes.HUMAN_OVERSIGHT,
                        oversight.toByteArray());

        Article14Audit.Verdict v =
                Article14Audit.audit(List.of(inferenceEvent, oversightEvent).iterator());
        assertTrue(v.ok(), () -> "expected verified, got " + v.summary());
        FrameworkMapping.Article14Mapping mapping = v.mapping();
        assertEquals(
                List.of("oversight-bound", "oversight-with-rationale", "override-observed"),
                mapping.getSubsectionsCoveredList(),
                "OVERRIDE action with rationale MUST cover oversight-bound +"
                        + " oversight-with-rationale + override-observed");
        // Same chain hash appears in all three evidence lists — the single oversight
        // is the atom backing all three claims.
        ByteString h = ByteString.copyFrom(oversightEvent.hash().toByteArray());
        assertEquals(h, mapping.getPerSubsectionEvidence(0).getOversightEventHashes(0));
        assertEquals(h, mapping.getPerSubsectionEvidence(1).getOversightEventHashes(0));
        assertEquals(h, mapping.getPerSubsectionEvidence(2).getOversightEventHashes(0));
        assertEquals(0, mapping.getUnboundOversightCount());
    }

    @Test
    void no_oversights_at_all_yields_no_coverage_and_no_gaps() {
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

        Article14Audit.Verdict v = Article14Audit.audit(List.of(inferenceEvent).iterator());
        // Piece 1 verifier returns Verified for "no oversights at all" (count=0), so
        // BOUND_OVERSIGHT passes — but OVERSIGHT_PRESENT fails, marking the audit
        // as not-ok overall (the chain doesn't *demonstrate* Article 14 coverage).
        assertFalse(v.ok(), "chain with no oversights cannot claim Article 14 coverage");
        FrameworkMapping.Article14Mapping mapping = v.mapping();
        assertEquals(0, mapping.getSubsectionsCoveredCount());
        assertEquals(0, mapping.getUnboundOversightCount());
    }

    @Test
    void dangling_referent_is_a_gap_with_legible_reason() {
        byte[] dangling = new byte[32];
        for (int i = 0; i < 32; i++) dangling[i] = (byte) 0xCD;
        HumanOversightEvent oversight =
                HumanOversightEvent.newBuilder()
                        .setInferenceEventHash(ByteString.copyFrom(dangling))
                        .setReviewerKeyFingerprint(ByteString.copyFrom(new byte[32]))
                        .setRationale("rationale")
                        .build();
        CarveEvent oversightEvent =
                buildEvent(
                        EventHash.GENESIS,
                        0,
                        LifecycleSchemaHashes.HUMAN_OVERSIGHT,
                        oversight.toByteArray());

        Article14Audit.Verdict v = Article14Audit.audit(List.of(oversightEvent).iterator());
        assertFalse(v.ok());
        assertEquals(1, v.mapping().getUnboundOversightCount());
        // The detail string carries the per-event reason — feeds the renderer.
        boolean boundFindingHasDanglingReason =
                v.findings().stream()
                        .anyMatch(
                                f ->
                                        f.item() == Article14Audit.Item.BOUND_OVERSIGHT
                                                && !f.ok()
                                                && f.detail().contains("dangling"));
        assertTrue(
                boundFindingHasDanglingReason,
                "the audit MUST surface 'dangling referent' as a legible gap reason");
    }

    // ----------------------------------------------------------------------
    // Helpers — mirror OversightBindingVerifierTest's pattern.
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
