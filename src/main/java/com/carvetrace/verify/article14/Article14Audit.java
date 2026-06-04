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

import com.carvetrace.protocol.ai.proto.HumanOversightEvent;
import com.carvetrace.protocol.ai.proto.OversightAction;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.protocol.report.proto.FrameworkMapping;
import com.carvetrace.verify.article12.classifier.EventTypeClassifier;
import com.carvetrace.verify.chain.OversightBindingResult;
import com.carvetrace.verify.chain.OversightBindingVerifier;
import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * CARVETRACE.PIECE_3.ARTICLE_14 — first-class binding-gated Article 14 coverage audit.
 *
 * <p>Mirrors the shape of {@link com.carvetrace.verify.operator.OperatorSessionAudit} (enum {@link
 * Item}, record {@link Finding}, record {@link Verdict} returned by static {@link #audit}). What's
 * NEW : the verdict embeds an {@link FrameworkMapping.Article14Mapping} whose {@code
 * subsections_covered} entries are ONLY emitted when the underlying {@code HumanOversightEvent} is
 * provably bound to an {@code ai.inference} referent. The binding gate is delegated wholesale to
 * Piece 1's {@link OversightBindingVerifier} — this audit does NOT re-derive the binding rule. If
 * Piece 1 returns {@link OversightBindingResult.Failed}, that oversight contributes a {@link
 * Item#BOUND_OVERSIGHT} gap finding ; no subsection of Article 14 counts it as coverage. Presence
 * of an oversight event is necessary but NOT sufficient — this coupling is the Piece 3 keystone.
 *
 * <h2>Subsections covered (descriptive, NOT legal opinion)</h2>
 *
 * <p>Per the existing {@code Article12Mapping.subsections_covered} contract documented at {@code
 * carve_report.proto:274-277}, these are "events of these shapes were emitted" statements, not
 * legal conclusions :
 *
 * <ul>
 *   <li>{@code 14.4(a)} "properly understand capacities and limitations and monitor operation" — at
 *       least one bound-verified HumanOversightEvent in period.
 *   <li>{@code 14.4(c)} "correctly interpret AI output" — at least one bound-verified
 *       HumanOversightEvent with a non-empty rationale.
 *   <li>{@code 14.4(d)} "decide not to use or override" — at least one bound-verified
 *       HumanOversightEvent with {@code action = OVERRIDE} (concrete decide-not-to-use).
 * </ul>
 *
 * <p>14.4(b) "automation bias awareness" and 14.4(e) "stop function" are NOT event-shape derivable
 * from chain content alone ; they are intentionally omitted from {@code subsections_covered} rather
 * than asserted falsely.
 *
 * <h2>Checkable, not asserted</h2>
 *
 * <p>Each covered subsection's evidence list is the 32-byte chain hashes of the
 * HumanOversightEvents that backed it ({@code SubsectionEvidence.oversight_event_hashes}). The
 * prospect can spot-check any single hash by running the existing {@code verify_oversight_binding}
 * WASM export on the bundle's {@code raw/events.proto}. Java-side aggregation is honest because
 * every claim points to an independently WASM-re-derivable atom. No new WASM aggregation code is
 * required (Phase 3 GATE choice).
 */
public final class Article14Audit {

    private Article14Audit() {}

    /** Audit findings the verdict enumerates. */
    public enum Item {
        /** At least one HumanOversightEvent observed in period. */
        OVERSIGHT_PRESENT,
        /** Every HumanOversightEvent observed is bound-verified (Piece 1 contract). */
        BOUND_OVERSIGHT,
        /** Bound-verified oversight events include at least one non-empty rationale. */
        RATIONALE_DOCUMENTED,
        /** Bound-verified oversight events include at least one OVERRIDE action. */
        OVERRIDE_OBSERVED,
    }

    public record Finding(Item item, boolean ok, String detail) {}

    public record Verdict(
            boolean ok,
            List<Finding> findings,
            FrameworkMapping.Article14Mapping mapping,
            String summary) {}

    /**
     * Walks the chain once, classifies each HumanOversightEvent via {@link
     * OversightBindingVerifier#verify(Iterator)}, derives the {@link Verdict} + binding-gated
     * {@link FrameworkMapping.Article14Mapping}.
     *
     * <p>Two-pass walk : pass 1 indexes hashes for the binding verifier (and for emitting the
     * evidence-hash list on the Article14Mapping), pass 2 classifies + tallies. The outer {@link
     * OversightBindingVerifier#verify} call is what enforces the coupling — we do NOT re-implement
     * the rule here, so any Piece 1 refactor automatically propagates.
     */
    public static Verdict audit(Iterator<CarveEvent> events) {
        return audit(events, EventTypeClassifier.DEFAULT);
    }

    public static Verdict audit(Iterator<CarveEvent> events, EventTypeClassifier classifier) {
        Objects.requireNonNull(events, "events");
        Objects.requireNonNull(classifier, "classifier");

        // Pass 1 : drain into a list so we can run Piece 1 + iterate again for the
        // per-event classification. Audit-time use ; not a streaming hot path.
        List<CarveEvent> chain = new ArrayList<>();
        while (events.hasNext()) {
            CarveEvent e = events.next();
            if (e != null) chain.add(e);
        }

        // Piece 1's binding verdict is the AUTHORITATIVE source of truth for whether
        // ANY oversight event on this chain binds. We use it for two purposes :
        //   1. The Verdict's BOUND_OVERSIGHT finding mirrors Piece 1's overall pass/fail
        //      so a chain with even one unbound oversight surfaces as a gap.
        //   2. For the per-event coverage tally below, we re-classify each oversight
        //      individually (the verifier-emitted message is whole-chain ; we need
        //      per-event decisions for the mapping evidence list).
        OversightBindingResult bindingResult =
                OversightBindingVerifier.verify(chain.iterator(), classifier);

        // Pass 2 : per-event classification. Mirrors the verifier's index-then-resolve
        // pattern (OversightBindingVerifier.java:79-148) so a divergence between this
        // tally and the verifier's chain-wide verdict would be a bug.
        Map<EventHash, CarveEvent> byHash = new LinkedHashMap<>();
        for (CarveEvent e : chain) byHash.put(e.hash(), e);

        List<EventHash> boundOversightHashes = new ArrayList<>();
        List<EventHash> boundWithRationaleHashes = new ArrayList<>();
        List<EventHash> boundOverrideHashes = new ArrayList<>();
        int oversightPresentCount = 0;
        int unboundOversightCount = 0;
        List<String> unboundReasons = new ArrayList<>();

        for (CarveEvent e : chain) {
            if (!Arrays.equals(e.schemaHash(), LifecycleSchemaHashes.HUMAN_OVERSIGHT)) continue;
            oversightPresentCount++;

            HumanOversightEvent payload;
            try {
                payload = HumanOversightEvent.parseFrom(e.payload());
            } catch (InvalidProtocolBufferException ex) {
                unboundOversightCount++;
                unboundReasons.add("payload parse failed");
                continue;
            }

            BindingState state = classifyBinding(payload, byHash, classifier);
            switch (state.outcome) {
                case BOUND -> {
                    boundOversightHashes.add(e.hash());
                    String rationale = payload.getRationale();
                    if (rationale != null && !rationale.isBlank()) {
                        boundWithRationaleHashes.add(e.hash());
                    }
                    if (payload.getAction() == OversightAction.OVERRIDE) {
                        boundOverrideHashes.add(e.hash());
                    }
                }
                case UNBOUND -> {
                    unboundOversightCount++;
                    unboundReasons.add(state.reason);
                }
            }
        }

        // Build the FrameworkMapping.Article14Mapping with binding-gated coverage.
        FrameworkMapping.Article14Mapping.Builder mb =
                FrameworkMapping.Article14Mapping.newBuilder()
                        .setUnboundOversightCount(unboundOversightCount);
        if (!boundOversightHashes.isEmpty()) {
            mb.addSubsectionsCovered("oversight-bound")
                    .addEventsPerSubsection(boundOversightHashes.size())
                    .addPerSubsectionEvidence(evidenceOf(boundOversightHashes));
        }
        if (!boundWithRationaleHashes.isEmpty()) {
            mb.addSubsectionsCovered("oversight-with-rationale")
                    .addEventsPerSubsection(boundWithRationaleHashes.size())
                    .addPerSubsectionEvidence(evidenceOf(boundWithRationaleHashes));
        }
        if (!boundOverrideHashes.isEmpty()) {
            mb.addSubsectionsCovered("override-observed")
                    .addEventsPerSubsection(boundOverrideHashes.size())
                    .addPerSubsectionEvidence(evidenceOf(boundOverrideHashes));
        }
        FrameworkMapping.Article14Mapping mapping = mb.build();

        // Findings — same shape as OperatorSessionAudit. Each item's `ok` reflects the
        // coupling rule : bound-verified counts, presence alone does not.
        List<Finding> findings = new ArrayList<>();
        boolean oversightPresent = oversightPresentCount > 0;
        findings.add(
                new Finding(
                        Item.OVERSIGHT_PRESENT,
                        oversightPresent,
                        oversightPresent
                                ? oversightPresentCount
                                        + " HumanOversightEvent(s) observed in period"
                                : "no HumanOversightEvent observed — human-oversight capability"
                                        + " absent"));

        boolean allBound = bindingResult.isVerified();
        findings.add(
                new Finding(
                        Item.BOUND_OVERSIGHT,
                        allBound,
                        allBound
                                ? boundOversightHashes.size()
                                        + " oversight event(s) bound-verified (Piece 1 contract)"
                                : unboundOversightCount
                                        + " unbound oversight(s) — reasons: "
                                        + String.join(" ; ", unboundReasons)));

        boolean rationaleOk = !boundWithRationaleHashes.isEmpty();
        findings.add(
                new Finding(
                        Item.RATIONALE_DOCUMENTED,
                        rationaleOk,
                        rationaleOk
                                ? boundWithRationaleHashes.size()
                                        + " bound oversight(s) carry a non-empty rationale"
                                        + " (oversight-with-rationale)"
                                : "no bound oversight carries a non-empty rationale —"
                                        + " oversight-with-rationale not demonstrable"));

        boolean overrideOk = !boundOverrideHashes.isEmpty();
        findings.add(
                new Finding(
                        Item.OVERRIDE_OBSERVED,
                        overrideOk,
                        overrideOk
                                ? boundOverrideHashes.size()
                                        + " bound OVERRIDE action(s) observed (override-observed)"
                                : "no bound OVERRIDE action observed — override-observed not"
                                        + " demonstrable in this period"));

        boolean allOk = findings.stream().allMatch(Finding::ok);
        String summary =
                allOk
                        ? "Human-oversight binding-gated coverage : "
                                + mapping.getSubsectionsCoveredCount()
                                + " subsection(s) covered, 0 unbound oversight(s)"
                        : findings.stream().filter(f -> !f.ok()).count()
                                + " human-oversight finding(s) failed ("
                                + unboundOversightCount
                                + " unbound oversight(s) → enumerated GAPs)";
        return new Verdict(allOk, findings, mapping, summary);
    }

    private static FrameworkMapping.Article14Mapping.SubsectionEvidence evidenceOf(
            List<EventHash> hashes) {
        FrameworkMapping.Article14Mapping.SubsectionEvidence.Builder b =
                FrameworkMapping.Article14Mapping.SubsectionEvidence.newBuilder();
        for (EventHash h : hashes) {
            b.addOversightEventHashes(ByteString.copyFrom(h.toByteArray()));
        }
        return b.build();
    }

    private enum BindingOutcome {
        BOUND,
        UNBOUND
    }

    private record BindingState(BindingOutcome outcome, String reason) {}

    /**
     * Same three checks Piece 1 enforces in {@link OversightBindingVerifier} : inference_event_hash
     * exactly 32 bytes, referent present on chain, referent classifies as ai.inference. The
     * whole-chain verifier's verdict is the authoritative pass/fail for the BOUND_OVERSIGHT finding
     * ; this per-event classification only feeds the mapping's evidence-hash list.
     */
    private static BindingState classifyBinding(
            HumanOversightEvent payload,
            Map<EventHash, CarveEvent> byHash,
            EventTypeClassifier classifier) {
        byte[] refHashBytes = payload.getInferenceEventHash().toByteArray();
        if (refHashBytes.length != 32) {
            return new BindingState(
                    BindingOutcome.UNBOUND,
                    "empty or malformed inference_event_hash (" + refHashBytes.length + " bytes)");
        }
        EventHash referentKey = new EventHash(refHashBytes);
        CarveEvent referent = byHash.get(referentKey);
        if (referent == null) {
            return new BindingState(BindingOutcome.UNBOUND, "dangling referent " + referentKey);
        }
        String label = classifier.classify(referent.schemaHash(), referent.payload());
        if (!"ai.inference".equals(label)) {
            return new BindingState(
                    BindingOutcome.UNBOUND,
                    "referent type '"
                            + (label == null ? "(unknown)" : label)
                            + "' not ai.inference");
        }
        return new BindingState(BindingOutcome.BOUND, "");
    }
}
