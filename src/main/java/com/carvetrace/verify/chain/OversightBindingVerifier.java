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

import com.carvetrace.protocol.ai.proto.HumanOversightEvent;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.verify.article12.classifier.EventTypeClassifier;
import com.google.protobuf.InvalidProtocolBufferException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Walks a sequence of {@link CarveEvent}s and verifies that every {@code HumanOversightEvent} on
 * the chain provably binds to an {@code ai.inference} event ALSO on the same chain. Mirrors the
 * single-pass-and-stop pattern of {@link ChainVerifier} — re-emits the surrounding chain's {@code
 * HumanOversightEvent}s while indexing every event's hash, then asserts the binding for each
 * oversight.
 *
 * <p>This is the cryptographic proof behind CarveTrace's central claim "the human oversaw THIS
 * specific decision". Before this verifier existed, an oversight event could carry an arbitrary
 * 32-byte string in its {@code inference_event_hash} slot, the envelope signature would still
 * verify, and a downstream consumer had no first-class way to detect that the hash pointed to
 * nothing (or to a non-inference event). The producer-side signature is necessary but not
 * sufficient ; the binding check closes the gap.
 *
 * <p>A binding is PROVABLY VALID when :
 *
 * <ol>
 *   <li>{@code inference_event_hash} is exactly 32 bytes (the empty default is REFUSED — an
 *       oversight that doesn't name its inference is semantically unbound, not opt-out)
 *   <li>That hash resolves to another event on the same chain (the index built in pass 1)
 *   <li>The referent's payload classifies as {@code ai.inference} via the shared {@link
 *       EventTypeClassifier} (NOT a hardcoded type string — same source of truth that the dashboard
 *       / coverage report use)
 * </ol>
 *
 * <p>The chain is walked once and held as a list ; this verifier targets typical chain sizes
 * (audit-time, not real-time hot path). For streaming use the verifier interleaved with the chain
 * walk would need a two-pass cursor — out of scope for this iteration.
 */
public final class OversightBindingVerifier {

    private OversightBindingVerifier() {}

    /**
     * Verify oversight bindings using the default classifier ({@link EventTypeClassifier#DEFAULT}).
     */
    public static OversightBindingResult verify(Iterator<CarveEvent> events) {
        return verify(events, EventTypeClassifier.DEFAULT);
    }

    /**
     * Verify oversight bindings against an operator-supplied classifier (allows operators with
     * custom schema-hash registries to keep the same single-source-of-truth pattern).
     *
     * @param events chain order ; the verifier indexes them by hash and re-walks for binding checks
     * @param classifier resolves a referent event's schema_hash + payload to a type label string ;
     *     must return {@code "ai.inference"} for {@code AiInferenceEvent} payloads
     */
    public static OversightBindingResult verify(
            Iterator<CarveEvent> events, EventTypeClassifier classifier) {
        Objects.requireNonNull(events, "events");
        Objects.requireNonNull(classifier, "classifier");

        // Pass 1 : drain the iterator into a list AND build a hash → event index. The list
        // preserves chain order so the failure index in pass 2 matches the operator's mental
        // model ("the 7th event on the chain failed").
        List<CarveEvent> chain = new java.util.ArrayList<>();
        Map<EventHash, CarveEvent> byHash = new HashMap<>();
        while (events.hasNext()) {
            CarveEvent e = events.next();
            if (e == null) continue; // ChainVerifier handles null events as failures ; here a
            // null event is structurally impossible (it would have already failed envelope
            // verification upstream), so skip silently rather than double-failing.
            chain.add(e);
            byHash.put(e.hash(), e);
        }

        // Pass 2 : iterate, identify oversights, check binding.
        long oversightCount = 0;
        for (long i = 0; i < chain.size(); i++) {
            CarveEvent e = chain.get((int) i);
            if (!Arrays.equals(e.schemaHash(), LifecycleSchemaHashes.HUMAN_OVERSIGHT)) {
                continue;
            }
            HumanOversightEvent payload;
            try {
                payload = HumanOversightEvent.parseFrom(e.payload());
            } catch (InvalidProtocolBufferException ex) {
                return OversightBindingResult.failed(
                        i,
                        "oversight event payload failed to parse as HumanOversightEvent : "
                                + ex.getMessage());
            }
            byte[] refHash = payload.getInferenceEventHash().toByteArray();
            if (refHash.length != 32) {
                return OversightBindingResult.failed(
                        i,
                        "oversight event has empty or malformed inference_event_hash ("
                                + refHash.length
                                + " bytes, expected 32) — unbound oversight not allowed");
            }
            EventHash referentKey = new EventHash(refHash);
            CarveEvent referent = byHash.get(referentKey);
            if (referent == null) {
                return OversightBindingResult.failed(
                        i,
                        "oversight references event "
                                + referentKey
                                + " which is not present on this chain (dangling binding)");
            }
            // Resolve the referent's type via the classifier — same single source of truth the
            // dashboard / coverage report use. Reject anything that isn't ai.inference.
            String referentLabel = classifier.classify(referent.schemaHash(), referent.payload());
            if (!"ai.inference".equals(referentLabel)) {
                return OversightBindingResult.failed(
                        i,
                        "oversight references event "
                                + referentKey
                                + " of type '"
                                + (referentLabel == null || referentLabel.isEmpty()
                                        ? "(unknown)"
                                        : referentLabel)
                                + "', not ai.inference");
            }
            oversightCount++;
        }
        return OversightBindingResult.verified(oversightCount);
    }
}
