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

import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.verify.article12.classifier.EventTypeClassifier;
import java.util.Objects;
import java.util.function.Predicate;

/**
 * CARVETRACE.FORGEABILITY Phase B (2026-06-04) — general reference resolver. Mirrors the
 * single-pass-and-classify shape of {@link OversightBindingVerifier} so the Article 12.4(b)
 * biometric→dataset, Annex IV inference→model-registration, and bias-monitoring→model- registration
 * audits can all gate their COVERAGE finding on cryptographic resolution instead of
 * presence-of-32-bytes.
 *
 * <p>Two distinct lookup shapes are covered by the same helper via the caller-supplied {@link
 * Predicate} matcher :
 *
 * <ul>
 *   <li><b>CHAIN-HASH lookup</b> — referent is identified by its chain event hash ({@code
 *       event.hash() == referenceValue}). Same as oversight→inference binding. Used by {@code
 *       BiometricMatchEvent.reference_database_event_hash}.
 *   <li><b>PAYLOAD-FIELD lookup</b> — referent is identified by a value INSIDE its payload (e.g.
 *       {@code ModelRegistrationEvent.model_hash == referenceValue}). The matcher parses the
 *       referent's payload as needed. Used by {@code AiInferenceEvent.model_version_hash} and
 *       {@code BiasMonitoringEvent.model_version_hash}.
 * </ul>
 *
 * <p>Both lookup shapes share the same fail-loud contract : {@link Outcome.Dangling} when no chain
 * event matches, {@link Outcome.WrongType} when one matches but classifies as a different label
 * (per {@link EventTypeClassifier} — same single source of truth the dashboard / coverage report
 * use), {@link Outcome.Bound} on success.
 */
public final class ChainReferenceResolver {

    private ChainReferenceResolver() {}

    /** Outcome of {@link #findReferent}. Sealed so callers exhaustively switch on it. */
    public sealed interface Outcome
            permits Outcome.Bound, Outcome.Dangling, Outcome.WrongType, Outcome.OutOfOrder {

        /**
         * Exactly one chain event satisfies the matcher AND classifies as the expected label.
         *
         * @param referent the matched event (for the caller to surface its hash as evidence)
         */
        record Bound(CarveEvent referent) implements Outcome {}

        /** No chain event satisfies the matcher — the reference points at nothing on this chain. */
        record Dangling() implements Outcome {}

        /**
         * A chain event satisfies the matcher but classifies as a different label.
         *
         * @param referent the wrong-type event the matcher hit
         * @param actualLabel what the classifier returned (may be empty for unknown)
         */
        record WrongType(CarveEvent referent, String actualLabel) implements Outcome {}

        /**
         * CARVETRACE.FORGEABILITY Phase B.1 (2026-06-04) — a chain event satisfies the matcher AND
         * classifies as the expected label, but its {@code hlc} is not strictly less than {@code
         * maxHlcExclusive}. The referent exists on the chain but does NOT temporally precede the
         * referencing event. Only returned by {@link #findReferentBefore}.
         *
         * @param referent the matched but out-of-order event (latest such match wins, so the
         *     auditor sees the most-recent registration-after-use)
         * @param referentHlc the referent's authenticated envelope HLC
         * @param maxHlcExclusive the deadline the referencing event imposed
         */
        record OutOfOrder(CarveEvent referent, long referentHlc, long maxHlcExclusive)
                implements Outcome {}
    }

    /**
     * Walk the chain once and return the first event that satisfies the matcher, gating its
     * classification against the expected type via the supplied {@link EventTypeClassifier}.
     *
     * <p>"First match" is well-defined : the chain is ordered by chain_seq, and ChainVerifier (or
     * the upstream walk) preserves that order. If multiple events match the predicate (e.g.
     * duplicate dataset references), the EARLIEST is returned — same semantic as the
     * registration-must-precede-use claim audits are testing.
     *
     * @param chain the chain events, in order
     * @param classifier the type classifier (same {@link EventTypeClassifier#DEFAULT} callers wire
     *     elsewhere)
     * @param expectedLabel the label the referent MUST classify as ; e.g. {@code "ai.inference"},
     *     {@code "ai.dataset.reference"}, {@code "ai.model.registration"}
     * @param matcher a predicate returning {@code true} for the candidate referent. Caller is
     *     responsible for any payload parsing.
     * @return {@link Outcome.Bound} on success ; {@link Outcome.Dangling} when no event matches ;
     *     {@link Outcome.WrongType} when a match has the wrong classifier label.
     */
    public static Outcome findReferent(
            Iterable<CarveEvent> chain,
            EventTypeClassifier classifier,
            String expectedLabel,
            Predicate<CarveEvent> matcher) {
        Objects.requireNonNull(chain, "chain");
        Objects.requireNonNull(classifier, "classifier");
        Objects.requireNonNull(expectedLabel, "expectedLabel");
        Objects.requireNonNull(matcher, "matcher");

        for (CarveEvent e : chain) {
            if (e == null) continue;
            if (!matcher.test(e)) continue;
            String label = classifier.classify(e.schemaHash(), e.payload());
            if (expectedLabel.equals(label)) {
                return new Outcome.Bound(e);
            }
            return new Outcome.WrongType(e, label == null ? "" : label);
        }
        return new Outcome.Dangling();
    }

    /**
     * CARVETRACE.FORGEABILITY Phase B.1 (2026-06-04) — precedence-gated variant of {@link
     * #findReferent}. Returns the first chain event satisfying the matcher AND classifying as
     * {@code expectedLabel} AND with {@code hlc < maxHlcExclusive}. Any event whose envelope HLC is
     * at-or-after the referencing event is SKIPPED — the referent must temporally PRECEDE the
     * referencing event.
     *
     * <p>"HLC < maxHlcExclusive" is the right signal because the HLC field is INSIDE the canonical
     * preimage ({@code HashComputer.java:44}) and therefore signed at write time + verified by
     * {@link ChainVerifier#verifyAuthenticated} post-Phase-A. Chain position ({@code chain_seq}) is
     * NOT in the preimage (per {@code HashComputer.java:64-65}) and would not be authenticated.
     *
     * <p>Only call this overload for references whose semantic claim is temporal : "registered
     * BEFORE inference", "dataset captured BEFORE biometric match", "model existed BEFORE bias
     * monitoring". Do NOT call it for after-semantics references like oversight→inference (where
     * the review happens AFTER the inference).
     *
     * @param maxHlcExclusive the strict upper bound — referent's {@code envelope.hlc()} must be
     *     {@code <} this value
     */
    public static Outcome findReferentBefore(
            Iterable<CarveEvent> chain,
            EventTypeClassifier classifier,
            String expectedLabel,
            Predicate<CarveEvent> matcher,
            long maxHlcExclusive) {
        Objects.requireNonNull(chain, "chain");
        Objects.requireNonNull(classifier, "classifier");
        Objects.requireNonNull(expectedLabel, "expectedLabel");
        Objects.requireNonNull(matcher, "matcher");

        boolean sawMatchAtOrAfter = false;
        CarveEvent latestRejected = null;
        long latestRejectedHlc = Long.MIN_VALUE;
        for (CarveEvent e : chain) {
            if (e == null) continue;
            if (!matcher.test(e)) continue;
            String label = classifier.classify(e.schemaHash(), e.payload());
            if (!expectedLabel.equals(label)) {
                // A type mismatch is a strictly worse failure than ordering ; report it
                // first regardless of HLC so the auditor sees the deepest gap.
                return new Outcome.WrongType(e, label == null ? "" : label);
            }
            if (e.hlc() < maxHlcExclusive) {
                return new Outcome.Bound(e);
            }
            sawMatchAtOrAfter = true;
            if (e.hlc() > latestRejectedHlc) {
                latestRejectedHlc = e.hlc();
                latestRejected = e;
            }
        }
        if (sawMatchAtOrAfter) {
            return new Outcome.OutOfOrder(latestRejected, latestRejectedHlc, maxHlcExclusive);
        }
        return new Outcome.Dangling();
    }
}
