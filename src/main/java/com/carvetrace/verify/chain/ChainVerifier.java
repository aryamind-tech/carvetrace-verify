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

import com.carvetrace.protocol.chain.HashComputer;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.event.MultiPartyMode;
import java.security.PublicKey;
import java.util.Iterator;
import java.util.Objects;
import java.util.function.Function;

/**
 * Walks a sequence of {@link CarveEvent}s and verifies that each event's {@code parent_hash}
 * matches its predecessor and that each event's stored {@code hash} matches the SHA-256 recomputed
 * by {@link HashComputer} from its other fields.
 *
 * <p>Stops at the first failure and reports the index. This is the machinery behind invariants I2
 * and I5 — any modification to any event breaks the chain at a unique, identifiable position.
 *
 * <h2>CARVETRACE.FORGEABILITY Phase A — authenticated vs hash-only verification (2026-06-04)</h2>
 *
 * <p>The {@link #verify(Iterator, EventHash)} method validates hash continuity ONLY ; it does NOT
 * authenticate {@link CarveEvent#producerSignature()}. A chain whose events have valid hashes but
 * garbage signatures will pass this check. This is documented honestly here so callers can choose :
 * the 2-arg method is appropriate for hash-only integrity (detect post-write tampering of the
 * canonical preimage) ; for full integrity (detect forged signatures too) use the 3-arg {@link
 * #verifyAuthenticated(Iterator, EventHash, Function)} which also runs every event through {@link
 * MultiPartySignatureVerifier#verify(CarveEvent, Function)}.
 */
public final class ChainVerifier {

    private ChainVerifier() {}

    /**
     * Verify a chain — HASH ONLY. Does NOT authenticate producer signatures.
     *
     * <p>Use this when the caller has no way to resolve {@code producer_key_fingerprint} to a
     * {@link PublicKey} (e.g. early-bring-up tests, fixtures that don't sign). For evidentiary
     * verification of a real producer chain, prefer {@link #verifyAuthenticated(Iterator,
     * EventHash, Function)}.
     *
     * @param events the events to walk, in chain order
     * @param expectedGenesisParent the parent hash the first event must reference. For a fresh
     *     chain this is {@link EventHash#GENESIS}; for incremental verification of a subrange it is
     *     the hash of the event immediately before the iterator's first element.
     * @return {@link ChainVerificationResult.Verified} if every event in the iterator passes both
     *     checks, otherwise {@link ChainVerificationResult.Failed} with the offending event's
     *     zero-based index and a human-readable reason.
     */
    public static ChainVerificationResult verify(
            Iterator<CarveEvent> events, EventHash expectedGenesisParent) {
        Objects.requireNonNull(events, "events");
        Objects.requireNonNull(expectedGenesisParent, "expectedGenesisParent");

        EventHash expectedParent = expectedGenesisParent;
        long index = 0;
        while (events.hasNext()) {
            CarveEvent event = events.next();
            if (event == null) {
                return ChainVerificationResult.failed(index, "event is null");
            }
            if (!event.parentHash().equals(expectedParent)) {
                return ChainVerificationResult.failed(
                        index,
                        "parent_hash mismatch: expected "
                                + expectedParent
                                + " but event references "
                                + event.parentHash());
            }
            EventHash recomputed =
                    event.multiPartyMode() == MultiPartyMode.NONE
                            ? HashComputer.computeHash(
                                    event.parentHash(),
                                    event.hlc(),
                                    event.schemaHash(),
                                    event.producerKeyFingerprint(),
                                    event.payload(),
                                    event.intendedAfter())
                            : HashComputer.computeHashMultiParty(
                                    event.parentHash(),
                                    event.hlc(),
                                    event.schemaHash(),
                                    event.producerKeyFingerprint(),
                                    event.multiPartyMode(),
                                    event.additionalSigners(),
                                    event.thresholdRequired(),
                                    event.payload(),
                                    event.intendedAfter());
            if (!recomputed.equals(event.hash())) {
                return ChainVerificationResult.failed(
                        index,
                        "hash mismatch: stored " + event.hash() + " but computed " + recomputed);
            }
            expectedParent = event.hash();
            index++;
        }
        return ChainVerificationResult.verified(index);
    }

    /**
     * Verify a chain — FULL AUTHENTICATION : hash continuity + per-event producer signature.
     *
     * <p>CARVETRACE.FORGEABILITY Phase A (2026-06-04) — closes the gap where {@link
     * #verify(Iterator, EventHash)} returned {@link ChainVerificationResult.Verified} on a chain
     * whose events had valid hashes but garbage signatures. This method runs every event through
     * {@link MultiPartySignatureVerifier#verify(CarveEvent, Function)} — single-party AND
     * multi-party — so an event with valid hash but invalid {@code producerSignature} now FAILS.
     *
     * @param events the events to walk
     * @param expectedGenesisParent see {@link #verify(Iterator, EventHash)}
     * @param publicKeyByFingerprint resolves a 32-byte fingerprint to the corresponding {@link
     *     PublicKey} (typically a lookup into a map). MUST return {@code null} for unknown
     *     fingerprints — those surface as "unknown signer" failures via {@link
     *     MultiPartySignatureVerifier}.
     * @return {@link ChainVerificationResult.Verified} when every event passes BOTH the hash check
     *     AND the signature check ; {@link ChainVerificationResult.Failed} on the first divergence.
     *     A signature-only failure names the index plus the underlying {@link
     *     MultiPartySignatureVerifier.MultiPartyVerificationResult.Failed#reason()}.
     */
    public static ChainVerificationResult verifyAuthenticated(
            Iterator<CarveEvent> events,
            EventHash expectedGenesisParent,
            Function<byte[], PublicKey> publicKeyByFingerprint) {
        Objects.requireNonNull(events, "events");
        Objects.requireNonNull(expectedGenesisParent, "expectedGenesisParent");
        Objects.requireNonNull(publicKeyByFingerprint, "publicKeyByFingerprint");

        EventHash expectedParent = expectedGenesisParent;
        long index = 0;
        while (events.hasNext()) {
            CarveEvent event = events.next();
            if (event == null) {
                return ChainVerificationResult.failed(index, "event is null");
            }
            if (!event.parentHash().equals(expectedParent)) {
                return ChainVerificationResult.failed(
                        index,
                        "parent_hash mismatch: expected "
                                + expectedParent
                                + " but event references "
                                + event.parentHash());
            }
            EventHash recomputed =
                    event.multiPartyMode() == MultiPartyMode.NONE
                            ? HashComputer.computeHash(
                                    event.parentHash(),
                                    event.hlc(),
                                    event.schemaHash(),
                                    event.producerKeyFingerprint(),
                                    event.payload(),
                                    event.intendedAfter())
                            : HashComputer.computeHashMultiParty(
                                    event.parentHash(),
                                    event.hlc(),
                                    event.schemaHash(),
                                    event.producerKeyFingerprint(),
                                    event.multiPartyMode(),
                                    event.additionalSigners(),
                                    event.thresholdRequired(),
                                    event.payload(),
                                    event.intendedAfter());
            if (!recomputed.equals(event.hash())) {
                return ChainVerificationResult.failed(
                        index,
                        "hash mismatch: stored " + event.hash() + " but computed " + recomputed);
            }
            // Phase A : authenticate. Single-party AND multi-party are both validated here —
            // the only existing call site (ChainIntegrityChecker.java:377) skipped NONE, so
            // single-party producer signatures were effectively un-authenticated everywhere.
            MultiPartySignatureVerifier.MultiPartyVerificationResult sigResult =
                    MultiPartySignatureVerifier.verify(event, publicKeyByFingerprint);
            if (!sigResult.verified()) {
                MultiPartySignatureVerifier.MultiPartyVerificationResult.Failed sigFail =
                        (MultiPartySignatureVerifier.MultiPartyVerificationResult.Failed) sigResult;
                return ChainVerificationResult.failed(
                        index, "signature invalid : " + sigFail.reason());
            }
            expectedParent = event.hash();
            index++;
        }
        return ChainVerificationResult.verified(index);
    }
}
