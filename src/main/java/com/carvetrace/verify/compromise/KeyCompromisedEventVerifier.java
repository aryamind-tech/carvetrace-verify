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
package com.carvetrace.verify.compromise;

import com.carvetrace.protocol.compromise.KeyCompromiseEventCodec;
import com.carvetrace.protocol.compromise.proto.KeyCompromisedEvent;
import com.carvetrace.protocol.event.CarveEvent;
import java.util.Arrays;
import java.util.Iterator;
import java.util.Objects;
import java.util.Optional;

/**
 * CARVETRACE.FORGEABILITY Phase D1 (2026-06-04) — enforce the protocol-documented invariant that
 * {@code KeyCompromisedEvent.reported_by} equals the envelope's {@code producer_key_fingerprint}.
 *
 * <p>From the proto docstring at {@code key_compromised_event.proto:24-28} + {@code :56-60} :
 *
 * <blockquote>
 *
 * Either way the reporting entity's fingerprint goes into reported_by, and the CarveEvent envelope
 * carries the corresponding ECDSA signature. The KeyCompromiseRegistry validates that reported_by
 * matches the CarveEvent's producer_key_fingerprint at append time so the chain entry's signature
 * unambiguously attributes the declaration to the reporter.
 *
 * </blockquote>
 *
 * <p>The invariant is DOCUMENTED but no production verifier enforces it in {@code
 * carvetrace-verify/src/main}. An attacker holding any producer key could publish a key-compromise
 * event whose {@code reported_by} names a DIFFERENT producer's fingerprint — the chain signature
 * attests "producer X signed this event" but the event itself claims "producer Y is reporting a
 * compromise." Without the cross-check, downstream consumers cannot distinguish honest self-reports
 * from impersonation.
 *
 * <p>This verifier closes the gap by re-running the registry's documented invariant in the read
 * path : for each {@code KeyCompromisedEvent} on the chain (identified by the OKC1 magic prefix at
 * payload offset 0 via {@link KeyCompromiseEventCodec#isCompromisePayload}), decode the payload and
 * assert {@code reported_by == envelope.producer_key_fingerprint}. Mismatch → {@link Result.Failed}
 * with the index of the offending event and a legible reason.
 *
 * <p>Single-pass-and-stop pattern, mirroring {@link
 * com.carvetrace.verify.chain.OversightBindingVerifier}.
 */
public final class KeyCompromisedEventVerifier {

    private KeyCompromisedEventVerifier() {}

    /** Outcome of {@link #verify}. */
    public sealed interface Result permits Result.Verified, Result.Failed {
        boolean isVerified();

        /**
         * Every observed {@code KeyCompromisedEvent} satisfies the invariant.
         *
         * @param eventsChecked number of compromise events processed (informational)
         */
        record Verified(long eventsChecked) implements Result {
            @Override
            public boolean isVerified() {
                return true;
            }
        }

        /**
         * Verification failed at {@code eventIndex}.
         *
         * @param eventIndex zero-based index in the input iterator
         * @param reason human-readable failure reason
         */
        record Failed(long eventIndex, String reason) implements Result {
            @Override
            public boolean isVerified() {
                return false;
            }
        }

        static Result verified(long eventsChecked) {
            return new Verified(eventsChecked);
        }

        static Result failed(long eventIndex, String reason) {
            return new Failed(eventIndex, reason);
        }
    }

    /**
     * Walk the chain, identify {@code KeyCompromisedEvent}s via the OKC1 magic prefix, and for each
     * one assert {@code KeyCompromisedEvent.reported_by == envelope.producer_key_fingerprint}.
     * Non-compromise events are skipped silently (they don't carry the magic and aren't relevant to
     * D1).
     *
     * @param events the chain events, in order
     * @return {@link Result.Verified} on success ; {@link Result.Failed} on the first mismatch
     */
    public static Result verify(Iterator<CarveEvent> events) {
        Objects.requireNonNull(events, "events");

        long eventIndex = 0;
        long checked = 0;
        while (events.hasNext()) {
            CarveEvent e = events.next();
            if (e == null) {
                eventIndex++;
                continue;
            }
            if (!KeyCompromiseEventCodec.isCompromisePayload(e.payload())) {
                eventIndex++;
                continue;
            }
            Optional<KeyCompromisedEvent> decoded = KeyCompromiseEventCodec.tryDecode(e.payload());
            if (decoded.isEmpty()) {
                return Result.failed(
                        eventIndex,
                        "payload starts with OKC1 magic but did not decode as"
                                + " KeyCompromisedEvent (corrupted compromise event)");
            }
            KeyCompromisedEvent kce = decoded.get();
            byte[] reportedBy = kce.getReportedBy().toByteArray();
            byte[] envelopeFp = e.producerKeyFingerprint();
            if (!Arrays.equals(reportedBy, envelopeFp)) {
                return Result.failed(
                        eventIndex,
                        "KeyCompromisedEvent.reported_by ("
                                + hexShort(reportedBy)
                                + ") does NOT equal envelope.producer_key_fingerprint ("
                                + hexShort(envelopeFp)
                                + ") — the protocol-documented invariant"
                                + " (key_compromised_event.proto:56-60) is violated."
                                + " An honest reporter signs its own declaration ;"
                                + " a mismatch indicates impersonation.");
            }
            checked++;
            eventIndex++;
        }
        return Result.verified(checked);
    }

    private static String hexShort(byte[] b) {
        if (b == null) return "(null)";
        int n = Math.min(8, b.length);
        StringBuilder s = new StringBuilder(2 * n + 1);
        for (int i = 0; i < n; i++) s.append(String.format("%02x", b[i] & 0xff));
        if (b.length > n) s.append('…');
        return s.toString();
    }
}
