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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.chain.HashComputer;
import com.carvetrace.protocol.compromise.KeyCompromiseEventCodec;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class KeyCompromisedEventVerifierTest {

    private static byte[] fill32(byte b) {
        byte[] out = new byte[32];
        java.util.Arrays.fill(out, b);
        return out;
    }

    private static CarveEvent buildEvent(
            EventHash parent, long hlc, byte[] schemaHash, byte[] producerKeyFp, byte[] payload) {
        EventHash hash =
                HashComputer.computeHash(
                        parent, hlc, schemaHash, producerKeyFp, payload, List.of());
        return new CarveEvent(
                hash,
                parent,
                hlc,
                schemaHash,
                producerKeyFp,
                payload,
                new byte[0],
                new ArrayList<>());
    }

    @Test
    void honest_self_report_verifies() {
        byte[] reporterFp = fill32((byte) 0x11);
        byte[] compromisedFp = fill32((byte) 0xAA);
        byte[] replacementFp = fill32((byte) 0xBB);
        byte[] payload =
                KeyCompromiseEventCodec.encode(
                        compromisedFp,
                        100L,
                        200L,
                        reporterFp, // reported_by == envelope.producer_key_fingerprint below
                        replacementFp);
        CarveEvent e = buildEvent(EventHash.GENESIS, 0, new byte[32], reporterFp, payload);

        KeyCompromisedEventVerifier.Result r =
                KeyCompromisedEventVerifier.verify(List.of(e).iterator());
        KeyCompromisedEventVerifier.Result.Verified v =
                assertInstanceOf(KeyCompromisedEventVerifier.Result.Verified.class, r);
        assertEquals(1L, v.eventsChecked());
    }

    @Test
    void impersonation_FAILS_loud_with_legible_reason() {
        // THE D1 GAP-CLOSE PROOF : the envelope is signed by producer X (Fp=0x11) but the
        // KeyCompromisedEvent.reported_by names producer Y (Fp=0x22) as the reporter.
        // Pre-D1 the verifier did not exist ; downstream consumers would believe the
        // attribution. Post-D1 this verifier rejects the mismatch with a typed reason.
        byte[] envelopeReporterFp = fill32((byte) 0x11); // who actually signed
        byte[] claimedReporterFp = fill32((byte) 0x22); // who the payload names — IMPERSONATION
        byte[] compromisedFp = fill32((byte) 0xAA);
        byte[] replacementFp = fill32((byte) 0xBB);
        byte[] payload =
                KeyCompromiseEventCodec.encode(
                        compromisedFp, 100L, 200L, claimedReporterFp, replacementFp);
        CarveEvent e = buildEvent(EventHash.GENESIS, 0, new byte[32], envelopeReporterFp, payload);

        KeyCompromisedEventVerifier.Result r =
                KeyCompromisedEventVerifier.verify(List.of(e).iterator());
        KeyCompromisedEventVerifier.Result.Failed f =
                assertInstanceOf(KeyCompromisedEventVerifier.Result.Failed.class, r);
        assertEquals(0L, f.eventIndex());
        assertTrue(
                f.reason().contains("reported_by")
                        && f.reason().contains("does NOT equal")
                        && f.reason().contains("envelope.producer_key_fingerprint"),
                "reason MUST name the mismatch precisely : " + f.reason());
        assertTrue(
                f.reason().contains("impersonation"),
                "reason MUST flag impersonation : " + f.reason());
    }

    @Test
    void non_compromise_events_are_skipped_silently() {
        // A regular event (no OKC1 magic) on the chain — verifier ignores it and reports
        // 0 events checked. Non-compromise events are out of scope of D1.
        byte[] anyFp = fill32((byte) 0x55);
        CarveEvent regular =
                buildEvent(EventHash.GENESIS, 0, new byte[32], anyFp, "regular-payload".getBytes());
        KeyCompromisedEventVerifier.Result r =
                KeyCompromisedEventVerifier.verify(List.of(regular).iterator());
        KeyCompromisedEventVerifier.Result.Verified v =
                assertInstanceOf(KeyCompromisedEventVerifier.Result.Verified.class, r);
        assertEquals(0L, v.eventsChecked());
    }

    @Test
    void multiple_compromise_events_first_failure_reported() {
        byte[] reporterFp = fill32((byte) 0x11);
        byte[] otherFp = fill32((byte) 0x22);
        byte[] compromisedFp = fill32((byte) 0xAA);
        byte[] replacementFp = fill32((byte) 0xBB);

        // First : honest.
        byte[] honestPayload =
                KeyCompromiseEventCodec.encode(
                        compromisedFp, 100L, 200L, reporterFp, replacementFp);
        CarveEvent honestEvent =
                buildEvent(EventHash.GENESIS, 0, new byte[32], reporterFp, honestPayload);
        // Second : impersonation.
        byte[] badPayload =
                KeyCompromiseEventCodec.encode(compromisedFp, 300L, 400L, otherFp, replacementFp);
        CarveEvent badEvent =
                buildEvent(honestEvent.hash(), 1, new byte[32], reporterFp, badPayload);

        KeyCompromisedEventVerifier.Result r =
                KeyCompromisedEventVerifier.verify(List.of(honestEvent, badEvent).iterator());
        KeyCompromisedEventVerifier.Result.Failed f =
                assertInstanceOf(KeyCompromisedEventVerifier.Result.Failed.class, r);
        assertEquals(1L, f.eventIndex(), "reports the SECOND event's index (0-based)");
    }
}
