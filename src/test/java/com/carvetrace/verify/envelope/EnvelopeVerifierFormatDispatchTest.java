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
package com.carvetrace.verify.envelope;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.carvetrace.protocol.envelope.proto.CtpEnvelope;
import com.carvetrace.verify.anchor.TsaTrustStore;
import org.junit.jupiter.api.Test;

/**
 * Phase B1 — confirms {@link EnvelopeVerifier} dispatches based on payload format. Two paths:
 *
 * <ul>
 *   <li>Format-1 (legacy {@code CtpWitnessProof}) — surfaces the legacy verifier's failure via the
 *       new {@link Verdict} shape (chain_integrity FAIL when the payload is gibberish).
 *   <li>Format-2 ({@code CtpEnvelope} parsed but with no chain) — surfaces the missing-chain
 *       failure under {@code CtpEnvelope.chain.*} attribution.
 * </ul>
 */
class EnvelopeVerifierFormatDispatchTest {

    private final EnvelopeVerifier.Config emptyConfig =
            new EnvelopeVerifier.Config(
                    SignerTrustStore.empty(), TsaTrustStore.empty(), CoSignerRegistry.empty());

    @Test
    void legacyPathSurfacedAsChainIntegrityFail() {
        // Garbage bytes that won't parse as a CtpWitnessProof — legacy verifier fails the
        // chain_integrity check; new verdict shape mirrors it under chain_integrity.
        byte[] garbage = new byte[] {0x01, 0x02, 0x03, 0x04};
        Verdict v = EnvelopeVerifier.verifyLegacyFromFrame(garbage, emptyConfig);
        assertEquals(Verdict.Result.FAILED, v.result);
        assertEquals(Verdict.CheckStatus.FAIL, v.checks.get("chain_integrity"));
    }

    @Test
    void emptyEnvelopePathFailsAtChainIntegrity() {
        // Format-2 envelope with empty chain — chain_integrity must FAIL because the inner
        // CtpWitnessProof default-instance won't pass legacy verification.
        CtpEnvelope env =
                CtpEnvelope.newBuilder()
                        .setFormatVersion(2)
                        .setMagic(
                                com.google.protobuf.ByteString.copyFrom(
                                        new byte[] {0x43, 0x54, 0x50, 0x31}))
                        .build();
        Verdict v = EnvelopeVerifier.verifyEnvelope(env, emptyConfig);
        assertEquals(Verdict.Result.FAILED, v.result);
        assertEquals(Verdict.CheckStatus.FAIL, v.checks.get("chain_integrity"));
        assertNotNull(v.failure);
    }

    @Test
    void aiEvidenceIsOmittedFromCtpOnlyVerdictJson() {
        // The .ctp envelope carries no event payloads; ai_evidence must be omitted
        // entirely from the verdict JSON. See CTP_EVIDENCE_DESIGN.md §3.1 clarification.
        CtpEnvelope env =
                CtpEnvelope.newBuilder()
                        .setFormatVersion(2)
                        .setMagic(
                                com.google.protobuf.ByteString.copyFrom(
                                        new byte[] {0x43, 0x54, 0x50, 0x31}))
                        .build();
        Verdict v = EnvelopeVerifier.verifyEnvelope(env, emptyConfig);
        assertNull(
                v.aiEvidence,
                "verdict.aiEvidence must be null for .ctp-only verification (no event payload"
                        + " channel)");
        String json = new VerdictJsonRenderer().renderCompact(v);
        assertFalse(
                json.contains("\"ai_evidence\""),
                "verdict JSON must omit the ai_evidence key for .ctp-only inputs; got: " + json);
    }

    @Test
    void garbageEnvelopePayloadBytesFail() {
        // verifyEnvelopePayload with non-protobuf bytes must hit chain_integrity FAIL with
        // attribution under CtpEnvelope.
        byte[] notProto = new byte[] {(byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff};
        Verdict v = EnvelopeVerifier.verifyEnvelopePayload(notProto, emptyConfig);
        assertEquals(Verdict.Result.FAILED, v.result);
        assertEquals(Verdict.CheckStatus.FAIL, v.checks.get("chain_integrity"));
        assertEquals("CtpEnvelope", v.failure.attribution());
    }
}
