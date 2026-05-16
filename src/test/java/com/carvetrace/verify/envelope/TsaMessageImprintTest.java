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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import com.carvetrace.protocol.envelope.proto.CertificateChain;
import com.carvetrace.protocol.envelope.proto.CtpEnvelope;
import com.carvetrace.protocol.envelope.proto.Signature;
import com.carvetrace.protocol.envelope.proto.TrustModel;
import com.google.protobuf.ByteString;
import java.security.MessageDigest;
import org.junit.jupiter.api.Test;

/**
 * Phase B1 §2.2 round-trip on a deterministic synthetic envelope. The producer computes the TSA
 * messageImprint by clearing tsa_token + trust_model, serialising deterministically, and SHA-256-
 * ing the result. The verifier reverses the operation: clear + serialise + hash and compare. This
 * test asserts that the verifier's computation is invariant to the {@code tsa_token} and {@code
 * trust_model} field contents — exactly the property the cross-impl harness relies on.
 */
class TsaMessageImprintTest {

    @Test
    void imprintIsInvariantToTsaTokenContents() throws Exception {
        // Build a baseline envelope with some non-zero fields in places that DO affect the
        // imprint: chain, signatures, signer_chain.
        CtpEnvelope a =
                baseEnvelope().setTsaToken(ByteString.copyFromUtf8("first-token-bytes")).build();
        CtpEnvelope b =
                baseEnvelope()
                        .setTsaToken(ByteString.copyFromUtf8("DIFFERENT-token-bytes"))
                        .build();
        byte[] imprintA = EnvelopeVerifier.recomputeTsaMessageImprint(a);
        byte[] imprintB = EnvelopeVerifier.recomputeTsaMessageImprint(b);
        assertArrayEquals(imprintA, imprintB, "messageImprint must NOT depend on tsa_token bytes");
    }

    @Test
    void imprintIsInvariantToTrustModelContents() throws Exception {
        CtpEnvelope a =
                baseEnvelope()
                        .setTrustModel(
                                TrustModel.newBuilder()
                                        .setTsaAuthorityRequired("rfc3161-only")
                                        .build())
                        .build();
        CtpEnvelope b =
                baseEnvelope()
                        .setTrustModel(
                                TrustModel.newBuilder()
                                        .setTsaAuthorityRequired("qualified-eidas")
                                        .setX509TrustLevel("eidas-qualified")
                                        .build())
                        .build();
        byte[] imprintA = EnvelopeVerifier.recomputeTsaMessageImprint(a);
        byte[] imprintB = EnvelopeVerifier.recomputeTsaMessageImprint(b);
        assertArrayEquals(
                imprintA, imprintB, "messageImprint must NOT depend on trust_model contents");
    }

    @Test
    void imprintChangesWhenChainBytesChange() throws Exception {
        CtpEnvelope a = baseEnvelope().setChain(ByteString.copyFromUtf8("CHAIN-A")).build();
        CtpEnvelope b = baseEnvelope().setChain(ByteString.copyFromUtf8("CHAIN-B")).build();
        byte[] imprintA = EnvelopeVerifier.recomputeTsaMessageImprint(a);
        byte[] imprintB = EnvelopeVerifier.recomputeTsaMessageImprint(b);
        assertFalse(
                java.util.Arrays.equals(imprintA, imprintB),
                "messageImprint MUST change when chain bytes change");
    }

    @Test
    void imprintIsRawSha256OfClearedDeterministicSerialise() throws Exception {
        CtpEnvelope env =
                baseEnvelope()
                        .setTsaToken(ByteString.copyFromUtf8("ignored"))
                        .setTrustModel(
                                TrustModel.newBuilder().setTsaAuthorityRequired("none").build())
                        .build();
        byte[] cleared = env.toBuilder().clearTsaToken().clearTrustModel().build().toByteArray();
        byte[] expected = MessageDigest.getInstance("SHA-256").digest(cleared);
        // env.toByteArray() uses deterministic serialisation for primitive-only proto messages
        // because we have no map<> fields in the cleared shape; the recompute helper also uses
        // deterministic serialisation explicitly via CodedOutputStream. Compare with the manually
        // computed reference.
        byte[] actual = EnvelopeVerifier.recomputeTsaMessageImprint(env);
        assertArrayEquals(
                expected,
                actual,
                "verifier's messageImprint must equal sha256(cleared-deterministic-serialise)");
    }

    @Test
    void imprintLengthIs32Bytes() throws Exception {
        CtpEnvelope env = baseEnvelope().build();
        byte[] imprint = EnvelopeVerifier.recomputeTsaMessageImprint(env);
        assertEquals(32, imprint.length, "SHA-256 must produce 32 bytes");
    }

    private static CtpEnvelope.Builder baseEnvelope() {
        return CtpEnvelope.newBuilder()
                .setFormatVersion(2)
                .setMagic(ByteString.copyFrom(new byte[] {0x43, 0x54, 0x50, 0x31}))
                .setChain(ByteString.copyFromUtf8("deterministic-chain-bytes"))
                .addSignatures(
                        Signature.newBuilder()
                                .setSignerId(ByteString.copyFromUtf8("producer-id"))
                                .setSignatureValue(ByteString.copyFromUtf8("deadbeef"))
                                .setSignerRole("producer")
                                .setSignedAtHlc(1700000000_000L)
                                .build())
                .setSignerChain(
                        CertificateChain.newBuilder()
                                .addCertsDer(ByteString.copyFromUtf8("fake-cert-1"))
                                .build());
    }
}
