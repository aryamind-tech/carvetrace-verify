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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.verify.anchor.TsaTrustStore;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Phase B3 integration tests. At {@code @BeforeAll}, regenerate the 8 fixtures into a temp
 * directory (using {@link SliceBFixtureGenerator}), build the trust stores from the generator's CA
 * + TSA roots, run the {@link EnvelopeVerifier} on each fixture, and assert:
 *
 * <ul>
 *   <li>Each valid fixture verifies (verdict == VERIFIED) and emits the expected per-check
 *       PASS/SKIP pattern.
 *   <li>Each tampered fixture fails with the documented failure shape (correct check + a non-empty
 *       attribution under {@code CtpEnvelope.*}).
 *   <li>The compact verdict JSON round-trips through {@link VerdictJsonRenderer} byte-for-byte
 *       (basic determinism check against the live rendered output).
 * </ul>
 *
 * <p>The fixture bytes are NOT committed to the repo — see the Slice B shipping report's Honesty
 * section. Slices C+ regenerate the same fixtures by re-running this generator before running the
 * cross-impl harness.
 */
class SliceBFixtureTest {

    private static Path fixturesDir;
    private static SliceBFixtureGenerator.Context ctx;
    private static SignerTrustStore signerTrust;
    private static TsaTrustStore tsaTrust;
    private static CoSignerRegistry coSigners;
    private static EnvelopeVerifier.Config config;
    private static final Map<String, byte[]> fixtureBytes = new HashMap<>();

    @BeforeAll
    static void generateFixtures() throws Exception {
        fixturesDir = Files.createTempDirectory("slice-b-fixtures-");
        ctx = SliceBFixtureGenerator.generateAll(fixturesDir);
        signerTrust = SignerTrustStore.empty().addCertificate(ctx.signerCa.rootCert);
        tsaTrust =
                TsaTrustStore.empty()
                        .addCertificate(ctx.tsaLeaf.cert)
                        .addCertificate(ctx.tsaCa.rootCert);
        coSigners =
                CoSignerRegistry.empty()
                        .register(ctx.auditor.signerId, ctx.auditor.cert.getPublicKey());
        config = new EnvelopeVerifier.Config(signerTrust, tsaTrust, coSigners);
        for (String id :
                new String[] {
                    "V01-single-no-tsa",
                    "V02-single-with-tsa",
                    "V03-multi-2-of-2",
                    "V04-multi-2-of-3-met",
                    "T01-chain-byte-flip",
                    "T04-signature-byte-flip",
                    "T07-tsa-token-tampered",
                    "T15-threshold-unmet"
                }) {
            fixtureBytes.put(id, Files.readAllBytes(fixturesDir.resolve(id + ".ctp")));
        }
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "V01-single-no-tsa",
                "V02-single-with-tsa",
                "V03-multi-2-of-2",
                "V04-multi-2-of-3-met"
            })
    void validFixturesProduceVerifiedVerdict(String id) throws Exception {
        Verdict v = runVerifier(id);
        assertEquals(
                Verdict.Result.VERIFIED,
                v.result,
                "Fixture "
                        + id
                        + " should be VERIFIED but verdict was "
                        + v.result
                        + ", failure="
                        + v.failure);
        assertEquals(Verdict.CheckStatus.PASS, v.checks.get("chain_integrity"));
        assertEquals(Verdict.CheckStatus.PASS, v.checks.get("signatures_valid"));
        // x509_chain_valid: PASS for all 4 (signer trust store loaded with the CA root).
        assertEquals(Verdict.CheckStatus.PASS, v.checks.get("x509_chain_valid"));
        // V02 carries a TSA token → tsa_valid PASS; the others SKIP.
        if (id.equals("V02-single-with-tsa")) {
            assertEquals(Verdict.CheckStatus.PASS, v.checks.get("tsa_valid"));
            assertNotNull(v.tsa);
            assertTrue(v.tsa.verified, "V02 TSA must verify");
        } else {
            assertEquals(Verdict.CheckStatus.SKIP, v.checks.get("tsa_valid"));
        }
    }

    @Test
    void t01ChainByteFlipFailsChainIntegrity() throws Exception {
        Verdict v = runVerifier("T01-chain-byte-flip");
        assertEquals(Verdict.Result.FAILED, v.result);
        assertEquals(Verdict.CheckStatus.FAIL, v.checks.get("chain_integrity"));
        assertNotNull(v.failure);
        assertEquals("chain_integrity", v.failure.check());
        assertTrue(
                v.failure.attribution().startsWith("CtpEnvelope.chain"),
                "attribution must be under CtpEnvelope.chain: " + v.failure.attribution());
    }

    @Test
    void t04SignatureByteFlipFailsSignaturesValid() throws Exception {
        Verdict v = runVerifier("T04-signature-byte-flip");
        assertEquals(Verdict.Result.FAILED, v.result);
        assertEquals(Verdict.CheckStatus.FAIL, v.checks.get("signatures_valid"));
        assertNotNull(v.failure);
        assertEquals("signatures_valid", v.failure.check());
        assertTrue(v.failure.attribution().contains("signatures[0].signature_value"));
    }

    @Test
    void t07TsaTokenTamperedFailsTsaValid() throws Exception {
        Verdict v = runVerifier("T07-tsa-token-tampered");
        assertEquals(Verdict.Result.FAILED, v.result);
        assertEquals(Verdict.CheckStatus.FAIL, v.checks.get("tsa_valid"));
        assertNotNull(v.failure);
        assertEquals("tsa_valid", v.failure.check());
    }

    @Test
    void t15ThresholdUnmetFailsSignaturesValid() throws Exception {
        Verdict v = runVerifier("T15-threshold-unmet");
        assertEquals(Verdict.Result.FAILED, v.result);
        assertEquals(Verdict.CheckStatus.FAIL, v.checks.get("signatures_valid"));
        assertNotNull(v.failure);
        assertEquals("signatures_valid", v.failure.check());
        assertEquals("CtpEnvelope.threshold_policy.min_signers", v.failure.attribution());
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "V01-single-no-tsa",
                "V02-single-with-tsa",
                "V03-multi-2-of-2",
                "V04-multi-2-of-3-met",
                "T01-chain-byte-flip",
                "T04-signature-byte-flip",
                "T07-tsa-token-tampered",
                "T15-threshold-unmet"
            })
    void verdictJsonIsByteIdenticalAcrossTwoRenderCalls(String id) throws Exception {
        Verdict v = runVerifier(id);
        VerdictJsonRenderer renderer = new VerdictJsonRenderer();
        String first = renderer.renderCompact(v);
        String second = renderer.renderCompact(v);
        assertEquals(first, second, "rendered JSON must be deterministic for " + id);
    }

    private static Verdict runVerifier(String id) throws Exception {
        byte[] bytes = fixtureBytes.get(id);
        if (bytes == null) {
            throw new IllegalStateException("fixture not generated: " + id);
        }
        EnvelopeFileReader.Frame frame = EnvelopeFileReader.parse(bytes);
        return EnvelopeVerifier.verifyFrame(frame, config);
    }
}
