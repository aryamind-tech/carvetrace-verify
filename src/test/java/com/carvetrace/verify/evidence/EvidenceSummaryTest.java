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
package com.carvetrace.verify.evidence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.verify.CtpFile;
import com.carvetrace.verify.CtpFileReader;
import com.carvetrace.verify.CtpFixture;
import com.carvetrace.verify.CtpVerifier;
import com.carvetrace.verify.VerificationReport;
import com.carvetrace.verify.spec.CtpWitnessProof;
import com.google.protobuf.ByteString;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Instant;
import java.util.Arrays;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Unit tests for {@link EvidenceSummary} construction (D53.2 content surface) and the helpers that
 * derive presentation fields from a {@link VerificationReport} + {@link CtpFile}. These tests do
 * NOT depend on the renderers — they isolate the data-projection layer.
 */
class EvidenceSummaryTest {

    @Test
    void groupedHexInsertsSpacesEveryEightChars() {
        String hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        String grouped = EvidenceSummary.groupHex(hex);
        // Expected grouping: 8 hex chars per group, separated by single space; 64 chars / 8 = 8
        // groups, so 7 spaces total.
        assertEquals(64 + 7, grouped.length());
        assertEquals('0', grouped.charAt(0));
        assertEquals(' ', grouped.charAt(8));
        assertEquals('8', grouped.charAt(9));
    }

    @Test
    void verifiedSummaryCarriesPassChecksAndNoFailureAttribution(@TempDir Path tmp)
            throws Exception {
        SummaryFixture fx = buildVerifiedFixture(tmp);

        EvidenceSummary summary =
                EvidenceSummary.of(
                        fx.report,
                        fx.file,
                        new EvidenceSummary.RenderContext(
                                "evidence.ctp",
                                Instant.parse("2026-05-09T12:00:00Z"),
                                "carvetrace-verify 0.1.0",
                                fx.bytes));

        assertEquals(EvidenceSummary.Verdict.VERIFIED, summary.header().verdict());
        assertEquals("evidence.ctp", summary.header().fileName());
        assertEquals(64, summary.header().fileSha256Hex().length());

        Map<String, EvidenceSummary.CryptographicChecks.Status> checks =
                summary.cryptographicChecks().checks();
        assertTrue(checks.containsKey("signature"));
        assertEquals(EvidenceSummary.CryptographicChecks.Status.PASS, checks.get("signature"));

        assertNotNull(summary.cryptographicChecks().checks());
        assertEquals(null, summary.cryptographicChecks().firstFailureCheck());

        // Producer key fingerprint is the SHA-256 of the SPKI DER — 32 bytes -> 64 hex chars.
        assertEquals(64, summary.chainOfCustody().producerKeyFingerprintHex().length());
        assertEquals(8, summary.chainOfCustody().producerKeyFingerprintShortHex().length());

        // Two anchors (genesis + proof root) for a single-leaf full-audit fixture.
        assertEquals(2, summary.eventManifest().size());
        assertEquals("(genesis anchor)", summary.eventManifest().get(0).merklePathSummary());
    }

    @Test
    void failedSummaryCarriesAttribution(@TempDir Path tmp) throws Exception {
        KeyPair kp = CtpFixture.newKeyPair();
        CtpWitnessProof proof =
                CtpFixture.buildSignedProof(kp, fill((byte) 0x11), "tamper", "x", 99);
        byte[] sig = proof.getProofSignature().toByteArray();
        sig[sig.length - 1] ^= 0x01;
        CtpWitnessProof tampered =
                proof.toBuilder().setProofSignature(ByteString.copyFrom(sig)).build();
        Path owp = tmp.resolve("tampered.ctp");
        byte[] bytes = CtpFixture.frame(tampered);
        Files.write(owp, bytes);
        CtpFile parsed = CtpFileReader.read(owp);
        VerificationReport report = CtpVerifier.verify(parsed);

        EvidenceSummary summary =
                EvidenceSummary.of(
                        report,
                        parsed,
                        new EvidenceSummary.RenderContext(
                                "tampered.ctp",
                                Instant.parse("2026-05-09T12:00:00Z"),
                                "carvetrace-verify 0.1.0",
                                bytes));

        assertEquals(EvidenceSummary.Verdict.FAILED, summary.header().verdict());
        assertEquals("signature", summary.cryptographicChecks().firstFailureCheck());
        assertFalse(summary.header().verdictDetail().isBlank());
    }

    static final class SummaryFixture {
        final CtpFile file;
        final VerificationReport report;
        final byte[] bytes;

        SummaryFixture(CtpFile file, VerificationReport report, byte[] bytes) {
            this.file = file;
            this.report = report;
            this.bytes = bytes;
        }
    }

    static SummaryFixture buildVerifiedFixture(Path tmp) throws Exception {
        KeyPair kp = CtpFixture.newKeyPair();
        CtpWitnessProof proof =
                CtpFixture.buildSignedProof(kp, fill((byte) 0x42), "test", "test/producer", 5);
        byte[] bytes = CtpFixture.frame(proof);
        Path owp = tmp.resolve("verified.ctp");
        Files.write(owp, bytes);
        CtpFile parsed = CtpFileReader.read(owp);
        VerificationReport report = CtpVerifier.verify(parsed);
        return new SummaryFixture(parsed, report, bytes);
    }

    static byte[] fill(byte b) {
        byte[] out = new byte[32];
        Arrays.fill(out, b);
        return out;
    }
}
