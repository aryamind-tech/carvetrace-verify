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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

class VerdictJsonRendererTest {

    private final VerdictJsonRenderer renderer = new VerdictJsonRenderer();

    /** Build the minimal "all skip" verdict — exercises the renderer's default output. */
    @Test
    void minimalVerdictBytes() {
        Verdict v = new Verdict();
        v.result = Verdict.Result.VERIFIED;
        v.checks.put("chain_integrity", Verdict.CheckStatus.PASS);
        v.checks.put("merkle_inclusion", Verdict.CheckStatus.PASS);
        v.checks.put("schema_references", Verdict.CheckStatus.PASS);
        v.checks.put("signatures_valid", Verdict.CheckStatus.PASS);
        v.checks.put("x509_chain_valid", Verdict.CheckStatus.SKIP);
        v.checks.put("tsa_valid", Verdict.CheckStatus.SKIP);
        String json = renderer.renderCompact(v);
        assertEquals(
                "{\"checks\":{\"chain_integrity\":\"PASS\",\"merkle_inclusion\":\"PASS\","
                        + "\"schema_references\":\"PASS\",\"signatures_valid\":\"PASS\","
                        + "\"tsa_valid\":\"SKIP\",\"x509_chain_valid\":\"SKIP\"},"
                        + "\"verdict\":\"VERIFIED\"}",
                json);
    }

    @Test
    void failedVerdictIncludesFailureBlockSortedAlphabetically() {
        Verdict v = new Verdict();
        v.result = Verdict.Result.FAILED;
        v.checks.put("chain_integrity", Verdict.CheckStatus.PASS);
        v.checks.put("merkle_inclusion", Verdict.CheckStatus.PASS);
        v.checks.put("schema_references", Verdict.CheckStatus.PASS);
        v.checks.put("signatures_valid", Verdict.CheckStatus.FAIL);
        v.checks.put("x509_chain_valid", Verdict.CheckStatus.SKIP);
        v.checks.put("tsa_valid", Verdict.CheckStatus.SKIP);
        v.failure =
                new Verdict.Failure(
                        "signatures_valid",
                        "ECDSA verification failed",
                        "CtpEnvelope.signatures[0].signature_value");
        String json = renderer.renderCompact(v);
        // 'failure' object's keys must be alphabetical: attribution, check, reason
        assertTrue(
                json.contains(
                        "\"failure\":{\"attribution\":\"CtpEnvelope.signatures[0].signature_value\","
                                + "\"check\":\"signatures_valid\","
                                + "\"reason\":\"ECDSA verification failed\"}"),
                "failure block keys not sorted alphabetically: " + json);
        // top-level keys: checks, failure, verdict — alphabetical
        int idxChecks = json.indexOf("\"checks\"");
        int idxFailure = json.indexOf("\"failure\"");
        int idxVerdict = json.indexOf("\"verdict\"");
        assertTrue(
                idxChecks < idxFailure && idxFailure < idxVerdict,
                "top-level keys not alphabetical: " + json);
    }

    @Test
    void fullVerdictWithAllOptionalBlocksAlphabeticallySorted() {
        Verdict v = new Verdict();
        v.result = Verdict.Result.VERIFIED;
        for (String c :
                List.of(
                        "chain_integrity",
                        "merkle_inclusion",
                        "schema_references",
                        "signatures_valid",
                        "tsa_valid",
                        "x509_chain_valid")) {
            v.checks.put(c, Verdict.CheckStatus.PASS);
        }
        Verdict.Tsa tsa = new Verdict.Tsa();
        tsa.present = true;
        tsa.verified = true;
        tsa.timestampUtc = "2026-05-12T14:32:18Z";
        tsa.authoritySubject = "cn=DigiCert Timestamp 2024,o=DigiCert Inc,c=US";
        tsa.qualifiedEidas = false;
        v.tsa = tsa;
        Verdict.Signer signer = new Verdict.Signer();
        signer.leafSubjectDn = "cn=Aryamind SARL,o=Aryamind,l=Casablanca,c=MA";
        signer.chainValid = true;
        signer.chainTrustAnchor = "cn=GlobalSign Root CA,o=GlobalSign nv-sa,c=BE";
        signer.eidasQualified = false;
        v.signer = signer;
        Verdict.MultiParty mp = new Verdict.MultiParty();
        mp.signersPresent = List.of("producer", "auditor");
        mp.signersCount = 2;
        mp.thresholdRequired = 2;
        mp.thresholdMet = true;
        mp.requiredRolesPresent = true;
        v.multiParty = mp;

        String json = renderer.renderCompact(v);
        // Top-level keys alphabetical: checks, multi_party, signer, tsa, verdict.
        // 'failure' absent because verified.
        int idxChecks = json.indexOf("\"checks\"");
        int idxMp = json.indexOf("\"multi_party\"");
        int idxSigner = json.indexOf("\"signer\"");
        int idxTsa = json.indexOf("\"tsa\"");
        int idxVerdict = json.indexOf("\"verdict\"");
        assertTrue(
                idxChecks < idxMp && idxMp < idxSigner && idxSigner < idxTsa && idxTsa < idxVerdict,
                "top-level keys not alphabetical: " + json);
        assertFalse(json.contains("\"failure\""), "verified verdict must not emit 'failure'");
        // TSA block keys alphabetical: authority_subject, present, qualified_eidas,
        // timestamp_utc, verified.
        int aSubj = json.indexOf("\"authority_subject\"");
        int present = json.indexOf("\"present\"", aSubj);
        int qEidas = json.indexOf("\"qualified_eidas\"", present);
        int tsUtc = json.indexOf("\"timestamp_utc\"", qEidas);
        int verified = json.indexOf("\"verified\"", tsUtc);
        assertTrue(
                aSubj > 0
                        && present > aSubj
                        && qEidas > present
                        && tsUtc > qEidas
                        && verified > tsUtc,
                "TSA block keys not alphabetical: " + json);
    }

    @Test
    void prettyModeIsNotCompactEqual() {
        Verdict v = new Verdict();
        v.checks.put("chain_integrity", Verdict.CheckStatus.PASS);
        String compact = renderer.renderCompact(v);
        String pretty = renderer.renderPretty(v);
        assertFalse(
                compact.equals(pretty), "pretty must differ from compact (indentation expected)");
        // Compact MUST have no whitespace inside the object braces.
        assertFalse(compact.contains(" "), "compact mode emitted whitespace: " + compact);
        assertFalse(compact.contains("\n"), "compact mode emitted newline: " + compact);
    }

    /**
     * Byte-identity reproducibility: calling render twice on the same verdict graph yields
     * identical bytes. Guards against accidental nondeterminism in Jackson configuration.
     */
    @Test
    void byteIdentityRepeatable() {
        Verdict v = new Verdict();
        v.result = Verdict.Result.WARNINGS;
        v.checks.put("chain_integrity", Verdict.CheckStatus.PASS);
        v.checks.put("merkle_inclusion", Verdict.CheckStatus.PASS);
        v.checks.put("schema_references", Verdict.CheckStatus.PASS);
        v.checks.put("signatures_valid", Verdict.CheckStatus.PASS);
        v.checks.put("tsa_valid", Verdict.CheckStatus.SKIP);
        v.checks.put("x509_chain_valid", Verdict.CheckStatus.SKIP);
        Verdict.Tsa tsa = new Verdict.Tsa();
        tsa.present = false;
        tsa.verified = false;
        tsa.qualifiedEidas = false;
        v.tsa = tsa;
        String a = renderer.renderCompact(v);
        String b = renderer.renderCompact(v);
        assertEquals(a, b, "renderer must be deterministic");
    }
}
