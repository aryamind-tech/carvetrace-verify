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
package com.carvetrace.verify.biometric;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.ai.proto.BiometricMatchEvent;
import com.carvetrace.protocol.ai.proto.DatasetReferenceEvent;
import com.carvetrace.protocol.ai.proto.MatchOutcome;
import com.carvetrace.protocol.chain.HashComputer;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.verify.article12.classifier.EventTypeClassifier;
import com.google.protobuf.ByteString;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * CARVETRACE.FORGEABILITY Phase B — pins the chain-aware Article 12.4(b) gate : REFERENCE_DATABASE
 * is now COVERED only when {@code reference_database_event_hash} resolves to an {@code
 * ai.dataset.reference} event on the same chain (not just width-valid bytes).
 */
class BiometricMatchAuditChainAwareTest {

    private static final byte[] PRODUCER_KEY_FP = new byte[32];
    private static final byte[] EMPTY_SIG = new byte[0];

    private static CarveEvent buildEvent(
            EventHash parent, long hlc, byte[] schemaHash, byte[] payload) {
        EventHash hash =
                HashComputer.computeHash(
                        parent, hlc, schemaHash, PRODUCER_KEY_FP, payload, List.of());
        return new CarveEvent(
                hash,
                parent,
                hlc,
                schemaHash,
                PRODUCER_KEY_FP,
                payload,
                EMPTY_SIG,
                new ArrayList<>());
    }

    private static byte[] fill32(byte b) {
        byte[] out = new byte[32];
        java.util.Arrays.fill(out, b);
        return out;
    }

    private static BiometricMatchEvent biomatch(byte[] refHash) {
        return BiometricMatchEvent.newBuilder()
                .setMatchSessionId("s1")
                .setMatchHlc(1L)
                .setReferenceDatabaseEventHash(ByteString.copyFrom(refHash))
                .setReferenceDatabaseId("db-1")
                .setInputTemplateHash(ByteString.copyFrom(fill32((byte) 0x77)))
                .setInputModality("face")
                .setOutcome(MatchOutcome.MATCH_OUTCOME_MATCH_FOUND)
                .build();
    }

    @Test
    void reference_db_resolved_against_chain_is_covered() {
        DatasetReferenceEvent ds =
                DatasetReferenceEvent.newBuilder()
                        .setDatasetId("db-1")
                        .setDatasetHash(ByteString.copyFrom(fill32((byte) 0x55)))
                        .setDatasetRole("reference")
                        .build();
        CarveEvent dsEvent =
                buildEvent(
                        EventHash.GENESIS,
                        0,
                        LifecycleSchemaHashes.DATASET_REFERENCE,
                        ds.toByteArray());

        BiometricMatchEvent bm = biomatch(dsEvent.hash().toByteArray());
        BiometricMatchAudit.Verdict v =
                BiometricMatchAudit.auditWithChain(
                        bm, List.of(dsEvent), EventTypeClassifier.DEFAULT);
        boolean refDbOk =
                v.findings().stream()
                        .anyMatch(
                                f ->
                                        f.item() == BiometricMatchAudit.Item.REFERENCE_DATABASE
                                                && f.ok());
        assertTrue(
                refDbOk,
                "REFERENCE_DATABASE MUST be covered when reference_database_event_hash"
                        + " resolves to an ai.dataset.reference event on the chain");
    }

    @Test
    void reference_db_dangling_is_a_gap() {
        // chain has NO dataset reference ; reference_database_event_hash points at junk.
        byte[] dangling = fill32((byte) 0x99);
        BiometricMatchEvent bm = biomatch(dangling);
        BiometricMatchAudit.Verdict v =
                BiometricMatchAudit.auditWithChain(bm, List.of(), EventTypeClassifier.DEFAULT);
        BiometricMatchAudit.Finding refDb =
                v.findings().stream()
                        .filter(f -> f.item() == BiometricMatchAudit.Item.REFERENCE_DATABASE)
                        .findFirst()
                        .orElseThrow();
        assertFalse(
                refDb.ok(),
                "dangling reference_database_event_hash MUST surface as a 12.4(b) gap, not coverage");
        assertTrue(
                refDb.detail().contains("not present on this chain")
                        || refDb.detail().contains("dangling"),
                "detail MUST explain WHY : " + refDb.detail());
    }

    @Test
    void reference_db_registered_AFTER_match_is_a_GAP() {
        // CARVETRACE.FORGEABILITY Phase B.1 — Article 12.4(b) claims the dataset was
        // CAPTURED AT MATCH TIME. A DatasetReferenceEvent emitted with hlc=10 cannot
        // satisfy a BiometricMatchEvent whose match_hlc=5 — the dataset didn't exist at
        // the time of the match. Pre-B.1 the resolver returned Bound regardless of
        // ordering ; post-B.1 it returns OutOfOrder and the audit enumerates a gap.
        DatasetReferenceEvent ds =
                DatasetReferenceEvent.newBuilder()
                        .setDatasetId("db-1")
                        .setDatasetHash(ByteString.copyFrom(fill32((byte) 0x55)))
                        .setDatasetRole("reference")
                        .build();
        // Dataset reference at hlc=10 (after the match).
        CarveEvent dsEvent =
                buildEvent(
                        EventHash.GENESIS,
                        10,
                        LifecycleSchemaHashes.DATASET_REFERENCE,
                        ds.toByteArray());

        BiometricMatchEvent bm =
                BiometricMatchEvent.newBuilder()
                        .setMatchSessionId("s1")
                        .setMatchHlc(5L) // BEFORE the dataset reference's hlc=10
                        .setReferenceDatabaseEventHash(
                                ByteString.copyFrom(dsEvent.hash().toByteArray()))
                        .setReferenceDatabaseId("db-1")
                        .setInputTemplateHash(ByteString.copyFrom(fill32((byte) 0x77)))
                        .setInputModality("face")
                        .setOutcome(MatchOutcome.MATCH_OUTCOME_MATCH_FOUND)
                        .build();
        BiometricMatchAudit.Verdict v =
                BiometricMatchAudit.auditWithChain(
                        bm, List.of(dsEvent), EventTypeClassifier.DEFAULT);
        BiometricMatchAudit.Finding refDb =
                v.findings().stream()
                        .filter(f -> f.item() == BiometricMatchAudit.Item.REFERENCE_DATABASE)
                        .findFirst()
                        .orElseThrow();
        assertFalse(
                refDb.ok(), "dataset reference registered AFTER match_hlc MUST be a 12.4(b) gap");
        assertTrue(
                refDb.detail().contains("NOT BEFORE") && refDb.detail().contains("match_hlc"),
                "detail MUST name the ordering violation : " + refDb.detail());
    }

    @Test
    void reference_db_wrong_type_referent_is_a_gap() {
        // The referent EXISTS on the chain but is NOT a DatasetReferenceEvent — Article 12.4(b)
        // must NOT count it as covered.
        byte[] otherSchema = new byte[32];
        java.util.Arrays.fill(otherSchema, (byte) 0xEE);
        CarveEvent decoy = buildEvent(EventHash.GENESIS, 0, otherSchema, new byte[] {0x01, 0x02});

        BiometricMatchEvent bm = biomatch(decoy.hash().toByteArray());
        BiometricMatchAudit.Verdict v =
                BiometricMatchAudit.auditWithChain(bm, List.of(decoy), EventTypeClassifier.DEFAULT);
        BiometricMatchAudit.Finding refDb =
                v.findings().stream()
                        .filter(f -> f.item() == BiometricMatchAudit.Item.REFERENCE_DATABASE)
                        .findFirst()
                        .orElseThrow();
        assertFalse(refDb.ok(), "wrong-type referent MUST surface as a 12.4(b) gap, not coverage");
        assertTrue(
                refDb.detail().contains("not ai.dataset.reference"),
                "detail MUST name 'not ai.dataset.reference' : " + refDb.detail());
    }
}
