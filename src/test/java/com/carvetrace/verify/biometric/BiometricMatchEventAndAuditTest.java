/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.biometric;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.ai.proto.BiometricMatchEvent;
import com.carvetrace.protocol.ai.proto.MatchCandidate;
import com.carvetrace.protocol.ai.proto.MatchOutcome;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import org.junit.jupiter.api.Test;

class BiometricMatchEventAndAuditTest {

    private static BiometricMatchEvent.Builder honestMatch() {
        return BiometricMatchEvent.newBuilder()
                .setMatchSessionId("airport-gate-A12-2024-05-15T14:23:00")
                .setMatchHlc(1715817600000L)
                .setMatchPurpose("verification")
                .setModelId("face-matcher-v2")
                .setModelVersion("2.0.0")
                .setModelVersionHash(ByteString.copyFrom(new byte[32]))
                .setReferenceDatabaseEventHash(ByteString.copyFrom(new byte[32]))
                .setReferenceDatabaseId("schengen-watchlist-2024-Q1")
                .setReferenceDatabaseSnapshotHash(ByteString.copyFrom(new byte[32]))
                .setInputTemplateHash(ByteString.copyFrom(new byte[32]))
                .setInputModality("face")
                .setInputCaptureDeviceId("gate-cam-12")
                .setInputSubjectPseudonym(ByteString.copyFromUtf8("subj-pseudonym-abc"))
                .setOutcome(MatchOutcome.MATCH_OUTCOME_NO_MATCH)
                .setMatchThresholdUsed(0.85)
                .setFinalDecision("NO_MATCH")
                .setLegalBasis("Annex III §1(a)")
                .setOperatorPurpose("border control")
                .setHighRiskBiometric(true)
                .setRealTimeInPublic(false);
    }

    @Test
    void biometric_match_event_roundtrip() throws InvalidProtocolBufferException {
        BiometricMatchEvent e =
                honestMatch()
                        .setOutcome(MatchOutcome.MATCH_OUTCOME_MATCH_FOUND)
                        .setFinalDecision("MATCH_ACCEPTED")
                        .addCandidates(
                                MatchCandidate.newBuilder()
                                        .setCandidateSubjectPseudonym(
                                                ByteString.copyFromUtf8("cand-a"))
                                        .setMatchScore(0.94)
                                        .setRank(1)
                                        .setAboveThreshold(true)
                                        .build())
                        .build();
        BiometricMatchEvent decoded = BiometricMatchEvent.parseFrom(e.toByteArray());
        assertEquals(e, decoded);
        assertEquals(1, decoded.getCandidatesCount());
        assertEquals(0.94, decoded.getCandidates(0).getMatchScore(), 0.0);
    }

    @Test
    void honest_no_match_passes_article_124_audit() {
        BiometricMatchAudit.Verdict v = BiometricMatchAudit.audit(honestMatch().build());
        assertTrue(v.ok(), () -> "honest NO_MATCH must pass : " + v.summary());
    }

    @Test
    void honest_match_with_oversight_passes_audit() {
        BiometricMatchEvent e =
                honestMatch()
                        .setOutcome(MatchOutcome.MATCH_OUTCOME_AMBIGUOUS)
                        .setFinalDecision("REQUIRES_OVERSIGHT")
                        .setDecisionReferencedOversight(ByteString.copyFrom(new byte[32]))
                        .build();
        BiometricMatchAudit.Verdict v = BiometricMatchAudit.audit(e);
        assertTrue(v.ok(), () -> v.summary());
    }

    @Test
    void ambiguous_without_oversight_fails_audit() {
        BiometricMatchEvent e =
                honestMatch().setOutcome(MatchOutcome.MATCH_OUTCOME_AMBIGUOUS).build();
        BiometricMatchAudit.Verdict v = BiometricMatchAudit.audit(e);
        assertFalse(v.ok());
        assertTrue(
                v.findings().stream()
                        .anyMatch(
                                f ->
                                        f.item() == BiometricMatchAudit.Item.HUMAN_OVERSIGHT
                                                && !f.ok()),
                "oversight finding must fail when AMBIGUOUS lacks oversight reference");
    }

    @Test
    void missing_reference_database_fails_audit() {
        BiometricMatchEvent e = honestMatch().clearReferenceDatabaseId().build();
        BiometricMatchAudit.Verdict v = BiometricMatchAudit.audit(e);
        assertFalse(v.ok());
        assertTrue(
                v.findings().stream()
                        .anyMatch(
                                f ->
                                        f.item() == BiometricMatchAudit.Item.REFERENCE_DATABASE
                                                && !f.ok()));
    }

    @Test
    void raw_template_bytes_fail_privacy_check() {
        // Simulate attempt to store a non-hash template (1024 bytes).
        BiometricMatchEvent e =
                honestMatch().setInputTemplateHash(ByteString.copyFrom(new byte[1024])).build();
        BiometricMatchAudit.Verdict v = BiometricMatchAudit.audit(e);
        assertFalse(v.ok());
        assertTrue(
                v.findings().stream()
                        .anyMatch(
                                f ->
                                        f.item()
                                                        == BiometricMatchAudit.Item
                                                                .PRIVACY_TEMPLATE_HASH_SHAPE
                                                && !f.ok()));
    }

    @Test
    void real_time_in_public_flag_surfaces_warning() {
        BiometricMatchEvent e = honestMatch().setRealTimeInPublic(true).build();
        BiometricMatchAudit.Verdict v = BiometricMatchAudit.audit(e);
        // Real-time in public surfaces as a non-ok finding (operator must document Article 26
        // derogation outside the proto).
        assertFalse(v.ok());
        assertTrue(
                v.findings().stream()
                        .anyMatch(
                                f ->
                                        f.item()
                                                        == BiometricMatchAudit.Item
                                                                .REAL_TIME_PUBLIC_FLAG_DOCUMENTED
                                                && !f.ok()));
    }

    @Test
    void schema_hash_is_distinct_and_32_bytes() {
        byte[] h = LifecycleSchemaHashes.BIOMETRIC_MATCH;
        assertEquals(32, h.length);
        assertFalse(
                java.util.Arrays.equals(h, LifecycleSchemaHashes.BIAS_MONITORING),
                "BIOMETRIC_MATCH must differ from BIAS_MONITORING");
    }
}
