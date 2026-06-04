/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.operator;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.ai.proto.AiSessionEnded;
import com.carvetrace.protocol.ai.proto.AiSessionEvent;
import com.carvetrace.protocol.ai.proto.AiSessionStarted;
import com.carvetrace.protocol.ai.proto.EndReason;
import com.carvetrace.protocol.ai.proto.OperatorIdentity;
import com.carvetrace.protocol.ai.proto.OperatorType;
import com.carvetrace.protocol.chain.HashComputer;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.google.protobuf.ByteString;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * CARVETRACE.FORGEABILITY Phase D2 — pins the chain-resolved overload's three authentication-grade
 * invariants : SESSION_PAIR_RESOLVED, SESSION_PAIR_PRODUCER_MATCH, SESSION_PAIR_HLC_ORDER.
 */
class OperatorSessionAuditChainResolvedTest {

    private static byte[] fill32(byte b) {
        byte[] out = new byte[32];
        java.util.Arrays.fill(out, b);
        return out;
    }

    private static OperatorIdentity humanOperator() {
        return OperatorIdentity.newBuilder()
                .setType(OperatorType.OPERATOR_TYPE_HUMAN_INDIVIDUAL)
                .setOperatorPseudonym(
                        "a1b2c3d4e5f6a7b8a1b2c3d4e5f6a7b8a1b2c3d4e5f6a7b8a1b2c3d4e5f6a7b8")
                .setOperatorOrgId("acme-corp")
                .setOperatorDepartment("compliance")
                .setOperatorRole("DPO")
                .setAuthMethod("corporate_sso")
                .setOperatorKeyFingerprint(ByteString.copyFrom(new byte[32]))
                .build();
    }

    private static byte[] startedPayload(String sessionId) {
        return AiSessionEvent.newBuilder()
                .setStarted(
                        AiSessionStarted.newBuilder()
                                .setSessionId(sessionId)
                                .setModelId("model-v1")
                                .setStartedHlc(1000L)
                                .setOperator(humanOperator())
                                .build())
                .build()
                .toByteArray();
    }

    private static byte[] endedPayload(String sessionId) {
        return AiSessionEvent.newBuilder()
                .setEnded(
                        AiSessionEnded.newBuilder()
                                .setSessionId(sessionId)
                                .setReason(EndReason.NORMAL)
                                .setEndedHlc(2000L)
                                .build())
                .build()
                .toByteArray();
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
    void honest_chain_resolved_session_passes() {
        byte[] producerFp = fill32((byte) 0x11);
        CarveEvent start =
                buildEvent(
                        EventHash.GENESIS,
                        100L,
                        LifecycleSchemaHashes.AI_SESSION_EVENT,
                        producerFp,
                        startedPayload("sess-1"));
        CarveEvent end =
                buildEvent(
                        start.hash(),
                        200L,
                        LifecycleSchemaHashes.AI_SESSION_EVENT,
                        producerFp,
                        endedPayload("sess-1"));
        OperatorSessionAudit.Verdict v =
                OperatorSessionAudit.auditFromChain(List.of(start, end).iterator(), "sess-1", true);
        assertTrue(v.ok(), () -> v.summary() + " :: " + v.findings());
        // All three D2 invariants present and OK.
        assertTrue(
                v.findings().stream()
                        .anyMatch(
                                f ->
                                        f.item() == OperatorSessionAudit.Item.SESSION_PAIR_RESOLVED
                                                && f.ok()));
        assertTrue(
                v.findings().stream()
                        .anyMatch(
                                f ->
                                        f.item()
                                                        == OperatorSessionAudit.Item
                                                                .SESSION_PAIR_PRODUCER_MATCH
                                                && f.ok()));
        assertTrue(
                v.findings().stream()
                        .anyMatch(
                                f ->
                                        f.item() == OperatorSessionAudit.Item.SESSION_PAIR_HLC_ORDER
                                                && f.ok()));
    }

    @Test
    void missing_end_event_FAILS_resolution_loud() {
        byte[] producerFp = fill32((byte) 0x11);
        CarveEvent start =
                buildEvent(
                        EventHash.GENESIS,
                        100L,
                        LifecycleSchemaHashes.AI_SESSION_EVENT,
                        producerFp,
                        startedPayload("sess-1"));
        // No end event on the chain.
        OperatorSessionAudit.Verdict v =
                OperatorSessionAudit.auditFromChain(List.of(start).iterator(), "sess-1", true);
        assertFalse(v.ok());
        assertTrue(
                v.findings().stream()
                        .anyMatch(
                                f ->
                                        f.item() == OperatorSessionAudit.Item.SESSION_PAIR_RESOLVED
                                                && !f.ok()
                                                && f.detail().contains("ended=false")));
    }

    @Test
    void different_producers_signed_pair_FAILS_loud_with_impersonation_reason() {
        // THE D2 GAP-CLOSE PROOF : honest START from producer X, attacker-spliced END from
        // producer Y. Pre-D2 the file-pair audit accepted this silently ; post-D2 the
        // chain-resolved overload flags producer-fingerprint mismatch.
        byte[] honestProducerFp = fill32((byte) 0x11);
        byte[] attackerProducerFp = fill32((byte) 0xAA);
        CarveEvent start =
                buildEvent(
                        EventHash.GENESIS,
                        100L,
                        LifecycleSchemaHashes.AI_SESSION_EVENT,
                        honestProducerFp,
                        startedPayload("sess-1"));
        CarveEvent endSplicedByAttacker =
                buildEvent(
                        start.hash(),
                        200L,
                        LifecycleSchemaHashes.AI_SESSION_EVENT,
                        attackerProducerFp,
                        endedPayload("sess-1"));
        OperatorSessionAudit.Verdict v =
                OperatorSessionAudit.auditFromChain(
                        List.of(start, endSplicedByAttacker).iterator(), "sess-1", true);
        assertFalse(v.ok());
        OperatorSessionAudit.Finding mismatch =
                v.findings().stream()
                        .filter(
                                f ->
                                        f.item()
                                                == OperatorSessionAudit.Item
                                                        .SESSION_PAIR_PRODUCER_MATCH)
                        .findFirst()
                        .orElseThrow();
        assertFalse(mismatch.ok());
        assertTrue(
                mismatch.detail().contains("impersonation"),
                "reason MUST flag impersonation : " + mismatch.detail());
    }

    @Test
    void inverted_hlc_FAILS_loud() {
        // ended event chained BEFORE started event on the authenticated HLC axis — impossible
        // for an honest session.
        byte[] producerFp = fill32((byte) 0x11);
        CarveEvent endTooEarly =
                buildEvent(
                        EventHash.GENESIS,
                        50L, // earlier than start
                        LifecycleSchemaHashes.AI_SESSION_EVENT,
                        producerFp,
                        endedPayload("sess-1"));
        CarveEvent startLate =
                buildEvent(
                        endTooEarly.hash(),
                        100L,
                        LifecycleSchemaHashes.AI_SESSION_EVENT,
                        producerFp,
                        startedPayload("sess-1"));
        OperatorSessionAudit.Verdict v =
                OperatorSessionAudit.auditFromChain(
                        List.of(endTooEarly, startLate).iterator(), "sess-1", true);
        assertFalse(v.ok());
        assertTrue(
                v.findings().stream()
                        .anyMatch(
                                f ->
                                        f.item() == OperatorSessionAudit.Item.SESSION_PAIR_HLC_ORDER
                                                && !f.ok()));
    }

    @Test
    void chain_with_unrelated_session_does_not_resolve_target() {
        byte[] producerFp = fill32((byte) 0x11);
        CarveEvent start =
                buildEvent(
                        EventHash.GENESIS,
                        100L,
                        LifecycleSchemaHashes.AI_SESSION_EVENT,
                        producerFp,
                        startedPayload("sess-OTHER"));
        CarveEvent end =
                buildEvent(
                        start.hash(),
                        200L,
                        LifecycleSchemaHashes.AI_SESSION_EVENT,
                        producerFp,
                        endedPayload("sess-OTHER"));
        OperatorSessionAudit.Verdict v =
                OperatorSessionAudit.auditFromChain(
                        List.of(start, end).iterator(), "sess-WANTED", true);
        assertFalse(v.ok());
        assertTrue(
                v.findings().stream()
                        .anyMatch(
                                f ->
                                        f.item() == OperatorSessionAudit.Item.SESSION_PAIR_RESOLVED
                                                && !f.ok()));
    }

    @Test
    void non_session_events_on_chain_are_skipped_silently() {
        // Mix in a non-session event between start and end ; the chain walker must skip it
        // and resolve the pair correctly.
        byte[] producerFp = fill32((byte) 0x11);
        CarveEvent start =
                buildEvent(
                        EventHash.GENESIS,
                        100L,
                        LifecycleSchemaHashes.AI_SESSION_EVENT,
                        producerFp,
                        startedPayload("sess-1"));
        CarveEvent unrelated =
                buildEvent(
                        start.hash(),
                        150L,
                        new byte[32], // zero schema hash — not AI_SESSION_EVENT
                        producerFp,
                        "noise".getBytes());
        CarveEvent end =
                buildEvent(
                        unrelated.hash(),
                        200L,
                        LifecycleSchemaHashes.AI_SESSION_EVENT,
                        producerFp,
                        endedPayload("sess-1"));
        OperatorSessionAudit.Verdict v =
                OperatorSessionAudit.auditFromChain(
                        List.of(start, unrelated, end).iterator(), "sess-1", true);
        assertTrue(v.ok(), () -> v.summary() + " :: " + v.findings());
    }
}
