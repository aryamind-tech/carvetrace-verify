/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.operator;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.ai.proto.AiSessionEnded;
import com.carvetrace.protocol.ai.proto.AiSessionStarted;
import com.carvetrace.protocol.ai.proto.EndReason;
import com.carvetrace.protocol.ai.proto.OperatorHandover;
import com.carvetrace.protocol.ai.proto.OperatorIdentity;
import com.carvetrace.protocol.ai.proto.OperatorType;
import com.google.protobuf.ByteString;
import org.junit.jupiter.api.Test;

class OperatorSessionAuditTest {

    private static OperatorIdentity validHumanOperator() {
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

    private static AiSessionStarted.Builder startedWith(OperatorIdentity op) {
        AiSessionStarted.Builder b =
                AiSessionStarted.newBuilder()
                        .setSessionId("sess-1")
                        .setModelId("model-v1")
                        .setStartedHlc(1000L);
        if (op != null) b.setOperator(op);
        return b;
    }

    private static AiSessionEnded.Builder endedAt(long hlc) {
        return AiSessionEnded.newBuilder()
                .setSessionId("sess-1")
                .setReason(EndReason.NORMAL)
                .setEndedHlc(hlc);
    }

    @Test
    void honest_session_with_human_operator_passes() {
        OperatorSessionAudit.Verdict v =
                OperatorSessionAudit.audit(
                        startedWith(validHumanOperator()).build(), endedAt(2000L).build());
        assertTrue(v.ok(), () -> v.summary());
    }

    @Test
    void missing_operator_fails_strict_audit() {
        OperatorSessionAudit.Verdict v =
                OperatorSessionAudit.audit(startedWith(null).build(), endedAt(2000L).build());
        assertFalse(v.ok());
        assertTrue(
                v.findings().stream()
                        .anyMatch(
                                f ->
                                        f.item() == OperatorSessionAudit.Item.OPERATOR_PRESENT
                                                && !f.ok()));
    }

    @Test
    void missing_operator_passes_permissive_audit() {
        OperatorSessionAudit.Verdict v =
                OperatorSessionAudit.auditPermissive(
                        startedWith(null).build(), endedAt(2000L).build());
        assertTrue(v.ok(), () -> v.summary());
    }

    @Test
    void clear_text_email_pseudonym_fails_privacy_check() {
        OperatorIdentity leaky =
                validHumanOperator().toBuilder().setOperatorPseudonym("alice@example.com").build();
        OperatorSessionAudit.Verdict v =
                OperatorSessionAudit.audit(startedWith(leaky).build(), endedAt(2000L).build());
        assertFalse(v.ok());
        assertTrue(
                v.findings().stream()
                        .anyMatch(
                                f ->
                                        f.item() == OperatorSessionAudit.Item.OPERATOR_PSEUDONYMIZED
                                                && !f.ok()));
    }

    @Test
    void unspecified_operator_type_fails() {
        OperatorIdentity weak =
                validHumanOperator().toBuilder()
                        .setType(OperatorType.OPERATOR_TYPE_UNSPECIFIED)
                        .build();
        OperatorSessionAudit.Verdict v =
                OperatorSessionAudit.audit(startedWith(weak).build(), endedAt(2000L).build());
        assertFalse(v.ok());
        assertTrue(
                v.findings().stream()
                        .anyMatch(
                                f ->
                                        f.item() == OperatorSessionAudit.Item.OPERATOR_TYPE_DECLARED
                                                && !f.ok()));
    }

    @Test
    void missing_hlc_fails_period_check() {
        AiSessionEnded zeroEnd = endedAt(0L).build();
        OperatorSessionAudit.Verdict v =
                OperatorSessionAudit.audit(startedWith(validHumanOperator()).build(), zeroEnd);
        assertFalse(v.ok());
        assertTrue(
                v.findings().stream()
                        .anyMatch(
                                f ->
                                        f.item() == OperatorSessionAudit.Item.PERIOD_OF_USE
                                                && !f.ok()));
    }

    @Test
    void honest_handover_chain_passes() {
        OperatorIdentity a = validHumanOperator();
        OperatorIdentity b =
                validHumanOperator().toBuilder()
                        .setOperatorPseudonym(
                                "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
                        .setOperatorRole("On-call")
                        .build();
        AiSessionEnded ended =
                endedAt(2000L)
                        .setFinalOperator(b)
                        .addHandovers(
                                OperatorHandover.newBuilder()
                                        .setHandoverHlc(1500L)
                                        .setFromOperator(a)
                                        .setToOperator(b)
                                        .setReason("shift_change")
                                        .build())
                        .build();
        OperatorSessionAudit.Verdict v = OperatorSessionAudit.audit(startedWith(a).build(), ended);
        assertTrue(v.ok(), () -> v.summary());
    }

    @Test
    void handover_outside_session_window_fails() {
        OperatorIdentity a = validHumanOperator();
        AiSessionEnded ended =
                endedAt(2000L)
                        .setFinalOperator(a)
                        .addHandovers(
                                OperatorHandover.newBuilder()
                                        .setHandoverHlc(5000L) // after session end
                                        .setFromOperator(a)
                                        .setToOperator(a)
                                        .build())
                        .build();
        OperatorSessionAudit.Verdict v = OperatorSessionAudit.audit(startedWith(a).build(), ended);
        assertFalse(v.ok());
        assertTrue(
                v.findings().stream()
                        .anyMatch(
                                f ->
                                        f.item() == OperatorSessionAudit.Item.HANDOVERS_CONSISTENT
                                                && !f.ok()));
    }

    @Test
    void final_operator_mismatch_fails() {
        OperatorIdentity a = validHumanOperator();
        OperatorIdentity b =
                validHumanOperator().toBuilder()
                        .setOperatorPseudonym(
                                "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
                        .setOperatorRole("On-call")
                        .build();
        OperatorIdentity c =
                validHumanOperator().toBuilder()
                        .setOperatorPseudonym(
                                "cafebabecafebabecafebabecafebabecafebabecafebabecafebabecafebabe")
                        .setOperatorRole("Manager")
                        .build();
        AiSessionEnded ended =
                endedAt(2000L)
                        .setFinalOperator(c) // says "c" but last handover hands to "b"
                        .addHandovers(
                                OperatorHandover.newBuilder()
                                        .setHandoverHlc(1500L)
                                        .setFromOperator(a)
                                        .setToOperator(b)
                                        .build())
                        .build();
        OperatorSessionAudit.Verdict v = OperatorSessionAudit.audit(startedWith(a).build(), ended);
        assertFalse(v.ok());
        assertTrue(
                v.findings().stream()
                        .anyMatch(
                                f ->
                                        f.item() == OperatorSessionAudit.Item.HANDOVERS_CONSISTENT
                                                && !f.ok()));
    }
}
