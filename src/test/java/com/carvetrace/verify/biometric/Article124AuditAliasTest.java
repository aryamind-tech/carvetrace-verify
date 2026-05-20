/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.biometric;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import com.carvetrace.protocol.ai.proto.BiometricMatchEvent;
import com.carvetrace.protocol.ai.proto.MatchOutcome;
import com.google.protobuf.ByteString;
import org.junit.jupiter.api.Test;

/** Operator patch P2.A — shim contract test for Article124Audit → BiometricMatchAudit rename. */
@SuppressWarnings({"deprecation", "removal"})
class Article124AuditAliasTest {

    @Test
    void article124_audit_delegates_to_biometric_match_audit() {
        BiometricMatchEvent event =
                BiometricMatchEvent.newBuilder()
                        .setMatchSessionId("test-session")
                        .setOutcome(MatchOutcome.MATCH_OUTCOME_MATCH_FOUND)
                        .setInputSubjectPseudonym(ByteString.copyFrom(new byte[] {1, 2, 3}))
                        .setInputTemplateHash(ByteString.copyFrom(new byte[32]))
                        .build();

        // Verdicts from old + new must be the same record (same fields + values).
        BiometricMatchAudit.Verdict viaNew = BiometricMatchAudit.audit(event);
        BiometricMatchAudit.Verdict viaOld = Article124Audit.audit(event);

        assertNotNull(viaNew);
        assertNotNull(viaOld);
        assertEquals(viaNew.ok(), viaOld.ok());
        assertEquals(viaNew.summary(), viaOld.summary());
        assertEquals(viaNew.findings().size(), viaOld.findings().size());
    }
}
