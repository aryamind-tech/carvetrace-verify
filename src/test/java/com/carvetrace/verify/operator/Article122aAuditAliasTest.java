/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.operator;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import com.carvetrace.protocol.ai.proto.AiSessionEnded;
import com.carvetrace.protocol.ai.proto.AiSessionStarted;
import org.junit.jupiter.api.Test;

/** Operator patch P2.A — shim contract test for Article122aAudit → OperatorSessionAudit rename. */
@SuppressWarnings({"deprecation", "removal"})
class Article122aAuditAliasTest {

    @Test
    void article122a_audit_delegates_to_operator_session_audit() {
        AiSessionStarted started =
                AiSessionStarted.newBuilder()
                        .setSessionId("test-session")
                        .setStartedHlc(1_700_000_000L)
                        .build();
        AiSessionEnded ended =
                AiSessionEnded.newBuilder()
                        .setSessionId("test-session")
                        .setEndedHlc(1_700_001_000L)
                        .build();

        OperatorSessionAudit.Verdict viaNewStrict = OperatorSessionAudit.audit(started, ended);
        OperatorSessionAudit.Verdict viaOldStrict = Article122aAudit.audit(started, ended);

        assertNotNull(viaNewStrict);
        assertNotNull(viaOldStrict);
        assertEquals(viaNewStrict.ok(), viaOldStrict.ok());
        assertEquals(viaNewStrict.summary(), viaOldStrict.summary());
    }

    @Test
    void article122a_audit_permissive_delegates_to_operator_session_audit_permissive() {
        AiSessionStarted started =
                AiSessionStarted.newBuilder()
                        .setSessionId("test-session")
                        .setStartedHlc(1_700_000_000L)
                        .build();
        AiSessionEnded ended =
                AiSessionEnded.newBuilder()
                        .setSessionId("test-session")
                        .setEndedHlc(1_700_001_000L)
                        .build();

        OperatorSessionAudit.Verdict viaNewPermissive =
                OperatorSessionAudit.auditPermissive(started, ended);
        OperatorSessionAudit.Verdict viaOldPermissive =
                Article122aAudit.auditPermissive(started, ended);

        assertEquals(viaNewPermissive.ok(), viaOldPermissive.ok());
    }
}
