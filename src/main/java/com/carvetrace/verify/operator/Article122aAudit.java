/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.operator;

import com.carvetrace.protocol.ai.proto.AiSessionEnded;
import com.carvetrace.protocol.ai.proto.AiSessionStarted;

/**
 * v0.3 alias for {@link OperatorSessionAudit}. Static-method delegate.
 *
 * <p><b>Nested-type compatibility note</b> : the {@link OperatorSessionAudit.Item} enum and {@link
 * OperatorSessionAudit.Finding} / {@link OperatorSessionAudit.Verdict} records live on the new
 * class. A v0.3 caller binding the result with the OLD nested-type reference must update to {@code
 * OperatorSessionAudit.Verdict}.
 *
 * <p>The "Article 12.2(a)" regulatory anchor is preserved in the Javadoc of {@link
 * OperatorSessionAudit} + at runtime in {@code
 * FrameworkMapping.Article12Mapping.subsections_covered}.
 *
 * @deprecated since v0.4 ; use {@link OperatorSessionAudit} instead. Will be removed in v0.5
 *     ({@code Sunset: 2027-01-01}).
 */
@Deprecated(since = "0.4.0", forRemoval = true)
public final class Article122aAudit {

    private Article122aAudit() {}

    /**
     * @see OperatorSessionAudit#audit
     */
    public static OperatorSessionAudit.Verdict audit(
            AiSessionStarted started, AiSessionEnded ended) {
        return OperatorSessionAudit.audit(started, ended);
    }

    /**
     * @see OperatorSessionAudit#auditPermissive
     */
    public static OperatorSessionAudit.Verdict auditPermissive(
            AiSessionStarted started, AiSessionEnded ended) {
        return OperatorSessionAudit.auditPermissive(started, ended);
    }
}
