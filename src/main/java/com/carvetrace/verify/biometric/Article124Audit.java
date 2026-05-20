/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.biometric;

import com.carvetrace.protocol.ai.proto.BiometricMatchEvent;

/**
 * v0.3 alias for {@link BiometricMatchAudit}. Static-method delegate.
 *
 * <p><b>Nested-type compatibility note</b> : the {@link BiometricMatchAudit.Item} enum and {@link
 * BiometricMatchAudit.Finding} / {@link BiometricMatchAudit.Verdict} records live on the new class.
 * A v0.3 caller binding the result with the OLD nested-type reference must update to {@code
 * BiometricMatchAudit.Verdict}.
 *
 * <p>The "Article 12.4" regulatory anchor is preserved in the Javadoc of {@link
 * BiometricMatchAudit} + at runtime in {@code
 * FrameworkMapping.Article12Mapping.subsections_covered}.
 *
 * @deprecated since v0.4 ; use {@link BiometricMatchAudit} instead. Will be removed in v0.5 ({@code
 *     Sunset: 2027-01-01}).
 */
@Deprecated(since = "0.4.0", forRemoval = true)
public final class Article124Audit {

    private Article124Audit() {}

    /**
     * @see BiometricMatchAudit#audit
     */
    public static BiometricMatchAudit.Verdict audit(BiometricMatchEvent e) {
        return BiometricMatchAudit.audit(e);
    }
}
