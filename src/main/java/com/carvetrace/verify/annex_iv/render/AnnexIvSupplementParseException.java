/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv.render;

/**
 * v0.3 alias for {@link AiDecisionAuditParseException}. Preserves the public exception type so v0.3
 * catch blocks (e.g. {@code catch (AnnexIvSupplementParseException e)}) keep compiling. Empty
 * subclass — all constructors delegate to the renamed parent.
 *
 * @deprecated since v0.4 ; use {@link AiDecisionAuditParseException} instead. Will be removed in
 *     v0.5.
 */
@Deprecated(since = "0.4.0", forRemoval = true)
public class AnnexIvSupplementParseException extends AiDecisionAuditParseException {

    private static final long serialVersionUID = 1L;

    public AnnexIvSupplementParseException(String message) {
        super(message);
    }

    public AnnexIvSupplementParseException(String message, Throwable cause) {
        super(message, cause);
    }
}
