/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12.render;

/**
 * Thrown when {@link RenderedAiEvidenceCoverageReportParser} cannot locate or decode the embedded
 * coverage-report attestation block in the input bytes. Mirrors {@code
 * AiDecisionAuditParseException}.
 */
public final class AiEvidenceCoverageParseException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public AiEvidenceCoverageParseException(String message) {
        super(message);
    }

    public AiEvidenceCoverageParseException(String message, Throwable cause) {
        super(message, cause);
    }
}
