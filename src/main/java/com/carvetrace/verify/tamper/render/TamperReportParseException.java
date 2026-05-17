/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tamper.render;

/**
 * Thrown by {@link RenderedTamperReportParser} when the input bytes cannot be parsed as any of the
 * supported tamper-report formats (HTML / PDF / Markdown / JSON) or when the embedded attestation
 * payload is missing / malformed.
 */
public class TamperReportParseException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public TamperReportParseException(String message) {
        super(message);
    }

    public TamperReportParseException(String message, Throwable cause) {
        super(message, cause);
    }
}
