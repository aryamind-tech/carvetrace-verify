/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv.render;

/**
 * Thrown by {@link RenderedAnnexIvSupplementParser} when the input bytes cannot be parsed as any of
 * the supported Annex IV supplement formats (HTML / PDF / Markdown / JSON) or when the embedded
 * supplement payload is missing / malformed.
 */
public class AnnexIvSupplementParseException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public AnnexIvSupplementParseException(String message) {
        super(message);
    }

    public AnnexIvSupplementParseException(String message, Throwable cause) {
        super(message, cause);
    }
}
