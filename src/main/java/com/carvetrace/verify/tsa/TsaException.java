/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tsa;

/** Checked exception thrown by {@link TsaClient}. */
public class TsaException extends Exception {
    private static final long serialVersionUID = 1L;

    public TsaException(String message) {
        super(message);
    }

    public TsaException(String message, Throwable cause) {
        super(message, cause);
    }
}
