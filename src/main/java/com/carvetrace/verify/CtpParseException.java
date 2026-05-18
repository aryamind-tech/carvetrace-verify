/*
 * Copyright (c) 2026 Aryamind SARL
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.carvetrace.verify;

/**
 * Raised by {@link CtpFileReader} when the on-disk frame layout is malformed. The {@link
 * #attribution()} field identifies the smallest unit at which the failure was detected ("file",
 * "header", "v", "h", "len", "protobuf", etc.) — exactly the attribution semantics that
 * CTP_SPECIFICATION §7 requires for {@code FAIL} reports.
 */
@Deprecated(since = "0.3", forRemoval = true)
public class CtpParseException extends Exception {

    private static final long serialVersionUID = 1L;

    private final String attribution;

    public CtpParseException(String message, String attribution) {
        super(message);
        this.attribution = attribution;
    }

    public CtpParseException(String message, String attribution, Throwable cause) {
        super(message, cause);
        this.attribution = attribution;
    }

    /** The CTP §7 attribution unit — for example {@code "header.h"} or {@code "ProofSubject"}. */
    public String attribution() {
        return attribution;
    }
}
