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
package com.carvetrace.verify.envelope;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.Objects;

/**
 * Cross-impl-critical timestamp formatting per {@code CTP_EVIDENCE_DESIGN §3.3}. Every {@code
 * *_utc} field in the verdict JSON MUST flow through this helper so Java, Python and Rust verifiers
 * emit byte-identical timestamps for the same instant.
 *
 * <p>Rule: {@code YYYY-MM-DDTHH:MM:SSZ}, no fractional seconds, no timezone offset other than
 * {@code Z}. Sub-second components are truncated (not rounded).
 */
public final class IsoUtcInstants {

    private static final DateTimeFormatter FORMATTER =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC);

    private IsoUtcInstants() {}

    /** Format {@code instant} per §3.3 of the evidence design doc. */
    public static String format(Instant instant) {
        Objects.requireNonNull(instant, "instant");
        return FORMATTER.format(instant.truncatedTo(ChronoUnit.SECONDS));
    }
}
