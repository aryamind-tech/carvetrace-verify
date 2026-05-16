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

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Instant;
import org.junit.jupiter.api.Test;

class IsoUtcInstantsTest {

    @Test
    void epochSecondZero() {
        assertEquals("1970-01-01T00:00:00Z", IsoUtcInstants.format(Instant.EPOCH));
    }

    @Test
    void fractionalSecondsAreTruncatedNotRounded() {
        // 0.999s should truncate to .000, not round up to next second
        Instant almostNextSecond = Instant.ofEpochSecond(1_700_000_000L, 999_000_000L);
        assertEquals("2023-11-14T22:13:20Z", IsoUtcInstants.format(almostNextSecond));
    }

    @Test
    void designDocExampleTimestamp() {
        // Matches the §3.1 schema example "2026-05-12T14:32:18Z"
        Instant t = Instant.parse("2026-05-12T14:32:18.123456Z");
        assertEquals("2026-05-12T14:32:18Z", IsoUtcInstants.format(t));
    }

    @Test
    void farFutureBeyond2038() {
        // Beyond int32 epoch boundary — make sure formatter doesn't overflow.
        Instant t = Instant.parse("2222-02-22T22:22:22Z");
        assertEquals("2222-02-22T22:22:22Z", IsoUtcInstants.format(t));
    }
}
