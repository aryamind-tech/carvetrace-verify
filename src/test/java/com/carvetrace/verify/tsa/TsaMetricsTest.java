/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tsa;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.io.IOException;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** v0.2.1 — assertions on TSA Micrometer instrumentation. */
class TsaMetricsTest {

    @Test
    void anchor_failure_counter_increments_when_no_providers_configured() {
        SimpleMeterRegistry registry = new SimpleMeterRegistry();
        TsaClient client =
                TsaClient.builder()
                        .addProvider("test-fail", "http://localhost:1") // unreachable on purpose
                        .timeout(java.time.Duration.ofMillis(50))
                        .meterRegistry(registry)
                        .build();

        assertThrows(
                TsaException.class,
                () -> client.requestToken(new byte[32]),
                "unreachable provider must trigger TsaException");

        Counter fail =
                registry.find("carvetrace_tsa_anchors_total")
                        .tag("provider", "test-fail")
                        .tag("status", "failure")
                        .counter();
        assertNotNull(fail, "failure counter must be registered");
        assertEquals(1.0, fail.count(), 1e-9);
    }

    @Test
    void anchor_age_gauge_is_infinite_before_first_anchor(@TempDir Path tmp) throws IOException {
        SimpleMeterRegistry registry = new SimpleMeterRegistry();
        TsaClient client =
                TsaClient.builder()
                        .addProvider("noop", "http://localhost:1")
                        .timeout(java.time.Duration.ofMillis(50))
                        .meterRegistry(registry)
                        .build();
        new TsaAnchorService(client, () -> new byte[32], tmp, registry);

        Gauge g = registry.find("carvetrace_tsa_anchor_age_seconds").gauge();
        assertNotNull(g, "anchor_age gauge must be registered");
        assertTrue(
                Double.isInfinite(g.value()),
                "age must be +Inf before any anchor; got " + g.value());
    }
}
