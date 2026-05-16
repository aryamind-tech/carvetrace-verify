/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tsa;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.report.proto.TsaAnchor;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * v0.2.9 — RECON_TAMPER_PROTECTIONS §5 finding 5: readAll silently swallowed parse errors. Confirm
 * the new structured surface names the offending files and increments the counter.
 */
class TsaAnchorServiceReadAllWithFailuresTest {

    private static TsaClient client() {
        return TsaClient.builder().addProvider("noop", "http://noop").build();
    }

    @Test
    void read_all_with_failures_returns_anchors_and_failures_separately(@TempDir Path tmp)
            throws Exception {
        TsaAnchor valid = TsaAnchor.newBuilder().setAnchorTimeHlc(100L).build();
        Files.write(tmp.resolve("anchor-100.tsaa"), valid.toByteArray());
        Files.write(tmp.resolve("anchor-200.tsaa"), new byte[] {0x00, 0x01, 0x02, 0x03});
        SimpleMeterRegistry mr = new SimpleMeterRegistry();
        TsaAnchorService svc = new TsaAnchorService(client(), () -> new byte[32], tmp, mr);
        TsaAnchorService.ReadResult r = svc.readAllWithFailures();
        assertEquals(1, r.anchors().size());
        assertEquals(100L, r.anchors().get(0).getAnchorTimeHlc());
        assertEquals(1, r.parseFailures().size());
        assertEquals("anchor-200.tsaa", r.parseFailures().get(0).path().getFileName().toString());
        assertEquals(
                1.0,
                mr.find("carvetrace_tsa_anchor_file_parse_failures_total").counter().count(),
                0.0);
    }

    @Test
    void read_all_legacy_method_returns_only_successful_anchors(@TempDir Path tmp)
            throws Exception {
        TsaAnchor valid = TsaAnchor.newBuilder().setAnchorTimeHlc(100L).build();
        Files.write(tmp.resolve("anchor-100.tsaa"), valid.toByteArray());
        Files.write(tmp.resolve("anchor-bad.tsaa"), new byte[] {0x77});
        SimpleMeterRegistry mr = new SimpleMeterRegistry();
        TsaAnchorService svc = new TsaAnchorService(client(), () -> new byte[32], tmp, mr);
        assertEquals(1, svc.readAll().size());
    }

    @Test
    void empty_directory_returns_empty(@TempDir Path tmp) throws Exception {
        SimpleMeterRegistry mr = new SimpleMeterRegistry();
        TsaAnchorService svc = new TsaAnchorService(client(), () -> new byte[32], tmp, mr);
        TsaAnchorService.ReadResult r = svc.readAllWithFailures();
        assertTrue(r.anchors().isEmpty());
        assertTrue(r.parseFailures().isEmpty());
    }
}
