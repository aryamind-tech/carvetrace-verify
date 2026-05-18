/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tsa.ots;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * Unit tests for {@link DefaultOtsService} — input validation, error paths, and the
 * "PENDING_BITCOIN_CONFIRMATION" honest-failure surface. The happy-path Bitcoin-upgrade
 * verification is exercised end-to-end in Phase 9/10 against a real OpenTimestamps proof once the
 * upstream calendar has bundled the digest into a block ; that flow is in {@code
 * docs/ots-e2e-test.md}, not in unit tests.
 */
class DefaultOtsServiceTest {

    private final OtsService svc = new DefaultOtsService();

    private static byte[] digest32() {
        byte[] d = new byte[32];
        for (int i = 0; i < 32; i++) d[i] = (byte) i;
        return d;
    }

    @Test
    void upgrade_rejects_short_digest() {
        OtsService.UpgradeOutcome out = svc.upgrade(new byte[10], new byte[16]);
        assertFalse(out.upgraded());
        assertEquals(0L, out.btcBlockHeight());
        assertEquals("invalid_digest_length", out.statusMessage());
    }

    @Test
    void upgrade_rejects_long_digest() {
        OtsService.UpgradeOutcome out = svc.upgrade(new byte[10], new byte[64]);
        assertFalse(out.upgraded());
        assertEquals("invalid_digest_length", out.statusMessage());
    }

    @Test
    void upgrade_reports_deserialize_failure_on_garbage_bytes() {
        // Random bytes don't form a valid Timestamp serialization. Service must surface a
        // deserialize_failed status, not crash and not silently succeed.
        byte[] garbage = new byte[] {0x01, 0x02, 0x03, 0x04, 0x05};
        OtsService.UpgradeOutcome out = svc.upgrade(garbage, digest32());
        assertFalse(out.upgraded());
        assertEquals(0L, out.btcBlockHeight());
        assertTrue(out.statusMessage().startsWith("deserialize_failed:"));
        // Original bytes round-tripped on failure so callers can store them back unchanged.
        assertArrayEquals(garbage, out.newProofBytes());
    }

    @Test
    void verify_rejects_short_digest() {
        OtsService.VerifyOutcome out = svc.verify(new byte[100], new byte[16]);
        assertFalse(out.bitcoinAnchored());
        assertEquals(0L, out.btcBlockHeight());
        assertEquals("invalid_digest_length", out.details());
    }

    @Test
    void verify_reports_deserialize_failure_on_garbage_bytes() {
        OtsService.VerifyOutcome out = svc.verify(new byte[] {0x01, 0x02}, digest32());
        assertFalse(out.bitcoinAnchored());
        assertTrue(out.details().startsWith("deserialize_failed:"));
    }

    @Test
    void upgrade_outcome_records_are_value_types() {
        OtsService.UpgradeOutcome a =
                new OtsService.UpgradeOutcome(new byte[0], false, 0L, 0L, "pending");
        OtsService.UpgradeOutcome b =
                new OtsService.UpgradeOutcome(new byte[0], false, 0L, 0L, "pending");
        assertEquals(a.upgraded(), b.upgraded());
        assertEquals(a.statusMessage(), b.statusMessage());
    }
}
