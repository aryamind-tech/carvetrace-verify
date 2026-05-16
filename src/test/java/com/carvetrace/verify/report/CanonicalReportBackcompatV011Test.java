/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.protocol.report.proto.EventManifestEntry;
import com.carvetrace.protocol.report.proto.HumanOversightReference;
import com.google.protobuf.ByteString;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * USER.REPORT.UPGRADE.V2 Phase 1 — backward-compat guard for the verifier.
 *
 * <p>A v0.1.1 report (no producer_id, no event_manifest, no oversight_references) MUST still verify
 * under the v0.1.2 verifier. Likewise, a v0.1.2 report whose new fields are populated MUST verify
 * because the AttestationSigner payload is SHA-256 of the deterministic-proto bytes — the new
 * fields are simply additional bytes in that hash input.
 */
class CanonicalReportBackcompatV011Test {

    private static KeyPair kp;
    private static byte[] fingerprint;

    @BeforeAll
    static void setup() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        kp = g.generateKeyPair();
        fingerprint = AttestationSigner.fingerprintOf(kp.getPublic());
    }

    @Test
    void v0_1_1_shaped_report_verifies_under_v0_1_2_verifier() throws Exception {
        // Build a report using ONLY the v0.1.1 setters — no v0.1.2 calls.
        CanonicalReport legacy =
                new CanonicalReportBuilder()
                        .generatedAtHlc(1715817600000L)
                        .verdict(CanonicalReport.Verdict.VERIFIED)
                        .carveDataSource("/var/lib/carvetrace/payments")
                        .externalSource("")
                        .sourceType("")
                        .period(1715731200000L, 1715817600000L)
                        .counts(100L, 100L, 100L)
                        .chainRoot(new byte[32])
                        .producerKeyFingerprint(fingerprint)
                        .build();
        // The new fields default to empty.
        assertEquals("", legacy.getProducerId());
        assertEquals(0, legacy.getEventManifestCount());
        assertEquals(0, legacy.getOversightReferencesCount());

        Attestation att =
                AttestationSigner.sign(
                        legacy, kp.getPrivate(), fingerprint, legacy.getGeneratedAtHlc());
        AttestationVerifier.Result res = AttestationVerifier.verify(legacy, att, kp.getPublic());
        assertTrue(res.ok(), () -> "v0.1.1 report MUST verify under v0.1.2 verifier: " + res);
    }

    @Test
    void v0_1_2_populated_report_verifies() throws Exception {
        EventManifestEntry e =
                EventManifestEntry.newBuilder()
                        .setEventHash(ByteString.copyFrom(new byte[32]))
                        .setEventType("ai.inference")
                        .setHlc(1715731201000L)
                        .setChainSeq(0)
                        .build();
        HumanOversightReference o =
                HumanOversightReference.newBuilder()
                        .setOversightEventHash(ByteString.copyFrom(new byte[32]))
                        .setReferencedEventHash(ByteString.copyFrom(new byte[32]))
                        .setAction("APPROVE")
                        .setRationale("ok")
                        .setOversightHlc(1715731300000L)
                        .build();
        CanonicalReport modern =
                new CanonicalReportBuilder()
                        .generatedAtHlc(1715817600000L)
                        .verdict(CanonicalReport.Verdict.VERIFIED)
                        .carveDataSource("/var/lib/carvetrace/payments")
                        .period(1715731200000L, 1715817600000L)
                        .counts(1L, 1L, 1L)
                        .chainRoot(new byte[32])
                        .producerKeyFingerprint(fingerprint)
                        .producerId("acme")
                        .producerDisplayName("Acme — Display")
                        .producerShardId(3)
                        .sourceName("postgres-prod")
                        .periodUtc("2026-05-15T00:00:00Z", "2026-05-15T23:59:59Z")
                        .generatedAtUtc("2026-05-16T00:05:00Z")
                        .eventManifest(java.util.List.of(e))
                        .oversightReferences(java.util.List.of(o))
                        .build();
        Attestation att =
                AttestationSigner.sign(
                        modern, kp.getPrivate(), fingerprint, modern.getGeneratedAtHlc());
        AttestationVerifier.Result res = AttestationVerifier.verify(modern, att, kp.getPublic());
        assertTrue(res.ok(), () -> "v0.1.2 populated report MUST verify: " + res);
    }
}
