/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.protocol.report.proto.EventManifestEntry;
import com.carvetrace.verify.MerkleTree;
import com.google.protobuf.ByteString;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * USER.REPORT.UPGRADE.V2 Phase 2 — tests for {@link RangeCompletenessVerifier}.
 *
 * <p>Each attack scenario (selective omission, head omission, tail omission, seq-range mismatch)
 * exercises a different one of the 4 checks the verifier evaluates. The legacy-report test pins the
 * v0.1.1 backward-compatibility behaviour : warn but accept.
 */
class RangeCompletenessVerifierTest {

    private static byte[] eventHash(int n) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(("evt-" + n).getBytes());
    }

    private static EventManifestEntry entry(int n, long chainSeq) throws Exception {
        return EventManifestEntry.newBuilder()
                .setEventHash(ByteString.copyFrom(eventHash(n)))
                .setEventType("ai.inference")
                .setHlc(1000L + chainSeq)
                .setChainSeq(chainSeq)
                .build();
    }

    private static CanonicalReport.Builder honestReport(int eventCount) throws Exception {
        // Generates a v0.1.2-shaped report committing to eventCount events starting at chain_seq 0.
        List<EventManifestEntry> manifest = new ArrayList<>();
        List<byte[]> leaves = new ArrayList<>();
        for (int i = 0; i < eventCount; i++) {
            EventManifestEntry e = entry(i, i);
            manifest.add(e);
            leaves.add(e.getEventHash().toByteArray());
        }
        byte[] root = MerkleTree.computeRoot(leaves);
        CanonicalReport.Builder b =
                CanonicalReport.newBuilder()
                        .setSchemaVersion("carvetrace.report.v1")
                        .setVerdict(CanonicalReport.Verdict.VERIFIED)
                        .setChainRoot(ByteString.copyFrom(eventHash(eventCount - 1)))
                        .setRangeMerkleRoot(ByteString.copyFrom(root))
                        .setRangeFirstSeq(0)
                        .setRangeLastSeq(eventCount - 1)
                        .setPreRangeChainHead(ByteString.copyFrom(new byte[32]))
                        .setPostRangeChainHead(ByteString.copyFrom(eventHash(eventCount - 1)));
        for (EventManifestEntry e : manifest) b.addEventManifest(e);
        return b;
    }

    @Test
    void honest_report_verifies() throws Exception {
        for (int n : new int[] {1, 2, 3, 7, 8, 16, 30}) {
            CanonicalReport r = honestReport(n).build();
            RangeCompletenessVerifier.Result res = RangeCompletenessVerifier.verify(r);
            assertTrue(res.ok(), () -> "honest report of size " + n + " must verify: " + res);
        }
    }

    @Test
    void legacy_v0_1_1_report_returns_not_asserted_warning() {
        // No range_merkle_root, no manifest — the v0.1.1 shape.
        CanonicalReport legacy =
                CanonicalReport.newBuilder()
                        .setSchemaVersion("carvetrace.report.v1")
                        .setVerdict(CanonicalReport.Verdict.VERIFIED)
                        .build();
        RangeCompletenessVerifier.Result res = RangeCompletenessVerifier.verify(legacy);
        assertEquals(RangeCompletenessVerifier.Verdict.NOT_ASSERTED, res.verdict());
        assertTrue(res.isWarning(), "legacy report MUST be a warning, not a fail");
        assertFalse(res.ok());
    }

    @Test
    void selective_omission_breaks_merkle_root() throws Exception {
        // Honest report of 30 events, attacker drops event #15.
        CanonicalReport.Builder honest = honestReport(30);
        CanonicalReport.Builder tampered = honest.clone();
        // Remove the entry at index 15 and renumber subsequent chain_seqs to look continuous.
        tampered.removeEventManifest(15);
        // Also fix the range cardinality so the attacker passes check 2.
        tampered.setRangeLastSeq(28);
        // Renumber the entries after 15 down by 1.
        for (int i = 15; i < tampered.getEventManifestCount(); i++) {
            EventManifestEntry old = tampered.getEventManifest(i);
            tampered.setEventManifest(i, old.toBuilder().setChainSeq(i).build());
        }
        // Also fix the post_range_chain_head to be the new last entry, so check 4 passes.
        tampered.setPostRangeChainHead(tampered.getEventManifest(28).getEventHash());
        // The Merkle root is committed against the 30-leaf tree — recomputing over 29 leaves
        // gives a different root, so check 1 fires.
        RangeCompletenessVerifier.Result res = RangeCompletenessVerifier.verify(tampered.build());
        assertEquals(
                RangeCompletenessVerifier.Verdict.MERKLE_ROOT_MISMATCH,
                res.verdict(),
                () -> "selective omission MUST be detected by Merkle root mismatch: " + res);
    }

    @Test
    void seq_range_gap_is_detected() throws Exception {
        // Honest report of 30 events, attacker drops event #15 but FORGETS to update
        // range_last_seq (still says 29). Check 2 fires.
        CanonicalReport.Builder tampered = honestReport(30);
        tampered.removeEventManifest(15);
        // Don't touch range_last_seq — cardinality mismatch.
        RangeCompletenessVerifier.Result res = RangeCompletenessVerifier.verify(tampered.build());
        assertEquals(
                RangeCompletenessVerifier.Verdict.SEQ_RANGE_CARDINALITY_MISMATCH, res.verdict());
    }

    @Test
    void tail_omission_detected_via_post_range_chain_head() throws Exception {
        // Attacker truncates the manifest at the end : keeps 29 events but lies about
        // post_range_chain_head being the original event #29's hash.
        CanonicalReport.Builder honest = honestReport(30);
        CanonicalReport.Builder tampered = honest.clone();
        tampered.removeEventManifest(29);
        // Try to pass check 2 by also updating range_last_seq.
        tampered.setRangeLastSeq(28);
        // BUT the attacker forgot to update post_range_chain_head (still pointing to event #29's
        // hash). Even if they DID update it, the Merkle root would mismatch — check 1 would fire.
        // The test here exercises check 4 specifically.
        RangeCompletenessVerifier.Result res = RangeCompletenessVerifier.verify(tampered.build());
        assertEquals(
                RangeCompletenessVerifier.Verdict.POST_RANGE_CHAIN_HEAD_MISMATCH, res.verdict());
    }

    @Test
    void head_omission_detected_via_first_seq_consistency() throws Exception {
        // Attacker drops the first event. They updated range_first_seq to 1 and renumbered chain
        // seqs starting at 1, but the FIRST manifest entry has chain_seq = 0 (forgot to update
        // it). Check 3 fires.
        // Easier scenario : honest report has range_first_seq=0, manifest[0].chain_seq=0. If
        // attacker drops the first event AND increases range_first_seq to 1, but leaves
        // manifest[0].chain_seq at the now-second event (chain_seq=1), then check 3 should pass.
        // We construct the failure case where the attacker lies about range_first_seq.
        CanonicalReport.Builder honest = honestReport(30);
        CanonicalReport.Builder tampered = honest.clone();
        // Attacker drops the genuinely-first event.
        tampered.removeEventManifest(0);
        tampered.setRangeFirstSeq(0); // LIE — should be 1 now ; manifest[0].chain_seq is 1.
        tampered.setRangeLastSeq(28); // patches check 2
        // Check 3 : manifest[0].chain_seq (=1) != range_first_seq (=0).
        RangeCompletenessVerifier.Result res = RangeCompletenessVerifier.verify(tampered.build());
        assertEquals(
                RangeCompletenessVerifier.Verdict.FIRST_SEQ_INTERNAL_INCONSISTENCY, res.verdict());
    }

    @Test
    void malformed_v0_1_2_report_with_manifest_but_no_root_is_rejected() throws Exception {
        // Defensive : a producer that populates event_manifest but forgets range_merkle_root.
        // We refuse rather than accept-with-warning, because v0.1.1 producers never populate
        // event_manifest at all.
        CanonicalReport.Builder b = honestReport(3);
        b.clearRangeMerkleRoot(); // attacker / buggy producer omits the commitment
        RangeCompletenessVerifier.Result res = RangeCompletenessVerifier.verify(b.build());
        assertEquals(
                RangeCompletenessVerifier.Verdict.MERKLE_ROOT_MISSING_WITH_MANIFEST, res.verdict());
    }

    @Test
    void substituted_event_breaks_merkle_root() throws Exception {
        // Attacker swaps event #5's hash for an arbitrary other hash but keeps everything else
        // consistent. The Merkle recomputation surfaces the substitution.
        CanonicalReport.Builder honest = honestReport(20);
        CanonicalReport.Builder tampered = honest.clone();
        EventManifestEntry forged =
                tampered.getEventManifest(5).toBuilder()
                        .setEventHash(
                                ByteString.copyFrom(
                                        MessageDigest.getInstance("SHA-256")
                                                .digest("forged".getBytes())))
                        .build();
        tampered.setEventManifest(5, forged);
        RangeCompletenessVerifier.Result res = RangeCompletenessVerifier.verify(tampered.build());
        assertEquals(RangeCompletenessVerifier.Verdict.MERKLE_ROOT_MISMATCH, res.verdict());
    }
}
