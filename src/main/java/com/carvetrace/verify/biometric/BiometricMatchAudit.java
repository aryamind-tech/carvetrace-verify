/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.biometric;

import com.carvetrace.protocol.ai.proto.BiometricMatchEvent;
import com.carvetrace.protocol.ai.proto.MatchOutcome;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.verify.article12.classifier.EventTypeClassifier;
import com.carvetrace.verify.chain.ChainReferenceResolver;
import com.google.protobuf.ByteString;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * CARVETRACE.ARTICLE_12_2C_12_4.BIOMETRIC_MATCH — auditor for the 4 logging obligations Article
 * 12.4 imposes on high-risk biometric systems (Annex III §1(a)) :
 *
 * <ol>
 *   <li>(a) Period of each use captured — via {@code match_session_id} + {@code match_hlc}
 *   <li>(b) Reference database captured — via {@code reference_database_event_hash} + {@code
 *       reference_database_snapshot_hash}
 *   <li>(c) Input data captured — via {@code input_template_hash} + {@code input_capture_device_id}
 *   <li>(d) Human oversight involvement captured — via {@code decision_referenced_oversight} (when
 *       {@code outcome == AMBIGUOUS} or {@code final_decision == REQUIRES_OVERSIGHT})
 * </ol>
 *
 * <p>Plus privacy + Article 5 prohibition guardrails :
 *
 * <ul>
 *   <li>{@code input_template_hash} MUST be 32 bytes (SHA-256 of template). Refuse raw templates
 *       (longer / non-hash shapes).
 *   <li>{@code real_time_in_public == true} requires a documented Article 26 derogation (the proto
 *       can't enforce that, but the audit flags it).
 * </ul>
 */
public final class BiometricMatchAudit {

    private BiometricMatchAudit() {}

    public enum Item {
        PERIOD_OF_USE,
        REFERENCE_DATABASE,
        INPUT_DATA,
        HUMAN_OVERSIGHT,
        PRIVACY_TEMPLATE_HASH_SHAPE,
        REAL_TIME_PUBLIC_FLAG_DOCUMENTED,
    }

    public record Finding(Item item, boolean ok, String detail) {}

    public record Verdict(boolean ok, List<Finding> findings, String summary) {}

    /**
     * Audit a single {@link BiometricMatchEvent}. WIDTH-ONLY gate for Article 12.4(b) (reference
     * database). For full binding-gated coverage, use the chain-aware overload {@link
     * #auditWithChain(BiometricMatchEvent, Iterable, EventTypeClassifier)} which resolves {@code
     * reference_database_event_hash} against the chain via {@link ChainReferenceResolver} — same
     * shape Piece 1's OversightBindingVerifier uses.
     */
    public static Verdict audit(BiometricMatchEvent e) {
        return doAudit(e, null, null);
    }

    /**
     * CARVETRACE.FORGEABILITY Phase B (2026-06-04) — chain-aware audit. Article 12.4(b) coverage
     * (REFERENCE_DATABASE) is now gated on cryptographic resolution of {@code
     * reference_database_event_hash} against the chain : the referent MUST exist AND classify as
     * {@code "ai.dataset.reference"} via the supplied classifier (same single source of truth the
     * dashboard / coverage report use).
     *
     * <p>Presence-of-32-bytes is no longer sufficient ; a width-only-valid but chain-unresolved
     * reference is enumerated as a GAP, not coverage. Mirrors the shape Piece 1 uses for
     * oversight→inference binding.
     */
    public static Verdict auditWithChain(
            BiometricMatchEvent e, Iterable<CarveEvent> chain, EventTypeClassifier classifier) {
        return doAudit(e, chain, classifier);
    }

    private static Verdict doAudit(
            BiometricMatchEvent e, Iterable<CarveEvent> chain, EventTypeClassifier classifier) {
        List<Finding> findings = new ArrayList<>();

        // (a) Period of use captured.
        boolean periodOk = !e.getMatchSessionId().isEmpty() && e.getMatchHlc() > 0;
        findings.add(
                new Finding(
                        Item.PERIOD_OF_USE,
                        periodOk,
                        periodOk
                                ? "match_session_id + match_hlc populated"
                                : "match_session_id or match_hlc missing (period-of-use)"));

        // (b) Reference database captured. CARVETRACE.FORGEABILITY Phase B (2026-06-04) :
        // when a chain is supplied, ALSO resolve reference_database_event_hash against it
        // — presence-of-32-bytes is necessary but NOT sufficient. The referent MUST be an
        // ai.dataset.reference event on the same chain. When no chain is supplied, fall
        // back to the legacy width-only gate (the single-event constructor path).
        boolean refDbWidthOk =
                e.getReferenceDatabaseEventHash().size() == 32
                        && !e.getReferenceDatabaseId().isEmpty();
        if (!refDbWidthOk) {
            findings.add(
                    new Finding(
                            Item.REFERENCE_DATABASE,
                            false,
                            "reference_database_event_hash (32 bytes) or"
                                    + " reference_database_id missing (reference-database)"));
        } else if (chain == null) {
            findings.add(
                    new Finding(
                            Item.REFERENCE_DATABASE,
                            true,
                            "reference_database_event_hash + reference_database_id populated"
                                    + " (width-only — supply a chain for binding-gated resolution)"));
        } else {
            ByteString refHash = e.getReferenceDatabaseEventHash();
            EventHash refKey = new EventHash(refHash.toByteArray());
            // CARVETRACE.FORGEABILITY Phase B.1 (2026-06-04) — Article 12.4(b) claims the
            // dataset is captured AT MATCH TIME (the operator references a database that
            // exists when the match runs). Enforce temporal precedence : the
            // DatasetReferenceEvent must be registered BEFORE the match's match_hlc. The
            // match_hlc field is in the BiometricMatchEvent payload, which is inside the
            // canonical preimage, signed at write, verified post-Phase-A.
            ChainReferenceResolver.Outcome outcome =
                    ChainReferenceResolver.findReferentBefore(
                            chain,
                            classifier,
                            "ai.dataset.reference",
                            ev -> Arrays.equals(ev.hash().toByteArray(), refHash.toByteArray()),
                            e.getMatchHlc());
            if (outcome instanceof ChainReferenceResolver.Outcome.Bound) {
                findings.add(
                        new Finding(
                                Item.REFERENCE_DATABASE,
                                true,
                                "reference_database_event_hash "
                                        + refKey
                                        + " resolves to ai.dataset.reference on this chain"
                                        + " (registered before match_hlc)"));
            } else if (outcome instanceof ChainReferenceResolver.Outcome.Dangling) {
                findings.add(
                        new Finding(
                                Item.REFERENCE_DATABASE,
                                false,
                                "reference_database_event_hash "
                                        + refKey
                                        + " is not present on this chain (dangling binding)"
                                        + " — reference-database coverage GAP, not satisfied"));
            } else if (outcome instanceof ChainReferenceResolver.Outcome.WrongType wt) {
                findings.add(
                        new Finding(
                                Item.REFERENCE_DATABASE,
                                false,
                                "reference_database_event_hash "
                                        + refKey
                                        + " resolves to event of type '"
                                        + (wt.actualLabel().isEmpty()
                                                ? "(unknown)"
                                                : wt.actualLabel())
                                        + "', not ai.dataset.reference — reference-database"
                                        + " coverage GAP"));
            } else if (outcome instanceof ChainReferenceResolver.Outcome.OutOfOrder oo) {
                findings.add(
                        new Finding(
                                Item.REFERENCE_DATABASE,
                                false,
                                "reference_database_event_hash "
                                        + refKey
                                        + " resolves to ai.dataset.reference with hlc="
                                        + oo.referentHlc()
                                        + " — NOT BEFORE match_hlc="
                                        + oo.maxHlcExclusive()
                                        + " (dataset must be registered before the match it is"
                                        + " referenced by) — reference-database coverage GAP"));
            }
        }

        // (c) Input data captured.
        boolean inputOk = e.getInputTemplateHash().size() == 32 && !e.getInputModality().isEmpty();
        findings.add(
                new Finding(
                        Item.INPUT_DATA,
                        inputOk,
                        inputOk
                                ? "input_template_hash (32 bytes) + input_modality populated"
                                : "input_template_hash must be 32-byte SHA-256 ; modality required"
                                        + " (input-data-recorded)"));

        // (d) Human oversight when needed.
        boolean oversightExpected =
                e.getOutcome() == MatchOutcome.MATCH_OUTCOME_AMBIGUOUS
                        || "REQUIRES_OVERSIGHT".equals(e.getFinalDecision());
        boolean oversightOk = !oversightExpected || e.getDecisionReferencedOversight().size() == 32;
        findings.add(
                new Finding(
                        Item.HUMAN_OVERSIGHT,
                        oversightOk,
                        oversightOk
                                ? oversightExpected
                                        ? "AMBIGUOUS / REQUIRES_OVERSIGHT outcome → oversight"
                                                + " event hash present"
                                        : "n/a (outcome did not require oversight)"
                                : "outcome requires oversight but decision_referenced_oversight"
                                        + " is missing or wrong length"
                                        + " (oversight-bound-when-required)"));

        // Privacy : template hash shape.
        boolean privacyOk =
                e.getInputTemplateHash().size() == 0 || e.getInputTemplateHash().size() == 32;
        findings.add(
                new Finding(
                        Item.PRIVACY_TEMPLATE_HASH_SHAPE,
                        privacyOk,
                        privacyOk
                                ? "input_template_hash is empty or 32 bytes (privacy-by-design)"
                                : "input_template_hash size = "
                                        + e.getInputTemplateHash().size()
                                        + " — looks like a raw template, refusing on privacy grounds"));

        // Real-time-in-public flag — informational ; the audit flags but does not fail since the
        // operator may have a documented written derogation that lives outside the proto.
        boolean rtpOk = !e.getRealTimeInPublic(); // informational : default false is fine
        findings.add(
                new Finding(
                        Item.REAL_TIME_PUBLIC_FLAG_DOCUMENTED,
                        rtpOk,
                        rtpOk
                                ? "real_time_in_public = false (default)"
                                : "real_time_in_public = true — sensitive-capability flag set."
                                        + " Operator MUST document a written derogation"
                                        + " (out-of-proto)"));

        boolean allOk = findings.stream().allMatch(Finding::ok);
        String summary =
                allOk
                        ? "biometric-match-provenance obligations satisfied"
                        : findings.stream().filter(f -> !f.ok()).count()
                                + " biometric-match-provenance obligations failed";
        return new Verdict(allOk, findings, summary);
    }
}
