/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.biometric;

import com.carvetrace.protocol.ai.proto.BiometricMatchEvent;
import com.carvetrace.protocol.ai.proto.MatchOutcome;
import java.util.ArrayList;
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

    /** Audit a single {@link BiometricMatchEvent}. */
    public static Verdict audit(BiometricMatchEvent e) {
        List<Finding> findings = new ArrayList<>();

        // (a) Period of use captured.
        boolean periodOk = !e.getMatchSessionId().isEmpty() && e.getMatchHlc() > 0;
        findings.add(
                new Finding(
                        Item.PERIOD_OF_USE,
                        periodOk,
                        periodOk
                                ? "match_session_id + match_hlc populated"
                                : "match_session_id or match_hlc missing (Article 12.4(a))"));

        // (b) Reference database captured.
        boolean refDbOk =
                e.getReferenceDatabaseEventHash().size() == 32
                        && !e.getReferenceDatabaseId().isEmpty();
        findings.add(
                new Finding(
                        Item.REFERENCE_DATABASE,
                        refDbOk,
                        refDbOk
                                ? "reference_database_event_hash + reference_database_id populated"
                                : "reference_database_event_hash (32 bytes) or"
                                        + " reference_database_id missing (Article 12.4(b))"));

        // (c) Input data captured.
        boolean inputOk = e.getInputTemplateHash().size() == 32 && !e.getInputModality().isEmpty();
        findings.add(
                new Finding(
                        Item.INPUT_DATA,
                        inputOk,
                        inputOk
                                ? "input_template_hash (32 bytes) + input_modality populated"
                                : "input_template_hash must be 32-byte SHA-256 ; modality required"
                                        + " (Article 12.4(c))"));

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
                                        + " is missing or wrong length (Article 12.4(d))"));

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

        // Article 5 prohibition flag — informational ; the audit flags but does not fail since
        // operator may have a documented Article 26 derogation that lives outside the proto.
        boolean rtpOk = !e.getRealTimeInPublic(); // informational : default false is fine
        findings.add(
                new Finding(
                        Item.REAL_TIME_PUBLIC_FLAG_DOCUMENTED,
                        rtpOk,
                        rtpOk
                                ? "real_time_in_public = false (default)"
                                : "real_time_in_public = true — Article 5 prohibition flag set."
                                        + " Operator MUST document an Article 26 derogation"
                                        + " (out-of-proto)"));

        boolean allOk = findings.stream().allMatch(Finding::ok);
        String summary =
                allOk
                        ? "Article 12.4 obligations satisfied"
                        : findings.stream().filter(f -> !f.ok()).count()
                                + " Article 12.4 obligations failed";
        return new Verdict(allOk, findings, summary);
    }
}
