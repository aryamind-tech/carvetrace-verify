/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.operator;

import com.carvetrace.protocol.ai.proto.AiSessionEnded;
import com.carvetrace.protocol.ai.proto.AiSessionStarted;
import com.carvetrace.protocol.ai.proto.OperatorHandover;
import com.carvetrace.protocol.ai.proto.OperatorIdentity;
import com.carvetrace.protocol.ai.proto.OperatorType;
import java.util.ArrayList;
import java.util.List;

/**
 * CARVETRACE.ARTICLE_12_2A.OPERATOR_IDENTIFICATION — audits an {@link AiSessionStarted} / {@link
 * AiSessionEnded} pair (or fragments) for Article 12.2(a) coverage :
 *
 * <ul>
 *   <li>{@link Item#PERIOD_OF_USE} — both start and end HLCs populated (Article 12.2(a) text)
 *   <li>{@link Item#OPERATOR_PRESENT} — start carries an {@link OperatorIdentity} (Article 12.2(a)
 *       implicit obligation re-asserted by Article 16 + 26)
 *   <li>{@link Item#OPERATOR_PSEUDONYMIZED} — pseudonym is not a clear-text name / email (privacy
 *       guardrail)
 *   <li>{@link Item#OPERATOR_TYPE_DECLARED} — operator type ≠ UNSPECIFIED (auditor needs to know
 *       human vs department vs automated)
 *   <li>{@link Item#HANDOVERS_CONSISTENT} — every handover's from/to operator is non-empty, the
 *       chain {@code from₀ → … → final_operator} is internally consistent
 * </ul>
 *
 * <p>An absent operator is downgraded to a non-blocking finding when {@link
 * #auditPermissive(AiSessionStarted, AiSessionEnded)} is used (legacy sessions emitted before
 * operator identification was wired). Use {@link #audit(AiSessionStarted, AiSessionEnded)} to fail
 * any session missing operator identity.
 */
public final class OperatorSessionAudit {

    private OperatorSessionAudit() {}

    public enum Item {
        PERIOD_OF_USE,
        OPERATOR_PRESENT,
        OPERATOR_PSEUDONYMIZED,
        OPERATOR_TYPE_DECLARED,
        HANDOVERS_CONSISTENT,
    }

    public record Finding(Item item, boolean ok, String detail) {}

    public record Verdict(boolean ok, List<Finding> findings, String summary) {}

    /** Strict audit : fails if operator identity is missing. */
    public static Verdict audit(AiSessionStarted started, AiSessionEnded ended) {
        return doAudit(started, ended, true);
    }

    /** Permissive audit : warns but does not fail when operator is missing (legacy sessions). */
    public static Verdict auditPermissive(AiSessionStarted started, AiSessionEnded ended) {
        return doAudit(started, ended, false);
    }

    private static Verdict doAudit(AiSessionStarted started, AiSessionEnded ended, boolean strict) {
        List<Finding> findings = new ArrayList<>();

        boolean periodOk = started.getStartedHlc() > 0 && ended.getEndedHlc() > 0;
        findings.add(
                new Finding(
                        Item.PERIOD_OF_USE,
                        periodOk,
                        periodOk
                                ? "started_hlc + ended_hlc populated"
                                : "started_hlc or ended_hlc missing (Article 12.2(a))"));

        boolean operatorPresent = started.hasOperator();
        findings.add(
                new Finding(
                        Item.OPERATOR_PRESENT,
                        operatorPresent || !strict,
                        operatorPresent
                                ? "AiSessionStarted carries OperatorIdentity"
                                : strict
                                        ? "AiSessionStarted has no OperatorIdentity (Article"
                                                + " 12.2(a) implicit)"
                                        : "AiSessionStarted has no OperatorIdentity (warning ;"
                                                + " permissive mode)"));

        // Subsequent checks only meaningful when operator is present.
        if (operatorPresent) {
            OperatorIdentity op = started.getOperator();

            boolean pseudoOk =
                    !OperatorPseudonymizer.looksLikeClearTextPersonalIdentifier(
                            op.getOperatorPseudonym());
            findings.add(
                    new Finding(
                            Item.OPERATOR_PSEUDONYMIZED,
                            pseudoOk,
                            pseudoOk
                                    ? "operator_pseudonym is opaque (no PII leak)"
                                    : "operator_pseudonym '"
                                            + op.getOperatorPseudonym()
                                            + "' looks like a clear-text identifier — "
                                            + "refuse on privacy grounds (use"
                                            + " OperatorPseudonymizer)"));

            boolean typeOk = op.getType() != OperatorType.OPERATOR_TYPE_UNSPECIFIED;
            findings.add(
                    new Finding(
                            Item.OPERATOR_TYPE_DECLARED,
                            typeOk,
                            typeOk
                                    ? "operator type = " + op.getType().name()
                                    : "operator type = UNSPECIFIED — auditor needs human vs"
                                            + " department vs automated distinction"));
        } else {
            findings.add(
                    new Finding(Item.OPERATOR_PSEUDONYMIZED, true, "n/a (no operator present)"));
            findings.add(
                    new Finding(Item.OPERATOR_TYPE_DECLARED, true, "n/a (no operator present)"));
        }

        // Handover consistency.
        boolean handoversOk = true;
        StringBuilder handoverDetail = new StringBuilder();
        if (ended.getHandoversCount() > 0) {
            for (int i = 0; i < ended.getHandoversCount(); i++) {
                OperatorHandover h = ended.getHandovers(i);
                if (!h.hasFromOperator() || !h.hasToOperator()) {
                    handoversOk = false;
                    handoverDetail
                            .append("handover #")
                            .append(i)
                            .append(" missing from_operator or to_operator; ");
                }
                if (h.getHandoverHlc() < started.getStartedHlc()
                        || h.getHandoverHlc() > ended.getEndedHlc()) {
                    handoversOk = false;
                    handoverDetail
                            .append("handover #")
                            .append(i)
                            .append(" hlc outside session window; ");
                }
            }
            // Last handover's to_operator must match final_operator if present.
            OperatorHandover last = ended.getHandovers(ended.getHandoversCount() - 1);
            if (ended.hasFinalOperator()
                    && last.hasToOperator()
                    && !last.getToOperator().equals(ended.getFinalOperator())) {
                handoversOk = false;
                handoverDetail.append("last handover.to_operator != final_operator; ");
            }
        }
        findings.add(
                new Finding(
                        Item.HANDOVERS_CONSISTENT,
                        handoversOk,
                        handoversOk
                                ? ended.getHandoversCount() == 0
                                        ? "no handovers (n/a)"
                                        : ended.getHandoversCount() + " handovers consistent"
                                : "inconsistent handover chain: " + handoverDetail));

        boolean allOk = findings.stream().allMatch(Finding::ok);
        String summary =
                allOk
                        ? "Article 12.2(a) operator identification satisfied"
                        : findings.stream().filter(f -> !f.ok()).count()
                                + " Article 12.2(a) checks failed";
        return new Verdict(allOk, findings, summary);
    }
}
