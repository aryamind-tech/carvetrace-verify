/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.operator;

import com.carvetrace.protocol.ai.proto.AiSessionEnded;
import com.carvetrace.protocol.ai.proto.AiSessionEvent;
import com.carvetrace.protocol.ai.proto.AiSessionStarted;
import com.carvetrace.protocol.ai.proto.OperatorHandover;
import com.carvetrace.protocol.ai.proto.OperatorIdentity;
import com.carvetrace.protocol.ai.proto.OperatorType;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.List;
import java.util.Objects;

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
        /**
         * CARVETRACE.FORGEABILITY Phase D2 — chain-resolved overload only : both halves of the
         * session pair (started + ended) were located on the chain by {@code session_id} and {@code
         * schema_hash == AI_SESSION_EVENT}.
         */
        SESSION_PAIR_RESOLVED,
        /**
         * CARVETRACE.FORGEABILITY Phase D2 — chain-resolved overload only : both halves of the
         * session pair were signed by the SAME producer key (envelope.producer_key_fingerprint).
         * Mismatch flags an impersonation attempt where an attacker tries to splice a forged END
         * onto an honest START.
         */
        SESSION_PAIR_PRODUCER_MATCH,
        /**
         * CARVETRACE.FORGEABILITY Phase D2 — chain-resolved overload only : the start event's
         * envelope HLC precedes the end event's envelope HLC (authenticated ordering on the chain).
         */
        SESSION_PAIR_HLC_ORDER,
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

    /**
     * CARVETRACE.FORGEABILITY Phase D2 (2026-06-04) — resolve the session start/end pair <em>from
     * the chain</em> rather than trusting a caller-paired set of files.
     *
     * <p><b>The gap this closes</b> — {@link #audit(AiSessionStarted, AiSessionEnded)} takes two
     * caller-provided proto blobs with no cross-check that they actually belong to the same
     * chain-signed session. An attacker can pair an honest {@code AiSessionStarted} from producer X
     * with an unrelated/forged {@code AiSessionEnded} (either from a different producer, or crafted
     * with the same {@code session_id} but not signed in the chain). All proto-level checks pass
     * and the forgery is undetectable from the pure-proto audit alone.
     *
     * <p><b>The fix</b> — walk the chain, identify {@code AiSessionEvent} events via {@link
     * LifecycleSchemaHashes#AI_SESSION_EVENT}, match by {@code session_id}, and assert three
     * authentication-grade invariants <em>before</em> running the existing audit :
     *
     * <ol>
     *   <li>both halves are present on the chain (otherwise SESSION_PAIR_RESOLVED fails),
     *   <li>both envelopes share the same {@code producer_key_fingerprint} (otherwise
     *       SESSION_PAIR_PRODUCER_MATCH fails — flags an impersonation attempt),
     *   <li>the start event's envelope HLC precedes the end event's envelope HLC (otherwise
     *       SESSION_PAIR_HLC_ORDER fails — authenticated chain ordering).
     * </ol>
     *
     * <p>When all three authentication-grade checks pass, the resolved pair is fed to {@link
     * #doAudit} and the regular findings are appended. When any check fails, only the
     * authentication findings are reported (downstream proto-level checks are out-of-scope until
     * the pair is established).
     *
     * @param chain the events to walk, in order
     * @param sessionId the session_id to resolve
     * @param strict if {@code true}, fail when operator identity is missing ; if {@code false},
     *     emit a warning (mirrors {@link #audit} vs {@link #auditPermissive})
     */
    public static Verdict auditFromChain(
            Iterator<CarveEvent> chain, String sessionId, boolean strict) {
        Objects.requireNonNull(chain, "chain");
        Objects.requireNonNull(sessionId, "sessionId");

        AiSessionStarted resolvedStarted = null;
        AiSessionEnded resolvedEnded = null;
        byte[] startedProducerFp = null;
        byte[] endedProducerFp = null;
        long startedHlc = -1;
        long endedHlc = -1;

        while (chain.hasNext()) {
            CarveEvent e = chain.next();
            if (e == null) continue;
            if (!Arrays.equals(e.schemaHash(), LifecycleSchemaHashes.AI_SESSION_EVENT)) {
                continue;
            }
            AiSessionEvent evt;
            try {
                evt = AiSessionEvent.parseFrom(e.payload());
            } catch (Exception parseErr) {
                continue;
            }
            switch (evt.getEventCase()) {
                case STARTED -> {
                    AiSessionStarted s = evt.getStarted();
                    if (sessionId.equals(s.getSessionId()) && resolvedStarted == null) {
                        resolvedStarted = s;
                        startedProducerFp = e.producerKeyFingerprint();
                        startedHlc = e.hlc();
                    }
                }
                case ENDED -> {
                    AiSessionEnded x = evt.getEnded();
                    if (sessionId.equals(x.getSessionId()) && resolvedEnded == null) {
                        resolvedEnded = x;
                        endedProducerFp = e.producerKeyFingerprint();
                        endedHlc = e.hlc();
                    }
                }
                default -> {
                    // EVENT_NOT_SET — skip
                }
            }
        }

        List<Finding> findings = new ArrayList<>();
        boolean bothFound = resolvedStarted != null && resolvedEnded != null;
        findings.add(
                new Finding(
                        Item.SESSION_PAIR_RESOLVED,
                        bothFound,
                        bothFound
                                ? "AiSessionStarted + AiSessionEnded for session_id='"
                                        + sessionId
                                        + "' both resolved from chain"
                                : "session_id='"
                                        + sessionId
                                        + "' did not resolve a complete pair on chain : started="
                                        + (resolvedStarted != null)
                                        + ", ended="
                                        + (resolvedEnded != null)));
        if (!bothFound) {
            return new Verdict(
                    false,
                    findings,
                    "session pair for session_id='" + sessionId + "' not fully resolved on chain");
        }

        boolean producerMatches = Arrays.equals(startedProducerFp, endedProducerFp);
        findings.add(
                new Finding(
                        Item.SESSION_PAIR_PRODUCER_MATCH,
                        producerMatches,
                        producerMatches
                                ? "start+end envelopes signed by same producer (fp="
                                        + hexShort(startedProducerFp)
                                        + ")"
                                : "start envelope producer_key_fingerprint="
                                        + hexShort(startedProducerFp)
                                        + " ≠ end envelope producer_key_fingerprint="
                                        + hexShort(endedProducerFp)
                                        + " — chain-spliced impersonation (different producers"
                                        + " signed the two halves of the session pair)"));

        boolean hlcOrdered = startedHlc < endedHlc;
        findings.add(
                new Finding(
                        Item.SESSION_PAIR_HLC_ORDER,
                        hlcOrdered,
                        hlcOrdered
                                ? "envelope HLC ordering : start("
                                        + startedHlc
                                        + ") < end("
                                        + endedHlc
                                        + ")"
                                : "envelope HLC ordering violated : start("
                                        + startedHlc
                                        + ") ≥ end("
                                        + endedHlc
                                        + ") — ended event chains BEFORE/at started event"));

        if (!producerMatches || !hlcOrdered) {
            return new Verdict(
                    false,
                    findings,
                    findings.stream().filter(f -> !f.ok()).count()
                            + " chain-resolution checks failed for session_id='"
                            + sessionId
                            + "'");
        }

        // Authentication-grade checks passed — run the underlying proto audit and append.
        Verdict inner = doAudit(resolvedStarted, resolvedEnded, strict);
        findings.addAll(inner.findings());
        boolean allOk = findings.stream().allMatch(Finding::ok);
        String summary =
                allOk
                        ? "operator-session-integrity satisfied (chain-resolved)"
                        : findings.stream().filter(f -> !f.ok()).count()
                                + " operator-session-integrity checks failed";
        return new Verdict(allOk, findings, summary);
    }

    private static String hexShort(byte[] b) {
        if (b == null) return "(null)";
        int n = Math.min(8, b.length);
        StringBuilder s = new StringBuilder(2 * n + 1);
        HexFormat hex = HexFormat.of();
        s.append(hex.formatHex(b, 0, n));
        if (b.length > n) s.append('…');
        return s.toString();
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
                                : "started_hlc or ended_hlc missing (operator-session-integrity)"));

        boolean operatorPresent = started.hasOperator();
        findings.add(
                new Finding(
                        Item.OPERATOR_PRESENT,
                        operatorPresent || !strict,
                        operatorPresent
                                ? "AiSessionStarted carries OperatorIdentity"
                                : strict
                                        ? "AiSessionStarted has no OperatorIdentity"
                                                + " (operator-session-integrity implicit)"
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
                        ? "operator-session-integrity satisfied"
                        : findings.stream().filter(f -> !f.ok()).count()
                                + " operator-session-integrity checks failed";
        return new Verdict(allOk, findings, summary);
    }
}
