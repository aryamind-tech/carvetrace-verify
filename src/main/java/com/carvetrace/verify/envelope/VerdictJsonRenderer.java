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

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;

/**
 * Renders a {@link Verdict} to the cross-impl byte-identity JSON described in {@code
 * CTP_EVIDENCE_DESIGN §3}. Java is the canonical reference; Python and Rust verifiers in Slices C+
 * diff their output against this renderer's bytes.
 *
 * <p>Key invariants per §3.5:
 *
 * <ul>
 *   <li>Keys are sorted alphabetically at every nesting level — achieved by building the entire
 *       tree as nested {@link TreeMap}s and enabling {@link
 *       SerializationFeature#ORDER_MAP_ENTRIES_BY_KEYS} on the Jackson mapper. {@code TreeMap}
 *       iteration order is already alphabetical; the Jackson flag is a belt-and-braces guard
 *       against accidental {@code HashMap}/{@code LinkedHashMap} substitution in maintenance.
 *   <li>No trailing newline.
 *   <li>UTF-8 encoding (Jackson default for {@code writeValueAsString} + {@code getBytes(UTF_8)}).
 *   <li>{@code null} is never emitted — every empty / absent field is OMITTED from the object.
 *   <li>Default mode is compact (no whitespace). The {@code pretty} variant uses 2-space
 *       indentation for UI rendering ONLY; the cross-impl harness compares the compact form.
 * </ul>
 */
public final class VerdictJsonRenderer {

    private final ObjectMapper compactMapper;
    private final ObjectMapper prettyMapper;

    public VerdictJsonRenderer() {
        this.compactMapper = newMapper(/* pretty= */ false);
        this.prettyMapper = newMapper(/* pretty= */ true);
    }

    private static ObjectMapper newMapper(boolean pretty) {
        ObjectMapper m = new ObjectMapper();
        m.configure(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS, true);
        if (pretty) {
            m.configure(SerializationFeature.INDENT_OUTPUT, true);
        }
        return m;
    }

    /** Render to compact JSON (no whitespace, sorted keys). Cross-impl byte-identity target. */
    public String renderCompact(Verdict verdict) {
        Objects.requireNonNull(verdict, "verdict");
        try {
            return compactMapper.writeValueAsString(buildTree(verdict));
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Jackson failed on a Verdict POJO", e);
        }
    }

    /** Render to pretty JSON (2-space indented). UI-only — NOT cross-impl byte-identical. */
    public String renderPretty(Verdict verdict) {
        Objects.requireNonNull(verdict, "verdict");
        try {
            return prettyMapper.writeValueAsString(buildTree(verdict));
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Jackson failed on a Verdict POJO", e);
        }
    }

    private Map<String, Object> buildTree(Verdict v) {
        TreeMap<String, Object> root = new TreeMap<>();
        root.put("verdict", v.result.name());

        TreeMap<String, Object> checks = new TreeMap<>();
        for (Map.Entry<String, Verdict.CheckStatus> e : v.checks.entrySet()) {
            checks.put(e.getKey(), e.getValue().name());
        }
        root.put("checks", checks);

        if (v.tsa != null) {
            TreeMap<String, Object> tsa = new TreeMap<>();
            tsa.put("present", v.tsa.present);
            tsa.put("verified", v.tsa.verified);
            if (v.tsa.present) {
                if (v.tsa.timestampUtc != null) tsa.put("timestamp_utc", v.tsa.timestampUtc);
                if (v.tsa.authoritySubject != null) {
                    tsa.put("authority_subject", v.tsa.authoritySubject);
                }
            }
            tsa.put("qualified_eidas", v.tsa.qualifiedEidas);
            root.put("tsa", tsa);
        }
        if (v.signer != null) {
            TreeMap<String, Object> signer = new TreeMap<>();
            if (v.signer.leafSubjectDn != null) {
                signer.put("leaf_subject_dn", v.signer.leafSubjectDn);
            }
            signer.put("chain_valid", v.signer.chainValid);
            if (v.signer.chainValid && v.signer.chainTrustAnchor != null) {
                signer.put("chain_trust_anchor", v.signer.chainTrustAnchor);
            }
            signer.put("eidas_qualified", v.signer.eidasQualified);
            root.put("signer", signer);
        }
        if (v.multiParty != null) {
            TreeMap<String, Object> mp = new TreeMap<>();
            mp.put("signers_present", new ArrayList<>(v.multiParty.signersPresent));
            mp.put("signers_count", v.multiParty.signersCount);
            mp.put("threshold_required", v.multiParty.thresholdRequired);
            mp.put("threshold_met", v.multiParty.thresholdMet);
            mp.put("required_roles_present", v.multiParty.requiredRolesPresent);
            root.put("multi_party", mp);
        }
        if (v.aiEvidence != null) {
            TreeMap<String, Object> ai = new TreeMap<>();
            ai.put("model_registrations_count", v.aiEvidence.modelRegistrationsCount);
            ai.put("inference_events_count", v.aiEvidence.inferenceEventsCount);
            if (!v.aiEvidence.models.isEmpty()) {
                List<Map<String, Object>> mods = new ArrayList<>(v.aiEvidence.models.size());
                for (Verdict.AiEvidence.Model m : v.aiEvidence.models) {
                    TreeMap<String, Object> mn = new TreeMap<>();
                    if (m.framework() != null) mn.put("framework", m.framework());
                    if (m.modelHashHex() != null) mn.put("model_hash_hex", m.modelHashHex());
                    if (m.modelId() != null) mn.put("model_id", m.modelId());
                    if (m.registeredAtUtc() != null) {
                        mn.put("registered_at_utc", m.registeredAtUtc());
                    }
                    mods.add(mn);
                }
                ai.put("models", mods);
            }
            root.put("ai_evidence", ai);
        }
        if (v.failure != null) {
            TreeMap<String, Object> failure = new TreeMap<>();
            failure.put("attribution", v.failure.attribution());
            failure.put("check", v.failure.check());
            failure.put("reason", v.failure.reason());
            root.put("failure", failure);
        }
        return root;
    }
}
