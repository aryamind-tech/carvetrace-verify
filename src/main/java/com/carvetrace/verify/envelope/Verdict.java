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

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * In-memory POJO representation of the verdict described by {@code CTP_EVIDENCE_DESIGN §3.1}. The
 * {@link VerdictJsonRenderer} serialises a {@code Verdict} to the cross-impl byte-identity JSON
 * surface; everything that is {@code null} or otherwise empty per the spec rules is omitted from
 * the JSON output (no {@code null} or empty-collection fields are emitted).
 */
public final class Verdict {

    /** Top-level verdict per §3.2. */
    public enum Result {
        VERIFIED,
        FAILED,
        WARNINGS
    }

    /** Per-check status per §3.2. */
    public enum CheckStatus {
        PASS,
        FAIL,
        SKIP
    }

    /** Failure attribution per §3.2 — present only when {@link Result#FAILED}. */
    public record Failure(String check, String reason, String attribution) {
        public Failure {
            Objects.requireNonNull(check, "check");
            Objects.requireNonNull(reason, "reason");
            Objects.requireNonNull(attribution, "attribution");
        }
    }

    /** TSA block per §3.2. */
    public static final class Tsa {
        public boolean present;
        public boolean verified;
        public String timestampUtc; // omitted when present == false
        public String authoritySubject; // omitted when present == false
        public boolean qualifiedEidas;
    }

    /** Signer block per §3.2. */
    public static final class Signer {
        public String leafSubjectDn;
        public boolean chainValid;
        public String chainTrustAnchor; // omitted when chainValid == false
        public boolean eidasQualified;
    }

    /** Multi-party block per §3.2. */
    public static final class MultiParty {
        public List<String> signersPresent = List.of();
        public int signersCount;
        public int thresholdRequired;
        public boolean thresholdMet;
        public boolean requiredRolesPresent;
    }

    /** AI-evidence block per §3.2. */
    public static final class AiEvidence {
        public int modelRegistrationsCount;
        public int inferenceEventsCount;
        public List<Model> models = List.of();

        public record Model(
                String modelId, String modelHashHex, String framework, String registeredAtUtc) {}
    }

    public Result result = Result.VERIFIED;
    public final Map<String, CheckStatus> checks = new LinkedHashMap<>();
    public Tsa tsa; // null when omitted
    public Signer signer; // null when omitted
    public MultiParty multiParty;
    public AiEvidence aiEvidence;
    public Failure failure; // null unless result == FAILED
}
