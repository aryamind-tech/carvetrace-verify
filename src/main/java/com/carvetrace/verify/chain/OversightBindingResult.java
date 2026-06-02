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
package com.carvetrace.verify.chain;

/**
 * Outcome of {@link OversightBindingVerifier#verify}. Mirrors the {@link ChainVerificationResult}
 * shape : either every {@code HumanOversightEvent} on the chain provably binds to an {@code
 * ai.inference} referent ({@link Verified}, with the count of oversight events checked) or the
 * first bad binding is reported ({@link Failed}, with the offending oversight event's zero-based
 * chain index and a human-readable reason).
 *
 * <p>"Provably bound" means : the oversight's {@code inference_event_hash} field is exactly 32
 * bytes, that hash resolves to another event ON THE SAME CHAIN, and the referent classifies as
 * {@code ai.inference} via {@link com.carvetrace.verify.article12.classifier.EventTypeClassifier}.
 * Soft-correlation via {@code rationale} strings is NOT a binding.
 */
public sealed interface OversightBindingResult
        permits OversightBindingResult.Verified, OversightBindingResult.Failed {

    boolean isVerified();

    /**
     * Every {@code HumanOversightEvent} on the chain bound correctly.
     *
     * @param oversightCount the number of oversight events checked (informational).
     */
    record Verified(long oversightCount) implements OversightBindingResult {
        @Override
        public boolean isVerified() {
            return true;
        }
    }

    /**
     * Binding verification failed at {@code chainIndex} (zero-based index of the offending
     * oversight event in the input iterator).
     */
    record Failed(long chainIndex, String reason) implements OversightBindingResult {
        @Override
        public boolean isVerified() {
            return false;
        }
    }

    static OversightBindingResult verified(long oversightCount) {
        return new Verified(oversightCount);
    }

    static OversightBindingResult failed(long chainIndex, String reason) {
        return new Failed(chainIndex, reason);
    }
}
