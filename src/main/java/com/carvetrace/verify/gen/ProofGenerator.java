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
package com.carvetrace.verify.gen;

import com.carvetrace.verify.spec.CtpWitnessProof;
import com.carvetrace.verify.spec.ProofSubject;

/**
 * Produces a conforming {@link CtpWitnessProof} for a given {@link ProofSubject} from any {@link
 * EventSource}. Implementations are responsible for fetching events, recomputing chain hashes and
 * Merkle roots from the {@link EventSource}, embedding the producer identity and schema entries,
 * and signing the canonical fields 1–8 per {@code CTP_SPECIFICATION.md} §5.3.
 *
 * <p>Native Mode (Carvetrace Store, week 5) implements this interface in {@code
 * com.carvetrace.store.witness.NativeProofGenerator}. External Mode (Carvetrace Witness, week 6)
 * will provide a separate implementation backed by Kafka, CDC, or other external event sources. The
 * two implementations differ in how they obtain events and keys; the resulting {@code .ctp} bytes
 * are indistinguishable to verifiers.
 */
public interface ProofGenerator {

    /**
     * Build a witness proof. The returned message is a complete, signed {@link CtpWitnessProof}
     * with field 9 ({@code proof_signature}) populated. Callers serialise it via {@code
     * com.carvetrace.store.witness.CtpFileWriter} (or any conforming framing implementation) to
     * produce an {@code .ctp} file on disk.
     *
     * @throws ProofGenerationException if any required input is missing, the signature cannot be
     *     produced, or the {@link EventSource} fails while iterating.
     */
    CtpWitnessProof generate(ProofSubject subject, EventSource source)
            throws ProofGenerationException;
}
