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

import com.google.protobuf.ByteString;
import java.security.PublicKey;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Verifier-side registry of co-signer public keys, keyed by {@code Signature.signer_id} bytes. The
 * producer-side sibling lives in {@code carvetrace-sdk-java-pro}'s {@code MultiPartySignerRegistry}
 * (which keys by alias and holds private signers). For the verifier we only need lookups: given the
 * {@code signer_id} carried in a {@code Signature}, return the {@link PublicKey} to verify with.
 * Unknown {@code signer_id} signals an unregistered co-signer, which the verifier surfaces as a
 * {@code signatures_valid} FAIL.
 */
public final class CoSignerRegistry {

    private final Map<ByteString, PublicKey> keys = new HashMap<>();

    /** Empty registry — caller adds entries. */
    public static CoSignerRegistry empty() {
        return new CoSignerRegistry();
    }

    /** Register a co-signer's public key under its 32-byte SPKI-fingerprint {@code signer_id}. */
    public CoSignerRegistry register(byte[] signerId, PublicKey key) {
        Objects.requireNonNull(signerId, "signerId");
        Objects.requireNonNull(key, "key");
        keys.put(ByteString.copyFrom(signerId), key);
        return this;
    }

    /** Lookup by {@code signer_id} bytes; returns null if no key is registered. */
    public PublicKey find(ByteString signerId) {
        Objects.requireNonNull(signerId, "signerId");
        return keys.get(signerId);
    }

    /** Number of co-signers registered. */
    public int size() {
        return keys.size();
    }

    /** True iff no co-signers are registered. */
    public boolean isEmpty() {
        return keys.isEmpty();
    }
}
