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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.chain.HashComputer;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Function;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * CARVETRACE.FORGEABILITY Phase A INVARIANT — pins the contract that {@link
 * ChainVerifier#verifyAuthenticated} fails on events with valid hash but invalid
 * producer_signature, and succeeds only when every event's signature crypto-validates.
 *
 * <p>The pre-Phase-A {@link ChainVerifier#verify(java.util.Iterator, EventHash)} returned {@code
 * Verified} on the {@code garbage_signature_chain_FAILS_under_authenticated_verify} scenario below
 * — this test proves the gap is now closed.
 */
class ChainVerifierAuthenticatedTest {

    private static final byte[] EMPTY_SCHEMA = new byte[32];

    private static KeyPair keyPair;
    private static byte[] producerFingerprint;
    private static PublicKey publicKey;

    @BeforeAll
    static void setup() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        keyPair = g.generateKeyPair();
        publicKey = keyPair.getPublic();
        producerFingerprint = MessageDigest.getInstance("SHA-256").digest(publicKey.getEncoded());
    }

    private static Function<byte[], PublicKey> resolver() {
        return fp -> Arrays.equals(fp, producerFingerprint) ? publicKey : null;
    }

    /**
     * Build a chain whose every event is signed honestly with {@link #keyPair}'s private key.
     * Returns the signed events in order.
     */
    private static List<CarveEvent> buildHonestChain(int n) throws Exception {
        List<CarveEvent> chain = new ArrayList<>(n);
        EventHash parent = EventHash.GENESIS;
        for (int i = 0; i < n; i++) {
            byte[] payload = ("event-" + i).getBytes();
            byte[] preimage =
                    HashComputer.preimage(
                            parent, i, EMPTY_SCHEMA, producerFingerprint, payload, List.of());
            EventHash hash =
                    HashComputer.computeHash(
                            parent, i, EMPTY_SCHEMA, producerFingerprint, payload, List.of());
            byte[] signature = signEcdsa(keyPair.getPrivate(), preimage);
            chain.add(
                    new CarveEvent(
                            hash,
                            parent,
                            i,
                            EMPTY_SCHEMA,
                            producerFingerprint,
                            payload,
                            signature,
                            List.of()));
            parent = hash;
        }
        return chain;
    }

    private static byte[] signEcdsa(PrivateKey priv, byte[] preimage) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(priv);
        s.update(preimage);
        return s.sign();
    }

    @Test
    void smoke_1_honest_chain_passes_authenticated_verify() throws Exception {
        // Honest path : every event signed correctly. verifyAuthenticated returns Verified.
        List<CarveEvent> chain = buildHonestChain(5);
        ChainVerificationResult r =
                ChainVerifier.verifyAuthenticated(chain.iterator(), EventHash.GENESIS, resolver());
        ChainVerificationResult.Verified v =
                assertInstanceOf(ChainVerificationResult.Verified.class, r);
        assertEquals(5, v.eventCount());
    }

    @Test
    void smoke_2_garbage_signature_chain_FAILS_under_authenticated_verify() throws Exception {
        // THE PHASE A GAP CLOSE PROOF : a chain whose hashes are valid but whose
        // producer_signature is garbage. The pre-Phase-A 2-arg verify() passed this ;
        // verifyAuthenticated MUST now fail with a typed signature-invalid reason.
        List<CarveEvent> honest = buildHonestChain(3);
        List<CarveEvent> tampered = new ArrayList<>(honest);
        CarveEvent original = honest.get(1);
        byte[] garbageSig = new byte[64];
        Arrays.fill(garbageSig, (byte) 0xAB);
        // Re-pack event 1 with a garbage signature ; keep hash, parent, payload, etc. identical
        // so the HASH check still passes — the failure must be cryptographic, not structural.
        tampered.set(
                1,
                new CarveEvent(
                        original.hash(),
                        original.parentHash(),
                        original.hlc(),
                        original.schemaHash(),
                        original.producerKeyFingerprint(),
                        original.payload(),
                        garbageSig,
                        original.intendedAfter()));

        // Confirm the pre-Phase-A behaviour : hash-only verify still PASSES on this chain
        // (proves the gap was real).
        ChainVerificationResult hashOnly =
                ChainVerifier.verify(tampered.iterator(), EventHash.GENESIS);
        assertInstanceOf(
                ChainVerificationResult.Verified.class,
                hashOnly,
                "hash-only verify MUST still pass the tampered chain — proves the gap was real");

        // The Phase A fix : verifyAuthenticated now FAILS at the tampered event with a typed
        // signature-invalid reason.
        ChainVerificationResult authenticated =
                ChainVerifier.verifyAuthenticated(
                        tampered.iterator(), EventHash.GENESIS, resolver());
        ChainVerificationResult.Failed f =
                assertInstanceOf(ChainVerificationResult.Failed.class, authenticated);
        assertEquals(
                1L, f.eventIndex(), "must fail at the tampered event index, not earlier/later");
        assertTrue(
                f.reason().contains("signature invalid"),
                "failure reason MUST identify a signature failure : " + f.reason());
        assertFalse(
                f.reason().contains("hash mismatch"),
                "the hash check passed ; the failure must be signature, not hash : " + f.reason());
    }

    @Test
    void unknown_fingerprint_surfaces_as_signature_failure() throws Exception {
        // Defensive : if the resolver returns null (unknown signer), the audit fails loudly,
        // never silently treats the event as valid. Mirrors MultiPartySignatureVerifier's
        // "unknown signer" contract.
        List<CarveEvent> chain = buildHonestChain(1);
        Function<byte[], PublicKey> nullResolver = fp -> null;
        ChainVerificationResult r =
                ChainVerifier.verifyAuthenticated(
                        chain.iterator(), EventHash.GENESIS, nullResolver);
        assertInstanceOf(ChainVerificationResult.Failed.class, r);
    }
}
