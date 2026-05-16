/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.crypto;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class SignatureVerifierTest {

    private static KeyPair kp;
    private static KeyPair otherKp;

    @BeforeAll
    static void setup() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        kp = g.generateKeyPair();
        otherKp = g.generateKeyPair();
    }

    @Test
    void valid_signature_verifies() throws Exception {
        byte[] preimage = "test-preimage".getBytes();
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(kp.getPrivate());
        signer.update(preimage);
        byte[] sig = signer.sign();

        SignatureVerifier v = new SignatureVerifier(kp.getPublic());
        assertTrue(v.verify(preimage, sig));
    }

    @Test
    void wrong_key_rejects_signature() throws Exception {
        byte[] preimage = "abc".getBytes();
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(kp.getPrivate());
        signer.update(preimage);
        byte[] sig = signer.sign();

        // Verify with the OTHER key — must fail
        SignatureVerifier v = new SignatureVerifier(otherKp.getPublic());
        assertFalse(v.verify(preimage, sig));
    }

    @Test
    void tampered_preimage_rejects_signature() throws Exception {
        byte[] original = "abc".getBytes();
        byte[] tampered = "abd".getBytes();
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(kp.getPrivate());
        signer.update(original);
        byte[] sig = signer.sign();

        SignatureVerifier v = new SignatureVerifier(kp.getPublic());
        assertFalse(v.verify(tampered, sig), "tampered preimage must fail");
    }

    @Test
    void garbage_signature_rejects() {
        SignatureVerifier v = new SignatureVerifier(kp.getPublic());
        // Random bytes that aren't a valid DER ECDSA signature
        assertFalse(v.verify("preimage".getBytes(), new byte[] {1, 2, 3, 4}));
    }
}
