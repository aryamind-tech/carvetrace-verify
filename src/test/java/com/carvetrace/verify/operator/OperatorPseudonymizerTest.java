/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.operator;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class OperatorPseudonymizerTest {

    private static final byte[] SALT_A = new byte[32];
    private static final byte[] SALT_B = new byte[32];

    static {
        for (int i = 0; i < 32; i++) {
            SALT_A[i] = (byte) i;
            SALT_B[i] = (byte) (i + 1);
        }
    }

    @Test
    void same_identifier_same_salt_yields_same_pseudonym() {
        OperatorPseudonymizer p = new OperatorPseudonymizer(SALT_A);
        assertEquals(p.pseudonymize("subj-123"), p.pseudonymize("subj-123"));
    }

    @Test
    void different_salts_yield_different_pseudonyms() {
        OperatorPseudonymizer pA = new OperatorPseudonymizer(SALT_A);
        OperatorPseudonymizer pB = new OperatorPseudonymizer(SALT_B);
        assertNotEquals(pA.pseudonymize("subj-123"), pB.pseudonymize("subj-123"));
    }

    @Test
    void pseudonym_is_64_char_lower_hex() {
        OperatorPseudonymizer p = new OperatorPseudonymizer(SALT_A);
        String hash = p.pseudonymize("subj-123");
        assertEquals(64, hash.length());
        assertTrue(hash.matches("[0-9a-f]{64}"));
    }

    @Test
    void salt_too_short_rejected() {
        assertThrows(IllegalArgumentException.class, () -> new OperatorPseudonymizer(new byte[8]));
    }

    @Test
    void empty_identifier_rejected() {
        OperatorPseudonymizer p = new OperatorPseudonymizer(SALT_A);
        assertThrows(IllegalArgumentException.class, () -> p.pseudonymize("  "));
    }

    @Test
    void looks_like_clear_text_detects_email() {
        assertTrue(OperatorPseudonymizer.looksLikeClearTextPersonalIdentifier("alice@example.com"));
    }

    @Test
    void looks_like_clear_text_detects_name() {
        assertTrue(OperatorPseudonymizer.looksLikeClearTextPersonalIdentifier("Alice Smith"));
        assertTrue(OperatorPseudonymizer.looksLikeClearTextPersonalIdentifier("DPO"));
    }

    @Test
    void looks_like_clear_text_accepts_pseudonym() {
        OperatorPseudonymizer p = new OperatorPseudonymizer(SALT_A);
        String hash = p.pseudonymize("subj-123");
        assertFalse(OperatorPseudonymizer.looksLikeClearTextPersonalIdentifier(hash));
    }
}
