/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.anchor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * CARVETRACE.FORGEABILITY FINAL_AUDIT pin #22 — the TSA bundled-roots manifest is honest about what
 * ships : exactly four real, non-eIDAS-qualified roots (DigiCert, GlobalSign, Sectigo, FreeTSA).
 * The B3 fail-closed cleanup (2026-05-21) removed placeholder QTSP markers ; a regression that
 * re-introduces them would silently over-state the trust-store contents in reports. This test
 * catches that drift.
 */
class TsaTrustStoreBundledRootsTest {

    @Test
    void default_bundled_roots_have_expected_cardinality() {
        // The tsa-roots.txt manifest commits to "Four roots ship by default" — pin it.
        TsaTrustStore store = TsaTrustStore.defaultBundledRoots();
        List<X509Certificate> certs = store.certificates();
        assertNotNull(certs);
        assertFalse(
                certs.isEmpty(),
                "bundled roots must load (a fail-closed verifier with zero"
                        + " trusted roots would reject every anchor — not what we ship out of the box)");
        assertEquals(
                4,
                certs.size(),
                "tsa-roots.txt manifest commits to exactly four bundled roots ;"
                        + " a regression that adds or removes one must update the manifest"
                        + " comment + this pin. Current certificates : "
                        + certs.stream()
                                .map(c -> c.getSubjectX500Principal().getName())
                                .collect(Collectors.toList()));
    }

    @Test
    void default_bundled_roots_carry_the_four_named_authorities() {
        TsaTrustStore store = TsaTrustStore.defaultBundledRoots();
        Set<String> subjects =
                store.certificates().stream()
                        .map(c -> c.getSubjectX500Principal().getName().toUpperCase())
                        .collect(Collectors.toSet());
        // The four authorities the manifest names — none of these is eIDAS-qualified ;
        // the qualification distinction surfaces only via TsaAnchor.qualification_oid
        // when operators add their own QTSP root (out of band of the default bundle).
        // Sectigo's certificate subject still names the legacy "USERTRUST" CA (the
        // pre-2018 brand) ; both are accepted as matches for the same authority.
        String[] expectedFragments = {"DIGICERT", "GLOBALSIGN", "USERTRUST", "FREETSA"};
        for (String frag : expectedFragments) {
            boolean found = subjects.stream().anyMatch(s -> s.contains(frag));
            assertTrue(
                    found,
                    "expected one bundled root subject to contain '"
                            + frag
                            + "' ; actual subjects : "
                            + subjects);
        }
    }
}
