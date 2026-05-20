/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

/** Operator patch P2.A — shim contract tests for v0.3 aliases in this package. */
@SuppressWarnings({"deprecation", "removal"})
class AnnexIvDeprecatedAliasesTest {

    @Test
    void annex_iv_supplement_serializer_delegates() {
        AnnexIvAuditTrailSupplement empty = AnnexIvAuditTrailSupplement.getDefaultInstance();
        assertArrayEquals(
                AiDecisionAuditSerializer.serializeForSigning(empty),
                AnnexIvSupplementSerializer.serializeForSigning(empty));
        assertArrayEquals(
                AiDecisionAuditSerializer.canonicalHash(empty),
                AnnexIvSupplementSerializer.canonicalHash(empty));
    }

    @Test
    void annex_iv_supplement_verifier_constants_delegate() {
        assertEquals(
                AiDecisionAuditVerifier.SCHEMA_VERSION_LEGACY_V03,
                AnnexIvSupplementVerifier.SCHEMA_VERSION_LEGACY_V03);
        assertEquals(
                AiDecisionAuditVerifier.SCHEMA_VERSION_V04,
                AnnexIvSupplementVerifier.SCHEMA_VERSION_V04);
        assertEquals(
                AiDecisionAuditVerifier.SCHEMA_VERSION, AnnexIvSupplementVerifier.SCHEMA_VERSION);
    }

    @Test
    void annex_iv_supplement_signer_exists() {
        java.lang.reflect.Method m =
                Arrays.stream(AnnexIvSupplementSigner.class.getMethods())
                        .filter(x -> x.getName().equals("sign"))
                        .findFirst()
                        .orElseThrow();
        assertEquals(3, m.getParameterCount());
    }
}
