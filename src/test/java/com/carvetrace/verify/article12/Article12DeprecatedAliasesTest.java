/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import com.carvetrace.protocol.report.proto.Article12CoverageReport;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

/**
 * Pre-Phase-3 contract tests for the v0.3 → v0.4 deprecated aliases in this package (operator patch
 * P2.A). Each test asserts that the OLD-named static utility delegates to the NEW-named class so
 * v0.3 customer code keeps compiling and producing identical output.
 *
 * <p>The tests intentionally exercise the deprecated names — {@code @SuppressWarnings} is used to
 * silence the deprecation warnings that would otherwise drown the test output.
 */
@SuppressWarnings({"deprecation", "removal"})
class Article12DeprecatedAliasesTest {

    @Test
    void article12_coverage_report_serializer_delegates() {
        Article12CoverageReport empty = Article12CoverageReport.getDefaultInstance();
        // Both old + new static methods must return identical bytes.
        assertArrayEquals(
                AiEvidenceCoverageReportSerializer.serializeForSigning(empty),
                Article12CoverageReportSerializer.serializeForSigning(empty));
        assertArrayEquals(
                AiEvidenceCoverageReportSerializer.canonicalHash(empty),
                Article12CoverageReportSerializer.canonicalHash(empty));
    }

    @Test
    void article12_coverage_report_verifier_constants_delegate() {
        // Re-exported constants must point at the same string values as the renamed class.
        assertEquals(
                AiEvidenceCoverageReportVerifier.SCHEMA_VERSION_LEGACY_V03,
                Article12CoverageReportVerifier.SCHEMA_VERSION_LEGACY_V03);
        assertEquals(
                AiEvidenceCoverageReportVerifier.SCHEMA_VERSION_V04,
                Article12CoverageReportVerifier.SCHEMA_VERSION_V04);
        assertEquals(
                AiEvidenceCoverageReportVerifier.SCHEMA_VERSION,
                Article12CoverageReportVerifier.SCHEMA_VERSION);
    }

    @Test
    void article12_coverage_report_signer_exists() {
        // Pure shim-existence test : the deprecated class must be loadable and its method must
        // be callable. We don't sign a real report here (that requires keys) ; the
        // Article12CoverageRoundtripTest covers the sign+verify happy path through the new
        // names. This test just pins the shim's class + method exist for v0.3 SPI callers.
        java.lang.reflect.Method m =
                Arrays.stream(Article12CoverageReportSigner.class.getMethods())
                        .filter(x -> x.getName().equals("sign"))
                        .findFirst()
                        .orElseThrow();
        assertEquals(3, m.getParameterCount());
    }
}
