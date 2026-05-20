/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv;

import com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement;
import java.security.PublicKey;

/**
 * v0.3 alias for {@link AiDecisionAuditVerifier}. Static-method + static-constant delegate.
 *
 * <p><b>Nested-type compatibility note</b> : the {@link AiDecisionAuditVerifier.Reason} enum and
 * {@link AiDecisionAuditVerifier.Result} record live on the new class. A v0.3 caller binding a
 * result with the OLD nested-type reference must update to {@link AiDecisionAuditVerifier.Result}
 * OR use {@code var r = verify(...)}.
 *
 * @deprecated since v0.4 ; use {@link AiDecisionAuditVerifier} instead. Will be removed in v0.5
 *     ({@code Sunset: 2027-01-01}).
 */
@Deprecated(since = "0.4.0", forRemoval = true)
public final class AnnexIvSupplementVerifier {

    private AnnexIvSupplementVerifier() {}

    /**
     * @see AiDecisionAuditVerifier#SCHEMA_VERSION_LEGACY_V03
     */
    public static final String SCHEMA_VERSION_LEGACY_V03 =
            AiDecisionAuditVerifier.SCHEMA_VERSION_LEGACY_V03;

    /**
     * @see AiDecisionAuditVerifier#SCHEMA_VERSION_V04
     */
    public static final String SCHEMA_VERSION_V04 = AiDecisionAuditVerifier.SCHEMA_VERSION_V04;

    /**
     * @see AiDecisionAuditVerifier#SCHEMA_VERSION
     */
    public static final String SCHEMA_VERSION = AiDecisionAuditVerifier.SCHEMA_VERSION;

    /**
     * @see AiDecisionAuditVerifier#verify(AnnexIvAuditTrailSupplement, PublicKey)
     */
    public static AiDecisionAuditVerifier.Result verify(
            AnnexIvAuditTrailSupplement supplement, PublicKey verifyingKey) {
        return AiDecisionAuditVerifier.verify(supplement, verifyingKey);
    }

    /**
     * P3.B — overload accepting the v0.4 generic proto type.
     *
     * @see
     *     AiDecisionAuditVerifier#verify(com.carvetrace.protocol.annex_iv.proto.AiDecisionAuditReport,
     *     PublicKey)
     */
    public static AiDecisionAuditVerifier.Result verify(
            com.carvetrace.protocol.annex_iv.proto.AiDecisionAuditReport report,
            PublicKey verifyingKey) {
        return AiDecisionAuditVerifier.verify(report, verifyingKey);
    }
}
