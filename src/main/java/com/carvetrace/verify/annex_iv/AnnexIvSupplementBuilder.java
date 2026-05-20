/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv;

/**
 * v0.3 alias for {@link AiDecisionAuditBuilder}. Preserves backward compatibility for customers
 * wiring builders through the SPI before the v0.4 rebrand. Empty subclass — all behaviour delegated
 * to the renamed parent class.
 *
 * <p>Package {@code com.carvetrace.verify.annex_iv} retained per TD-007.
 *
 * @deprecated since v0.4 ; use {@link AiDecisionAuditBuilder} instead. Will be removed in v0.5.
 */
@Deprecated(since = "0.4.0", forRemoval = true)
public class AnnexIvSupplementBuilder extends AiDecisionAuditBuilder {

    public AnnexIvSupplementBuilder() {
        super();
    }
}
