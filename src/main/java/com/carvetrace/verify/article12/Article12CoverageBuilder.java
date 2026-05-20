/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12;

/**
 * v0.3 alias for {@link AiEvidenceCoverageBuilder}. Preserves backward compatibility for customers
 * wiring builders through the SPI before the v0.4 rebrand. Empty subclass — all behaviour delegated
 * to the renamed parent class.
 *
 * <p>Package {@code com.carvetrace.verify.article12} retained per TD-007 in {@code
 * carvetrace/TECHNICAL_DEBT.md} (package rename deferred to v0.5 paired with the Maven artifactId
 * rename consideration).
 *
 * @deprecated since v0.4 ; use {@link AiEvidenceCoverageBuilder} instead. Will be removed in v0.5.
 */
@Deprecated(since = "0.4.0", forRemoval = true)
public class Article12CoverageBuilder extends AiEvidenceCoverageBuilder {

    public Article12CoverageBuilder() {
        super();
    }
}
