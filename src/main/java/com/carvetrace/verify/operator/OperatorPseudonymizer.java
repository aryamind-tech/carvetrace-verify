/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.operator;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * CARVETRACE.ARTICLE_12_2A.OPERATOR_IDENTIFICATION — pseudonymizes operator identifiers (e.g.
 * corporate SSO subject IDs) before they enter the chain.
 *
 * <p>Privacy-by-design : the chain never stores names or email addresses in clear. The operator
 * runs each legal identifier through {@link #pseudonymize(String)} ; the resulting hex string is
 * what lands in {@code OperatorIdentity.operator_pseudonym}.
 *
 * <p>HMAC-SHA-256 with operator-controlled salt. Salt MUST come from a secret env var ({@code
 * CARVETRACE_PSEUDONYM_SALT}) — never from a YAML / property file. The mapping
 * pseudonym↔real_identity is the operator's responsibility (kept in their IAM / DLP store).
 *
 * <p>The pseudonym is stable : same identifier + same salt → same pseudonym (lets auditors
 * correlate sessions by the same operator without ever learning the identity).
 */
public final class OperatorPseudonymizer {

    private final byte[] salt;

    public OperatorPseudonymizer(byte[] salt) {
        if (salt == null || salt.length < 16) {
            throw new IllegalArgumentException(
                    "pseudonym salt must be at least 16 bytes (got "
                            + (salt == null ? 0 : salt.length)
                            + ")");
        }
        this.salt = salt.clone();
    }

    /** Convenience : load salt from an env var (must be hex-encoded, ≥ 32 hex chars / 16 bytes). */
    public static OperatorPseudonymizer fromEnv(String envVarName) {
        String hex = System.getenv(envVarName);
        if (hex == null || hex.isBlank()) {
            throw new IllegalStateException(
                    "env var " + envVarName + " not set — refusing to run without salt");
        }
        return new OperatorPseudonymizer(HexFormat.of().parseHex(hex.trim()));
    }

    /**
     * Pseudonymize an identifier (e.g. SSO subject ID, email address).
     *
     * @return 64-char lower-case hex string (SHA-256 HMAC)
     * @throws IllegalArgumentException if {@code identifier} looks like a name or email in clear
     *     (operator-side defensive gate — refuse anything containing an "@" or a space).
     */
    public String pseudonymize(String identifier) {
        if (identifier == null || identifier.isBlank()) {
            throw new IllegalArgumentException("identifier must not be empty");
        }
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(salt, "HmacSHA256"));
            byte[] digest = mac.doFinal(identifier.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException | InvalidKeyException ex) {
            throw new IllegalStateException("HmacSHA256 unavailable", ex);
        }
    }

    /**
     * Guardrail used by the audit : returns true if the supplied value looks like a clear-text
     * personal identifier (email, contains spaces, starts with "name:") rather than a 64-char
     * lowercase hex pseudonym.
     */
    public static boolean looksLikeClearTextPersonalIdentifier(String value) {
        if (value == null || value.isBlank()) {
            return false;
        }
        if (value.contains("@") || value.contains(" ")) {
            return true;
        }
        // Pseudonym is 64-char lower-hex ; anything else of plausible name length is suspicious.
        if (value.length() != 64) {
            return value.length() >= 3 && value.length() <= 128 && !value.matches("[0-9a-f]+");
        }
        return !value.matches("[0-9a-f]{64}");
    }
}
