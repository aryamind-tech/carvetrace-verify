/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.retention;

import java.time.Duration;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * CARVETRACE.ARTICLE_12_3.RETENTION — validation for a retention policy. Refuses any duration
 * shorter than the AI Act 12.3 minimum of 6 months (180 days).
 */
public final class RetentionPolicyValidator {

    /** AI Act Article 12.3 floor : "at least six months". */
    public static final Duration AI_ACT_MIN_RETENTION = Duration.ofDays(180);

    /** Known retention strategies. Anything else is rejected. */
    public static final java.util.Set<String> KNOWN_STRATEGIES =
            java.util.Set.of("ARCHIVE", "CRYPTO_SHRED", "DELETE");

    private RetentionPolicyValidator() {}

    /**
     * Validate that {@code duration} is at least the AI Act minimum. Throws with a
     * regulator-readable message when not.
     */
    public static void requireMinimumRetention(String label, Duration duration) {
        Objects.requireNonNull(duration, "duration");
        if (duration.compareTo(AI_ACT_MIN_RETENTION) < 0) {
            throw new IllegalArgumentException(
                    label
                            + " = "
                            + duration
                            + " is shorter than the AI Act Article 12.3 minimum ("
                            + AI_ACT_MIN_RETENTION
                            + ", 6 months). Refusing.");
        }
    }

    /** Validate strategy is one of the known values. */
    public static void requireKnownStrategy(String strategy) {
        Objects.requireNonNull(strategy, "strategy");
        String s = strategy.toUpperCase(Locale.ROOT);
        if (!KNOWN_STRATEGIES.contains(s)) {
            throw new IllegalArgumentException(
                    "unknown retention strategy '" + strategy + "' ; known : " + KNOWN_STRATEGIES);
        }
    }

    /** Validate the full policy bundle. */
    public static void validate(
            Duration defaultRetention,
            Map<String, Duration> perEventTypeRetention,
            String strategy) {
        requireMinimumRetention("defaultRetention", defaultRetention);
        for (Map.Entry<String, Duration> e : perEventTypeRetention.entrySet()) {
            requireMinimumRetention("perEventTypeRetention[" + e.getKey() + "]", e.getValue());
        }
        requireKnownStrategy(strategy);
    }

    /** Parse an ISO 8601 duration string with the same rules CarveTrace uses on the wire. */
    public static Duration parseIso8601(String iso) {
        if (iso == null || iso.isBlank()) {
            return Duration.ZERO;
        }
        // ISO 8601 periods that contain only weeks/days/hours/minutes/seconds map cleanly to
        // java.time.Duration. Periods using months/years require approximation : we use
        // 30.4375 days per month and 365.25 days per year (Gregorian average).
        try {
            return Duration.parse(iso);
        } catch (java.time.format.DateTimeParseException notDuration) {
            try {
                java.time.Period p = java.time.Period.parse(iso);
                long days = p.getDays() + 30L * p.getMonths() + 365L * p.getYears();
                return Duration.ofDays(days);
            } catch (Exception e) {
                throw new IllegalArgumentException(
                        "could not parse ISO 8601 duration '" + iso + "'", e);
            }
        }
    }
}
