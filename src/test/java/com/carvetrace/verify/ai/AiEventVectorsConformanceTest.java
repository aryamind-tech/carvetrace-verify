/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.ai;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import org.junit.jupiter.api.Test;

/**
 * Java-side conformance test for the cross-impl AI event test vectors
 * (carvetrace-verify-python/tests/fixtures/ai-event-roundtrip-vectors.json).
 *
 * <p>Verifies the fixture JSON parses cleanly and every required field is present per the
 * AiInferenceEvent + HumanOversightEvent schemas. The cross-impl byte-identity check happens in the
 * python harness; this test gates the Java side.
 */
class AiEventVectorsConformanceTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Test
    void fixture_loads_and_has_required_fields() throws IOException {
        try (InputStream is =
                getClass().getResourceAsStream("/fixtures/ai-event-roundtrip-vectors.json")) {
            assertNotNull(is, "fixture must be on classpath");
            JsonNode root = MAPPER.readTree(is);
            assertEquals("v0.2", root.get("version").asText());
            assertTrue(root.has("schema_doc"));
            JsonNode vectors = root.get("vectors");
            assertTrue(vectors.isArray());
            assertEquals(2, vectors.size(), "expect 2 vectors (AI-01 inference + AI-02 oversight)");
        }
    }

    @Test
    void ai_inference_vector_has_all_required_fields() throws IOException {
        JsonNode v = loadVector("AI-01-ai-inference-event-minimal");
        JsonNode f = v.get("fields");
        assertNotNull(f.get("model_id"));
        assertNotNull(f.get("model_version_hash_hex"));
        assertEquals(
                64, f.get("model_version_hash_hex").asText().length(), "32-byte hash hex-encoded");
        assertNotNull(f.get("input_data_reference"));
        assertNotNull(f.get("decision"));
        assertTrue(f.get("confidence").isNumber());
        assertTrue(f.get("inference_hlc").isNumber());
    }

    @Test
    void human_oversight_vector_has_all_required_fields() throws IOException {
        JsonNode v = loadVector("AI-02-human-oversight-event");
        JsonNode f = v.get("fields");
        assertEquals(64, f.get("inference_event_hash_hex").asText().length());
        assertNotNull(f.get("reviewer_id"));
        assertNotNull(f.get("action"));
        assertNotNull(f.get("rationale"));
        assertEquals(64, f.get("reviewer_key_fingerprint_hex").asText().length());
    }

    private JsonNode loadVector(String id) throws IOException {
        try (InputStream is =
                getClass().getResourceAsStream("/fixtures/ai-event-roundtrip-vectors.json")) {
            JsonNode root = MAPPER.readTree(is);
            for (JsonNode v : root.get("vectors")) {
                if (id.equals(v.get("id").asText())) return v;
            }
            throw new AssertionError("vector not found: " + id);
        }
    }
}
