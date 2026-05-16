/*
 * Copyright (c) 2026 Aryamind SARL
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.carvetrace.verify.envelope;

import com.carvetrace.verify.CtpParseException;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.cbor.CBORFactory;
import com.fasterxml.jackson.dataformat.cbor.CBORParser;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Objects;

/**
 * Reads the {@code .ctp} on-disk frame and returns the raw protobuf payload bytes (the
 * post-CBOR-header section) without attempting to parse them as either a legacy {@code
 * CtpWitnessProof} (format 1) or a new {@code CtpEnvelope} (format 2). The {@link EnvelopeVerifier}
 * then dispatches on the payload content type and the {@code CtpEnvelope.format_version} field.
 *
 * <p>The CTP1 magic is preserved (hard rule from the EVIDENCE.UPGRADE work order). Two payload
 * content types are accepted:
 *
 * <ul>
 *   <li>{@code application/carvetrace.witness.v1} — format 1, legacy single-party witness proof.
 *   <li>{@code application/carvetrace.envelope.v2} — format 2, {@link
 *       com.carvetrace.protocol.envelope.proto.CtpEnvelope}.
 * </ul>
 */
public final class EnvelopeFileReader {

    /** ASCII bytes "CTP1" — file magic, unchanged from format 1. */
    public static final byte[] MAGIC = {0x43, 0x54, 0x50, 0x31};

    /** Legacy v1 content type — {@code CtpWitnessProof} directly. */
    public static final String CONTENT_TYPE_V1 = "application/carvetrace.witness.v1";

    /** Format-2 content type — {@code CtpEnvelope} message. */
    public static final String CONTENT_TYPE_V2_ENVELOPE = "application/carvetrace.envelope.v2";

    private static final String EXPECTED_ALGORITHM = "SHA256";
    private static final int SUPPORTED_HEADER_VERSION = 1;
    private static final String DEFAULT_ENCODING = "identity";

    private static final CBORFactory CBOR_FACTORY = new CBORFactory();
    private static final ObjectMapper CBOR_MAPPER = new ObjectMapper(CBOR_FACTORY);

    /** Parsed-frame result: which payload format this is, and the raw payload bytes. */
    public record Frame(String contentType, byte[] payload) {
        /** True iff this frame holds a format-2 {@code CtpEnvelope}. */
        public boolean isEnvelopeV2() {
            return CONTENT_TYPE_V2_ENVELOPE.equals(contentType);
        }

        /** True iff this frame holds a legacy format-1 {@code CtpWitnessProof}. */
        public boolean isWitnessV1() {
            return CONTENT_TYPE_V1.equals(contentType);
        }
    }

    private EnvelopeFileReader() {}

    /** Read and parse the frame at {@code path}. */
    public static Frame read(Path path) throws IOException, CtpParseException {
        Objects.requireNonNull(path, "path");
        return parse(Files.readAllBytes(path));
    }

    /**
     * Parse the on-disk frame. Performs the same non-cryptographic framing checks as {@link
     * com.carvetrace.verify.CtpFileReader} (magic, CBOR header, length, payload SHA-256) but
     * tolerates both v1 and v2 content types and does NOT decode the payload to a typed proto here.
     */
    public static Frame parse(byte[] bytes) throws CtpParseException {
        Objects.requireNonNull(bytes, "bytes");
        if (bytes.length < MAGIC.length) {
            throw new CtpParseException("file shorter than 4-byte magic prefix", "file");
        }
        byte[] prefix = Arrays.copyOfRange(bytes, 0, MAGIC.length);
        if (!Arrays.equals(MAGIC, prefix)) {
            throw new CtpParseException("bad magic — not a .ctp file (expected CTP1)", "file");
        }

        JsonNode header;
        int cborEnd;
        try (CBORParser parser =
                CBOR_FACTORY.createParser(bytes, MAGIC.length, bytes.length - MAGIC.length)) {
            JsonToken first = parser.nextToken();
            if (first != JsonToken.START_OBJECT) {
                throw new CtpParseException("CBOR header is not a map", "header");
            }
            header = CBOR_MAPPER.readTree(parser);
            cborEnd = (int) parser.getCurrentLocation().getByteOffset();
        } catch (IOException e) {
            throw new CtpParseException(
                    "malformed CBOR header — frame structure does not match .ctp framing",
                    "header",
                    e);
        }
        if (header == null || !header.isObject()) {
            throw new CtpParseException("CBOR header is not a map", "header");
        }

        int v = requireUnsignedInt(header, "v");
        long len = requireUnsignedLong(header, "len");
        String alg = requireString(header, "alg");
        byte[] declaredHash = requireBinary(header, "h");
        String ct = requireString(header, "ct");
        String enc = header.has("enc") ? requireString(header, "enc") : DEFAULT_ENCODING;

        if (v != SUPPORTED_HEADER_VERSION) {
            throw new CtpParseException(
                    "unsupported header.v: " + v + " (expected " + SUPPORTED_HEADER_VERSION + ")",
                    "v");
        }
        if (!EXPECTED_ALGORITHM.equals(alg)) {
            throw new CtpParseException(
                    "unsupported header.alg: '" + alg + "' (expected '" + EXPECTED_ALGORITHM + "')",
                    "alg");
        }
        if (!CONTENT_TYPE_V1.equals(ct) && !CONTENT_TYPE_V2_ENVELOPE.equals(ct)) {
            throw new CtpParseException(
                    "unsupported header.ct: '"
                            + ct
                            + "' (expected '"
                            + CONTENT_TYPE_V1
                            + "' or '"
                            + CONTENT_TYPE_V2_ENVELOPE
                            + "')",
                    "ct");
        }
        if (!DEFAULT_ENCODING.equals(enc)) {
            throw new CtpParseException(
                    "unsupported header.enc: '"
                            + enc
                            + "' (only '"
                            + DEFAULT_ENCODING
                            + "' is supported)",
                    "enc");
        }
        if (declaredHash.length != 32) {
            throw new CtpParseException(
                    "header.h must be 32 bytes for SHA256, got " + declaredHash.length, "h");
        }
        if (len < 0) {
            throw new CtpParseException("header.len must be non-negative, got " + len, "len");
        }
        if (cborEnd + len != bytes.length) {
            throw new CtpParseException(
                    "payload length mismatch: header.len="
                            + len
                            + " but file has "
                            + (bytes.length - cborEnd)
                            + " trailing bytes",
                    "file");
        }
        byte[] payload = Arrays.copyOfRange(bytes, cborEnd, cborEnd + (int) len);
        if (!Arrays.equals(sha256(payload), declaredHash)) {
            throw new CtpParseException(
                    "header.h does not match SHA-256 over payload bytes", "header.h");
        }
        return new Frame(ct, payload);
    }

    private static int requireUnsignedInt(JsonNode header, String key) throws CtpParseException {
        if (!header.has(key)) {
            throw new CtpParseException("CBOR header missing required key '" + key + "'", key);
        }
        JsonNode node = header.get(key);
        if (!node.canConvertToInt() || node.asInt() < 0) {
            throw new CtpParseException("CBOR header '" + key + "' is not an unsigned int", key);
        }
        return node.asInt();
    }

    private static long requireUnsignedLong(JsonNode header, String key) throws CtpParseException {
        if (!header.has(key)) {
            throw new CtpParseException("CBOR header missing required key '" + key + "'", key);
        }
        JsonNode node = header.get(key);
        if (!node.canConvertToLong() || node.asLong() < 0) {
            throw new CtpParseException("CBOR header '" + key + "' is not an unsigned int64", key);
        }
        return node.asLong();
    }

    private static String requireString(JsonNode header, String key) throws CtpParseException {
        if (!header.has(key) || !header.get(key).isTextual()) {
            throw new CtpParseException("CBOR header '" + key + "' is not a text string", key);
        }
        return header.get(key).asText();
    }

    private static byte[] requireBinary(JsonNode header, String key) throws CtpParseException {
        if (!header.has(key)) {
            throw new CtpParseException("CBOR header missing required key '" + key + "'", key);
        }
        try {
            byte[] out = header.get(key).binaryValue();
            if (out == null) {
                throw new CtpParseException("CBOR header '" + key + "' is not a byte string", key);
            }
            return out;
        } catch (IOException e) {
            throw new CtpParseException(
                    "CBOR header '" + key + "' could not be decoded as bytes: " + e.getMessage(),
                    key,
                    e);
        }
    }

    private static byte[] sha256(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 must be available on every JRE", e);
        }
    }
}
