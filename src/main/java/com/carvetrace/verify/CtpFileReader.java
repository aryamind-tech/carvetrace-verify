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
package com.carvetrace.verify;

import com.carvetrace.verify.spec.CtpWitnessProof;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.cbor.CBORFactory;
import com.fasterxml.jackson.dataformat.cbor.CBORParser;
import com.google.protobuf.InvalidProtocolBufferException;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Objects;

/**
 * Parses the on-disk {@code .ctp} layout defined in CTP_SPECIFICATION §3: {@code [magic 4 B "CTP1"]
 * [cbor header] [protobuf payload]}.
 *
 * <p>This reader implements steps 1–6 of the verification algorithm in CTP_SPECIFICATION §7 (magic,
 * CBOR decode, header validation, file-length check, payload SHA-256 check, payload Protobuf
 * decode). The cryptographic verification of fields 1–8 lives in {@link CtpVerifier}; keeping the
 * two stages separate lets callers diagnose framing failures (which surface as {@link
 * CtpParseException}) distinctly from cryptographic failures (which surface as verification-report
 * fields).
 */
@Deprecated(since = "0.3", forRemoval = true)
public final class CtpFileReader {

    private static final java.util.concurrent.atomic.AtomicBoolean DEPRECATION_LOGGED =
            new java.util.concurrent.atomic.AtomicBoolean(false);

    private static void logDeprecationOnce() {
        if (DEPRECATION_LOGGED.compareAndSet(false, true)) {
            // verify module avoids slf4j ; use java.util.logging instead.
            java.util.logging.Logger.getLogger(CtpFileReader.class.getName())
                    .warning(
                            "CtpFileReader / .ctp witness format is DEPRECATED in v0.3 and will"
                                    + " be REMOVED in v0.4. Migrate to AnnexIvAuditTrailSupplement,"
                                    + " RetentionProof, or Article12CoverageReport. See"
                                    + " docs/migration/ctp-removal.md");
        }
    }

    /**
     * Magic prefix per CTP_SPECIFICATION §3.1 — ASCII bytes "CTP1". This is the only magic the
     * reader accepts; the legacy "OWP1" prefix (used by Carvetrace-era files before the 2026-05-15
     * rebrand) was retired during the CARVETRACE.REBRAND.SHIP no-back-compat pass.
     */
    public static final byte[] MAGIC = {0x43, 0x54, 0x50, 0x31};

    /** Required {@code header.alg} value in v1. */
    public static final String EXPECTED_ALGORITHM = "SHA256";

    /** Required {@code header.ct} value in v1. */
    public static final String EXPECTED_CONTENT_TYPE = "application/carvetrace.witness.v1";

    /** Default value for {@code header.enc} when the key is absent. */
    public static final String DEFAULT_ENCODING = "identity";

    /** Required {@code header.v} value in v1. */
    public static final int SUPPORTED_HEADER_VERSION = 1;

    private static final CBORFactory CBOR_FACTORY = new CBORFactory();
    private static final ObjectMapper CBOR_MAPPER = new ObjectMapper(CBOR_FACTORY);

    private CtpFileReader() {}

    /** Read the file at {@code path} and parse it. Convenience over {@link #parse(byte[])}. */
    public static CtpFile read(Path path) throws IOException, CtpParseException {
        Objects.requireNonNull(path, "path");
        return parse(Files.readAllBytes(path));
    }

    /**
     * Parse the on-disk byte sequence into a structured {@link CtpFile}. Performs the
     * non-cryptographic validation steps from CTP_SPECIFICATION §7 (1–6); cryptographic checks
     * happen in {@link CtpVerifier}.
     *
     * @throws CtpParseException for any framing-level failure with a descriptive attribution.
     */
    public static CtpFile parse(byte[] bytes) throws CtpParseException {
        logDeprecationOnce();
        Objects.requireNonNull(bytes, "bytes");
        if (bytes.length < MAGIC.length) {
            throw new CtpParseException("file shorter than 4-byte magic prefix", "file");
        }
        byte[] prefix = Arrays.copyOfRange(bytes, 0, MAGIC.length);
        if (!Arrays.equals(MAGIC, prefix)) {
            throw new CtpParseException("bad magic — not a .ctp file (expected CTP1)", "file");
        }

        // Find where the CBOR header ends by parsing exactly one CBOR data item starting at
        // offset MAGIC.length. CBORParser.getCurrentLocation() reports the byte offset of the
        // last token consumed; reading START_OBJECT through its matching END_OBJECT and then
        // asking for the offset gives us the boundary between header and payload.
        JsonNode header;
        int cborEnd;
        try (CBORParser parser =
                CBOR_FACTORY.createParser(bytes, MAGIC.length, bytes.length - MAGIC.length)) {
            JsonToken first = parser.nextToken();
            if (first != JsonToken.START_OBJECT) {
                throw new CtpParseException("CBOR header is not a map", "header");
            }
            header = CBOR_MAPPER.readTree(parser);
            // After readTree consumes through END_OBJECT, the parser's input offset points just
            // past the last header byte. Cast through long to keep within int range — files larger
            // than 2 GiB would already have been rejected by the protobuf payload limits upstream.
            cborEnd = (int) parser.getCurrentLocation().getByteOffset();
        } catch (IOException e) {
            throw new CtpParseException(
                    "malformed CBOR header — bundle structure does not match .ctp v1 framing",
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
                    "unsupported header.v: "
                            + v
                            + " (this verifier supports "
                            + SUPPORTED_HEADER_VERSION
                            + ")",
                    "v");
        }
        if (!EXPECTED_ALGORITHM.equals(alg)) {
            throw new CtpParseException(
                    "unsupported header.alg: '"
                            + alg
                            + "' (this verifier supports '"
                            + EXPECTED_ALGORITHM
                            + "')",
                    "alg");
        }
        if (!EXPECTED_CONTENT_TYPE.equals(ct)) {
            throw new CtpParseException(
                    "unsupported header.ct: '"
                            + ct
                            + "' (this verifier supports '"
                            + EXPECTED_CONTENT_TYPE
                            + "')",
                    "ct");
        }
        if (!DEFAULT_ENCODING.equals(enc)) {
            // v1 verifier supports identity encoding only. zstd is permitted by the spec
            // but unimplemented here — surface the limitation rather than silently failing.
            throw new CtpParseException(
                    "unsupported header.enc: '"
                            + enc
                            + "' (v1 verifier supports '"
                            + DEFAULT_ENCODING
                            + "' only)",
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
        byte[] computedHash = sha256(payload);
        if (!Arrays.equals(computedHash, declaredHash)) {
            throw new CtpParseException(
                    "header.h does not match SHA-256 over payload bytes", "header.h");
        }

        CtpWitnessProof proof;
        try {
            proof = CtpWitnessProof.parseFrom(payload);
        } catch (InvalidProtocolBufferException e) {
            throw new CtpParseException(
                    "malformed protobuf payload — proof bytes are not a valid CtpWitnessProof message",
                    "protobuf",
                    e);
        }

        return new CtpFile(v, len, alg, declaredHash, ct, enc, payload, proof);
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
