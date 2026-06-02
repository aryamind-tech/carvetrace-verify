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
package com.carvetrace.verify.chain;

import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Article 14 H2 cross-impl harness — Java-side wrapper.
 *
 * <p>Reads a raw/events.proto byte stream from stdin (the SAME bytes the WASM-side wrapper receives
 * — Python orchestrator at {@code cross-impl/oversight-binding-h2/orchestrator.py} generates them
 * ONCE and pipes the IDENTICAL stream to both verifiers), invokes the production {@link
 * OversightBindingVerifier}, and emits a canonical compact JSON verdict to stdout.
 *
 * <p><b>Canonical verdict JSON shape</b> (sorted keys, no trailing newline) :
 *
 * <pre>
 *   {"verdict":"VERIFIED","oversight_count":&lt;N&gt;}
 *   {"verdict":"FAILED",
 *    "failure_category":"EMPTY_HASH"|"DANGLING_REFERENT"|"WRONG_TYPE_REFERENT"|"OTHER",
 *    "chain_index":&lt;N&gt;}
 * </pre>
 *
 * <p><b>Failure-category derivation</b> matches the substring contract documented at {@link
 * #categorise(String)} — same three matchers as the WASM-side wrapper, same priority order. The
 * matchers key off the reason wording set in {@code OversightBindingVerifier.java:117-143} ;
 * refactors there MUST update the matcher substrings here in lockstep (covered by the
 * orchestrator's deliberate-failure proof).
 *
 * <p>This class is a thin shim around the existing verifier — NO logic beyond stdin-decode and
 * verdict-to-JSON adaptation. Inlining a minimal envelope decoder (mirroring {@code
 * CarveEventEnvelopeCodec.java:32-47, 91-124} from carvetrace-sdk-adapter-rocksdb) lets
 * carvetrace-verify stay free of an SDK-adapter dependency it has no other reason to take.
 *
 * <p>Out of scope deliberately : multi-party envelopes (mode != NONE), envelope-codec v2, signature
 * verification. The harness focuses on the binding-verifier surface ; chain-signature verification
 * is a separate verifier on a separate cross-impl track.
 *
 * @see #main(String[])
 */
public final class OversightBindingHarnessMain {

    private OversightBindingHarnessMain() {}

    public static void main(String[] args) throws IOException {
        byte[] all = System.in.readAllBytes();
        List<CarveEvent> events = decodeStream(all);
        OversightBindingResult result = OversightBindingVerifier.verify(events.iterator());
        System.out.print(toJson(result));
    }

    /**
     * Decode the length-prefixed envelope stream produced by {@code
     * RawEventsExporter.java:130-142}. Each record is the envelope wire layout documented at {@code
     * CarveEventEnvelopeCodec.java:32-47}.
     */
    private static List<CarveEvent> decodeStream(byte[] all) {
        List<CarveEvent> out = new ArrayList<>();
        int pos = 0;
        while (pos < all.length) {
            if (pos + 4 > all.length) {
                throw new IllegalArgumentException(
                        "truncated length prefix at offset "
                                + pos
                                + " (need 4 bytes, have "
                                + (all.length - pos)
                                + ")");
            }
            int recLen = ByteBuffer.wrap(all, pos, 4).getInt();
            pos += 4;
            if (pos + recLen > all.length) {
                throw new IllegalArgumentException(
                        "envelope record declares "
                                + recLen
                                + " bytes but only "
                                + (all.length - pos)
                                + " remain (record start offset "
                                + (pos - 4)
                                + ")");
            }
            byte[] rec = Arrays.copyOfRange(all, pos, pos + recLen);
            pos += recLen;
            out.add(decodeRecord(rec));
        }
        return out;
    }

    private static CarveEvent decodeRecord(byte[] rec) {
        ByteBuffer buf = ByteBuffer.wrap(rec);
        byte version = buf.get();
        if (version != 1) {
            throw new IllegalArgumentException(
                    "envelope codec version " + version + " not supported (this harness reads v1)");
        }
        long hlc = buf.getLong();
        byte[] hash = read32(buf);
        byte[] parent = read32(buf);
        byte[] schemaHash = read32(buf);
        byte[] producerKeyFp = read32(buf);
        int payloadLen = buf.getInt();
        byte[] payload = new byte[payloadLen];
        buf.get(payload);
        int sigLen = buf.getInt();
        byte[] sig = new byte[sigLen];
        buf.get(sig);
        int intendedCount = buf.getInt();
        List<EventHash> intended = new ArrayList<>(intendedCount);
        for (int i = 0; i < intendedCount; i++) {
            intended.add(new EventHash(read32(buf)));
        }
        return new CarveEvent(
                new EventHash(hash),
                new EventHash(parent),
                hlc,
                schemaHash,
                producerKeyFp,
                payload,
                sig,
                intended);
    }

    private static byte[] read32(ByteBuffer buf) {
        byte[] out = new byte[32];
        buf.get(out);
        return out;
    }

    /**
     * Hand-roll a compact JSON literal so the wrapper has zero JSON dependency and emits
     * byte-identical output to the Node wrapper's JSON.stringify with the same key order.
     */
    private static String toJson(OversightBindingResult r) {
        if (r instanceof OversightBindingResult.Verified v) {
            return "{\"oversight_count\":" + v.oversightCount() + ",\"verdict\":\"VERIFIED\"}";
        }
        OversightBindingResult.Failed f = (OversightBindingResult.Failed) r;
        String category = categorise(f.reason());
        return "{\"chain_index\":"
                + f.chainIndex()
                + ",\"failure_category\":\""
                + category
                + "\",\"verdict\":\"FAILED\"}";
    }

    /**
     * Substring-match the three failure-category triggers in {@link OversightBindingVerifier}.
     * Match order is significant — empty-hash is checked first so a refactor that lengthens its
     * message past the dangling-marker (unlikely) doesn't cascade-classify.
     *
     * <p>The same three matchers + same priority appear in the Node wrapper. The orchestrator's
     * deliberate-failure proof verifies the harness fails loudly if either side drifts.
     */
    static String categorise(String reason) {
        if (reason.contains("empty or malformed inference_event_hash")) {
            return "EMPTY_HASH";
        }
        if (reason.contains("not present on this chain")) {
            return "DANGLING_REFERENT";
        }
        if (reason.contains("not ai.inference")) {
            return "WRONG_TYPE_REFERENT";
        }
        return "OTHER";
    }
}
