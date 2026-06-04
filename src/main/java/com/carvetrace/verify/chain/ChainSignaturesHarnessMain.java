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
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.function.Function;

/**
 * CARVETRACE.FORGEABILITY Phase A.5 — Java-side runner for the chain-signature symmetry smoke.
 * Reads the events.proto byte stream from stdin + the producer public key PEM path from argv[0],
 * invokes {@link ChainVerifier#verifyAuthenticated}, emits a canonical compact alphabetical-key
 * JSON verdict to stdout.
 *
 * <p>Pairs with {@code carvetrace-verify-wasm/harness/chain_signatures_node_runner.mjs} (WASM side)
 * via {@code cross-impl/oversight-binding-h2/chain_signatures_symmetry_smoke.py}.
 */
public final class ChainSignaturesHarnessMain {

    private ChainSignaturesHarnessMain() {}

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("usage : ChainSignaturesHarnessMain <public-key.pem>");
            System.exit(2);
        }
        PublicKey pk = loadPemPublic(Path.of(args[0]));
        byte[] producerFp = MessageDigest.getInstance("SHA-256").digest(pk.getEncoded());
        Function<byte[], PublicKey> resolver = fp -> Arrays.equals(fp, producerFp) ? pk : null;

        byte[] all = System.in.readAllBytes();
        List<CarveEvent> events = decodeStream(all);
        ChainVerificationResult r =
                ChainVerifier.verifyAuthenticated(events.iterator(), EventHash.GENESIS, resolver);
        System.out.print(toJson(r));
    }

    private static PublicKey loadPemPublic(Path path) throws Exception {
        String pem = Files.readString(path);
        String body =
                pem.replace("-----BEGIN PUBLIC KEY-----", "")
                        .replace("-----END PUBLIC KEY-----", "")
                        .replaceAll("\\s+", "");
        byte[] der = Base64.getDecoder().decode(body);
        return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(der));
    }

    // Inline envelope-codec decoder — mirror of CarveEventEnvelopeCodec.java:32-47,
    // same shape as OversightBindingHarnessMain.decodeStream (no rocksdb-adapter dep).
    private static List<CarveEvent> decodeStream(byte[] all) {
        List<CarveEvent> out = new ArrayList<>();
        int pos = 0;
        while (pos < all.length) {
            int recLen = ByteBuffer.wrap(all, pos, 4).getInt();
            pos += 4;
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
            throw new IllegalArgumentException("envelope v" + version + " unsupported");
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

    private static String toJson(ChainVerificationResult r) {
        if (r instanceof ChainVerificationResult.Verified v) {
            return "{\"events_authenticated\":" + v.eventCount() + ",\"verdict\":\"VERIFIED\"}";
        }
        ChainVerificationResult.Failed f = (ChainVerificationResult.Failed) r;
        // Escape quotes in reason for the JSON literal.
        String reason = f.reason().replace("\\", "\\\\").replace("\"", "\\\"");
        return "{\"chain_index\":"
                + f.eventIndex()
                + ",\"reason\":\""
                + reason
                + "\",\"verdict\":\"FAILED\"}";
    }
}
