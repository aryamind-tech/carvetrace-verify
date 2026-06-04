/*
 * Copyright (c) 2026 Aryamind SARL
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 */
package com.carvetrace.verify.chain;

import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

/**
 * Decoder for the length-prefixed envelope stream that {@code raw/events.proto} in a CarveTrace
 * evidence bundle contains. Each record is the wire layout of {@code CarveEventEnvelopeCodec}
 * (carvetrace-sdk-adapter-rocksdb) — version byte + HLC + 32-byte hash quartet + payload +
 * signature + intended-after list.
 *
 * <p>Lives in {@code carvetrace-verify} because the binding/session/chain verifiers all need to
 * walk this same byte sequence. Pre-N1 (2026-06-04), the decoder was inlined in {@link
 * OversightBindingHarnessMain#main} and not reusable. N1 extracts it so {@link
 * com.carvetrace.verify.operator.OperatorSessionAudit#auditFromChain} can be reached from the CLI
 * via {@code carvetrace ai-act audit / operator-audit} without the SDK-adapter dependency.
 */
public final class EnvelopeStreamCodec {

    private EnvelopeStreamCodec() {}

    /**
     * Decode all records in {@code stream} into a list of {@link CarveEvent}. Throws {@link
     * IllegalArgumentException} on a truncated stream or unsupported codec version.
     */
    public static List<CarveEvent> decodeAll(byte[] stream) {
        List<CarveEvent> out = new ArrayList<>();
        int pos = 0;
        while (pos < stream.length) {
            if (pos + 4 > stream.length) {
                throw new IllegalArgumentException(
                        "truncated length prefix at offset "
                                + pos
                                + " (need 4 bytes, have "
                                + (stream.length - pos)
                                + ")");
            }
            int recLen = ByteBuffer.wrap(stream, pos, 4).getInt();
            pos += 4;
            if (pos + recLen > stream.length) {
                throw new IllegalArgumentException(
                        "envelope record declares "
                                + recLen
                                + " bytes but only "
                                + (stream.length - pos)
                                + " remain (record start offset "
                                + (pos - 4)
                                + ")");
            }
            byte[] rec = new byte[recLen];
            System.arraycopy(stream, pos, rec, 0, recLen);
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
                    "envelope codec version " + version + " not supported (this decoder reads v1)");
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
     * Re-encode a single {@link CarveEvent} into the same length-prefixed envelope wire format
     * {@code decodeAll} reads. Useful for tests that need to round-trip a synthetic chain through
     * the same surface the CLI consumes.
     */
    public static byte[] encodeRecord(CarveEvent e) {
        byte[] payload = e.payload();
        byte[] sig = e.producerSignature() == null ? new byte[0] : e.producerSignature();
        List<EventHash> intended = e.intendedAfter();
        int recLen =
                1 // version
                        + 8 // hlc
                        + 32 * 4 // hash + parent + schemaHash + producerKeyFp
                        + 4
                        + payload.length // payload prefix + bytes
                        + 4
                        + sig.length // sig prefix + bytes
                        + 4
                        + 32 * intended.size(); // intended prefix + hashes
        ByteBuffer buf = ByteBuffer.allocate(4 + recLen);
        buf.putInt(recLen);
        buf.put((byte) 1);
        buf.putLong(e.hlc());
        buf.put(e.hash().toByteArray());
        buf.put(e.parentHash().toByteArray());
        buf.put(e.schemaHash());
        buf.put(e.producerKeyFingerprint());
        buf.putInt(payload.length);
        buf.put(payload);
        buf.putInt(sig.length);
        buf.put(sig);
        buf.putInt(intended.size());
        for (EventHash h : intended) {
            buf.put(h.toByteArray());
        }
        return buf.array();
    }

    /**
     * Concatenate a sequence of {@link CarveEvent}s into a single length-prefixed envelope stream
     * matching the {@code raw/events.proto} layout.
     */
    public static byte[] encodeAll(List<CarveEvent> events) {
        int total = 0;
        List<byte[]> records = new ArrayList<>(events.size());
        for (CarveEvent e : events) {
            byte[] r = encodeRecord(e);
            records.add(r);
            total += r.length;
        }
        byte[] out = new byte[total];
        int pos = 0;
        for (byte[] r : records) {
            System.arraycopy(r, 0, out, pos, r.length);
            pos += r.length;
        }
        return out;
    }
}
