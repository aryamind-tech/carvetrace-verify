/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.verify.gen.CtpFileWriter;
import com.carvetrace.verify.spec.ChainProof;
import com.carvetrace.verify.spec.CtpWitnessProof;
import com.carvetrace.verify.spec.ProducerIdentity;
import com.carvetrace.verify.spec.ProofSubject;
import com.carvetrace.verify.spec.VerificationResult;
import com.carvetrace.verify.spec.VerificationStatus;
import com.google.protobuf.ByteString;
import org.junit.jupiter.api.Test;

/**
 * Post-REBRAND.SHIP (2026-05-15) magic-byte guarantees: writer emits CTP1, reader accepts CTP1
 * only, legacy OWP1 is rejected. v0.1.2's dual-acceptance behaviour was dropped during the
 * no-back-compat pass.
 */
class CtpFileReaderMagicTest {

    private static byte[] minimalProofBytes() throws Exception {
        // Build a minimum-viable CtpWitnessProof so the writer accepts it.
        CtpWitnessProof proof =
                CtpWitnessProof.newBuilder()
                        .setVersion(1 << 16)
                        .setGeneratedAtHlc(1L)
                        .setSubject(
                                ProofSubject.newBuilder()
                                        .setLog("t")
                                        .setProducerId("p")
                                        .setEventCount(0)
                                        .setFromHash(ByteString.copyFrom(new byte[32]))
                                        .setToHash(ByteString.copyFrom(new byte[32]))
                                        .setFromHlc(0)
                                        .setToHlc(1)
                                        .build())
                        .setChainProof(
                                ChainProof.newBuilder()
                                        .addAnchors(ByteString.copyFrom(new byte[32]))
                                        .addAnchors(ByteString.copyFrom(new byte[32]))
                                        .addMerklePaths(ByteString.EMPTY)
                                        .setAlgorithm("SHA256")
                                        .setFullAudit(true)
                                        .build())
                        .setProducer(
                                ProducerIdentity.newBuilder()
                                        .setPublicKeyPem(ByteString.copyFromUtf8("PEM"))
                                        .setKeyFingerprint("00")
                                        .build())
                        .setVerification(
                                VerificationResult.newBuilder()
                                        .setIntegrity(VerificationStatus.VERIFIED)
                                        .build())
                        .setProofSignature(ByteString.copyFromUtf8("sig"))
                        .build();
        return CtpFileWriter.encode(proof);
    }

    @Test
    void reader_accepts_ctp1_magic() throws Exception {
        byte[] file = minimalProofBytes();
        // CtpFileWriter emits CTP1; reader must accept its own output.
        CtpFile parsed = CtpFileReader.parse(file);
        assertNotNull(parsed);
    }

    @Test
    void reader_rejects_legacy_owp1_magic() throws Exception {
        byte[] file = minimalProofBytes();
        // Manually flip the leading 4 bytes back to the legacy OWP1 prefix —
        // simulates an Carvetrace-era file produced before the 2026-05-15 rebrand.
        // No-back-compat: the reader MUST reject these.
        byte[] swapped = file.clone();
        swapped[0] = 0x4F;
        swapped[1] = 0x57;
        swapped[2] = 0x50;
        swapped[3] = 0x31;
        CtpParseException ex =
                assertThrows(CtpParseException.class, () -> CtpFileReader.parse(swapped));
        assertTrue(
                ex.getMessage().contains("CTP1"),
                "error MUST mention the accepted CTP1 magic; got: " + ex.getMessage());
    }

    @Test
    void reader_rejects_unknown_magic() throws Exception {
        byte[] file = minimalProofBytes();
        byte[] tampered = file.clone();
        tampered[0] = 'X';
        tampered[1] = 'X';
        tampered[2] = 'X';
        tampered[3] = 'X';
        CtpParseException ex =
                assertThrows(CtpParseException.class, () -> CtpFileReader.parse(tampered));
        assertTrue(
                ex.getMessage().contains("CTP1"),
                "error MUST mention the accepted CTP1 magic; got: " + ex.getMessage());
    }

    @Test
    void writer_emits_ctp1_magic() throws Exception {
        byte[] file = minimalProofBytes();
        // First 4 bytes MUST be CTP1 (0x43, 0x54, 0x50, 0x31).
        assertEquals(CtpFileReader.MAGIC[0], file[0]);
        assertEquals(CtpFileReader.MAGIC[1], file[1]);
        assertEquals(CtpFileReader.MAGIC[2], file[2]);
        assertEquals(CtpFileReader.MAGIC[3], file[3]);
        assertEquals(0x43, file[0] & 0xFF);
        assertEquals(0x54, file[1] & 0xFF);
        assertEquals(0x50, file[2] & 0xFF);
        assertEquals(0x31, file[3] & 0xFF);
    }
}
