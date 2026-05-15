/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.verify;

import static org.junit.jupiter.api.Assertions.*;

import com.google.protobuf.ByteString;
import io.carvetrace.verify.gen.OwpFileWriter;
import io.carvetrace.verify.spec.ChainProof;
import io.carvetrace.verify.spec.OndeWitnessProof;
import io.carvetrace.verify.spec.ProducerIdentity;
import io.carvetrace.verify.spec.ProofSubject;
import io.carvetrace.verify.spec.VerificationResult;
import io.carvetrace.verify.spec.VerificationStatus;
import org.junit.jupiter.api.Test;

/**
 * v0.1.2 — pins that OwpFileReader accepts BOTH OWP1 (legacy / current writer output ;
 * cross-impl harness fixtures) AND CTP1 (forward-compat magic for brand-aligned files).
 */
class OwpFileReaderMagicTest {

    private static byte[] minimalProofBytes() throws Exception {
        // Build a minimum-viable OndeWitnessProof so the writer accepts it.
        OndeWitnessProof proof = OndeWitnessProof.newBuilder()
                .setVersion(1 << 16)
                .setGeneratedAtHlc(1L)
                .setSubject(ProofSubject.newBuilder()
                        .setLog("t").setProducerId("p").setEventCount(0)
                        .setFromHash(ByteString.copyFrom(new byte[32]))
                        .setToHash(ByteString.copyFrom(new byte[32]))
                        .setFromHlc(0).setToHlc(1).build())
                .setChainProof(ChainProof.newBuilder()
                        .addAnchors(ByteString.copyFrom(new byte[32]))
                        .addAnchors(ByteString.copyFrom(new byte[32]))
                        .addMerklePaths(ByteString.EMPTY)
                        .setAlgorithm("SHA256").setFullAudit(true).build())
                .setProducer(ProducerIdentity.newBuilder()
                        .setPublicKeyPem(ByteString.copyFromUtf8("PEM"))
                        .setKeyFingerprint("00").build())
                .setVerification(VerificationResult.newBuilder()
                        .setIntegrity(VerificationStatus.VERIFIED).build())
                .setProofSignature(ByteString.copyFromUtf8("sig"))
                .build();
        return OwpFileWriter.encode(proof);
    }

    @Test
    void reader_accepts_owp1_magic_back_compat() throws Exception {
        byte[] file = minimalProofBytes();
        // OwpFileWriter emits OWP1 ; verify the reader accepts.
        OwpFile parsed = OwpFileReader.parse(file);
        assertNotNull(parsed);
    }

    @Test
    void reader_accepts_ctp1_magic_forward_compat() throws Exception {
        byte[] file = minimalProofBytes();
        // Manually swap the leading 4 bytes to CTP1 — simulates a future v0.2 writer output.
        byte[] swapped = file.clone();
        System.arraycopy(OwpFileReader.MAGIC_CTP1, 0, swapped, 0, 4);
        OwpFile parsed = OwpFileReader.parse(swapped);
        assertNotNull(parsed);
    }

    @Test
    void reader_rejects_unknown_magic() throws Exception {
        byte[] file = minimalProofBytes();
        byte[] tampered = file.clone();
        tampered[0] = 'X'; tampered[1] = 'X'; tampered[2] = 'X'; tampered[3] = 'X';
        OwpParseException ex = assertThrows(OwpParseException.class,
                () -> OwpFileReader.parse(tampered));
        assertTrue(ex.getMessage().contains("OWP1") || ex.getMessage().contains("CTP1"),
                "error MUST mention both accepted magics ; got: " + ex.getMessage());
    }

    @Test
    void writer_continues_to_emit_owp1_for_back_compat() throws Exception {
        byte[] file = minimalProofBytes();
        // First 4 bytes MUST be OWP1 (the cross-impl harness pin).
        assertEquals(OwpFileReader.MAGIC[0], file[0]);
        assertEquals(OwpFileReader.MAGIC[1], file[1]);
        assertEquals(OwpFileReader.MAGIC[2], file[2]);
        assertEquals(OwpFileReader.MAGIC[3], file[3]);
    }
}
