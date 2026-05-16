/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tsa;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.google.protobuf.ByteString;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampTokenGenerator;
import org.bouncycastle.util.CollectionStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class TsaAnchorVerifierTest {

    private HttpServer server;
    private TsaClient client;
    private final Instant fixedGenTime = Instant.parse("2026-05-15T12:00:00Z");

    @BeforeEach
    void setup() throws Exception {
        // Build a self-signed RSA TSA cert + token generator + http server.
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        X500Name subject = new X500Name("CN=AnchorVerifierTest TSA, O=carvetrace");
        BigInteger serial = BigInteger.valueOf(System.nanoTime());
        JcaX509v3CertificateBuilder cb =
                new JcaX509v3CertificateBuilder(
                        subject,
                        serial,
                        Date.from(fixedGenTime.minus(Duration.ofDays(30))),
                        Date.from(fixedGenTime.plus(Duration.ofDays(365))),
                        subject,
                        kp.getPublic());
        JcaX509ExtensionUtils ext = new JcaX509ExtensionUtils();
        cb.addExtension(
                Extension.subjectKeyIdentifier,
                false,
                ext.createSubjectKeyIdentifier(kp.getPublic()));
        cb.addExtension(
                Extension.extendedKeyUsage,
                true,
                new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(kp.getPrivate());
        X509CertificateHolder holder = cb.build(signer);
        X509Certificate cert = new JcaX509CertificateConverter().getCertificate(holder);

        DigestCalculatorProvider digCalc = new JcaDigestCalculatorProviderBuilder().build();
        TimeStampTokenGenerator tokenGen =
                new TimeStampTokenGenerator(
                        new JcaSignerInfoGeneratorBuilder(digCalc).build(signer, holder),
                        digCalc.get(
                                new org.bouncycastle.asn1.x509.AlgorithmIdentifier(
                                        TSPAlgorithms.SHA256)),
                        new ASN1ObjectIdentifier("1.2.3.4.5"));
        tokenGen.addCertificates(new CollectionStore<>(java.util.List.of(holder)));

        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext(
                "/tsa",
                exchange -> {
                    try {
                        byte[] reqBytes = exchange.getRequestBody().readAllBytes();
                        TimeStampRequest req = new TimeStampRequest(reqBytes);
                        TimeStampResponseGenerator gen =
                                new TimeStampResponseGenerator(tokenGen, TSPAlgorithms.ALLOWED);
                        byte[] resp =
                                gen.generate(
                                                req,
                                                BigInteger.valueOf(System.nanoTime()),
                                                Date.from(fixedGenTime))
                                        .getEncoded();
                        exchange.getResponseHeaders()
                                .add("Content-Type", "application/timestamp-reply");
                        exchange.sendResponseHeaders(200, resp.length);
                        try (OutputStream os = exchange.getResponseBody()) {
                            os.write(resp);
                        }
                    } catch (Exception e) {
                        try {
                            exchange.sendResponseHeaders(500, -1);
                        } catch (IOException ignored) {
                        }
                        exchange.close();
                    }
                });
        server.start();
        client =
                TsaClient.builder()
                        .addProvider(
                                "test",
                                "http://127.0.0.1:" + server.getAddress().getPort() + "/tsa")
                        .timeout(Duration.ofSeconds(5))
                        .build();
    }

    @AfterEach
    void teardown() {
        if (server != null) server.stop(0);
    }

    private byte[] sha256(byte[] in) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(in);
    }

    @Test
    void valid_anchor_verifies() throws Exception {
        byte[] chainRoot = sha256("the-chain".getBytes());
        TsaClient.TsaResult res = client.requestToken(chainRoot);
        TsaAnchor anchor =
                TsaAnchor.newBuilder()
                        .setAnchorTimeHlc(fixedGenTime.toEpochMilli())
                        .setChainHeadAtAnchor(ByteString.copyFrom(chainRoot))
                        .setTsaTokenDer(ByteString.copyFrom(res.tokenDer()))
                        .setTsaProvider(res.provider())
                        .build();
        TsaAnchorVerifier.AnchorResult r = TsaAnchorVerifier.verify(anchor, chainRoot);
        assertTrue(r.ok(), () -> "valid anchor MUST verify ; got: " + r);
        assertEquals(TsaAnchorVerifier.Reason.VERIFIED, r.reason());
        assertEquals(fixedGenTime, r.tsaGenTime());
    }

    @Test
    void wrong_chain_root_fails_with_HASH_MISMATCH() throws Exception {
        byte[] signedRoot = sha256("real".getBytes());
        TsaClient.TsaResult res = client.requestToken(signedRoot);
        TsaAnchor anchor =
                TsaAnchor.newBuilder().setTsaTokenDer(ByteString.copyFrom(res.tokenDer())).build();
        byte[] differentRoot = sha256("different".getBytes());
        TsaAnchorVerifier.AnchorResult r = TsaAnchorVerifier.verify(anchor, differentRoot);
        assertFalse(r.ok());
        assertEquals(TsaAnchorVerifier.Reason.HASH_MISMATCH, r.reason());
    }

    @Test
    void empty_token_fails_with_EMPTY() {
        TsaAnchor anchor = TsaAnchor.newBuilder().build();
        TsaAnchorVerifier.AnchorResult r = TsaAnchorVerifier.verify(anchor, new byte[32]);
        assertFalse(r.ok());
        assertEquals(TsaAnchorVerifier.Reason.EMPTY, r.reason());
    }

    @Test
    void malformed_token_fails_with_TOKEN_PARSE_FAILED() {
        TsaAnchor anchor =
                TsaAnchor.newBuilder()
                        .setTsaTokenDer(ByteString.copyFrom(new byte[] {0x00, 0x01, 0x02, 0x03}))
                        .build();
        TsaAnchorVerifier.AnchorResult r = TsaAnchorVerifier.verify(anchor, new byte[32]);
        assertFalse(r.ok());
        assertEquals(TsaAnchorVerifier.Reason.TOKEN_PARSE_FAILED, r.reason());
    }
}
