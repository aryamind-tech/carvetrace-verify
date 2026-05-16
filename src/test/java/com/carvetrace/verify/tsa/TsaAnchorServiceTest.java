/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tsa;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.X509CertificateHolder;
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
import org.junit.jupiter.api.io.TempDir;

class TsaAnchorServiceTest {

    private HttpServer server;
    private TsaClient client;

    @BeforeEach
    void setup() throws Exception {
        Instant fixed = Instant.parse("2026-05-15T12:00:00Z");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        X500Name subject = new X500Name("CN=ServiceTest TSA");
        BigInteger serial = BigInteger.valueOf(System.nanoTime());
        JcaX509v3CertificateBuilder cb =
                new JcaX509v3CertificateBuilder(
                        subject,
                        serial,
                        Date.from(fixed.minus(Duration.ofDays(30))),
                        Date.from(fixed.plus(Duration.ofDays(365))),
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
                                                Date.from(fixed))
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
                                "inproc",
                                "http://127.0.0.1:" + server.getAddress().getPort() + "/tsa")
                        .timeout(Duration.ofSeconds(5))
                        .build();
    }

    @AfterEach
    void teardown() {
        if (server != null) server.stop(0);
    }

    @Test
    void anchor_persists_proto_to_dir(@TempDir Path tmp) throws Exception {
        byte[] head = new byte[32];
        for (int i = 0; i < 32; i++) head[i] = (byte) i;
        TsaAnchorService svc = new TsaAnchorService(client, () -> head, tmp);
        TsaAnchor anchor = svc.anchor();
        assertEquals("inproc", anchor.getTsaProvider());
        assertEquals(32, anchor.getChainHeadAtAnchor().size());
        assertTrue(anchor.getTsaTokenDer().size() > 100);

        // Check it landed on disk + readAll() picks it up.
        List<TsaAnchor> all = svc.readAll();
        assertEquals(1, all.size());
        assertEquals(anchor.getAnchorTimeHlc(), all.get(0).getAnchorTimeHlc());
    }

    @Test
    void multiple_anchors_sorted_by_hlc(@TempDir Path tmp) throws Exception {
        byte[] head = new byte[32];
        TsaAnchorService svc = new TsaAnchorService(client, () -> head, tmp);
        for (int i = 0; i < 3; i++) {
            svc.anchor();
            Thread.sleep(2);
        }
        List<TsaAnchor> all = svc.readAll();
        assertEquals(3, all.size());
        for (int i = 1; i < all.size(); i++) {
            assertTrue(
                    all.get(i).getAnchorTimeHlc() > all.get(i - 1).getAnchorTimeHlc(),
                    "anchors MUST be sorted by anchor_time_hlc");
        }
    }

    @Test
    void invalid_head_throws(@TempDir Path tmp) throws Exception {
        TsaAnchorService svc = new TsaAnchorService(client, () -> new byte[16], tmp);
        assertThrows(TsaException.class, svc::anchor);
    }
}
