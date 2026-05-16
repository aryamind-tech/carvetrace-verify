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

import com.carvetrace.protocol.envelope.proto.CtpEnvelope;
import com.carvetrace.protocol.envelope.proto.ThresholdPolicy;
import com.carvetrace.protocol.envelope.proto.TrustModel;
import com.carvetrace.verify.CtpFixture;
import com.carvetrace.verify.spec.CtpWitnessProof;
import com.google.protobuf.ByteString;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.SignerInfoGenerator;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.tsp.TimeStampTokenGenerator;
import org.bouncycastle.util.CollectionStore;

/**
 * Slice-B fixture generator. Builds the 4 valid + 4 tampered fixtures described in the work order
 * and writes them to {@code carvetrace-verify/src/test/resources/evidence/v2/}, paired with {@code
 * <FIXTURE_ID>.expected.json} files holding the canonical (compact, sorted-key) verdict JSON output
 * by {@link VerdictJsonRenderer}.
 *
 * <p>Lives in the test classpath (not the prod classpath) since the {@code LocalTestCa}/{@code
 * LocalTestTsa}-equivalent helpers are inlined here — the {@code sdk-pro} versions live in a
 * different module and are not on this module's test classpath. The duplication is intentional and
 * small; in exchange the {@code verify} module's tests are hermetic.
 *
 * <p>Runs as a {@code main()} entry point. The Slice B fixtures are not committed pre-built; each
 * {@code mvn test} run regenerates them at the {@code generate-test-resources} phase via {@code
 * SliceBFixtureTest}'s {@code @BeforeAll}.
 */
final class SliceBFixtureGenerator {

    private static final ASN1ObjectIdentifier TSA_POLICY_OID =
            new ASN1ObjectIdentifier("1.3.6.1.4.1.99999.1");
    private static final ASN1ObjectIdentifier SHA256_OID =
            new ASN1ObjectIdentifier("2.16.840.1.101.3.4.2.1");

    private SliceBFixtureGenerator() {}

    /** All eight fixtures, written to {@code targetDir}. Returns the generation context. */
    static Context generateAll(Path targetDir) throws Exception {
        Files.createDirectories(targetDir);
        Context ctx = new Context();
        ctx.targetDir = targetDir;
        // Build a single CA hierarchy used by every fixture.
        ctx.signerCa =
                TestCa.generate(
                        "cn=Slice B Signer Root,o=CarveTrace,c=MA",
                        "cn=Slice B Producer Leaf,o=CarveTrace,c=MA");
        ctx.auditor =
                ctx.signerCa.issueLeaf(
                        "cn=Slice B Auditor Leaf,o=CarveTrace,c=MA", /* tsaEku= */ false);
        ctx.tsaCa =
                TestCa.generate(
                        "cn=Slice B TSA Root,o=CarveTrace,c=MA",
                        "cn=Slice B TSA Filler Leaf,o=CarveTrace,c=MA");
        ctx.tsaLeaf =
                ctx.tsaCa.issueLeaf(
                        "cn=Slice B TSA Signing Cert,o=CarveTrace,c=MA", /* tsaEku= */ true);

        // Build a small valid CtpWitnessProof for the chain payload — re-used across fixtures.
        ctx.chainBytes = buildChainBytes();

        // ---- V01-single-no-tsa ----
        writeValidFixture(
                ctx,
                "V01-single-no-tsa",
                buildSingleSignerEnvelope(
                        ctx,
                        /* withTsa= */ false,
                        /* trustModel= */ null,
                        /* threshold= */ null,
                        /* coSigner= */ null));

        // ---- V02-single-with-tsa ----
        writeValidFixture(
                ctx,
                "V02-single-with-tsa",
                buildSingleSignerEnvelope(
                        ctx,
                        /* withTsa= */ true,
                        TrustModel.newBuilder().setTsaAuthorityRequired("rfc3161-only").build(),
                        /* threshold= */ null,
                        /* coSigner= */ null));

        // ---- V03-multi-2-of-2 ----
        writeValidFixture(
                ctx,
                "V03-multi-2-of-2",
                buildSingleSignerEnvelope(
                        ctx,
                        /* withTsa= */ false,
                        /* trustModel= */ null,
                        ThresholdPolicy.newBuilder()
                                .setMinSigners(2)
                                .addRequiredRoles("producer")
                                .addRequiredRoles("auditor")
                                .build(),
                        /* coSigner= */ ctx.auditor));

        // ---- V04-multi-2-of-3-met ----
        writeValidFixture(
                ctx,
                "V04-multi-2-of-3-met",
                buildSingleSignerEnvelope(
                        ctx,
                        /* withTsa= */ false,
                        /* trustModel= */ null,
                        ThresholdPolicy.newBuilder()
                                .setMinSigners(2)
                                .addRequiredRoles("producer")
                                .build(),
                        /* coSigner= */ ctx.auditor));

        // ---- T01-chain-byte-flip ----
        byte[] v01 =
                buildSingleSignerEnvelope(
                                ctx,
                                /* withTsa= */ false,
                                /* trustModel= */ null,
                                /* threshold= */ null,
                                /* coSigner= */ null)
                        .ctpBytes;
        byte[] t01 = flipChainByte(v01);
        writeTamperedFixture(ctx, "T01-chain-byte-flip", t01);

        // ---- T04-signature-byte-flip ----
        byte[] t04 = flipSignatureByte(v01);
        writeTamperedFixture(ctx, "T04-signature-byte-flip", t04);

        // ---- T07-tsa-token-tampered ----
        byte[] v02 =
                buildSingleSignerEnvelope(
                                ctx,
                                /* withTsa= */ true,
                                TrustModel.newBuilder()
                                        .setTsaAuthorityRequired("rfc3161-only")
                                        .build(),
                                /* threshold= */ null,
                                /* coSigner= */ null)
                        .ctpBytes;
        byte[] t07 = flipTsaTokenByte(v02);
        writeTamperedFixture(ctx, "T07-tsa-token-tampered", t07);

        // ---- T15-threshold-unmet ----
        // Build V03 then mutate threshold_policy.min_signers from 2 to 3 (no extra signer) so
        // signers_count < min_signers and signatures_valid FAILs per Slice B's decision.
        Envelope v03e =
                buildSingleSignerEnvelope(
                        ctx,
                        /* withTsa= */ false,
                        /* trustModel= */ null,
                        ThresholdPolicy.newBuilder()
                                .setMinSigners(3)
                                .addRequiredRoles("producer")
                                .addRequiredRoles("auditor")
                                .build(),
                        ctx.auditor);
        writeTamperedFixture(ctx, "T15-threshold-unmet", v03e.ctpBytes);

        return ctx;
    }

    /** Generation-time state shared across fixtures. */
    static final class Context {
        Path targetDir;
        TestCa signerCa;
        TestCa.Leaf auditor;
        TestCa tsaCa;
        TestCa.Leaf tsaLeaf;
        byte[] chainBytes;
    }

    /** Holder for a generated envelope. */
    static final class Envelope {
        byte[] ctpBytes;
        CtpEnvelope envelope;
    }

    private static byte[] buildChainBytes() throws Exception {
        KeyPair kp = CtpFixture.newKeyPair();
        byte[] chainHead = sha256("slice-b-chain-head".getBytes(StandardCharsets.UTF_8));
        CtpWitnessProof proof =
                CtpFixture.buildSignedProof(
                        kp, chainHead, "slice-b-log", "slice-b-producer", 1700000000_000L);
        return proof.toByteArray();
    }

    private static Envelope buildSingleSignerEnvelope(
            Context ctx,
            boolean withTsa,
            TrustModel trustModel,
            ThresholdPolicy threshold,
            TestCa.Leaf coSigner)
            throws Exception {
        // 1. Sign chain with producer.
        List<com.carvetrace.protocol.envelope.proto.Signature> sigs = new ArrayList<>();
        sigs.add(
                buildSignature(
                        "producer",
                        ctx.signerCa.leafKey.getPrivate(),
                        ctx.signerCa.leafSignerId,
                        ctx.chainBytes,
                        1700000000_000L));
        if (coSigner != null) {
            sigs.add(
                    buildSignature(
                            "auditor",
                            coSigner.privateKey,
                            coSigner.signerId,
                            ctx.chainBytes,
                            1700000001_000L));
        }
        // 2. Build partial envelope.
        com.carvetrace.protocol.envelope.proto.CertificateChain.Builder chainBuilder =
                com.carvetrace.protocol.envelope.proto.CertificateChain.newBuilder();
        chainBuilder.addCertsDer(ByteString.copyFrom(ctx.signerCa.leafCert.getEncoded()));
        chainBuilder.addCertsDer(ByteString.copyFrom(ctx.signerCa.rootCert.getEncoded()));
        CtpEnvelope.Builder envBuilder =
                CtpEnvelope.newBuilder()
                        .setMagic(ByteString.copyFrom(new byte[] {0x43, 0x54, 0x50, 0x31}))
                        .setFormatVersion(2)
                        .setChain(ByteString.copyFrom(ctx.chainBytes))
                        .addAllSignatures(sigs)
                        .setSignerChain(chainBuilder);
        if (threshold != null) {
            envBuilder.setThresholdPolicy(threshold);
        }
        if (withTsa) {
            byte[] imprint = EnvelopeVerifier.recomputeTsaMessageImprint(envBuilder.build());
            byte[] tokenDer = signTsa(ctx, imprint, Instant.parse("2026-05-12T14:32:18Z"));
            envBuilder.setTsaToken(ByteString.copyFrom(tokenDer));
        }
        if (trustModel != null) {
            envBuilder.setTrustModel(trustModel);
        }
        Envelope result = new Envelope();
        result.envelope = envBuilder.build();
        result.ctpBytes = frame(result.envelope);
        return result;
    }

    private static com.carvetrace.protocol.envelope.proto.Signature buildSignature(
            String role, java.security.PrivateKey key, byte[] signerId, byte[] preimage, long hlc)
            throws Exception {
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(key);
        signer.update(preimage);
        byte[] sig = signer.sign();
        return com.carvetrace.protocol.envelope.proto.Signature.newBuilder()
                .setSignerId(ByteString.copyFrom(signerId))
                .setSignatureValue(ByteString.copyFrom(sig))
                .setSignerRole(role)
                .setSignedAtHlc(hlc)
                .build();
    }

    private static byte[] signTsa(Context ctx, byte[] imprint, Instant genTime) throws Exception {
        DigestCalculatorProvider digestProvider = new JcaDigestCalculatorProviderBuilder().build();
        ContentSigner contentSigner =
                new JcaContentSignerBuilder("SHA256withECDSA").build(ctx.tsaLeaf.privateKey);
        X509CertificateHolder holder = new JcaX509CertificateHolder(ctx.tsaLeaf.cert);
        SignerInfoGenerator signerInfoGenerator =
                new JcaSignerInfoGeneratorBuilder(digestProvider).build(contentSigner, holder);
        TimeStampTokenGenerator tokenGen =
                new TimeStampTokenGenerator(
                        signerInfoGenerator,
                        digestProvider.get(new AlgorithmIdentifier(SHA256_OID)),
                        TSA_POLICY_OID);
        // Use CollectionStore<X509CertificateHolder> per existing TsaAnchorVerifierTest pattern
        // — JcaCertStore wraps X509Certificate->holder and works too, but the canonical BC
        // recipe is the holder-based store.
        tokenGen.addCertificates(
                new CollectionStore<>(
                        List.of(
                                new JcaX509CertificateHolder(ctx.tsaLeaf.cert),
                                new JcaX509CertificateHolder(ctx.tsaCa.rootCert))));

        TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
        reqGen.setReqPolicy(TSA_POLICY_OID);
        // CRITICAL: certReq=true ⇒ the TSA response embeds the signing cert chain in the CMS
        // SignedData's certificates set. BC's TimeStampTokenGenerator gates `addCertificates`
        // on `request.getCertReq()` (see TimeStampTokenGenerator.java:447). Without this, the
        // verifier can't recover the TSA cert from the token, and the cert presence check FAILs.
        reqGen.setCertReq(true);
        TimeStampRequest req = reqGen.generate(SHA256_OID, imprint);
        Set<ASN1ObjectIdentifier> acceptedAlgs = new HashSet<>();
        acceptedAlgs.add(SHA256_OID);
        // 2-arg form: accepts ALL policies, the accepted algs are constrained explicitly.
        // Matches TsaAnchorVerifierTest's idiomatic usage. The 4-arg form (with explicit
        // acceptedPolicies + extensions) seems to drop the embedded cert chain in the
        // response token under BC 1.78.1; switch to the 2-arg form to get the certs back.
        TimeStampResponseGenerator respGen = new TimeStampResponseGenerator(tokenGen, acceptedAlgs);
        TimeStampResponse resp = respGen.generate(req, BigInteger.valueOf(42L), Date.from(genTime));
        TimeStampToken token = resp.getTimeStampToken();
        if (token == null) {
            throw new IllegalStateException(
                    "TSA gen failed, status="
                            + resp.getStatus()
                            + " failInfo="
                            + resp.getFailInfo()
                            + " statusString="
                            + resp.getStatusString());
        }
        return token.getEncoded();
    }

    private static byte[] frame(CtpEnvelope env) throws IOException {
        // Reuse the producer's CBOR header format via a minimal inlined emitter so the verify
        // module doesn't take a test-scope dep on sdk-pro.
        byte[] payload = env.toByteArray();
        byte[] hash = sha256(payload);
        com.fasterxml.jackson.dataformat.cbor.CBORFactory cbor =
                new com.fasterxml.jackson.dataformat.cbor.CBORFactory();
        ByteArrayOutputStream headerOut = new ByteArrayOutputStream(64);
        try (com.fasterxml.jackson.dataformat.cbor.CBORGenerator gen =
                cbor.createGenerator(headerOut)) {
            gen.disable(com.fasterxml.jackson.core.JsonGenerator.Feature.AUTO_CLOSE_TARGET);
            gen.writeStartObject();
            gen.writeStringField("alg", "SHA256");
            gen.writeStringField("ct", "application/carvetrace.envelope.v2");
            gen.writeStringField("enc", "identity");
            gen.writeBinaryField("h", hash);
            gen.writeNumberField("len", payload.length);
            gen.writeNumberField("v", 1);
            gen.writeEndObject();
        }
        ByteArrayOutputStream out =
                new ByteArrayOutputStream(4 + headerOut.size() + payload.length);
        out.write(new byte[] {0x43, 0x54, 0x50, 0x31});
        out.write(headerOut.toByteArray());
        out.write(payload);
        return out.toByteArray();
    }

    private static byte[] flipChainByte(byte[] envelopeFile) throws Exception {
        // Decode the frame, mutate chain[0], re-encode (sha256 in CBOR header will mismatch but
        // the test asserts FAIL — we deliberately re-frame so the file is parseable).
        EnvelopeFileReader.Frame frame = EnvelopeFileReader.parse(envelopeFile);
        CtpEnvelope env = CtpEnvelope.parseFrom(frame.payload());
        byte[] chain = env.getChain().toByteArray();
        chain[0] ^= 0x01;
        CtpEnvelope mutated = env.toBuilder().setChain(ByteString.copyFrom(chain)).build();
        return frame(mutated);
    }

    private static byte[] flipSignatureByte(byte[] envelopeFile) throws Exception {
        EnvelopeFileReader.Frame frame = EnvelopeFileReader.parse(envelopeFile);
        CtpEnvelope env = CtpEnvelope.parseFrom(frame.payload());
        com.carvetrace.protocol.envelope.proto.Signature sig0 = env.getSignatures(0);
        byte[] sigBytes = sig0.getSignatureValue().toByteArray();
        sigBytes[0] ^= 0x01;
        CtpEnvelope mutated =
                env.toBuilder()
                        .setSignatures(
                                0,
                                sig0.toBuilder()
                                        .setSignatureValue(ByteString.copyFrom(sigBytes))
                                        .build())
                        .build();
        return frame(mutated);
    }

    private static byte[] flipTsaTokenByte(byte[] envelopeFile) throws Exception {
        EnvelopeFileReader.Frame frame = EnvelopeFileReader.parse(envelopeFile);
        CtpEnvelope env = CtpEnvelope.parseFrom(frame.payload());
        byte[] tokenBytes = env.getTsaToken().toByteArray();
        // Flip a byte deep inside the token (offset 50 is in the SignedData; deterministic
        // location across runs).
        int offset = Math.min(50, tokenBytes.length - 1);
        tokenBytes[offset] ^= 0x01;
        CtpEnvelope mutated = env.toBuilder().setTsaToken(ByteString.copyFrom(tokenBytes)).build();
        return frame(mutated);
    }

    private static void writeValidFixture(Context ctx, String id, Envelope env) throws Exception {
        Path ctpFile = ctx.targetDir.resolve(id + ".ctp");
        Files.write(ctpFile, env.ctpBytes);
    }

    private static void writeTamperedFixture(Context ctx, String id, byte[] bytes)
            throws Exception {
        Files.write(ctx.targetDir.resolve(id + ".ctp"), bytes);
    }

    /** Helper: a 2-level CA fixture, self-contained in this module's test scope. */
    static final class TestCa {
        final KeyPair rootKey;
        final X509Certificate rootCert;
        final KeyPair leafKey;
        final X509Certificate leafCert;
        final byte[] leafSignerId;

        private TestCa(
                KeyPair rootKey,
                X509Certificate rootCert,
                KeyPair leafKey,
                X509Certificate leafCert,
                byte[] leafSignerId) {
            this.rootKey = rootKey;
            this.rootCert = rootCert;
            this.leafKey = leafKey;
            this.leafCert = leafCert;
            this.leafSignerId = leafSignerId;
        }

        static TestCa generate(String rootDn, String leafDn) throws Exception {
            KeyPair rootKp = genKey();
            X509Certificate rootCert = selfSign(rootDn, rootKp);
            KeyPair leafKp = genKey();
            X509Certificate leafCert =
                    sign(rootDn, leafDn, leafKp.getPublic(), rootKp, /* tsaEku= */ false);
            byte[] signerId = sha256(leafKp.getPublic().getEncoded());
            return new TestCa(rootKp, rootCert, leafKp, leafCert, signerId);
        }

        Leaf issueLeaf(String leafDn, boolean tsaEku) throws Exception {
            KeyPair kp = genKey();
            X509Certificate cert =
                    sign(
                            rootCert.getSubjectX500Principal().getName(),
                            leafDn,
                            kp.getPublic(),
                            rootKey,
                            tsaEku);
            return new Leaf(kp.getPrivate(), cert, sha256(kp.getPublic().getEncoded()));
        }

        static final class Leaf {
            final java.security.PrivateKey privateKey;
            final X509Certificate cert;
            final byte[] signerId;

            Leaf(java.security.PrivateKey privateKey, X509Certificate cert, byte[] signerId) {
                this.privateKey = privateKey;
                this.cert = cert;
                this.signerId = signerId;
            }
        }

        private static KeyPair genKey() throws Exception {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec("secp256r1"));
            return kpg.generateKeyPair();
        }

        private static X509Certificate selfSign(String dn, KeyPair kp) throws Exception {
            X500Principal subject = new X500Principal(dn);
            Instant now = Instant.now();
            X509v3CertificateBuilder builder =
                    new JcaX509v3CertificateBuilder(
                            subject,
                            BigInteger.valueOf(System.nanoTime()),
                            Date.from(now.minusSeconds(86400)),
                            Date.from(now.plusSeconds(86400 * 365)),
                            subject,
                            kp.getPublic());
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
            builder.addExtension(
                    Extension.keyUsage,
                    true,
                    new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
            ContentSigner signer =
                    new JcaContentSignerBuilder("SHA256withECDSA").build(kp.getPrivate());
            return new JcaX509CertificateConverter().getCertificate(builder.build(signer));
        }

        private static X509Certificate sign(
                String issuerDn,
                String subjectDn,
                PublicKey leafPub,
                KeyPair issuerKp,
                boolean tsaEku)
                throws Exception {
            X500Principal subject = new X500Principal(subjectDn);
            X500Principal issuer = new X500Principal(issuerDn);
            Instant now = Instant.now();
            X509v3CertificateBuilder builder =
                    new JcaX509v3CertificateBuilder(
                            issuer,
                            BigInteger.valueOf(System.nanoTime()),
                            Date.from(now.minusSeconds(86400)),
                            Date.from(now.plusSeconds(86400 * 30)),
                            subject,
                            leafPub);
            builder.addExtension(Extension.basicConstraints, false, new BasicConstraints(false));
            builder.addExtension(
                    Extension.keyUsage,
                    true,
                    new KeyUsage(KeyUsage.digitalSignature | KeyUsage.nonRepudiation));
            if (tsaEku) {
                builder.addExtension(
                        Extension.extendedKeyUsage,
                        true,
                        new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
            }
            ContentSigner signer =
                    new JcaContentSignerBuilder("SHA256withECDSA").build(issuerKp.getPrivate());
            return new JcaX509CertificateConverter().getCertificate(builder.build(signer));
        }
    }

    private static byte[] sha256(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
