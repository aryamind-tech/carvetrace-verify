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

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * X.509 trust anchor store for the producer / signer chain in {@code CtpEnvelope.signer_chain}.
 * Pairs with the existing {@link com.carvetrace.verify.anchor.TsaTrustStore} (for TSA signing
 * certs). Loads trust anchors from PEM-encoded streams or directly from a {@link KeyStore} of
 * trusted-cert entries; exposes them as a {@code Set<TrustAnchor>} for {@link
 * java.security.cert.CertPathValidator}.
 *
 * <p>v0.1 only models trust anchors as {@code TrustAnchor(cert, null)}; name-constraints are not
 * carried (the bundled Mozilla CA roots don't use them, and we intentionally don't load JVM
 * defaults to keep verifier output reproducible across hosts).
 */
public final class SignerTrustStore {

    private final List<X509Certificate> certs = new ArrayList<>();

    private SignerTrustStore() {}

    /** Empty trust store. Caller adds certs explicitly. */
    public static SignerTrustStore empty() {
        return new SignerTrustStore();
    }

    /** Build a trust store from a JCA {@link KeyStore}, taking every trusted-cert entry. */
    public static SignerTrustStore fromKeyStore(KeyStore keyStore) throws KeyStoreException {
        Objects.requireNonNull(keyStore, "keyStore");
        SignerTrustStore out = new SignerTrustStore();
        java.util.Enumeration<String> aliases = keyStore.aliases();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            if (!keyStore.isCertificateEntry(alias)) continue;
            java.security.cert.Certificate c = keyStore.getCertificate(alias);
            if (c instanceof X509Certificate x) {
                out.certs.add(x);
            }
        }
        return out;
    }

    /** Add one or more PEM certs from {@code pemStream}. */
    public SignerTrustStore addPem(InputStream pemStream) throws CertificateException {
        Objects.requireNonNull(pemStream, "pemStream");
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        Collection<? extends java.security.cert.Certificate> loaded =
                cf.generateCertificates(pemStream);
        for (java.security.cert.Certificate c : loaded) {
            if (c instanceof X509Certificate x) {
                certs.add(x);
            }
        }
        return this;
    }

    /** Add one cert from raw DER bytes. */
    public SignerTrustStore addDer(byte[] der) throws CertificateException {
        Objects.requireNonNull(der, "der");
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        java.security.cert.Certificate c = cf.generateCertificate(new ByteArrayInputStream(der));
        if (c instanceof X509Certificate x) {
            certs.add(x);
        }
        return this;
    }

    /** Add a pre-parsed cert directly. */
    public SignerTrustStore addCertificate(X509Certificate cert) {
        Objects.requireNonNull(cert, "cert");
        certs.add(cert);
        return this;
    }

    /** Read-only view of the trusted certs. */
    public List<X509Certificate> certificates() {
        return Collections.unmodifiableList(certs);
    }

    /** Convert to a {@code Set<TrustAnchor>} for {@link java.security.cert.CertPathValidator}. */
    public Set<TrustAnchor> toTrustAnchors() {
        Set<TrustAnchor> anchors = new HashSet<>();
        for (X509Certificate c : certs) {
            anchors.add(new TrustAnchor(c, null));
        }
        return anchors;
    }

    /** True if no certs are configured. */
    public boolean isEmpty() {
        return certs.isEmpty();
    }

    /**
     * Convenience factory: build an in-memory {@link KeyStore} of type {@code PKCS12} that holds
     * every cert in this trust store as a trusted-cert entry. Useful for components that require a
     * {@code KeyStore} as input.
     */
    public KeyStore toKeyStore()
            throws KeyStoreException, IOException, NoSuchAlgorithmException, CertificateException {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        int i = 0;
        for (X509Certificate c : certs) {
            ks.setCertificateEntry("anchor-" + i, c);
            i++;
        }
        return ks;
    }
}
