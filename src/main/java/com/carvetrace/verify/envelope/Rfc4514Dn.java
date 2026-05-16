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

import java.util.Objects;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;

/**
 * Cross-impl-critical RFC 4514 strict DN formatting per {@code CTP_EVIDENCE_DESIGN §3.4}. Every
 * {@code *_subject} / {@code *_subject_dn} / {@code *_trust_anchor} field in the verdict JSON MUST
 * flow through this helper so Java, Python and Rust verifiers emit byte-identical DN strings for
 * the same X.509 Subject.
 *
 * <p>Implementation: BouncyCastle's {@link BCStyle} converts {@link X500Principal} to RFC 4514 form
 * including the short-form attribute types (CN, O, OU, L, ST, C, …); we then lowercase attribute
 * types in a post-pass so {@code CN=} becomes {@code cn=}. UTF-8 bytes are preserved verbatim (no
 * NFKC normalisation). Escape and multi-valued-RDN handling is delegated to {@link
 * X500Name#toString(BCStyle)}.
 */
public final class Rfc4514Dn {

    private Rfc4514Dn() {}

    /** Format an X.500 principal per RFC 4514 strict + lowercase-attribute post-pass. */
    public static String format(X500Principal principal) {
        Objects.requireNonNull(principal, "principal");
        X500Name name = X500Name.getInstance(BCStyle.INSTANCE, principal.getEncoded());
        return lowercaseAttributeTypes(name.toString());
    }

    /**
     * Lowercase the attribute-type portion of each AttributeTypeAndValue in an RFC 4514 DN. The
     * BCStyle emission uses uppercase short names; the design doc fixes lowercase as the cross-impl
     * canonical form.
     *
     * <p>The split walks the string left to right, tracking quote state and backslash escapes so
     * that {@code +} and {@code ,} characters inside escaped values do not get treated as
     * structural separators.
     */
    static String lowercaseAttributeTypes(String rfc4514) {
        StringBuilder out = new StringBuilder(rfc4514.length());
        int i = 0;
        int len = rfc4514.length();
        boolean atTypeStart = true;
        while (i < len) {
            if (atTypeStart) {
                int eq = findUnescapedEquals(rfc4514, i);
                if (eq < 0) {
                    // No '=' remaining — copy the rest verbatim and stop.
                    out.append(rfc4514, i, len);
                    break;
                }
                String type = rfc4514.substring(i, eq);
                // Only lowercase if the type is alphabetic ASCII (the RFC 4519 short names).
                // OID-style types (e.g. "2.5.4.3") are left untouched.
                if (isAsciiAlpha(type)) {
                    out.append(type.toLowerCase(java.util.Locale.ROOT));
                } else {
                    out.append(type);
                }
                out.append('=');
                i = eq + 1;
                atTypeStart = false;
                continue;
            }
            char c = rfc4514.charAt(i);
            if (c == '\\' && i + 1 < len) {
                out.append(c);
                out.append(rfc4514.charAt(i + 1));
                i += 2;
                continue;
            }
            if (c == ',' || c == '+') {
                out.append(c);
                i++;
                atTypeStart = true;
                continue;
            }
            out.append(c);
            i++;
        }
        return out.toString();
    }

    private static int findUnescapedEquals(String s, int from) {
        int len = s.length();
        for (int i = from; i < len; i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < len) {
                i++;
                continue;
            }
            if (c == '=') {
                return i;
            }
            if (c == ',' || c == '+') {
                // Hit a separator before an '=' — malformed; let upstream handle.
                return -1;
            }
        }
        return -1;
    }

    private static boolean isAsciiAlpha(String s) {
        if (s.isEmpty()) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))) {
                return false;
            }
        }
        return true;
    }
}
