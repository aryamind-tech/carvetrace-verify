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

/**
 * Content resolution and full-content verification for by-reference Carvetrace events (PM.01, spec
 * v2.4).
 *
 * <p>This package provides:
 *
 * <ul>
 *   <li>{@link com.carvetrace.verify.content.ContentResolver} — pluggable SPI keyed by URI scheme.
 *   <li>{@link com.carvetrace.verify.content.FileContentResolver} and {@link
 *       com.carvetrace.verify.content.HttpContentResolver} — bundled JDK-only implementations.
 *   <li>{@link com.carvetrace.verify.content.ContentResolverRegistry} — ServiceLoader-driven
 *       lookup.
 *   <li>{@link com.carvetrace.verify.content.ContentVerifier} — fetches, hashes, compares.
 * </ul>
 *
 * <p>An {@code s3://} resolver lives in a separate optional module {@code carvetrace-verify-aws}
 * (D32) to keep this artifact dependency-minimal and WASM-compilable.
 *
 * <p>Operators use this from the verify CLI's {@code verify content} subcommand, or
 * programmatically via {@link com.carvetrace.verify.content.ContentVerifier#discover()}.
 */
package com.carvetrace.verify.content;
