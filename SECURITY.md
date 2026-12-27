# Security Policy

## Replay, proxies, and example bootstrap

MPP credentials are reusable exact-request bearer material until expiry, not single-use tokens.
Use short expiries and idempotency or transaction-uniqueness controls for state-changing actions;
an application may maintain optional consumed-state when one-time business semantics are required.

Forwarded addresses are trusted only at an explicit trusted proxy boundary. IP and IPv6-prefix
rate-limit buckets are spoofable abuse controls, not a user identity or authorization boundary.

Example LNbits auto-provision is disabled by default. It requires explicit local-development
consent, a complete allowed profile set, local target validation, bounded direct requests, and an
in-memory key. A configuration String cannot be reliably zeroized, so this residual risk is
limited to the opted-in disposable example lifecycle.

## Dependency provenance and local credentials

Gradle verifies both SHA-256 checksums and publisher signatures using the committed
`gradle/verification-metadata.xml` and `gradle/verification-keyring.keys`. A dependency without
usable publisher authentication requires one exact, independently reviewed row in
`config/dependency-provenance-exceptions.tsv`; rows record the coordinate, artifact bytes,
authoritative source, rationale, owner, next review deadline, and renewal trigger.
`validateDependencyProvenance` requires such a row for every artifact Gradle can accept on its
checksum alone: one whose checksum carries any `reason` annotation, or one that no non-ignored
trusted-key scope for its exact coordinates and no artifact pin to a non-ignored key in the
committed keyring covers. The validator cannot detect, offline, an artifact under a covering scope that another key
signs. Every dependency change therefore needs a detached-signature classification, and such an
artifact must be annotated `reason="Signature is not from a key trusted for these coordinates"`.
A trusted key covers only signatures it made while valid. Its validity ends at the earliest of
its expiry (or its signing subkey's expiry) as recorded in the committed keyring, and its
revocation. An artifact signed later gets an artifact-scoped `<ignored-key>` and an exact row.
Gradle and the validator do not check key validity offline, so each renewal and dependency
change must classify the artifacts covered by revoked or expired keys. A `<trusted-key>` or
`<pgp>` reference may name a subkey, so match every reference against both primary and subkey
fingerprints when finding those keys. A key's scope covers an artifact only when every
attribute it sets (`group`, `name`, `version` and `file`) matches.
The legacy
`review-date` column is an inclusive UTC deadline, not the date the review was performed;
validation rejects it when it precedes the current UTC date. Record the actual review date,
exact source-byte evidence, publisher-authentication limitations, and owner-approved bounded
next deadline in the accompanying review record. The owner must explicitly justify each
renewal interval; there is no automatic extension or implied repository-wide cadence. A
passed validator or matching committed files alone is not a review. The
[September 23 review](docs/security/DEPENDENCY-PROVENANCE-REVIEW-2026-09-23.md) chose 30 days
for that renewal only. A dependency, key, checksum, or source change requires review before
the deadline; date changes alone cannot satisfy renewal. The current review is the
[second December 27 review](docs/security/DEPENDENCY-PROVENANCE-REVIEW-2026-12-27-2.md). It
reconciled the ledger with the Spring Boot 4.2.1 update: 216 superseded rows were retired and 217
exact rows added at the existing 2027-02-15 UTC deadline. No trust was added. The
[first December 27 review](docs/security/DEPENDENCY-PROVENANCE-REVIEW-2026-12-27.md) reconciled the
ledger with the Spring Boot 4.1.4 update: 256 superseded rows were retired and 279 exact rows added
at the existing 2027-02-15 UTC deadline. Artifacts from signers not seen before are accepted only
by exact checksum. No trust was added. The
[December 26 review](docs/security/DEPENDENCY-PROVENANCE-REVIEW-2026-12-26.md) re-verified
the source bytes of every row and renewed the ledger through 2027-02-15 UTC. It also checked
the signature on every artifact without a row and found none made after its key's recorded
expiry or revocation. No trust was added. The
[November 21 review](docs/security/DEPENDENCY-PROVENANCE-REVIEW-2026-11-21.md) refreshed
six of the 18 revoked or expired trusted keys with newer self-signatures from their own
primary keys, retiring the 12 rows (EX-879..EX-881, EX-885..EX-893) whose artifacts were
signed while those keys were valid. It trusts the new Spotless signing subkey, which the
already-trusted DiffPlug primary key certifies, for `com.diffplug.spotless`. It lifts the
OkHttp hold without trusting the new lysine.dev key, so OkHttp 5.5.1 lands on exact rows. A
keyring refresh adds only self-signatures that verify against a fingerprint already in the
keyring, never a new UID or third-party certification. Adding a subkey requires its own
reviewed approval. The
[second November 18 review](docs/security/DEPENDENCY-PROVENANCE-REVIEW-2026-11-18-2.md)
reconciled the ledger with the Tomcat 11.0.29, CycloneDX 3.6.1, build-health 3.20.3 and
Gradle 9.9.1 updates: 29 superseded rows were replaced like for like by exact rows at the
existing 2026-12-31 UTC deadline, and the key-validity sweep found no new artifact in the scope
of a revoked or expired key. No trust was added. The
[November 18 review](docs/security/DEPENDENCY-PROVENANCE-REVIEW-2026-11-18.md)
re-verified the source bytes of every row and renewed the ledger through 2026-12-31 UTC, in the
same week as the CVE-2025-32013 suppression deadline. It also applied the key-validity rule:
of 18 revoked or expired trusted keys, 19 artifacts were signed after their key's recorded
expiry and now need exact rows. No trust was added.
The [November 15 review](docs/security/DEPENDENCY-PROVENANCE-REVIEW-2026-11-15.md)
reconciled the ledger with the Byte Buddy, build-health and Spotless updates: 14 superseded
rows were removed and 14 exact rows added at the existing 2026-12-01 UTC deadline, without
adding any trusted key. It also records three held updates: OkHttp 5.5.1, the Protobuf Gradle
plugin 0.10.1, and Spotless 8.10.3+. The
[November 3 review](docs/security/DEPENDENCY-PROVENANCE-REVIEW-2026-11-03.md)
re-verified the source bytes of every row and renewed the ledger through 2026-12-01 UTC. It
also added 64 rows for checksum-only artifacts that the earlier validator did not require.
The [November 1 review](docs/security/DEPENDENCY-PROVENANCE-REVIEW-2026-11-01.md) reconciled
the ledger with the Spring Boot 4.1.2 upgrade: 285 rows for superseded artifacts were
removed and 332 exact rows added on re-verified source bytes, without adding any trusted key.

Never accept generated verification metadata, a key-server identity, or a valid signature
from an unauthenticated key as publisher approval by itself. Re-resolve from an isolated
Gradle user home after any dependency, checksum, publisher key, or exception change.

The [September 30 reconciliation](keel/2026-09-28-dependency-provenance-renewal.md) independently
matched all 464 exception artifacts to their exact HTTPS source bytes and metadata SHA-256.
Of these, 146 detached signatures verified with keys in the committed keyring, while 318
could not be verified with that keyring in an isolated GPG home. The signing key ID
associated with each of the 464 exception artifacts remains explicitly ignored in Gradle
verification metadata. The earlier review's blanket
key-unavailability explanation is therefore incomplete: key presence and cryptographic
validity do not establish independent publisher identity. The 146 rationales now identify
that trust gap. All exact checksum exceptions and their October 23 UTC deadlines are retained;
this reconciliation neither extends them nor authenticates publisher fingerprints. Key recovery,
independent publisher-identity confirmation, and changes to signature trust require separate
review before any exception is removed.

The repository ignores common private-key, keystore, macaroon, and TLS credential filenames by
default. A reviewed non-secret fixture may be force-added deliberately; force-add is a review
exception, never evidence that a secret is safe to commit.

Dependency-Check runs daily at an off-minute and can be started manually. Its report is retained
for seven days. A missing, cancelled, failed, or older report is stale release evidence and must be
refreshed before approval.

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.x     | Yes       |

## Reporting a Vulnerability

**Do NOT open a public issue for security vulnerabilities.**

Email [security@greenharborlabs.com](mailto:security@greenharborlabs.com) with:

- Description of the vulnerability
- Steps to reproduce
- Potential impact

## Response Timeline

- **48 hours**: Acknowledgment of your report
- **7 days**: Initial assessment and remediation plan
- Fixes will be released as patch versions with a coordinated disclosure

## Operational Security Limitations

Paygate's controls are deliberately scoped. Deployments must account for these boundaries:

- **MPP is an exact-request reusable bearer, not replay prevention.** The authenticated binding covers method, application-relative path, exact raw-query presence and value (absent and empty differ), bounded body digest, and expiry. The HMAC-bound challenge `opaque` also binds the canonical route pattern, request method, and capability declaration, and the bound charge amount must cover the trusted current price, so a credential cannot run a different or more expensive handler selected by headers, content negotiation, or request-dependent pricing. The challenge `realm` must equal the verifying service name, which auto-configuration always supplies from `paygate.service-name`; `MppProtocol` instances built with the older constructors do not check it. Use one challenge-binding secret per service; a secret consisting of one repeated byte fails startup. The credential can be presented repeatedly until expiry for only that request identity and is transferable to anyone who obtains it; Paygate has no single-use ledger.
- **Required L402 boundaries are fail closed.** Fresh and cached authorization requires root-key state plus authenticated service, route, actual method, `valid_until`, and issued capability ceiling. A cache hit may avoid signature recomputation but still revalidates authoritative root-key state and request boundaries; cache eviction alone is neither revocation nor proof of invalidity. Holders can only append caveats, so issuer evidence (the required boundaries, `{service}_price_sats`, and a bound `client_ip`) counts only from caveats before the first `{service}_valid_until`; the same key appended after it is treated as absent and never surfaces as a verified attribute. Custom issuers must sign a price caveat and place `{service}_valid_until` after every other issuer caveat.
- **Rate-limit identities are not identities.** `paygate.rate-limit.ipv6-prefix-length` defaults to 64 and accepts 0–128 bits. Subnet rotation and eviction from the bounded bucket cache can restore burst capacity, so this remains abuse control rather than an identity or authorization boundary.
- **Request paths are canonical or rejected.** Before policy lookup, every request whose once-decoded path has a `.`, `..`, or empty segment (a single trailing slash is allowed), residual `%`, `\`, or `;` path parameters is rejected with 400, whether or not it is paid. The path Paygate authorizes, digests, and evaluates for `path` caveats is therefore the path Spring dispatches on. Paid manual routes served by non-`@RequestMapping` handlers also fail closed (500) at the handler interceptor when no successful Paygate decision was recorded.
- **Forwarded client addresses depend on proxy trust.** `X-Forwarded-For` is considered only when `paygate.trust-forwarded-headers=true` and the direct peer is listed in `paygate.trusted-proxy-addresses`. Trusted-proxy resolution occurs before rate identity and `client_ip` evaluation. All `X-Forwarded-For` field lines are joined in order; the right-to-left walk stops at the first entry that is not an IP literal and uses the nearest trusted hop, and client-address binding fails closed when lines are ambiguous. Built-in `client_ip` caveats use literal exact-string comparison; they perform no DNS lookup or CIDR interpretation.
- **Protected request bodies are bounded, not streaming support.** `paygate.request-body.max-bytes` defaults to 8192 and accepts 1–16,777,216 bytes (16 MiB). An over-limit body is rejected before protected handler work, but bounded capture does not make arbitrary streaming or upload workloads suitable. In Spring Security mode, paid bodies are captured before `FormContentFilter`, `HiddenHttpMethodFilter`, and `CsrfFilter` can consume them, and a body shorter than its declared `Content-Length` is rejected with 400 in both modes. In servlet mode, a paid request acquires its rate-limit token before the body is captured or a named pricing strategy runs. In Spring Security mode, the early capture filter can still read up to `max-bytes` before rate limiting.
- **Presented invalid credentials do not create recovery artifacts.** Malformed credentials return a stable safe 400; structurally valid but invalid, expired, or insufficient credentials return 402 without a replacement invoice or root key. Rate limits return 429. Lightning outages and unexpected server failures return 503 and never permit protected work. An exception thrown by the application after a successful payment decision propagates to the container's error handling instead of being reported as 503; security chains that authenticate `/error` must permit it or the ERROR dispatch. In Spring Security mode, only a presented credential that fails for a client-fault reason (malformed 400, invalid or expired 402, or an unclassified 401) consumes the auth-failure penalty; backend 503s, first challenges, and re-price replacement challenges do not. In servlet mode, every presented-credential validation failure consumes the penalty, including a validation-time `UNAVAILABLE` 503, while unexpected server errors do not.
- **Paygate error responses are non-cacheable.** Every Paygate-generated 401, 402, malformed-credential, validation, and authentication failure includes `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` while retaining its required authentication challenge semantics.
- **Filter coverage depends on supported integration paths and deployment wiring.** Spring MVC policy resolution is deterministic, mapping-equivalent, and redispatch-aware; unresolved policy conflicts fail startup. In Spring Security mode, startup fails unless every registered paid route is first matched, for REQUEST, ASYNC, FORWARD, and ERROR dispatch, by a chain that applies Paygate enforcement. Verify REQUEST, ASYNC, FORWARD, and ERROR dispatches against the deployed routing topology. A redispatch to a different paid endpoint re-resolves its trusted price, and each method of a multi-method paid handler is enforced separately. `paygate.enabled` and `paygate.protocols.l402.enabled` must be exactly `true` or `false` (any case); any other value fails startup, even when Paygate is disabled. `@PaymentRequired` handlers are supported only in the root application context: a child `DispatcherServlet` context containing one fails closed, at startup for `load-on-startup` servlets and otherwise at servlet initialisation (500).
- **Test mode is restricted to safe profiles.** Every active profile must be one of `test`, `dev`, `local`, or `development`; production-like or unrecognized active profiles cause startup failure. Never package test credentials or enable test mode as a production fallback.
- **Development shortcuts are complete-policy opt-ins.** Test mode also requires an effective ephemeral memory root-key store and the exact synthetic backend. Plaintext LND additionally requires a loopback literal or exact all-loopback `localhost` target before channel creation. Plaintext LNbits (`paygate.lnbits.allow-plaintext-http=true`) requires the same development profiles and accepts a `*.localhost` name only when every resolved address is loopback; an explicit local bootstrap may create an example wallet only in process memory and never through a Docker service hostname.
- **Only verified authorization data is trusted.** Only values from a uniquely owned caveat key whose verifier succeeds become authentication attributes or authorities. The unauthenticated MPP `source` field is not an authentication attribute; `PaymentCredential.source()` is unverified client input. Authenticated state is credential-free: it retains no raw header, parsed bearer, or payment preimage. Components receiving `SensitiveBytes` or other destroyable values must follow their ownership-transfer and deterministic `close()`/`destroy()` contracts; best-effort zeroization cannot erase immutable string copies.
- **Caveat key compatibility never weakens authentication.** The HMAC chain authenticates the exact raw `key=value` bytes. Only after signature verification, ASCII space and horizontal-tab edge padding on a key are removed for known-verifier lookup; values, internal whitespace, Unicode whitespace, and newlines are unchanged. Padded registrations are rejected, and a padded unknown key remains delegated/unknown.
- **Medium-finding evidence remains auditable.** The Kimi M-1 through M-4 remediation ledger is
  tracked in `docs/security/KIMI-MEDIUM-FINDING-DISPOSITIONS.md`. It records only implemented
  controls until successful current-implementation validation and named security or release review
  can promote a row; operational decision signals remain sanitized and best effort.
- **2026-10-18 review evidence remains auditable.** Every SR-2026-10-18 finding and Info item is
  tracked in `docs/security/OPUS-2026-10-18-FINDING-DISPOSITIONS.md`, including deferred items and
  the manual publishing-secret scope check.
- **Low-finding evidence remains auditable.** The Kimi L-1 through L-28 ledger is tracked in
  `docs/security/KIMI-LOW-FINDING-DISPOSITIONS.md`; its companion evidence ledger records only
  redacted successful commands at a reviewed revision. A row cannot become verified or approved
  from a planned, stale, failed, or locally asserted result.
- **Parsing and delegation support are deliberately strict.** Noncanonical/bounded macaroon, MPP JSON, UTF-8, and base64url inputs fail closed: V2 macaroons with duplicate identifiers, unknown header field types, or out-of-order fields are rejected as go-macaroon rejects them; L402 credentials must be canonical padded standard base64; MPP base64url fields must be unpadded with zero trailing bits; and MPP JSON `\u` escapes need exactly four ASCII hex digits. Third-party caveats and additional/discharge macaroons are unsupported and rejected, not exposed as partially verified metadata.
- **Provider trust stops at verified payment data.** LND and LNbits boundaries reject wrong-length hashes/preimages, a paid response whose preimage does not match the queried payment hash, and a created invoice whose BOLT11 payment hash differs from the returned hash (503). The BOLT11 node signature is not verified. Plaintext opt-ins are local-only, and ambiguous numeric loopback forms are evaluated by canonical address bytes rather than trusted by spelling. LNbits response bodies are capped at 1 MiB, and one deadline equal to the request timeout covers headers and body.
- **Filesystem secrets rely on host controls.** File-backed root-key storage requires protections equivalent to `0700` directories and `0600` files and refuses unsafe or symlinked root-key paths. LND secret/certificate symlink mounts are supported only as a documented trusted-orchestrator case. Protect ownership, parent directories, and mounts at the host layer.
- **Observability is bounded and redacted.** Logs, fixed client details, metrics, and health output exclude bearer headers, complete token IDs, preimages, root keys, backend credentials, and binding secrets. Metrics use bounded registered-route labels; conditional health and the opt-in actuator endpoint are operational signals, not an authorization audit trail.

## Security-Relevant Configuration

| Property | Default | Accepted values | Failure and operator impact |
|----------|---------|-----------------|-----------------------------|
| `paygate.request-body.max-bytes` | `8192` | `1..16777216` bytes | Invalid configuration is rejected; an oversized protected request fails before handler execution. Size this for the largest paid request you intentionally support. |
| `paygate.rate-limit.ipv6-prefix-length` | `64` | `0..128` bits | Invalid configuration is rejected. Smaller prefixes group more clients; larger prefixes make subnet rotation easier. Trusted-proxy resolution runs first. |

## Upgrade and Rollback Guidance

Before rollout, inventory live credentials and custom issuers, exact MPP query construction, trusted proxies, protected body sizes, root-key/LND mounts, and every servlet or Spring Security chain that can reach a paid route. Canary the production dispatch topology and confirm safe 400/402/429/503 responses, zero replacement artifacts for presented invalid credentials, fail-closed backend outages, and secret-free diagnostics.

This release intentionally rejects legacy identifier-v0 or boundary-incomplete L402 credentials, noncanonical credential encodings, MPP credentials without authenticated expiry, requests whose exact raw-query identity differs, third-party caveats, and additional macaroons. Drain old credentials where possible; otherwise clients must obtain and pay a new challenge. A rollback can re-enable the rejected legacy surface and does not make already rejected credentials safe. Preserve root keys and current/previous MPP binding secrets only for the planned migration window, and never move them through logs, support tickets, or release evidence.
