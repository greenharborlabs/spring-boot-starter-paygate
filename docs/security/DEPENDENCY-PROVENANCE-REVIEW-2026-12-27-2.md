# Dependency provenance review — 2026-12-27, second

This review reconciles `gradle/verification-metadata.xml` and `config/dependency-provenance-exceptions.tsv` with the Spring Boot 4.2.1 update, which replaces Dependabot PR #132. The work was done on 2026-12-27 UTC on base `563f774`.

**Updates landed**

| Dependency | From | To |
| --- | --- | --- |
| Spring Boot | 4.1.4 | 4.2.1 |
| Spring Framework, Spring Security (Boot-managed) | 7.0.12, 7.1.4 | 7.1.1, 7.2.1 |
| Log4j 2.26.1, Byte Buddy 1.18.17, Caffeine 3.3.1 | explicit versions | Boot-managed, same versions |

Protobuf 4.36.2, gRPC 1.84.1 and Tomcat 11.0.30 are the same in both Spring Boot versions.

**No trust was added.** `gradle/verification-keyring.keys` is unchanged. No `<trusted-key>`, `<trusting>` or `<pgp>` entry was added or re-scoped. In `<configuration>`, only five `<ignored-key>` reason texts changed, because they named retired rows: `502001558D63CB9A`, `54A43F3254868410`, `76E0008D166740A8`, `BFF2EE42C8282E76` and `F461A32102C936BB`.

## Compatibility

- **Paygate's production code is unchanged.**
- **Method case.** Spring Framework 7.1 made `HttpMethod.valueOf` case-insensitive, so a functional `GET` route now also matches `get`. `PaygateEndpointRegistry` already ignores method case, so the route is still challenged. New tests cover `get`, `Get` and `gET` in servlet mode and in Spring Security mode with any method allowed through the firewall. With the registry's normalization removed, both return the paid content with status 200 and no payment, so the tests do detect the fault.
- **Spring Boot 4.1 applications.** Paygate's modules, built on 4.2.1 and published to a local repository, were used from separate builds on Spring Boot 4.1.4. Gradle with the dependency-management plugin, Gradle with a platform, and Maven with the Spring Boot parent all resolved Spring Boot 4.1.4, Spring Framework 7.0.12 and Spring Security 7.1.4 without mixing. All 234 integration tests passed in both Gradle builds. Maven was checked for resolution only.

## Evidence

### Starting and final state

| | Base (`563f774`) | Final |
| --- | --- | --- |
| Metadata SHA-256 | `05a64a4b828e29aabc250563fbf847f3f15bbe229b6225d6f5b5e08484c8b046` | `77ad0d2e69d88a60ebdd1adbf96d5d33605fb38bef22c3d87fb94f414d03ff95` |
| Artifacts | 982 | 970 |
| Ledger SHA-256 | `03d2855821d1b8ba1e4093ebb41f2621b9f1336c6ddbfd6f62f00f37f461b6a1` | `e88de708268f6c96e61cab9d9b22ff9c83a3f5d4ffe7aa583b31ba0f6bd4624d` |
| Ledger rows | 605 | 606 |

### Resolution sets

The method is that of the [first December 27 review](DEPENDENCY-PROVENANCE-REVIEW-2026-12-27.md#resolution-sets): two scratch clones with `<components>` emptied, each generated from a new, empty Gradle user home.

- **Base:** exit 0, 594 tasks executed, 980 artifacts, all in the committed metadata. The other two committed entries are the hand-added Linux protoc executables, which are unchanged.
- **Final:** 594 tasks executed, 968 artifacts. The only failing task was the format check on one new test, which was then formatted. The committed set is these plus the two Linux entries.
- **Delta:** 232 added, 244 removed, 0 checksums changed.

### Signature classification

Each artifact and its `.asc` were fetched over HTTPS, matched to the generated SHA-256, and verified with `gpgv` against the committed keyring only.

**The 232 added artifacts.** None has a bad signature, and none was signed after its key's recorded expiry or with a revoked key.

| Outcome | Artifacts | Representation |
| --- | --- | --- |
| Covered by a key already trusted for its coordinates | 15 | checksum only, no row |
| Signer globally ignored, key not in the keyring | 186 | row |
| Valid signature from a globally ignored key | 25 | row |
| Valid signature from a key trusted only for another version | 5 | row, with an ignore scoped to that artifact |
| Unsigned Plugin Portal marker | 1 | row |

**No signer is new to the repository.** The five version-scoped artifacts are `json-path` 3.0.0 and `snakeyaml` 2.7. Each is signed by the same key as the version it replaces, and the scopes were not widened. `commons-lang3` is now signed by `530AA5F25C25011F`, which is globally ignored and already signed `commons-parent`.

**Stewardship.** POM `url` and `scm` were compared for the 101 modules present on both sides. The only change is SnakeYAML, whose project moved from Bitbucket to Codeberg while keeping its signing key.

### Ledger

- 216 rows were retired and 217 added as EX-1202 through EX-1418, at the existing **2027-02-15 UTC** deadline. No other row changed.
- **Source audit:** 606 of 606 rows match their source bytes, 88,944,590 bytes (589 from Maven Central, 17 from the Gradle Plugin Portal).
- **Signature sweep:** all 364 artifacts without a row have a valid signature made before the key's recorded expiry. As before, 12 of them were signed by the since-revoked Sonatype key `0374CF2E8DD1BDFD`.
- **Validator** and negative controls pass. Two controls named rows that this update retired. `source-coordinate-change` no longer depends on a version, and `unscoped-without-exception` now uses `logback-classic` 1.6.8.

### Final checks

The final tree was built from another new, empty Gradle user home with strict verification: exit 0, 594 tasks executed, 3,688 tests, 0 failures, 0 skipped. That run included a Dependency-Check 13.1.0 aggregate scan of 125 dependencies against NVD data last modified 2026-12-27T16:19:04Z, with the approved CVE-2025-32013 suppression in place. It reported no vulnerabilities.

## Security

These advisories, published on 2026-12-17, were checked on spring.io. All are fixed in the versions that both Spring Boot 4.1.4 and 4.2.1 manage, so neither version leaves one of them open:

- Spring Framework: CVE-2026-123889, CVE-2026-123896, CVE-2026-123897, CVE-2026-59451
- Spring Security: CVE-2026-59402, CVE-2026-59421, CVE-2026-59423, CVE-2026-59448, CVE-2026-59458, CVE-2026-59459
- Micrometer: CVE-2026-123887

## Limits

- The review host is macOS arm64, so CI is the first to check the Linux protoc executables. They are unchanged.
- Live LND and LNbits and the Docker stacks were not exercised.
- Publisher identity is not authenticated for any artifact with a row.
