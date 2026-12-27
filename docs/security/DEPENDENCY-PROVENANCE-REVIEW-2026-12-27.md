# Dependency provenance review — 2026-12-27

This review reconciles `gradle/verification-metadata.xml` and `config/dependency-provenance-exceptions.tsv` with the Spring Boot 4.1.4 update, which replaces Dependabot PR #123. The work was done on 2026-12-27 UTC on base `27fd9cf`.

**Updates landed**

| Dependency | From | To |
| --- | --- | --- |
| Spring Boot | 4.1.2 | 4.1.4 |
| Spring Security, Spring Framework (Boot-managed) | 7.1.2, 7.0.10 | 7.1.4, 7.0.12 |
| Tomcat embed | 11.0.29 (explicit pin) | 11.0.30 (Boot-managed; pin removed) |
| Gradle wrapper | 9.9.1 | 9.9.4 |
| Spotless | 8.10.2 | 8.12.0 |
| Dependency-Check | 13.0.0 | 13.1.0 |
| build-health | 3.20.3 | 3.21.0 |
| OkHttp `mockwebserver3` (tests only) | 5.3.2 | 5.5.1 |

**Held back from #123**
- **Spring Boot 4.2.1** moves to Spring Framework 7.1 and Spring Security 7.2, and needs its own compatibility work.
- **Protobuf 4.37.1.** See [Protobuf](#protobuf).

**No trust was added.** `gradle/verification-keyring.keys` is unchanged. No `<trusted-key>`, `<trusting>` or `<pgp>` entry was added or re-scoped. In `<configuration>`, only two `<ignored-key>` reason texts changed, because they named retired rows: `66F8E4860BF74983` now names EX-1016, and `793FD5751A0F0780` names EX-520 and EX-522 through EX-525.

## Protobuf

Applications run on Spring Boot's managed `protobuf-java`, not on the version the LND module declares. Boot 4.1.4 manages 4.36.2. Generated classes refuse to load on an older runtime than the one they were generated for.

With #123's Protobuf 4.37.1, the packaged example app contains `protobuf-java-4.36.2.jar`, and loading `lnrpc.Lnrpc` from it fails with:

> Detected incompatible Protobuf Gencode/Runtime versions when loading Lnrpc: gencode 4.37.1, runtime 4.36.2.

All 594 build and test tasks still passed on that combination. Protobuf therefore follows Boot's managed version, as gRPC does. Dependabot now ignores `com.google.protobuf:*`, and `LndProtobufRuntimeCompatibilityTest` fails on the mismatch.

## Evidence

### Starting and final state

| | Base (`27fd9cf`) | Final |
| --- | --- | --- |
| Metadata SHA-256 | `e9245bee44af6a5b7eaf4c0ecf8aa0d2e62a184fcf08cb2730e542cbe4d96b65` | `05a64a4b828e29aabc250563fbf847f3f15bbe229b6225d6f5b5e08484c8b046` |
| Artifacts | 964 | 982 |
| Ledger SHA-256 | `868a89fac4a82f85f55f42f47e5a82b809585c1a54564b18d945dbb5bbdd1108` | `03d2855821d1b8ba1e4093ebb41f2621b9f1336c6ddbfd6f62f00f37f461b6a1` |
| Ledger rows | 582 | 605 |

### Wrapper

`distributionSha256Sum` is `b2e9488498a2495d12f499d55c9a16fc48b1961ef051d384e13276e333de9f9b`, and the unchanged wrapper jar is `621008afc4f5d59357fcf06ffa644dd5aade5e091bdc363742710445f73cdaf8`. Both equal the values services.gradle.org publishes for 9.9.4.

### Resolution sets

Two scratch clones, one at base and one at the final versions, kept `<configuration>` and emptied `<components>`. Each ran `--write-verification-metadata sha256` from a new, empty Gradle user home, with `-Pintegration` and the task set of the [November 15 review](DEPENDENCY-PROVENANCE-REVIEW-2026-11-15.md#resolution-sets). Only the Dependency-Check NVD database was copied in.

- **Base:** exit 0, 594 tasks executed, 962 artifacts, all in the committed metadata. The other two committed entries are the hand-added Linux protoc executables, which are unchanged.
- **Final:** exit 0, 594 tasks executed, 980 artifacts. The committed set is these plus the two Linux entries.
- **Delta:** 318 added, 300 removed, 0 checksums changed. The 664 kept entries are identical.

### Signature classification

Each artifact and its `.asc` were fetched over HTTPS, matched to the generated SHA-256, and verified with `gpgv` against the committed keyring only. The rules for coverage are those of the [second November 18 review](DEPENDENCY-PROVENANCE-REVIEW-2026-11-18-2.md#signature-classification).

**Calibration.** The same procedure reproduced the committed representation of all 300 removed artifacts: 256 with rows, and 44 without. One of the 44, `velocity-master` 7, is accepted by its artifact-level key pin.

**The 318 added artifacts.** None has a bad signature, and none was signed after its key's recorded expiry.

| Outcome | Artifacts | Representation |
| --- | --- | --- |
| Covered by a key already trusted for its coordinates | 39 | checksum only, no row |
| Signer globally ignored, key not in the keyring | 203 | row |
| Valid signature from a globally ignored key | 40 | row |
| Signer not seen before | 28 | row, with an ignore scoped to that artifact |
| Valid signature from a key trusted only for another version | 4 | row, with an ignore scoped to that artifact |
| Unsigned Plugin Portal marker | 4 | row |

**New signers.** These keys are not trusted. Each artifact is accepted only by its exact checksum. The corroboration below is informational.

| Artifacts | Key | What was found |
| --- | --- | --- |
| OkHttp 5.5.1 and Okio 3.18.1 (13) | `5DD80B0DDCCBE005F0A47FD66751E1A6E2001B8D` | The lysine.dev key covered by the [November 21 review](DEPENDENCY-PROVENANCE-REVIEW-2026-11-21.md#okhttp-551) |
| H2 2.5.252 (2) | `D09CCACA34B6BCB1A98068DD739D53C0A4CF0287` | Changed from the 2.4.240 signer. The fingerprint is in `GPG-KEY-h2.txt` in the `h2database/h2database` repository, and the POM's project details are unchanged |
| Velocity 2.5 and `velocity-master` 8 (4) | `CE4439C1BEF3DA83B1832F9DBEFEEF227A98B809` | Listed in the Apache Velocity `KEYS` file |
| commonmark 0.29.0 (5) | `47FF105DF431FF5416B821FEAECDB81D38EA9C89` | New transitive dependency of google-java-format 2.0.0; no publisher-controlled source checked |
| WebJars jQuery 3.7.1 (2) | `E0130A3ED5A2079E` | New transitive dependency of Dependency-Check 13.1.0; no publisher-controlled source checked |
| WebJars stupid-table-plugin 1.1.3 (2) | `5AF2C7818C7B0958` | As above |

`json` 20260814 and `jsoup` 1.24.1 are signed by the same keys as their predecessors. Those keys are trusted for the earlier versions only, and the scopes were not widened. All of these except OkHttp and Okio are build-tool dependencies. OkHttp and Okio are used in tests. None of them is published with Paygate.

**Stewardship.** POM `url`, `scm` and `groupId` were compared for every module present on both sides. The only change of ownership is `square` to `lysine-dev` for OkHttp and Okio. The other differences are URL forms.

### Ledger

- 256 rows were retired and 279 added as EX-923 through EX-1201, at the existing **2027-02-15 UTC** deadline. No other row changed.
- **ID format.** Only 77 three-digit IDs were left and retired IDs are not reused, so the validator now also accepts four digits without a leading zero. A new negative control, `malformed-exception-id`, covers the rule. The `checksum-from-other-artifact` control used EX-999 as an unused ID and now uses EX-9999.
- **Source audit:** 605 of 605 rows match their source bytes, 87,333,266 bytes (588 from Maven Central, 17 from the Gradle Plugin Portal).
- **Signature sweep:** all 377 artifacts without a row have a valid signature made before the key's recorded expiry. As before, 12 of them were signed by the since-revoked Sonatype key `0374CF2E8DD1BDFD`.
- **Validator** and negative controls pass.

## Security fixes in this update

- **Tomcat 11.0.30** ([security page](https://tomcat.apache.org/security-11.html)) fixes 18 CVEs that affect 11.0.29. Those that can reach an embedded HTTP server are mostly denial-of-service and request mix-up faults in async dispatch and HTTP/2, for example CVE-2026-137115 and CVE-2026-136989. Neither OSV nor Dependency-Check reported them for 11.0.29 on this date. Paygate does not depend on Tomcat in its published modules. Only the example apps and tests ship it.
- **Spring Security 7.1.3** fixes CVE-2026-59273, CVE-2026-59329, CVE-2026-59330, CVE-2026-59331 and CVE-2026-59333. Paygate does not use the affected classes.
- **Gradle 9.9.2 and 9.9.4** fix, among others, GHSA-586q-8676-p43g (critical, code injection through Kotlin DSL plugin accessors) and GHSA-7f7r-77ff-fr6f (dependency verification skipped for transitive snapshots).

## Limits

- The review host is macOS arm64, so CI is the first to check the Linux protoc executables. They are unchanged.
- Live LND and LNbits and the Docker stacks were not exercised.
- Publisher identity is not authenticated for any artifact with a row.
