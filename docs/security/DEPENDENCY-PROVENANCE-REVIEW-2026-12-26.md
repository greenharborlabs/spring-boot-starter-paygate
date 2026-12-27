# Dependency provenance exception review — 2026-12-26

This review renews `config/dependency-provenance-exceptions.tsv` through **2027-02-15 UTC**, before the 2026-12-31 deadline. The work was performed on 2026-12-26 UTC on `main` at `bb3c202`. No trust was added: the verification metadata and keyring are unchanged.

## Renewal of the existing rows

- **Starting state.** All 582 rows had the 2026-12-31 deadline. These hashes match the final state of the [November 21 review](DEPENDENCY-PROVENANCE-REVIEW-2026-11-21.md), so no dependency, checksum or key has changed since:
  - Ledger SHA-256: `2c5b3bd4f78120b6bf3571f151f9aa56e1a58e9b16855d1d80990a5cdfabf9d3`.
  - Metadata SHA-256: `e9245bee44af6a5b7eaf4c0ecf8aa0d2e62a184fcf08cb2730e542cbe4d96b65`.
  - Keyring SHA-256: `224431dd9663094b4b7a5caddce14c207115ee6590fd3f58a049e51a9c88a1bf`.
- **Source-byte audit.** At 2026-12-26T22:42Z, all 582 ledger URLs were fetched over HTTPS and hashed with SHA-256. All 582 matched, 82,737,369 bytes in total: 565 from Maven Central and 17 from the Gradle Plugin Portal. The run used `scripts/audit-dependency-provenance-sources.py` with only its User-Agent string changed.
- **Edit.** `review-date` changed from `2026-12-31` to `2027-02-15` on all 582 rows. A field-level comparison found no other change. Final ledger SHA-256: `868a89fac4a82f85f55f42f47e5a82b809585c1a54564b18d945dbb5bbdd1108`.

## Key validity

The key-validity rule from [SECURITY.md](../../SECURITY.md#dependency-provenance-and-local-credentials) was applied to every artifact without a ledger row, not only to those in the scope of a known expired key.

**Method.** The metadata lists 964 artifacts, of which 582 have rows. Each of the other 382 and its `.asc` was fetched over HTTPS and matched to its committed SHA-256. The signature was verified with `gpgv` against a dearmored copy of the committed keyring only. The signing time was then compared with the earliest expiry of the signing key and its primary key, and any revocation was reported.

**Result.**
- All 382 signatures verify, and none was made after its key expired.
- 12 were made by the revoked Sonatype key `2BCBDD0F…0374CF2E8DD1BDFD`, the latest on 2022-04-27, before its 2024-01-04 revocation.
- No new row is needed.

**Correction to the earlier inventories.** The [November 18](DEPENDENCY-PROVENANCE-REVIEW-2026-11-18.md#key-validity) and [November 21](DEPENDENCY-PROVENANCE-REVIEW-2026-11-21.md) reviews counted 18 revoked or expired trusted keys. They omitted three more that had already expired:

| Trusted key | Scope | Expired | Artifacts and existing rows |
| --- | --- | --- | --- |
| `CFC10B69382CBCF5387E51484ECE492B63E38ACF` | `com.h3xstream.retirejs` | 2018-05-11 | `retirejs-core` and `retirejs-root-pom` 3.0.4 (EX-433..EX-435) |
| `E4EDD17FF6346F018F6FC7F34871433C7653D10C` | `slack-webhook` 1.4.0 | 2020-06-06 | EX-436..EX-437 |
| `A9789342F598AD5B1175EF357EB97D110DFADD60` | `concurrent-trees` 2.6.1 | 2026-05-04 | EX-387..EX-388 |

All seven artifacts in their scopes already have exact rows, so the omission left no artifact without one. With these three, and after the five keys extended past today by the November 21 refresh, 16 trusted keys are revoked or expired in the committed keyring.

Four trusted keys expire before the new deadline: `7C669810892CBD3148FA92995B05CCDE140C2876` (2027-01-08), `BE685132AFD2740D9095F9040CC0B712FEE75827` (2027-01-18), `CAFE8E040FD28E7873171932BBE1070F76B97956` (2027-02-06) and `3690C240CE51B4670D30AD1C38EE757D69184620` (2027-02-10). Committed artifacts are unaffected. A dependency update signed by one of them after that date needs a key refresh or an exact row.

## Limits and interval

- **Publisher identity.** This review re-establishes artifact bytes and sources. It does not authenticate publisher identity: no key was fetched, imported or trusted.
- **Revocations.** Only revocations in the committed keyring were considered. Keyservers were not queried.
- **Offline enforcement.** Gradle and the validator still do not check key validity, so the sweep must be repeated at each renewal and dependency change.
- **Pending dependency updates.** Open Dependabot updates are not reconciled here. Each needs its own review.

**Interval.** The owner approved **2027-02-15 UTC** on 2026-12-26. That is 51 days, longer than the 43 days of the November 18 renewal. It keeps the ledger on the same cycle as the CVE-2025-32013 suppression, whose validator fails one day earlier, on 2027-02-15 itself. It also avoids a renewal over the holidays, and follows a period with no dependency change. The next renewal is a fresh review, not a date bump.
