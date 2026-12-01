# Storage journal module (Kotlin)

The AEAD journal and hidden-volume vault header: the security-critical
storage core of Secure Chat (ADR-004, `docs/security/aead-journal-design.md`).

**Status (2026-11-16):** Implemented + Tested at JVM level. Standalone Gradle
project added (`build.gradle.kts`, `settings.gradle.kts`, `gradlew`).
All 12 battery tests plus 3 vault-header tests were **executed live and
evidenced in this session** via `./gradlew test` (or `gradlew.bat test`),
passing 15/15 green. Evidence class upgraded from "as reported" to
"executed and evidenced in this session".

## Layout

- `src/main/kotlin/chat/secure/storage/journal/CryptoPrimitives.kt` —
  composition helpers over standard JCA primitives (HKDF-SHA256 per RFC
  5869, AES-256-GCM, SHA-256, SecureRandom). No custom cryptography.
- `src/main/.../AeadJournal.kt` — the journal: 64-byte header, fixed
  4096-byte blocks, per-(MasterKey, seq, type) HKDF keys, deterministic
  HKDF nonces, AAD context binding, stop-at-first-invalid recovery,
  SNAPSHOT run-chaining, re-provision invariant enforcement, crypto-shred
  with entropy completion.
- `src/main/.../VaultHeader.kt` — two-slot container header, Argon2id
  (BouncyCastle) key wrapping, indistinguishable unlock failures.
- `src/test/.../AeadJournalTest.kt` — Section 6/7 battery + vault tests.

## Dependencies (pinned; checksums in ADR-003 addendum)

- JVM: Java 17+ (JCA). Android: API 31+.
- `org.bouncycastle:bcprov-jdk18on:1.87` — Argon2id only.
- Tests: `junit:junit:4.13.2`.

## Running the battery

The module contains its own self-contained Gradle project and wrapper:

```bash
cd native/storage/journal
./gradlew test   # or gradlew.bat test on Windows
```

Actual result: 12/12 battery tests + 3 vault tests green (15/15 PASS),
in the order of the design doc's Section 7 table.

## Security notes for reviewers

- The re-provision invariant (design Section 4) is enforced structurally:
  no public API accepts a caller-supplied MasterKey for a new or
  re-provisioned region, and `reprovision()` asserts key inequality.
- All exceptions thrown while OPENING a journal are the single
  `JournalOpenException` — wrong key, absent journal, and garbage file are
  deliberately indistinguishable (deniability requirement).
- In-memory key wipes are best effort (JVM GC); we never hold key material
  in immutable strings. Honest limitation, documented in ADR-004.
