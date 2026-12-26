# Authentication and security (1.0.9)

Account settings enable TOTP (RFC 6238, 30 seconds, six digits, ±1 step) and/or
WebAuthn ES256 passkeys. New factors require an authenticated session and
current password. The first enrolled factor generates ten random, single-use
recovery codes displayed once; their hashes are stored. Existing accounts keep
password login until a factor is enrolled. Once enabled, the server refuses
password-only login. Passkey login requires the password and authenticator
user verification, not just possession of a credential identifier.

Passkeys require a modern WebAuthn browser and a secure DNS origin (localhost
for development). Exact RP ID, origin, challenge, client data type, UP/UV,
EC2 public key, signature and supported signature counters are verified.
Enrollment requires an additional signed assertion (no hardware attestation
trust claim). Challenges expire after five minutes, are purpose/session-bound
and consumed before validation. TOTP counters, recovery-code consumption,
credential updates and session creation share the administrator transaction.
Previous sessions are revoked when factor settings change; password rotation
continues to revoke every session. Passkeys remain bound to their original
domain; use TOTP/recovery to re-enrol after changing the domain.

The TOTP secret must be available to the verifier, so it resides in the
private database and private backups, not browser storage or logs. Recovery
codes are stored only as SHA-256 digests of random 128-bit values. The
SQLite and PostgreSQL migration preserves all prior accounts and sessions;
offline copy and snapshot restore preserve factor state, not session tokens.
1.0.8 PostgreSQL archives remain restorable into the migrated schema.
See the local administrator recovery instructions. No external attestation
service or third-party identity provider is required.

Acceptance: RFC TOTP vector, atomic concurrent replay rejection, session
revocation, origin/challenge/signature/counter checks, migration and PostgreSQL
restore, and actual Chromium virtual-authenticator enrollment, password-only
rejection, passkey login and one-time recovery login.
