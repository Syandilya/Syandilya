# Security Notes and Production Checklist

SecureAuth is a learning starter, not a production-certified identity provider.

## Implemented safeguards

- Passwords are hashed with bcrypt (cost factor 12); plaintext passwords are not persisted.
- SQL queries use parameters rather than string concatenation.
- Access JWTs have a configured signing secret, issuer, audience, subject, and expiry.
- Access tokens are short-lived by default (15 minutes).
- Refresh tokens are random opaque values; PostgreSQL stores SHA-256 hashes, not raw tokens.
- Refresh-token rotation and revocation are implemented in a transaction.
- Refresh cookie is HttpOnly, SameSite=Strict, scoped to /api/auth, and Secure in production.
- Request bodies are size-limited and credentials are validated.
- Role authorization distinguishes 401 from 403.

## Required before production

1. Use HTTPS everywhere and set secure cookies in every production environment.
2. Add login and registration rate limiting, abuse monitoring, and carefully designed account lockout/throttling.
3. Add email verification and secure password-reset flows with single-use, hashed, expiring reset tokens.
4. Add CSRF protections if frontend deployment or cookie policy makes cross-site requests possible. SameSite is helpful but should not replace a deliberate threat model.
5. Configure exact allowed frontend origins; do not use wildcard origins with credentialed requests.
6. Add refresh-token family tracking and revoke a token family when reuse of a rotated token is detected.
7. Consider immediate access-token revocation using a token-version field, denylist, or very short expiry depending on the threat model.
8. Add security headers, structured audit logs that never contain passwords/tokens, dependency scanning, backups, and monitoring.
9. Store secrets in a managed secret store; rotate them safely. Do not commit .env files.
10. Add automated unit, integration, and security tests; review dependencies and deployment configuration.

## Operational notes

- The example CORS middleware is intentionally small. Configure allowed methods, headers, credentials, and origins explicitly for the actual frontend.
- Use a strong random JWT secret (at least 32 characters here; longer is preferable). Changing it invalidates existing access tokens.
- JWT payloads are readable by anyone holding the token. Signing protects integrity, not confidentiality.
- SHA-256 is appropriate for high-entropy random refresh tokens. Passwords require a password hashing algorithm such as bcrypt, not plain SHA-256.
- If the database is unavailable, authentication should fail closed; do not bypass verification.
