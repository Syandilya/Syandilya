# SecureAuth — Authentication & Authorization Starter

A learning-focused REST API demonstrating secure email/password authentication, short-lived JWT access tokens, rotating opaque refresh tokens, HttpOnly cookies, PostgreSQL persistence, and role-based authorization.

## Architecture

```text
Client
  | POST /api/auth/register or /login (email + password)
  v
Express route -> validation -> bcrypt password verification
  | successful login
  v
JWT access token (response body, short lifetime)
Opaque refresh token (HttpOnly + Secure + SameSite cookie)
  |
  | Authorization: Bearer <access-token>
  v
requireAuth middleware -> verify signature + expiry -> load user
  |
  v
Protected route -> requireRole("admin") when needed

POST /api/auth/refresh -> hash cookie token -> find DB record -> revoke old
                       -> issue new access + refresh tokens (rotation)
POST /api/auth/logout  -> revoke refresh token -> clear cookie
```

## Components

- `src/routes/auth.routes.ts`: register, login, refresh, logout, and current-user endpoints.
- `src/middleware/auth.ts`: verifies access JWTs and attaches the authenticated user.
- `src/middleware/authorize.ts`: role-based access control.
- `src/services/auth.service.ts`: password hashing, JWT creation, refresh-token rotation, and revocation.
- `src/db.ts`: PostgreSQL connection pool.
- `db/schema.sql`: users and hashed refresh-token storage.

## Request flow

1. **Register:** validate input, hash the password with bcrypt, store only the hash.
2. **Login:** look up the account, compare the submitted password with bcrypt, issue a signed short-lived access JWT and a random refresh token.
3. **API request:** client sends the access token in the `Authorization: Bearer` header. Middleware verifies signature and expiry before allowing the request.
4. **Refresh:** browser sends the refresh cookie automatically. Server hashes it, checks the stored token record and expiry, revokes it, and issues a replacement pair. This is refresh-token rotation.
5. **Logout:** revoke the refresh-token record and clear the cookie.

## Credential and token handling

- Passwords are never stored in plaintext; bcrypt hashes them before database insertion.
- `JWT_ACCESS_SECRET` signs access tokens. Keep it private and use a long random value.
- Refresh tokens are cryptographically random opaque values. Only their SHA-256 hashes are stored in PostgreSQL.
- The refresh token is sent as an HttpOnly cookie, not readable by browser JavaScript. In production use HTTPS and `Secure`.
- Access tokens are short-lived (15 minutes by default). Refresh tokens have a longer database-enforced lifetime (7 days by default).
- Never commit `.env`, secrets, real tokens, or production credentials.
- For cookie-based refresh endpoints, deploy with CSRF protections appropriate to your frontend/origin setup. Configure CORS to allow only trusted origins.

## Run locally

Requirements: Node.js 20+, PostgreSQL.

1. Create a database, e.g. `createdb secureauth`.
2. Run the schema: `psql "$DATABASE_URL" -f db/schema.sql`.
3. Copy `.env.example` to `.env` and set a unique `JWT_ACCESS_SECRET`.
4. Install and run:

```bash
npm install
npm run dev
```

API listens on `http://localhost:4000`.

## Endpoints

| Method | Endpoint | Access |
|---|---|---|
| POST | /api/auth/register | Public |
| POST | /api/auth/login | Public |
| POST | /api/auth/refresh | Refresh cookie |
| POST | /api/auth/logout | Refresh cookie |
| GET | /api/auth/me | Access JWT |
| GET | /api/admin | Access JWT + admin role |

Send access tokens as `Authorization: Bearer <token>`. Register/login accept JSON: `{"email":"person@example.com","password":"a-long-password"}`.

## Important production hardening

Add rate limiting to login/register, email verification, password reset, audit logging, account lockout/throttling, security headers, strict CORS, CSRF protection where applicable, secret rotation, database backups, and automated tests. This starter is educational and should receive a security review before production use.
