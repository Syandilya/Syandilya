# Authentication Flow — Code Walkthrough

This document explains the SecureAuth request lifecycle and maps each step to the implementation.

## 1. Registration

**Request**

```http
POST /api/auth/register
Content-Type: application/json

{
  "email": "learner@example.com",
  "password": "a-long-password"
}
```

**Execution path**

1. Express routes the request to `authRouter.post("/register")` in `src/routes/auth.routes.ts`.
2. Zod validates the email and password shape.
3. `register()` in `src/services/auth.service.ts` calls `bcrypt.hash(password, 12)`.
4. A parameterized SQL INSERT stores the email and password hash in `users`.
5. `issueTokens()` creates an access JWT and a refresh token.
6. The refresh token is set in an HttpOnly cookie. The access token is returned in JSON.

The raw password is not stored or logged by this application.

## 2. Login

**Request**

```http
POST /api/auth/login
Content-Type: application/json

{
  "email": "learner@example.com",
  "password": "a-long-password"
}
```

**Execution path**

1. The route validates the input.
2. `authenticate()` fetches the user using a parameterized query.
3. `bcrypt.compare()` compares the submitted password with the stored bcrypt hash.
4. Invalid credentials produce the same generic 401 response.
5. Successful authentication calls `issueTokens()`.

## 3. Access-token protected request

**Request**

```http
GET /api/auth/me
Authorization: Bearer <access-token>
```

**Execution path**

1. `requireAuth` in `src/middleware/auth.ts` reads the Bearer token.
2. `jwt.verify()` verifies the signature, expiry, issuer, and audience.
3. The token subject (`sub`) identifies the user.
4. The middleware loads the current user from PostgreSQL and attaches it to `req.user`.
5. The route handler returns the authenticated user's public fields.

A JWT is signed, not encrypted. Do not put passwords, secrets, or other sensitive data in its payload.

## 4. Role-based authorization

`GET /api/admin` uses both `requireAuth` and `requireRole("admin")`.

- 401 means authentication is missing or invalid.
- 403 means the authenticated user lacks the required role.

The role is loaded from the database for each authenticated request, so changing a user's role takes effect on their next request.

## 5. Refresh-token rotation

**Request**

```http
POST /api/auth/refresh
Cookie: refreshToken=<opaque-refresh-token>
```

The browser sends the HttpOnly cookie automatically when cookie and origin settings permit it.

1. The route reads the refresh cookie.
2. `rotateRefreshToken()` hashes the presented token with SHA-256.
3. A database transaction looks up a matching, unrevoked, unexpired token and locks its row.
4. The old token is marked revoked.
5. A new random refresh token is created; only its hash is inserted.
6. The transaction commits and the new raw refresh token is returned as an HttpOnly cookie.
7. A new short-lived access token is returned in JSON.

The raw refresh token is not stored in the database. Rotation limits the usefulness of a stolen token after it has been used. This starter does not yet implement refresh-token family tracking or automatic family-wide revocation on replay detection.

## 6. Logout

`POST /api/auth/logout` hashes the refresh cookie value, revokes the matching active database record, and clears the browser cookie. Existing access JWTs remain valid until their short expiry; immediate access-token revocation would require an additional mechanism such as a denylist or token-version check.

## 7. Component map

| File | Responsibility |
|---|---|
| `src/server.ts` | Express setup, middleware, route mounting |
| `src/routes/auth.routes.ts` | HTTP endpoints and request validation |
| `src/services/auth.service.ts` | Password verification, token issue/rotation/revocation |
| `src/middleware/auth.ts` | Access JWT verification and user loading |
| `src/middleware/authorize.ts` | Role checks |
| `src/db.ts` | PostgreSQL connection pool |
| `db/schema.sql` | User and refresh-token tables |
| `.env.example` | Required local configuration names |

## 8. Useful HTTP status codes

| Status | Meaning |
|---|---|
| 201 | Account created |
| 200 | Login, refresh, or current-user request succeeded |
| 204 | Logout succeeded |
| 400 | Request validation failed |
| 401 | Credentials or token are invalid/missing/expired |
| 403 | User is authenticated but not authorized |
| 409 | Email is already registered |
| 500 | Unexpected server-side failure |
