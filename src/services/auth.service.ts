import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import { createHash, randomBytes, randomUUID } from "crypto";
import { db } from "../db";

const accessSecret = process.env.JWT_ACCESS_SECRET;
if (!accessSecret || accessSecret.length < 32) {
  throw new Error("JWT_ACCESS_SECRET must be set to at least 32 characters");
}

const accessTtl = process.env.ACCESS_TOKEN_TTL || "15m";
const refreshDays = Number(process.env.REFRESH_TOKEN_DAYS || 7);

export type User = { id: string; email: string; role: "user" | "admin" };

const hashToken = (token: string) =>
  createHash("sha256").update(token).digest("hex");

export async function register(email: string, password: string) {
  const passwordHash = await bcrypt.hash(password, 12);
  const id = randomUUID();
  const result = await db.query(
    "INSERT INTO users (id, email, password_hash) VALUES ($1, $2, $3) RETURNING id, email, role",
    [id, email.toLowerCase(), passwordHash]
  );
  return result.rows[0] as User;
}

export async function authenticate(email: string, password: string): Promise<User | null> {
  const result = await db.query(
    "SELECT id, email, role, password_hash FROM users WHERE email = $1",
    [email.toLowerCase()]
  );
  const row = result.rows[0];
  if (!row || !(await bcrypt.compare(password, row.password_hash))) return null;
  return { id: row.id, email: row.email, role: row.role };
}

export function createAccessToken(user: User) {
  return jwt.sign({ email: user.email, role: user.role }, accessSecret!, {
    subject: user.id,
    expiresIn: accessTtl as jwt.SignOptions["expiresIn"],
    issuer: "secureauth-api",
    audience: "secureauth-client"
  });
}

async function createRefreshToken(userId: string) {
  const raw = randomBytes(64).toString("base64url");
  const expiresAt = new Date(Date.now() + refreshDays * 86400000);
  await db.query(
    "INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at) VALUES ($1, $2, $3, $4)",
    [randomUUID(), userId, hashToken(raw), expiresAt]
  );
  return raw;
}

export async function issueTokens(user: User) {
  return {
    accessToken: createAccessToken(user),
    refreshToken: await createRefreshToken(user.id)
  };
}

export async function rotateRefreshToken(rawToken: string) {
  const client = await db.connect();
  try {
    await client.query("BEGIN");
    const tokenHash = hashToken(rawToken);
    const found = await client.query(
      `SELECT rt.id, rt.user_id, u.email, u.role
       FROM refresh_tokens rt JOIN users u ON u.id = rt.user_id
       WHERE rt.token_hash = $1 AND rt.revoked_at IS NULL
         AND rt.expires_at > NOW() FOR UPDATE`,
      [tokenHash]
    );
    const row = found.rows[0];
    if (!row) {
      await client.query("ROLLBACK");
      return null;
    }
    await client.query(
      "UPDATE refresh_tokens SET revoked_at = NOW() WHERE id = $1",
      [row.id]
    );
    const user: User = { id: row.user_id, email: row.email, role: row.role };
    const nextRaw = randomBytes(64).toString("base64url");
    const expiresAt = new Date(Date.now() + refreshDays * 86400000);
    await client.query(
      "INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at) VALUES ($1, $2, $3, $4)",
      [randomUUID(), user.id, hashToken(nextRaw), expiresAt]
    );
    await client.query("COMMIT");
    return { user, accessToken: createAccessToken(user), refreshToken: nextRaw };
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

export async function revokeRefreshToken(rawToken: string) {
  await db.query(
    "UPDATE refresh_tokens SET revoked_at = NOW() WHERE token_hash = $1 AND revoked_at IS NULL",
    [hashToken(rawToken)]
  );
}
