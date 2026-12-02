import { NextFunction, Request, Response } from "express";
import jwt from "jsonwebtoken";
import { db } from "../db";
import { User } from "../services/auth.service";

declare global {
  namespace Express {
    interface Request { user?: User }
  }
}

const secret = process.env.JWT_ACCESS_SECRET!;

export async function requireAuth(req: Request, res: Response, next: NextFunction) {
  const header = req.headers.authorization;
  const [scheme, token] = header?.split(" ") ?? [];
  if (scheme !== "Bearer" || !token) {
    return res.status(401).json({ error: "Authentication required" });
  }

  try {
    const payload = jwt.verify(token, secret, {
      issuer: "secureauth-api",
      audience: "secureauth-client"
    }) as jwt.JwtPayload;

    if (!payload.sub) return res.status(401).json({ error: "Invalid token" });

    const result = await db.query(
      "SELECT id, email, role FROM users WHERE id = $1",
      [payload.sub]
    );
    if (!result.rows[0]) return res.status(401).json({ error: "User no longer exists" });

    req.user = result.rows[0] as User;
    next();
  } catch {
    return res.status(401).json({ error: "Invalid or expired access token" });
  }
}
