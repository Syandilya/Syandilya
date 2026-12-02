import { Router, Request, Response } from "express";
import { z } from "zod";
import { authenticate, issueTokens, register, revokeRefreshToken, rotateRefreshToken } from "../services/auth.service";
import { requireAuth } from "../middleware/auth";

export const authRouter = Router();
const credentials = z.object({
  email: z.string().email().max(254),
  password: z.string().min(12).max(128)
});

const cookieName = "refreshToken";
const cookieOptions = {
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "strict" as const,
  path: "/api/auth",
  maxAge: Number(process.env.REFRESH_TOKEN_DAYS || 7) * 86400000
};

function setRefreshCookie(res: Response, token: string) {
  res.cookie(cookieName, token, cookieOptions);
}

authRouter.post("/register", async (req: Request, res: Response) => {
  const parsed = credentials.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid email or password (minimum 12 characters)" });
  try {
    const user = await register(parsed.data.email, parsed.data.password);
    const tokens = await issueTokens(user);
    setRefreshCookie(res, tokens.refreshToken);
    return res.status(201).json({ user, accessToken: tokens.accessToken });
  } catch (error: any) {
    if (error.code === "23505") return res.status(409).json({ error: "Email already registered" });
    return res.status(500).json({ error: "Registration failed" });
  }
});

authRouter.post("/login", async (req: Request, res: Response) => {
  const parsed = credentials.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid email or password" });
  try {
    const user = await authenticate(parsed.data.email, parsed.data.password);
    if (!user) return res.status(401).json({ error: "Invalid email or password" });
    const tokens = await issueTokens(user);
    setRefreshCookie(res, tokens.refreshToken);
    return res.json({ user, accessToken: tokens.accessToken });
  } catch {
    return res.status(500).json({ error: "Login failed" });
  }
});

authRouter.post("/refresh", async (req: Request, res: Response) => {
  const raw = req.cookies?.[cookieName];
  if (!raw) return res.status(401).json({ error: "Refresh token missing" });
  try {
    const result = await rotateRefreshToken(raw);
    if (!result) {
      res.clearCookie(cookieName, { ...cookieOptions, maxAge: undefined });
      return res.status(401).json({ error: "Refresh token invalid or expired" });
    }
    setRefreshCookie(res, result.refreshToken);
    return res.json({ accessToken: result.accessToken, user: result.user });
  } catch {
    return res.status(500).json({ error: "Token refresh failed" });
  }
});

authRouter.post("/logout", async (req: Request, res: Response) => {
  const raw = req.cookies?.[cookieName];
  if (raw) await revokeRefreshToken(raw);
  res.clearCookie(cookieName, { ...cookieOptions, maxAge: undefined });
  return res.status(204).send();
});

authRouter.get("/me", requireAuth, (req: Request, res: Response) => {
  return res.json({ user: req.user });
});
