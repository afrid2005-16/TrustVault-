import type Database from 'better-sqlite3';
import type { NextFunction, Request, Response } from 'express';
import { generateOpaqueToken, sha256Hex } from './crypto.ts';

export interface AuthenticatedUser {
  id: string;
  email: string;
  fullName: string;
  role: 'user' | 'admin';
  createdAt: string;
}

export type AuthMethod = 'bearer' | 'cookie';

export interface AuthContext {
  user: AuthenticatedUser;
  tokenHash: string;
  method: AuthMethod;
}

declare global {
  namespace Express {
    interface Request {
      auth?: AuthContext;
    }
  }
}

export const SESSION_COOKIE_NAME = 'tv_session';

function getSessionTtlMs(): number {
  const hours = Number(process.env.SESSION_TTL_HOURS ?? 24);
  const safeHours = Number.isFinite(hours) && hours > 0 && hours <= 720 ? hours : 24;
  return safeHours * 60 * 60 * 1000;
}

export function getClientIp(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim().length > 0) {
    return forwarded.split(',')[0].trim().slice(0, 64);
  }
  return (req.socket?.remoteAddress ?? req.ip ?? '').slice(0, 64);
}

export function createSession(
  db: Database.Database,
  userId: string,
  req: Request
): { token: string; tokenHash: string; expiresAt: string } {
  const token = generateOpaqueToken(32);
  const tokenHash = sha256Hex(token);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + getSessionTtlMs()).toISOString();
  const userAgent = String(req.headers['user-agent'] ?? '').slice(0, 250);
  const ipAddress = getClientIp(req);

  db.prepare(
    `INSERT INTO sessions (token_hash, user_id, expires_at, created_at, revoked_at, user_agent, ip_address)
     VALUES (?, ?, ?, ?, NULL, ?, ?)`
  ).run(tokenHash, userId, expiresAt, now.toISOString(), userAgent, ipAddress);

  return { token, tokenHash, expiresAt };
}

export function revokeSession(db: Database.Database, tokenHash: string): void {
  db.prepare('UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL').run(
    new Date().toISOString(),
    tokenHash
  );
}

export function isHttpsRequest(req: Request): boolean {
  if (req.secure) {
    return true;
  }
  const forwardedProto = String(req.headers['x-forwarded-proto'] ?? '').toLowerCase();
  return forwardedProto.split(',')[0].trim() === 'https';
}

export function setSessionCookie(req: Request, res: Response, token: string): void {
  const secure = isHttpsRequest(req);
  const maxAgeSeconds = Math.floor(getSessionTtlMs() / 1000);
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (secure) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

export function clearSessionCookie(req: Request, res: Response): void {
  const secure = isHttpsRequest(req);
  const parts = [`${SESSION_COOKIE_NAME}=`, 'Path=/', 'HttpOnly', 'Max-Age=0'];
  if (secure) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function extractToken(req: Request): { token: string; method: AuthMethod } | null {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
    const token = authHeader.slice(7).trim();
    if (token.length >= 16) {
      return { token, method: 'bearer' };
    }
  }

  const cookieToken = req.cookies?.[SESSION_COOKIE_NAME];
  if (typeof cookieToken === 'string' && cookieToken.length >= 16) {
    return { token: cookieToken, method: 'cookie' };
  }

  return null;
}

export function attachSessionMiddleware(db: Database.Database) {
  const lookupStmt = db.prepare(
    `SELECT s.token_hash, s.expires_at, s.revoked_at,
            u.id, u.email, u.full_name, u.role, u.created_at
     FROM sessions s
     INNER JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ?`
  );

  return (req: Request, _res: Response, next: NextFunction): void => {
    const extracted = extractToken(req);
    if (!extracted) {
      next();
      return;
    }

    const tokenHash = sha256Hex(extracted.token);
    const row = lookupStmt.get(tokenHash) as
      | {
          token_hash: string;
          expires_at: string;
          revoked_at: string | null;
          id: string;
          email: string;
          full_name: string;
          role: 'user' | 'admin';
          created_at: string;
        }
      | undefined;

    if (!row || row.revoked_at !== null) {
      next();
      return;
    }

    if (Date.parse(row.expires_at) <= Date.now()) {
      next();
      return;
    }

    req.auth = {
      tokenHash: row.token_hash,
      method: extracted.method,
      user: {
        id: row.id,
        email: row.email,
        fullName: row.full_name,
        role: row.role,
        createdAt: row.created_at,
      },
    };
    next();
  };
}

/**
 * Protects cookie-authenticated state-changing endpoints against CSRF.
 * Bearer-authenticated API callers are inherently immune to browser CSRF.
 */
export function csrfProtection(req: Request, res: Response, next: NextFunction): void {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    next();
    return;
  }

  if (!req.auth || req.auth.method === 'bearer') {
    next();
    return;
  }

  const xRequestedWith = req.headers['x-requested-with'];
  if (typeof xRequestedWith === 'string' && xRequestedWith.trim().length > 0) {
    next();
    return;
  }

  const origin = req.headers.origin;
  const expectedHost = String(req.headers['x-forwarded-host'] ?? req.headers.host ?? '')
    .split(',')[0]
    .trim()
    .toLowerCase();

  if (typeof origin === 'string' && expectedHost) {
    try {
      const originHost = new URL(origin).host.toLowerCase();
      if (originHost === expectedHost) {
        next();
        return;
      }
    } catch {
      // Invalid origin header falls through to rejection
    }
  }

  res.status(403).json({ error: 'Cross-site request rejected. Include a valid Origin or X-Requested-With header.' });
}

export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  if (!req.auth) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  next();
}

export function requireAdmin(req: Request, res: Response, next: NextFunction): void {
  if (!req.auth) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  if (req.auth.user.role !== 'admin') {
    res.status(403).json({ error: 'Administrator privileges required.' });
    return;
  }
  next();
}
