import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import { Router } from 'express';
import { recordAuditEvent } from '../security/audit.ts';
import {
  clearSessionCookie,
  createSession,
  getClientIp,
  requireAuth,
  revokeSession,
  setSessionCookie,
} from '../security/auth.ts';
import { hashPassword, safeEqualStrings, verifyPassword } from '../security/crypto.ts';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function normalizeEmail(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim().toLowerCase();
  if (trimmed.length < 3 || trimmed.length > 254 || !EMAIL_RE.test(trimmed)) {
    return null;
  }
  return trimmed;
}

function validatePassword(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  if (raw.length < 8 || raw.length > 128) return null;
  return raw;
}

function validateFullName(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (trimmed.length < 2 || trimmed.length > 100) return null;
  return trimmed;
}

export function createAuthRouter(db: Database.Database): Router {
  const router = Router();

  router.get('/status', (_req, res) => {
    const row = db
      .prepare("SELECT COUNT(*) AS count FROM users WHERE role = 'admin'")
      .get() as { count: number };
    const secretConfigured = Boolean(process.env.ADMIN_BOOTSTRAP_SECRET?.trim());
    res.json({
      needsAdminBootstrap: row.count === 0,
      requiresBootstrapSecret: secretConfigured,
    });
  });

  // One-time atomic first-run admin claim route. Locks permanently once 1 admin exists.
  router.post('/bootstrap-admin', (req, res) => {
    const email = normalizeEmail(req.body?.email);
    const fullName = validateFullName(req.body?.fullName);
    const password = validatePassword(req.body?.password);
    const providedSecret = typeof req.body?.bootstrapSecret === 'string' ? req.body.bootstrapSecret : '';
    const configuredSecret = process.env.ADMIN_BOOTSTRAP_SECRET?.trim() ?? '';

    if (configuredSecret.length > 0 && !safeEqualStrings(providedSecret, configuredSecret)) {
      res.status(403).json({ error: 'Invalid admin bootstrap secret.' });
      return;
    }

    if (!email) {
      res.status(400).json({ error: 'Please provide a valid email address.' });
      return;
    }
    if (!fullName) {
      res.status(400).json({ error: 'Full name must be between 2 and 100 characters.' });
      return;
    }
    if (!password) {
      res.status(400).json({ error: 'Password must be between 8 and 128 characters.' });
      return;
    }

    const ipAddress = getClientIp(req);

    try {
      const created = db.transaction(() => {
        const adminRow = db
          .prepare("SELECT COUNT(*) AS count FROM users WHERE role = 'admin'")
          .get() as { count: number };
        if (adminRow.count > 0) {
          return { conflict: 'already_initialized' as const };
        }

        const existingUser = db
          .prepare('SELECT id FROM users WHERE email = ?')
          .get(email) as { id: string } | undefined;
        if (existingUser) {
          return { conflict: 'email_exists' as const };
        }

        const userId = crypto.randomUUID();
        const createdAt = new Date().toISOString();
        const passwordHash = hashPassword(password);

        db.prepare(
          `INSERT INTO users (id, email, full_name, password_hash, role, created_at)
           VALUES (?, ?, ?, ?, 'admin', ?)`
        ).run(userId, email, fullName, passwordHash, createdAt);

        recordAuditEvent(db, {
          actorId: userId,
          actorEmail: email,
          action: 'admin_bootstrap',
          details: { role: 'admin' },
          ipAddress,
        });

        return {
          conflict: null,
          user: {
            id: userId,
            email,
            fullName,
            role: 'admin' as const,
            createdAt,
          },
        };
      }).immediate();

      if (created.conflict === 'already_initialized') {
        res.status(403).json({ error: 'An administrator account already exists.' });
        return;
      }
      if (created.conflict === 'email_exists' || !created.user) {
        res.status(409).json({ error: 'An account with this email already exists.' });
        return;
      }

      const session = createSession(db, created.user.id, req);
      setSessionCookie(req, res, session.token);
      res.status(201).json({
        user: created.user,
        token: session.token,
        expiresAt: session.expiresAt,
      });
    } catch {
      res.status(500).json({ error: 'Failed to initialize administrator account.' });
    }
  });

  // Standard user registration. Role is ALWAYS forced to 'user' on the server.
  router.post('/signup', (req, res) => {
    const email = normalizeEmail(req.body?.email);
    const fullName = validateFullName(req.body?.fullName);
    const password = validatePassword(req.body?.password);

    if (!email) {
      res.status(400).json({ error: 'Please provide a valid email address.' });
      return;
    }
    if (!fullName) {
      res.status(400).json({ error: 'Full name must be between 2 and 100 characters.' });
      return;
    }
    if (!password) {
      res.status(400).json({ error: 'Password must be between 8 and 128 characters.' });
      return;
    }

    const existing = db
      .prepare('SELECT id FROM users WHERE email = ?')
      .get(email) as { id: string } | undefined;
    if (existing) {
      res.status(409).json({ error: 'An account with this email already exists.' });
      return;
    }

    const userId = crypto.randomUUID();
    const createdAt = new Date().toISOString();
    const passwordHash = hashPassword(password);
    const ipAddress = getClientIp(req);

    const createTx = db.transaction(() => {
      db.prepare(
        `INSERT INTO users (id, email, full_name, password_hash, role, created_at)
         VALUES (?, ?, ?, ?, 'user', ?)`
      ).run(userId, email, fullName, passwordHash, createdAt);

      recordAuditEvent(db, {
        actorId: userId,
        actorEmail: email,
        action: 'signup',
        details: { role: 'user' },
        ipAddress,
      });
    });

    createTx.immediate();

    const session = createSession(db, userId, req);
    setSessionCookie(req, res, session.token);

    res.status(201).json({
      user: {
        id: userId,
        email,
        fullName,
        role: 'user' as const,
        createdAt,
      },
      token: session.token,
      expiresAt: session.expiresAt,
    });
  });

  router.post('/login', (req, res) => {
    const email = normalizeEmail(req.body?.email);
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const ipAddress = getClientIp(req);

    if (!email || !password) {
      res.status(400).json({ error: 'Email and password are required.' });
      return;
    }

    const row = db
      .prepare(
        `SELECT id, email, full_name, password_hash, role, created_at
         FROM users
         WHERE email = ?`
      )
      .get(email) as
      | {
          id: string;
          email: string;
          full_name: string;
          password_hash: string;
          role: 'user' | 'admin';
          created_at: string;
        }
      | undefined;

    if (!row || !verifyPassword(password, row.password_hash)) {
      recordAuditEvent(db, {
        actorId: row?.id ?? null,
        actorEmail: email,
        action: 'login_failed',
        details: { reason: 'invalid_credentials' },
        ipAddress,
      });
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    const session = createSession(db, row.id, req);
    recordAuditEvent(db, {
      actorId: row.id,
      actorEmail: row.email,
      action: 'login',
      details: { role: row.role },
      ipAddress,
    });

    setSessionCookie(req, res, session.token);
    res.json({
      user: {
        id: row.id,
        email: row.email,
        fullName: row.full_name,
        role: row.role,
        createdAt: row.created_at,
      },
      token: session.token,
      expiresAt: session.expiresAt,
    });
  });

  router.post('/logout', requireAuth, (req, res) => {
    const auth = req.auth!;
    const ipAddress = getClientIp(req);
    revokeSession(db, auth.tokenHash);
    recordAuditEvent(db, {
      actorId: auth.user.id,
      actorEmail: auth.user.email,
      action: 'logout',
      details: {},
      ipAddress,
    });
    clearSessionCookie(req, res);
    res.json({ ok: true });
  });

  router.get('/me', requireAuth, (req, res) => {
    res.json({ user: req.auth!.user });
  });

  return router;
}
