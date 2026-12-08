import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import type Database from 'better-sqlite3';
import { createApp } from '../server/app.ts';
import { openDatabase } from '../server/db/database.ts';
import { verifyAuditChain } from '../server/security/audit.ts';
import { resolveConfinedPath } from '../server/security/storage.ts';

interface TestSession {
  user: { id: string; email: string; fullName: string; role: 'user' | 'admin' };
  token: string;
  cookie: string;
}

let tempDir: string;
let db: Database.Database;
let storageDir: string;
let server: http.Server;
let baseUrl: string;

async function apiFetch(
  urlPath: string,
  options: {
    method?: string;
    token?: string;
    cookie?: string;
    body?: unknown;
    formData?: FormData;
    headers?: Record<string, string>;
  } = {}
): Promise<Response> {
  const headers: Record<string, string> = { ...(options.headers ?? {}) };
  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }
  if (options.cookie) {
    headers.Cookie = options.cookie;
  }

  let body: BodyInit | undefined;
  if (options.formData) {
    body = options.formData;
  } else if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(options.body);
  }

  return fetch(`${baseUrl}${urlPath}`, {
    method: options.method ?? 'GET',
    headers,
    body,
  });
}

async function signupUser(email: string, fullName: string, password: string, extraBody: Record<string, unknown> = {}): Promise<TestSession> {
  const res = await apiFetch('/api/auth/signup', {
    method: 'POST',
    body: { email, fullName, password, ...extraBody },
  });
  assert.equal(res.status, 201, `Signup failed for ${email}`);
  const data = (await res.json()) as {
    user: TestSession['user'];
    token: string;
  };
  const setCookie = res.headers.get('set-cookie') ?? '';
  const cookie = setCookie.split(';')[0];
  return { user: data.user, token: data.token, cookie };
}

async function uploadTextDoc(
  token: string,
  title: string,
  filename: string,
  content: string,
  mimeType = 'text/plain'
): Promise<{ id: string; title: string; sha256Hash: string }> {
  const form = new FormData();
  form.append('title', title);
  form.append('file', new Blob([content], { type: mimeType }), filename);

  const res = await apiFetch('/api/documents', {
    method: 'POST',
    token,
    formData: form,
  });
  assert.equal(res.status, 201, 'Document upload should succeed');
  const data = (await res.json()) as {
    document: { id: string; title: string; sha256Hash: string };
  };
  return data.document;
}

describe('TrustVault Security Guarantees (G1–G5)', () => {
  let admin: TestSession;
  let alice: TestSession;
  let bob: TestSession;
  let carol: TestSession;
  let eve: TestSession;
  let secretDoc: { id: string; title: string; sha256Hash: string };
  let bobShareToken: string;
  let carolShareToken: string;

  before(async () => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustvault-test-'));
    const dbPath = path.join(tempDir, 'test.db');
    storageDir = path.join(tempDir, 'uploads');
    db = openDatabase({ databasePath: dbPath });
    const app = createApp({ db, storageDir });

    await new Promise<void>((resolve) => {
      server = app.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = server.address();
    assert.ok(addr && typeof addr !== 'string');
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    db.close();
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('Auth: one-time admin bootstrap locks permanently after first admin, and signup ignores client-supplied role', async () => {
    const boot1 = await apiFetch('/api/auth/bootstrap-admin', {
      method: 'POST',
      body: {
        email: 'admin@trustvault.test',
        fullName: 'Vault Admin',
        password: 'AdminPassword123!',
      },
    });
    assert.equal(boot1.status, 201);
    const bootData = (await boot1.json()) as { user: TestSession['user']; token: string };
    assert.equal(bootData.user.role, 'admin');
    admin = {
      user: bootData.user,
      token: bootData.token,
      cookie: (boot1.headers.get('set-cookie') ?? '').split(';')[0],
    };

    // Second bootstrap attempt MUST be refused
    const boot2 = await apiFetch('/api/auth/bootstrap-admin', {
      method: 'POST',
      body: {
        email: 'rogue@trustvault.test',
        fullName: 'Rogue Admin',
        password: 'RoguePassword123!',
      },
    });
    assert.equal(boot2.status, 403);

    // Signup attempting privilege escalation with role: "admin" MUST create role: "user"
    alice = await signupUser('alice@trustvault.test', 'Alice Owner', 'AlicePass123!', {
      role: 'admin',
    });
    assert.equal(alice.user.role, 'user');

    bob = await signupUser('bob@trustvault.test', 'Bob Downloader', 'BobPass123!');
    carol = await signupUser('carol@trustvault.test', 'Carol Viewer', 'CarolPass123!');
    eve = await signupUser('eve@trustvault.test', 'Eve Outsider', 'EvePass123!');

    // Verify password is stored hashed with scrypt, never plaintext
    const row = db
      .prepare('SELECT password_hash FROM users WHERE id = ?')
      .get(alice.user.id) as { password_hash: string };
    assert.ok(row.password_hash.startsWith('scrypt$'));
    assert.ok(!row.password_hash.includes('AlicePass123!'));
  });

  it('Auth: server-side login, logout invalidates session immediately, and CSRF guard protects cookie mutations', async () => {
    const badLogin = await apiFetch('/api/auth/login', {
      method: 'POST',
      body: { email: 'alice@trustvault.test', password: 'WrongPassword!' },
    });
    assert.equal(badLogin.status, 401);

    const goodLogin = await apiFetch('/api/auth/login', {
      method: 'POST',
      body: { email: 'alice@trustvault.test', password: 'AlicePass123!' },
    });
    assert.equal(goodLogin.status, 200);
    const { token: tempToken } = (await goodLogin.json()) as { token: string };
    const tempCookie = (goodLogin.headers.get('set-cookie') ?? '').split(';')[0];

    // Cookie-authenticated POST without Origin or X-Requested-With MUST be blocked (CSRF)
    const csrfAttempt = await apiFetch('/api/auth/logout', {
      method: 'POST',
      cookie: tempCookie,
    });
    assert.equal(csrfAttempt.status, 403);

    // Legitimate logout with Bearer token succeeds and immediately invalidates the session
    const logoutRes = await apiFetch('/api/auth/logout', {
      method: 'POST',
      token: tempToken,
    });
    assert.equal(logoutRes.status, 200);

    const afterLogout = await apiFetch('/api/auth/me', { token: tempToken });
    assert.equal(afterLogout.status, 401);
  });

  it('G1: Unauthenticated and unauthorized users can NEVER reach a private document by ID or direct API call', async () => {
    secretDoc = await uploadTextDoc(
      alice.token,
      'Board M&A Term Sheet',
      'term-sheet.txt',
      'CONFIDENTIAL: Project Horizon valuation $42M.'
    );

    // Unauthenticated callers blocked (401)
    for (const ep of [
      '/api/documents/owned',
      `/api/documents/${secretDoc.id}`,
      `/api/documents/${secretDoc.id}/view`,
      `/api/documents/${secretDoc.id}/download`,
      '/api/audit',
    ]) {
      const res = await apiFetch(ep);
      assert.equal(res.status, 401, `Expected 401 on ${ep} without auth`);
    }

    // Authenticated outsider (Eve) naming Alice's exact document ID MUST get 403 everywhere
    for (const ep of [
      `/api/documents/${secretDoc.id}`,
      `/api/documents/${secretDoc.id}/view`,
      `/api/documents/${secretDoc.id}/view?mode=preview`,
      `/api/documents/${secretDoc.id}/download`,
      `/api/documents/${secretDoc.id}/shares`,
      `/api/audit?documentId=${secretDoc.id}`,
    ]) {
      const res = await apiFetch(ep, { token: eve.token });
      assert.equal(res.status, 403, `Expected 403 for Eve on ${ep}`);
    }
  });

  it('G3: Permission levels enforced server-side (view-only recipient cannot download; download recipient can)', async () => {
    // Share with Bob (download) and Carol (view)
    const shareBob = await apiFetch(`/api/documents/${secretDoc.id}/shares`, {
      method: 'POST',
      token: alice.token,
      body: { email: bob.user.email, permission: 'download' },
    });
    assert.equal(shareBob.status, 201);
    bobShareToken = ((await shareBob.json()) as { share: { shareToken: string } }).share.shareToken;

    const shareCarol = await apiFetch(`/api/documents/${secretDoc.id}/shares`, {
      method: 'POST',
      token: alice.token,
      body: { email: carol.user.email, permission: 'view' },
    });
    assert.equal(shareCarol.status, 201);
    carolShareToken = ((await shareCarol.json()) as { share: { shareToken: string } }).share
      .shareToken;

    // Carol CAN view via ID and via share token
    const carolViewId = await apiFetch(`/api/documents/${secretDoc.id}/view?mode=preview`, {
      token: carol.token,
    });
    assert.equal(carolViewId.status, 200);
    assert.ok(carolViewId.headers.get('cache-control')?.includes('no-store'));

    const carolViewToken = await apiFetch(`/api/shares/token/${carolShareToken}/view`, {
      token: carol.token,
    });
    assert.equal(carolViewToken.status, 200);

    // Carol CANNOT download via ID OR via share token (strictly 403 on server)
    const carolDlId = await apiFetch(`/api/documents/${secretDoc.id}/download`, {
      token: carol.token,
    });
    assert.equal(carolDlId.status, 403);

    const carolDlToken = await apiFetch(`/api/shares/token/${carolShareToken}/download`, {
      token: carol.token,
    });
    assert.equal(carolDlToken.status, 403);

    // Eve CANNOT use Bob's or Carol's share tokens (recipient binding)
    const eveStolenToken = await apiFetch(`/api/shares/token/${bobShareToken}/download`, {
      token: eve.token,
    });
    assert.equal(eveStolenToken.status, 403);

    // Bob CAN view and download
    const bobDl = await apiFetch(`/api/documents/${secretDoc.id}/download`, { token: bob.token });
    assert.equal(bobDl.status, 200);
    assert.equal(await bobDl.text(), 'CONFIDENTIAL: Project Horizon valuation $42M.');

    const bobDlToken = await apiFetch(`/api/shares/token/${bobShareToken}/download`, {
      token: bob.token,
    });
    assert.equal(bobDlToken.status, 200);

    // Downgrading Bob to view-only immediately blocks download
    const downgrade = await apiFetch(`/api/documents/${secretDoc.id}/shares/${bob.user.id}`, {
      method: 'PATCH',
      token: alice.token,
      body: { permission: 'view' },
    });
    assert.equal(downgrade.status, 200);

    const bobDlAfterDowngrade = await apiFetch(`/api/documents/${secretDoc.id}/download`, {
      token: bob.token,
    });
    assert.equal(bobDlAfterDowngrade.status, 403);
  });

  it('G4: Only document owner or admin can share, change permissions, revoke, view doc audit, or delete', async () => {
    // Re-upgrade Bob to download to prove even full download recipients cannot manage the document
    await apiFetch(`/api/documents/${secretDoc.id}/shares/${bob.user.id}`, {
      method: 'PATCH',
      token: alice.token,
      body: { permission: 'download' },
    });

    // Bob tries to share Alice's doc with Eve -> 403
    const bobShare = await apiFetch(`/api/documents/${secretDoc.id}/shares`, {
      method: 'POST',
      token: bob.token,
      body: { email: eve.user.email, permission: 'view' },
    });
    assert.equal(bobShare.status, 403);

    // Bob tries to change Carol's permission -> 403
    const bobPatch = await apiFetch(`/api/documents/${secretDoc.id}/shares/${carol.user.id}`, {
      method: 'PATCH',
      token: bob.token,
      body: { permission: 'download' },
    });
    assert.equal(bobPatch.status, 403);

    // Bob tries to revoke Carol -> 403
    const bobRevoke = await apiFetch(`/api/documents/${secretDoc.id}/shares/${carol.user.id}`, {
      method: 'DELETE',
      token: bob.token,
    });
    assert.equal(bobRevoke.status, 403);

    // Bob tries to delete Alice's doc -> 403
    const bobDelete = await apiFetch(`/api/documents/${secretDoc.id}`, {
      method: 'DELETE',
      token: bob.token,
    });
    assert.equal(bobDelete.status, 403);

    // Bob tries to read Alice's document audit trail -> 403
    const bobAudit = await apiFetch(`/api/audit?documentId=${secretDoc.id}`, {
      token: bob.token,
    });
    assert.equal(bobAudit.status, 403);

    // Admin CAN read the audit trail and shares
    const adminShares = await apiFetch(`/api/documents/${secretDoc.id}/shares`, {
      token: admin.token,
    });
    assert.equal(adminShares.status, 200);
  });

  it('G2: Revoking access immediately blocks document ID, download URL, and previously working share token', async () => {
    // Confirm Bob currently has working access via share token and ID
    const preRevoke = await apiFetch(`/api/shares/token/${bobShareToken}/download`, {
      token: bob.token,
    });
    assert.equal(preRevoke.status, 200);

    // Alice revokes Bob
    const revokeRes = await apiFetch(`/api/documents/${secretDoc.id}/shares/${bob.user.id}`, {
      method: 'DELETE',
      token: alice.token,
    });
    assert.equal(revokeRes.status, 200);

    // Every single path fails immediately with 403
    for (const ep of [
      `/api/documents/${secretDoc.id}`,
      `/api/documents/${secretDoc.id}/view`,
      `/api/documents/${secretDoc.id}/download`,
      `/api/shares/token/${bobShareToken}`,
      `/api/shares/token/${bobShareToken}/view`,
      `/api/shares/token/${bobShareToken}/download`,
    ]) {
      const res = await apiFetch(ep, { token: bob.token });
      assert.equal(res.status, 403, `Expected immediate 403 after revoke on ${ep}`);
    }

    // Re-granting Bob later mints a fresh token; the old revoked token stays dead forever
    const regrant = await apiFetch(`/api/documents/${secretDoc.id}/shares`, {
      method: 'POST',
      token: alice.token,
      body: { email: bob.user.email, permission: 'view' },
    });
    assert.equal(regrant.status, 201);
    const { share } = (await regrant.json()) as { share: { shareToken: string } };
    assert.notEqual(share.shareToken, bobShareToken);

    const oldTokenStillDead = await apiFetch(`/api/shares/token/${bobShareToken}/view`, {
      token: bob.token,
    });
    assert.equal(oldTokenStillDead.status, 403);
  });

  it('Security hardening: path traversal confinement & stored XSS neutralization on uploaded HTML', async () => {
    assert.throws(() => resolveConfinedPath(storageDir, '../../etc/passwd'));
    assert.throws(() => resolveConfinedPath(storageDir, '../test.db'));

    const htmlDoc = await uploadTextDoc(
      alice.token,
      'Uploaded HTML',
      'payload.html',
      '<script>alert(1)</script>',
      'text/html'
    );
    const rawView = await apiFetch(`/api/documents/${htmlDoc.id}/view`, { token: alice.token });
    assert.equal(rawView.status, 200);
    assert.ok(rawView.headers.get('content-type')?.startsWith('text/plain'));
    assert.ok(rawView.headers.get('content-security-policy')?.includes('sandbox'));

    // Owner deletes htmlDoc and confirms file blob is removed and doc returns 404
    const del = await apiFetch(`/api/documents/${htmlDoc.id}`, {
      method: 'DELETE',
      token: alice.token,
    });
    assert.equal(del.status, 200);

    const afterDel = await apiFetch(`/api/documents/${htmlDoc.id}`, { token: alice.token });
    assert.equal(afterDel.status, 404);
  });

  it('G5: Audit trail is complete, append-only (API 405 + SQLite triggers), and tamper-evident via SHA-256 chain', async () => {
    // Owner can read audit entries for her document
    const aliceAuditRes = await apiFetch(`/api/audit?documentId=${secretDoc.id}`, {
      token: alice.token,
    });
    assert.equal(aliceAuditRes.status, 200);
    const aliceAudit = (await aliceAuditRes.json()) as {
      entries: Array<{ action: string; actorEmail: string; documentId: string | null }>;
    };

    const actionsRecorded = new Set(aliceAudit.entries.map((e) => e.action));
    for (const required of ['upload', 'share', 'share_update', 'view', 'download', 'revoke', 'access_denied']) {
      assert.ok(
        actionsRecorded.has(required),
        `Expected audit action "${required}" to be recorded for secretDoc`
      );
    }

    // API rejects PUT, PATCH, DELETE on /api/audit with 405
    for (const method of ['PUT', 'PATCH', 'DELETE']) {
      const resRoot = await apiFetch('/api/audit', { method, token: admin.token, body: {} });
      assert.equal(resRoot.status, 405);
      const resItem = await apiFetch('/api/audit/1', { method, token: admin.token, body: {} });
      assert.equal(resItem.status, 405);
    }

    // Cryptographic hash-chain verification passes on untouched ledger
    const verifyRes = await apiFetch('/api/audit/verify', { token: admin.token });
    assert.equal(verifyRes.status, 200);
    const verifyBody = (await verifyRes.json()) as { valid: boolean; totalEntries: number };
    assert.equal(verifyBody.valid, true);
    assert.ok(verifyBody.totalEntries >= 15);

    // Database-level SQLite triggers forbid direct UPDATE or DELETE on audit_logs
    assert.throws(
      () => db.prepare("UPDATE audit_logs SET action = 'view' WHERE seq = 1").run(),
      /append-only/
    );
    assert.throws(
      () => db.prepare('DELETE FROM audit_logs WHERE seq = 1').run(),
      /append-only/
    );

    // Simulate an out-of-band attacker dropping triggers and modifying row #2 directly on disk:
    // verifyAuditChain MUST catch the tampering immediately!
    db.exec('DROP TRIGGER prevent_audit_log_update;');
    db.prepare("UPDATE audit_logs SET actor_email = 'forged@evil.test' WHERE seq = 2").run();
    const tamperedResult = verifyAuditChain(db);
    assert.equal(tamperedResult.valid, false);
    assert.equal(tamperedResult.brokenAtSeq, 2);
  });
});
