# Threat Model — TrustVault (`THREATS.md`)

This document catalogs the attack vectors considered while designing TrustVault, how the server-side architecture stops each one, and the exact automated tests in `tests/security.test.ts` that verify every mitigation.

---

## 1. Unauthorized Direct Object Access / ID Enumeration (G1)

- **Attack Vector:** An authenticated user guesses or obtains another user's document ID (UUID) and directly calls `GET /api/documents/:id`, `GET /api/documents/:id/view`, `GET /api/documents/:id/download`, `GET /api/documents/:id/shares`, or `GET /api/audit?documentId=:id` via `curl` or a modified browser request.
- **How TrustVault Stops It:**
  - Document IDs are 128-bit random UUID v4 values (non-sequential), eliminating cheap enumeration.
  - More importantly, obscurity is never treated as security: every document endpoint calls the centralized `authorizeDocumentAccess()` gate in `server/security/authz.ts` after `requireAuth`.
  - Unless the caller is the `owner_id`, has `role === 'admin'`, or has a row in `document_shares` with `shared_with_user_id = caller.id AND revoked_at IS NULL`, the server refuses with `403 Forbidden` and appends an `access_denied` audit entry.
  - Uploaded file blobs live in `data/uploads/<random-uuid>` outside the web root and are never mounted on `express.static`.
- **Proven By:** `tests/security.test.ts` → *"G1: Unauthenticated and unauthorized users can NEVER reach a private document by ID or direct API call"*.

---

## 2. Stale Access After Revocation / Cached Files / Reused Share Tokens (G2)

- **Attack Vector:**
  1. A previously authorized colleague saves the direct document ID, direct download URL (`/api/documents/:id/download`), or share link token (`/api/shares/token/:token/download`) and replays it seconds after the owner revokes their access.
  2. A browser or intermediary proxy caches the previously downloaded file response and serves it after revocation.
  3. An owner revokes access and later re-grants access; the colleague tries to replay an old leaked share token from before the revocation.
- **How TrustVault Stops It:**
  - Revocation (`DELETE /api/documents/:id/shares/:userId` or `POST .../revoke`) atomically sets `revoked_at = now` inside a SQLite `IMMEDIATE` transaction.
  - Every `/documents/:id/*` and `/shares/token/:token/*` request executes a live SQLite check requiring `revoked_at IS NULL`. No permissions are cached in signed client tokens (JWTs) or in-memory TTL caches.
  - Every document view/download/metadata response emits `Cache-Control: no-store, no-cache, must-revalidate, private`, `Pragma: no-cache`, and `Expires: 0`.
  - Re-granting access after revocation mints a brand-new 192-bit `share_token`, ensuring previously revoked share tokens remain permanently dead.
- **Proven By:** `tests/security.test.ts` → *"G2: Revoking access immediately blocks document ID, download URL, and previously working share token"*.

---

## 3. Forwarded / Stolen Share Links (G1 + G2)

- **Attack Vector:** Bob is granted access to Alice's document and forwards his `/share/:token` link to Eve (who was never granted access).
- **How TrustVault Stops It:**
  - Share links are never anonymous bearer grants. `/api/shares/token/:token*` requires server-side authentication (`requireAuth`) and enforces `share.shared_with_user_id === req.auth.user.id` (unless the caller is the owner or an admin). Eve receives `403 Forbidden` (`share_token_recipient_mismatch`), and an `access_denied` audit event is logged.
- **Proven By:** `tests/security.test.ts` → *"G3: Permission levels enforced server-side..."* (Eve attempting to use Bob's share token).

---

## 4. Permission Level Escalation — View-Only User Attempting Download (G3)

- **Attack Vector:** Carol is granted `view` permission. Instead of clicking UI buttons, she directly calls `GET /api/documents/:id/download` or `GET /api/shares/token/:token/download`.
- **How TrustVault Stops It:**
  - `authorizeDocumentAccess()` and `authorizeShareTokenAccess()` enforce `requiredLevel === 'download' => share.permission === 'download'`.
  - View-only callers receive `403 Forbidden` (`Download permission required. Your current access level is view-only.`) and trigger an `access_denied` audit record.
  - Downgrading a recipient from `download` to `view` via `PATCH /api/documents/:id/shares/:userId` takes effect on the next request.
- **Proven By:** `tests/security.test.ts` → *"G3: Permission levels enforced server-side (view-only recipient cannot download; download recipient can)"*.

---

## 5. Horizontal & Vertical Privilege Escalation on Management Actions (G4)

- **Attack Vector:**
  1. A user submits `{"role": "admin"}` in the `POST /api/auth/signup` JSON body to self-promote.
  2. A second attacker calls `POST /api/auth/bootstrap-admin` after an admin already exists.
  3. A colleague with `download` access attempts to re-share Alice's document, change another recipient's permission, revoke another recipient, read Alice's audit trail, or delete the document.
- **How TrustVault Stops It:**
  - `POST /api/auth/signup` ignores any client-supplied role and hardcodes `'user'` in the parameterized `INSERT`.
  - `POST /api/auth/bootstrap-admin` runs an atomic `IMMEDIATE` SQLite transaction verifying `COUNT(*) WHERE role = 'admin' = 0` (and verifies `ADMIN_BOOTSTRAP_SECRET` using constant-time `crypto.timingSafeEqual` when configured). Once one admin exists, the route permanently returns `403`.
  - All share/revoke/delete routes request `requiredLevel = 'manage'`, which permits strictly `doc.owner_id === user.id || user.role === 'admin'`.
  - `GET /api/audit` scopes regular users strictly to documents they own plus their own auth events, and explicitly returns `403` if a non-owner passes `?documentId=<other-doc-id>`.
- **Proven By:** `tests/security.test.ts` → *"Auth: one-time admin bootstrap locks permanently..."* and *"G4: Only document owner or admin can share, change permissions, revoke, view doc audit, or delete"*.

---

## 6. Audit Log Tampering, Deletion, or Silent Gaps (G5)

- **Attack Vector:**
  1. An insider or compromised admin calls `PUT`, `PATCH`, or `DELETE` on `/api/audit` or `/api/audit/:id` to erase evidence of a download or denial.
  2. Someone with database query access tries to `UPDATE` or `DELETE` rows in `audit_logs`.
  3. Someone with raw filesystem/DB privileges drops triggers and alters a historical row in SQLite.
- **How TrustVault Stops It:**
  - **API Layer:** All mutation verbs (`PUT`, `PATCH`, `DELETE`) on `/api/audit*` explicitly return `405 Method Not Allowed`.
  - **Database Layer:** SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers (`prevent_audit_log_update`, `prevent_audit_log_delete`) abort any modification at the storage engine level.
  - **Cryptographic Tamper-Evidence:** Every `recordAuditEvent()` call executes inside an `IMMEDIATE` transaction, assigns the next gapless sequence number, reads the previous row's `entry_hash` (`GENESIS` for `#1`), and computes `entry_hash = SHA256(seq|id|actor_id|actor_email|action|document_id|document_title|target_user_id|target_email|details_json|ip_address|created_at|prev_hash)`.
  - `GET /api/audit/verify` recomputes every link from sequence `#1` to HEAD, immediately surfacing any gap, insertion, or single-byte field edit.
- **Proven By:** `tests/security.test.ts` → *"G5: Audit trail is complete, append-only (API 405 + SQLite triggers), and tamper-evident via SHA-256 chain"*.

---

## 7. Credential Theft, Session Hijacking, and CSRF

- **Attack Vector:**
  1. Password database leak exposes plaintext or weakly hashed passwords.
  2. Read-only database snapshot exposes live session tokens.
  3. XSS exfiltrates tokens from `localStorage`.
  4. A malicious third-party site triggers cookie-authenticated `POST`/`DELETE` requests against `/api/*` (CSRF).
- **How TrustVault Stops It:**
  - Passwords are salted with 16 random bytes and hashed with `scrypt` (`N=16384, r=8, p=1`), verified with `crypto.timingSafeEqual`.
  - Sessions use 256-bit random tokens (`crypto.randomBytes(32)`), and only their **SHA-256 hash** is stored in `sessions.token_hash`. Logout immediately sets `revoked_at`.
  - The React client never writes tokens to `localStorage` or `sessionStorage`; sessions persist across reloads via `HttpOnly` cookies (`Secure; SameSite=None; Partitioned` over HTTPS) and in-memory `Authorization: Bearer` headers.
  - `csrfProtection` in `server/security/auth.ts` rejects any cookie-authenticated mutating request (`POST`/`PUT`/`PATCH`/`DELETE`) lacking a matching same-host `Origin` header or custom `X-Requested-With` header.
- **Proven By:** `tests/security.test.ts` → *"Auth: server-side login, logout invalidates session immediately, and CSRF guard protects cookie mutations"*.

---

## 8. Path Traversal, Stored XSS via Uploaded Files, and Header Injection

- **Attack Vector:**
  1. Attacker uploads a file named `../../server.ts` or crafts a path traversal key to read arbitrary server files.
  2. Attacker uploads a malicious `.html` or `.svg` file containing `<script>` and tricks a colleague into opening `/api/documents/:id/view`.
  3. Attacker uploads a filename containing `\r\n` to inject HTTP response headers via `Content-Disposition`.
- **How TrustVault Stops It:**
  - Uploaded filenames are never used as disk paths; blobs are stored under random UUID `storage_key`s. `resolveConfinedPath()` validates UUID format, normalizes with `path.resolve()`, and enforces `resolved.startsWith(normalizedBase + path.sep)`.
  - Inline raw file previews neutralize `text/html` and `image/svg+xml` by serving them as `text/plain; charset=utf-8` with `Content-Security-Policy: default-src 'none'; sandbox` and `X-Content-Type-Options: nosniff`. The React text viewer renders plain text inside `<pre>` without `dangerouslySetInnerHTML`.
  - `sanitizeFilename()` strips control characters, quotes, backslashes, and path separators before formatting `Content-Disposition`.
- **Proven By:** `tests/security.test.ts` → *"Security hardening: path traversal confinement & stored XSS neutralization on uploaded HTML"*.
