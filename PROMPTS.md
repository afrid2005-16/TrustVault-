# AI Collaboration & Engineering Log (`PROMPTS.md`)

This log records the key architectural decisions made while building TrustVault, specific mistakes or risky shortcuts caught during implementation and review, and the concrete changes made to uphold guarantees **G1–G5**.

---

## 1. Choosing Server-Side Auth + SQLite Over Client-Side BaaS Auth

- **Initial Trap:** A typical first draft for a web app with login and persistence reaches for client-side OAuth / BaaS SDKs (e.g., client-only Firebase Auth) and client-side queries.
- **Why That Was Wrong for TrustVault:** TrustVault's core requirements explicitly specify server-side accounts, passwords, and sessions, direct API verification (e.g., `curl` or automated tests signing in as an ordinary user and hitting document endpoints), relational migrations, and a repository any reviewer can clone and run locally from `README.md` without cloud IAM setup.
- **What Changed:** Built a dedicated Express + TypeScript backend (`server/app.ts`) backed by a real file-persistent SQLite database (`better-sqlite3` with WAL mode, foreign keys, and versioned `.sql` migrations in `/migrations`), with `scrypt` password hashing and server-side hashed sessions in `server/security/auth.ts`.

---

## 2. Never Serving Uploads via `express.static`

- **Initial Trap:** Mounting `app.use('/uploads', express.static('./data/uploads'))` makes displaying uploaded PDFs and images effortless on the frontend.
- **Why That Was Fatal (Breaks G1 & G2):** Any static file middleware completely bypasses server-side authorization and revocation checks—anyone who learns or guesses a filename can fetch the file forever without logging in or after revocation.
- **What Changed:** Uploaded files are written to `data/uploads/<random-uuid>` outside `dist/` and `public/`, never mounted on `express.static`, and only read through `readFileBuffer()` (with strict `path.resolve` + `path.sep` confinement in `server/security/storage.ts`) after passing `authorizeDocumentAccess()` or `authorizeShareTokenAccess()`.

---

## 3. HTTP Caching Silently Defeats Immediate Revocation (G2)

- **Initial Trap:** Returning normal Express `res.send(buffer)` without explicit cache directives allows browsers and reverse proxies to cache `GET /api/documents/:id/view` or `/download` responses or revalidate via ETags.
- **Why That Was Wrong:** If Bob opens a document, Alice revokes Bob's access, and Bob reloads the document URL 5 seconds later, a cached browser response can still display the revoked document—violating G2 ("Revoke means revoked, immediately").
- **What Changed:** Added `setNoStoreSecurityHeaders()` in `server/routes/documentRoutes.ts` setting `Cache-Control: no-store, no-cache, must-revalidate, private`, `Pragma: no-cache`, and `Expires: 0` on every document metadata, view, and download response, paired with `cache: 'no-store'` in the frontend `fetch` wrapper and `URL.revokeObjectURL()` cleanup on viewer close.

---

## 4. Re-Granting After Revocation Must Not Resurrect Old Share Tokens

- **Initial Trap:** Updating `revoked_at = NULL` on an existing `(document_id, shared_with_user_id)` row during a re-share keeps the old `share_token` alive.
- **Why That Was Subtle & Dangerous:** If an owner revoked Bob's access because Bob accidentally pasted his share link in a group chat, and later re-shared the document with Bob, keeping the old token would silently reactivate the leaked link.
- **What Changed:** In `POST /api/documents/:id/shares`, whenever `existing.revoked_at !== null`, the server generates a brand-new 192-bit `share_token` via `generateOpaqueToken(24)`. Added an explicit regression assertion in `tests/security.test.ts` verifying that the old token stays `403` even after re-granting.

---

## 5. Application-Only Append-Only Logs Are Not Enough for G5

- **Initial Trap:** Simply omitting `PUT`/`DELETE` routes for `/api/audit` leaves no way to prove after the fact that rows weren't altered or deleted out-of-band, and concurrent writes can race on sequence numbers if computed outside a write lock.
- **What Changed:** Implemented three layers of defense for G5:
  1. Explicit `405 Method Not Allowed` handlers on `PUT`/`PATCH`/`DELETE /api/audit*`.
  2. SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers in `migrations/001_initial.sql` that raise `ABORT` at the database engine level.
  3. An `IMMEDIATE` SQLite transaction in `server/security/audit.ts` that chains every row via `SHA-256(seq|id|actor|action|document|target|details|ip|timestamp|prev_hash)` and exposes `GET /api/audit/verify` to prove zero gaps and zero modifications.
  - Wrote a negative test in `tests/security.test.ts` that intentionally drops the SQLite trigger, mutates row `#2` on disk, and asserts `verifyAuditChain(db)` flags `valid: false` at `brokenAtSeq: 2`.

---

## 6. Scoping `GET /api/audit` So Recipients Cannot Spy on Other Recipients

- **Initial Trap:** Allowing any user who can view a document to also view its audit trail (or returning all rows where `actor_id = user.id OR document_id IN shared_docs`) leaks the email addresses and access times of every other colleague who viewed or was revoked from the document.
- **What Changed:** In `server/routes/auditRoutes.ts`, non-admin users can only query audit logs for documents where `owner_id = req.auth.user.id` (plus their own account-level auth events where `document_id IS NULL`). Requesting `?documentId=<shared-doc-id>` as a recipient returns `403 Forbidden` and logs `access_denied`.

---

## 7. Avoiding `localStorage` Tokens & Preventing Stored XSS on Uploaded HTML

- **Initial Trap:** Storing Bearer tokens in `localStorage` and rendering uploaded files directly with their user-supplied `Content-Type` (`text/html`, `image/svg+xml`).
- **Why That Was Wrong:** If a user uploads an HTML/SVG file containing `<script>` and opens `/view`, executing it on the app's origin would let an attacker steal any token in `localStorage`.
- **What Changed:**
  - Tokens are held strictly in JS memory (`src/lib/api.ts`) while page reloads are restored via `HttpOnly` cookies protected by `csrfProtection` (`Origin` / `X-Requested-With` check on mutating cookie requests).
  - Raw `/view` responses force `text/html` and `image/svg+xml` to `text/plain; charset=utf-8` and attach `Content-Security-Policy: default-src 'none'; sandbox` + `X-Content-Type-Options: nosniff`.

---

## 8. Express 4 Wildcard Route Catch-All Syntax Fix

- **Mistake Caught During Code Review:** Initially wrote `app.get('/{*splat}', ...)` (Express 5 syntax) in `server.ts` while `package.json` uses Express `4.21.2`.
- **Fix:** Replaced with Express 4's `app.get('*', ...)` for the production SPA fallback so production builds serve client-side routes like `/share/:token` cleanly without throwing a `path-to-regexp` error.
