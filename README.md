# TrustVault

TrustVault is a confidential document-sharing application built around five server-enforced security guarantees:

- **G1 — No unauthorized access:** Every document is private by default. Every metadata, view, download, share, and audit check is enforced on the server against live database state.
- **G2 — Immediate revocation:** Revoking a user's access blocks their document ID, direct download URL, and share link token on the very next request, with `Cache-Control: no-store` headers preventing browser caching.
- **G3 — Permission levels enforced server-side:** Recipients granted `view` cannot hit `/download` (HTTP `403`); only `download` recipients, owners, or admins can download raw files.
- **G4 — Owners only:** Only a document's owner (or an administrator) can share, change permission levels, revoke access, view the document's audit trail, or delete the document.
- **G5 — Complete, tamper-evident audit trail:** Every security-relevant action writes an append-only SHA-256 hash-chained entry protected by both API `405` rejection and SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers.

---

## Quick Start (Local Development)

### Prerequisites
- Node.js 20+ (tested on Node 22)
- npm 10+

### 1. Install dependencies
```bash
npm install
```

### 2. Configure environment (optional — sensible defaults included)
```bash
cp .env.example .env
```

Environment variables:
| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `3000` | HTTP server port |
| `DATABASE_PATH` | `./data/trustvault.db` | SQLite database file path |
| `STORAGE_DIR` | `./data/uploads` | Private blob directory (outside web root) |
| `SESSION_TTL_HOURS` | `24` | Server-side session lifetime in hours |
| `ADMIN_BOOTSTRAP_SECRET` | *(empty)* | Optional secret required for one-time `POST /api/auth/bootstrap-admin` |

### 3. Run database migrations
```bash
npm run migrate
```
*(Migrations also run automatically on server startup.)*

### 4. Run the automated security test suite
```bash
npm test
```
This runs `tests/security.test.ts` against a real Express server, SQLite database, and upload directory, verifying G1–G5, CSRF protection, path traversal confinement, stored XSS neutralization, SQLite immutability triggers, and hash-chain tamper detection.

### 5. Start the application
```bash
npm run dev
```
Open [http://localhost:3000](http://localhost:3000).

---

## Production Build & Deployment

```bash
npm run build
npm start
```

- `npm run build` compiles the React frontend into `dist/`.
- `npm start` runs `NODE_ENV=production tsx server.ts`, serving the API (`/api/*`) and the built SPA on `PORT` (`3000` by default).
- For persistent deployments (Render, Railway, Fly.io, Cloud Run with mounted volume, Docker), point `DATABASE_PATH` and `STORAGE_DIR` to a persistent mounted disk volume and set `ADMIN_BOOTSTRAP_SECRET` before first boot (or claim the initial administrator account immediately after first deploy).

---

## Project Structure

```text
├── migrations/
│   └── 001_initial.sql          # Relational schema + SQLite append-only audit triggers
├── server/
│   ├── app.ts                   # Express app factory (used by server.ts & tests)
│   ├── db/
│   │   ├── database.ts          # SQLite WAL connection & transactional migration runner
│   │   └── migrate.ts           # Standalone `npm run migrate` CLI
│   ├── routes/
│   │   ├── authRoutes.ts        # Signup, login, logout, session check, 1-time admin bootstrap
│   │   ├── documentRoutes.ts    # Upload, list, view, download, share, revoke, delete, share-tokens
│   │   └── auditRoutes.ts       # Owner/admin-scoped audit queries, chain verifier, 405 guards
│   └── security/
│       ├── audit.ts             # Atomic hash-chained append-only audit logger & verifier
│       ├── auth.ts              # Server-side hashed sessions, HttpOnly cookies, CSRF guard
│       ├── authz.ts             # Centralized G1–G4 authorization gate
│       ├── crypto.ts            # scrypt password hashing, SHA-256, timing-safe comparisons
│       └── storage.ts           # Confined UUID blob storage outside web root
├── src/                         # React + TypeScript + Tailwind frontend
├── tests/
│   └── security.test.ts         # Automated end-to-end security & guarantee test suite
├── THREATS.md                   # Threat model mapped to mitigations and tests
├── PROMPTS.md                   # Engineering & AI collaboration log
└── server.ts                    # Entry point (Express + Vite middleware in dev / dist in prod)
```

---

## Key API Endpoints

| Method & Path | Access | Purpose |
| :--- | :--- | :--- |
| `POST /api/auth/bootstrap-admin` | One-time (0 admins) | Claim initial administrator account |
| `POST /api/auth/signup` | Public | Register a standard user (`role` always `'user'`) |
| `POST /api/auth/login` | Public | Verify scrypt password & create server-side session |
| `POST /api/auth/logout` | Authenticated | Revoke session immediately & clear cookie |
| `GET /api/auth/me` | Authenticated | Return current authenticated user |
| `POST /api/documents` | Authenticated | Upload private-by-default file (max 10 MB) |
| `GET /api/documents/owned` | Authenticated | List documents owned by caller |
| `GET /api/documents/shared` | Authenticated | List documents actively shared with caller |
| `GET /api/documents/all` | Admin only | List all active documents |
| `GET /api/documents/:id` | Owner / Admin / Shared | Document metadata |
| `GET /api/documents/:id/view` | Owner / Admin / View+ | Inline view or text preview (`no-store`) |
| `GET /api/documents/:id/download` | Owner / Admin / Download | Raw file download (`403` for view-only) |
| `GET /api/documents/:id/shares` | Owner / Admin | List active & revoked shares |
| `POST /api/documents/:id/shares` | Owner / Admin | Grant share (`view` or `download`) |
| `PATCH /api/documents/:id/shares/:userId` | Owner / Admin | Change permission level |
| `DELETE /api/documents/:id/shares/:userId` | Owner / Admin | Immediately revoke access |
| `DELETE /api/documents/:id` | Owner / Admin | Delete file blob & revoke all shares |
| `GET /api/shares/token/:token(/view\|/download)` | Bound Recipient | Share-link access with live revocation & level checks |
| `GET /api/audit` | Owner (own docs) / Admin | Read append-only audit trail |
| `GET /api/audit/verify` | Authenticated | Cryptographically verify entire SHA-256 audit chain |
| `PUT / PATCH / DELETE /api/audit*` | Forbidden | Always returns `405 Method Not Allowed` |
