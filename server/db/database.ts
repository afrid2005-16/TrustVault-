import Database from 'better-sqlite3';
import fs from 'node:fs';
import path from 'node:path';

export interface DatabaseOptions {
  databasePath?: string;
  migrationsDir?: string;
}

export function resolveDatabasePath(customPath?: string): string {
  const configured = customPath ?? process.env.DATABASE_PATH ?? './data/trustvault.db';
  if (configured === ':memory:') {
    return ':memory:';
  }
  return path.resolve(process.cwd(), configured);
}

export function resolveStorageDir(customDir?: string): string {
  const configured = customDir ?? process.env.STORAGE_DIR ?? './data/uploads';
  const resolved = path.resolve(process.cwd(), configured);
  fs.mkdirSync(resolved, { recursive: true, mode: 0o700 });
  return resolved;
}

export function openDatabase(options: DatabaseOptions = {}): Database.Database {
  const dbPath = resolveDatabasePath(options.databasePath);
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o700 });
  }

  const db = new Database(dbPath);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  db.pragma('busy_timeout = 5000');

  runMigrations(db, options.migrationsDir);
  return db;
}

export function runMigrations(
  db: Database.Database,
  migrationsDir: string = path.resolve(process.cwd(), 'migrations')
): string[] {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version TEXT PRIMARY KEY,
      applied_at TEXT NOT NULL
    );
  `);

  if (!fs.existsSync(migrationsDir)) {
    return [];
  }

  const files = fs
    .readdirSync(migrationsDir)
    .filter((f) => f.endsWith('.sql'))
    .sort();

  const appliedStmt = db.prepare('SELECT version FROM schema_migrations WHERE version = ?');
  const insertStmt = db.prepare(
    'INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)'
  );

  const newlyApplied: string[] = [];

  for (const file of files) {
    const existing = appliedStmt.get(file);
    if (existing) {
      continue;
    }

    const fullPath = path.join(migrationsDir, file);
    const sql = fs.readFileSync(fullPath, 'utf8');

    const applyTx = db.transaction(() => {
      db.exec(sql);
      insertStmt.run(file, new Date().toISOString());
    });

    applyTx();
    newlyApplied.push(file);
  }

  return newlyApplied;
}
