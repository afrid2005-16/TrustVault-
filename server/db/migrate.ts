import 'dotenv/config';
import { openDatabase, resolveDatabasePath } from './database.ts';

const dbPath = resolveDatabasePath();
const db = openDatabase();
const rows = db
  .prepare('SELECT version, applied_at FROM schema_migrations ORDER BY version ASC')
  .all() as Array<{ version: string; applied_at: string }>;

console.log(`TrustVault database ready at: ${dbPath}`);
console.log(`Applied migrations (${rows.length}):`);
for (const row of rows) {
  console.log(`  - ${row.version} (${row.applied_at})`);
}
db.close();
