import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const STORAGE_KEY_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function generateStorageKey(): string {
  return crypto.randomUUID();
}

/**
 * Confines all filesystem access strictly inside storageDir.
 * Rejects any key that is not a canonical UUID or escapes the base directory.
 */
export function resolveConfinedPath(storageDir: string, storageKey: string): string {
  if (!STORAGE_KEY_RE.test(storageKey)) {
    throw new Error('Invalid storage key format');
  }
  const normalizedBase = path.resolve(storageDir);
  const resolved = path.resolve(normalizedBase, storageKey);
  if (!resolved.startsWith(normalizedBase + path.sep)) {
    throw new Error('Path traversal attempt blocked');
  }
  return resolved;
}

export function saveFileBuffer(storageDir: string, storageKey: string, buffer: Buffer): void {
  fs.mkdirSync(storageDir, { recursive: true, mode: 0o700 });
  const target = resolveConfinedPath(storageDir, storageKey);
  fs.writeFileSync(target, buffer, { mode: 0o600 });
}

export function readFileBuffer(storageDir: string, storageKey: string): Buffer {
  const target = resolveConfinedPath(storageDir, storageKey);
  return fs.readFileSync(target);
}

export function deleteStoredFile(storageDir: string, storageKey: string): void {
  try {
    const target = resolveConfinedPath(storageDir, storageKey);
    if (fs.existsSync(target)) {
      fs.unlinkSync(target);
    }
  } catch {
    // File already gone or invalid key; keep delete idempotent
  }
}

export function sanitizeFilename(rawName: string): string {
  const base = path.basename(rawName || 'document');
  const cleaned = base
    .replace(/[\r\n\0"\\]/g, '_')
    .replace(/[^\x20-\x7E]/g, '_')
    .trim();
  return cleaned.length > 0 ? cleaned.slice(0, 180) : 'document';
}
