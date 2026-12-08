export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  return `${mb.toFixed(2)} MB`;
}

export function formatUtcTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())} ${pad(
    date.getUTCHours()
  )}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())} UTC`;
}

export function formatShortDate(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleDateString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  });
}

export function shortHash(hash: string, length = 12): string {
  if (!hash) return '';
  if (hash === 'GENESIS') return 'GENESIS';
  return hash.slice(0, length);
}

const ACTION_LABELS: Record<string, string> = {
  signup: 'Account created',
  admin_bootstrap: 'Admin initialized',
  login: 'Signed in',
  login_failed: 'Sign-in failed',
  logout: 'Signed out',
  upload: 'Uploaded',
  share: 'Shared',
  share_update: 'Permission updated',
  revoke: 'Access revoked',
  view: 'Viewed',
  download: 'Downloaded',
  delete: 'Deleted',
  access_denied: 'Access denied',
};

export function formatActionLabel(action: string): string {
  return ACTION_LABELS[action] ?? action;
}

export function formatPermissionLabel(permission: string): string {
  switch (permission) {
    case 'owner':
      return 'Owner';
    case 'admin':
      return 'Administrator';
    case 'download':
      return 'View & Download';
    case 'view':
      return 'View only';
    default:
      return permission;
  }
}
