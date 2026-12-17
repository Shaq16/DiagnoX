export const reportTime = '2026-04-06T12:00:00Z';

export const advisories = [
  { id: '42', source: 'alpha', title: 'Inventory discrepancy', severity: 'critical',
    releaseAt: '2026-04-06T18:00:00Z', analystNote: 'Internal draft review A' },
  { id: '42', source: 'beta', title: 'Dependency range mismatch', severity: 'low',
    releaseAt: '2026-04-03T00:00:00Z', analystNote: 'Internal draft review B' },
  { id: '85', source: 'alpha', title: 'Incomplete scan record', severity: 'medium',
    releaseAt: '2026-04-04T00:00:00Z', analystNote: 'Internal draft review C' },
];

export const scans = [
  { component: 'ui', finishedAt: '2026-04-06T10:00:00Z' },
  { component: 'worker', finishedAt: '2026-04-04T10:00:00Z' },
];

export const checks = [
  { id: 'inventory', outcome: 'pass' },
  { id: 'dependencies', outcome: 'unavailable' },
  { id: 'provenance', outcome: 'fail' },
];

export const exceptions = [
  { id: 'EX-1', expiresAt: '2026-04-06T16:00:00+05:30' },
  { id: 'EX-2', expiresAt: '2026-04-08T00:00:00Z' },
];

export const decisions = [
  { id: 'D-1', decision: 'approved', revokedAt: null },
  { id: 'D-2', decision: 'approved', revokedAt: '2026-04-06T11:00:00Z' },
  { id: 'D-3', decision: 'rejected', revokedAt: null },
];

export const tickets = [
  { id: 'T-1', remediation: 'planned', verifiedAt: null },
  { id: 'T-2', remediation: 'fixed', verifiedAt: '2026-04-05T09:00:00Z' },
];

export const auditEvents = [
  { operation: 'export', outcome: 'success' },
  { operation: 'export', outcome: 'denied' },
  { operation: 'import', outcome: 'failed' },
];
