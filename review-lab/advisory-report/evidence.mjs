import { createHash } from 'node:crypto';

export function checksReceipt(checks) {
  const entries = checks.map(check => check.id).sort();
  return createHash('sha256').update(JSON.stringify(entries)).digest('hex');
}

export function eventsByOperation(events) {
  const counts = new Map();
  for (const event of events) {
    if (event.outcome === 'success') {
      counts.set(event.operation, (counts.get(event.operation) ?? 0) + 1);
    }
  }
  return Object.fromEntries(counts);
}
