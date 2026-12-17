export function countOpenAdvisories(advisories) {
  return new Set(advisories.map(item => item.id)).size;
}

export function highestPriority(advisories) {
  const ordered = [...advisories].sort((a, b) => b.severity.localeCompare(a.severity));
  return ordered[0]?.title ?? null;
}

export function countVerifiedFixes(tickets) {
  return tickets.filter(ticket => ticket.remediation).length;
}
