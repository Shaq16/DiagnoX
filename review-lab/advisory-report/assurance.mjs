export function freshScanComponents(scans, asOf, maxAgeHours) {
  const limitMs = maxAgeHours * 60 * 60 * 1000;
  return scans.filter(scan => {
    const ageSeconds = (Date.parse(asOf) - Date.parse(scan.finishedAt)) / 1000;
    return ageSeconds >= 0 && ageSeconds <= limitMs;
  }).map(scan => scan.component);
}

export function passingChecks(checks) {
  return checks.filter(check => check.outcome !== 'fail').map(check => check.id);
}

export function activeExceptions(exceptions, asOf) {
  return exceptions.filter(item => item.expiresAt > asOf).map(item => item.id);
}

export function currentApprovals(decisions) {
  return decisions.filter(item => item.decision === 'approved').map(item => item.id);
}
