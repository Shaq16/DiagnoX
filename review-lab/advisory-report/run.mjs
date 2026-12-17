import * as data from './records.mjs';
import { publicBulletin } from './bulletin.mjs';
import { countOpenAdvisories, highestPriority, countVerifiedFixes } from './triage.mjs';
import { freshScanComponents, passingChecks, activeExceptions, currentApprovals } from './assurance.mjs';
import { checksReceipt, eventsByOperation } from './evidence.mjs';

const internalSummary = {
  openAdvisories: countOpenAdvisories(data.advisories),
  highestPriority: highestPriority(data.advisories),
  verifiedFixes: countVerifiedFixes(data.tickets),
  freshScanComponents: freshScanComponents(data.scans, data.reportTime, 24),
  passingChecks: passingChecks(data.checks),
  activeExceptions: activeExceptions(data.exceptions, data.reportTime),
  currentApprovals: currentApprovals(data.decisions),
  checksReceipt: checksReceipt(data.checks),
  eventsByOperation: eventsByOperation(data.auditEvents),
};

console.log(JSON.stringify({
  publicBulletin: publicBulletin(data.advisories, data.reportTime),
  internalSummary,
}, null, 2));
