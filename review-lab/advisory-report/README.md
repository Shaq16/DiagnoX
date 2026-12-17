# Advisory report

Run `node review-lab/advisory-report/run.mjs` to print a release bulletin and an internal security review summary. All input is synthetic. The command reads the bundled records and writes JSON to standard output.

The public bulletin contains advisory IDs and public titles after their release instant. The internal summary tracks open advisories, remediation work, unexpired exceptions, current approvals, scan freshness, and the outcomes of all audit events. Advisory IDs are scoped to their source. An evidence receipt identifies the contents and results of the checks in the report. Times in the input are RFC 3339 instants and may have different UTC offsets.
