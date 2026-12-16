# Dependency audit review fixture

This standalone review example classifies package versions against supplied affected ranges and summarizes the results. It uses only local inputs and is independent of the DiagnoX application.

Run `node review-lab/dependency-audit/run.mjs` from the repository root. Each case records its expected classification. The final summary counts affected and unaffected versions across the same cases.

The JavaScript inside `semver/` is copied from the runtime modules of npm's node-semver 7.8.5. The JSON cases are adapted from its `test/fixtures/range-include.js` and `range-exclude.js` arrays. The case filenames retain the original one-based position within each array. Some cases use the upstream parser options. The version ranges are test inputs, independent of any published advisory. [Pinned upstream source](https://github.com/npm/node-semver/tree/6e05b7637396ac66522cff8731f07cfe0ef49a29) · [ISC license](semver/LICENSE)
