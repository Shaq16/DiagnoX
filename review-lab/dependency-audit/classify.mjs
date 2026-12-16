import satisfies from './semver/functions/satisfies.js';

export function classifyVersion({ range, version, options }) {
  return { version, range, affected: satisfies(version, range, options) };
}
