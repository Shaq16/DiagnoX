import { readdir, readFile } from 'node:fs/promises';
import { classifyVersion } from './classify.mjs';
import { summarize } from './summary/report.mjs';

const folder = new URL('./cases/', import.meta.url);
const classifications = [];
for (const file of (await readdir(folder)).sort()) {
  if (!file.endsWith('.json')) continue;
  const example = JSON.parse(await readFile(new URL(file, folder), 'utf8'));
  const classification = classifyVersion(example);
  if (classification.affected !== example.expected) {
    throw new Error(`Unexpected range result for ${file}`);
  }
  classifications.push(classification);
}
console.log(JSON.stringify(summarize(classifications), null, 2));
