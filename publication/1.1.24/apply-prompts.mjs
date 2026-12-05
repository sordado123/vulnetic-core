// Apply the two prompt edits against the published 1.1.21 source tree.
// Run from the root of a local copy of that snapshot.
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

function gitBlob(text) {
  const bytes = Buffer.from(text);
  return createHash('sha1').update('blob ' + bytes.length + '\0').update(bytes).digest('hex');
}

const edits = [
  {
    file: 'agent/planner.go',
    before: '65fdcc6d6f5b81c1c581ea994af0afebabb04bf7',
    after: '48f2c49f583bdbfb3f38289f2e908e1d5b3ce988',
    update(text) {
      const start = text.indexOf('\n3. **(Optional, only at the very start');
      const end = text.indexOf('\n\n4. ', start);
      if (start < 0 || end < 0) throw Error('Planner section not found');
      return text.slice(0, start) +
        '\n3. Base this round on the task graph, recorded evidence and goal. Identify missing information explicitly. Keep the Planner read-only with respect to the target.' +
        text.slice(end);
    },
  },
  {
    file: 'agent/worker.go',
    before: '1b5c4b5f64edabaf164a4ac2093583bf2bea707c',
    after: '0fd7e2061b7d7b41ac287a1222f50b3d886c19d0',
    update(text) {
      return text.replace('confirmed findings with report_finding', 'evidence-backed candidates with report_finding')
        .replace('**Confirmed vulnerability → report_finding', '**Evidence-backed candidate → report_finding');
    },
  },
];

const writes = [];
for (const edit of edits) {
  const original = readFileSync(edit.file, 'utf8');
  const normalized = original.replaceAll('\r\n', '\n');
  const hash = gitBlob(normalized);
  if (hash === edit.after) continue;
  if (hash !== edit.before) throw Error('Unexpected source revision: ' + edit.file);
  const result = edit.update(normalized);
  if (gitBlob(result) !== edit.after) throw Error('Unexpected result: ' + edit.file);
  writes.push([edit.file, original.includes('\r\n') ? result.replaceAll('\n', '\r\n') : result]);
}
for (const [file, contents] of writes) writeFileSync(file, contents);
