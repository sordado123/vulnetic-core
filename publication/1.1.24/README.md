# Selected core changes from 1.1.24

This directory contains a partial source update to the [1.1.21 public snapshot](../../sources/d5d9a3a7c5f4/). It includes the following changes from release revision `2f2cfb2cbdec`.

- Identical finding submissions in one task reuse the original finding. The database checks the evidence bindings and retains links from each contributing intent. A replay does not increment the finding count or send a second notification.
- The Planner uses recorded evidence. Worker reports describe evidence-backed candidates for review. Default prompt upgrades check the previously shipped template hash and preserve customized prompts and version history.
- Regression tests cover concurrent submissions, evidence integrity, prompt updates and reporting terminology.

Use a local copy of the linked snapshot. From the root of that copy, apply `core.patch` with `git apply`, then run `node /path/to/apply-prompts.mjs`. The script checks the Git blob IDs for the Planner and Worker files before writing them. The original snapshot remains available.

The export omits the skill packages and their installation, bindings, packaging and migration tests. It also omits the internal release report. It is not a complete source snapshot of the hosted 1.1.24 build.
