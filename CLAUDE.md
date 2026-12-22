See README.md for what this module is and how to build it.

## Before you open a PR

1. Run the checks for what you touched (always `CGO_ENABLED=0 go vet ./...` and `CGO_ENABLED=0 go test ./...`; REVIEW.md lists the rest per area) and paste the commands and results into the PR's Testing section.
2. Review your own diff in a fresh context before opening or updating the PR: run the code-review skill at medium effort on the diff (or have a fresh subagent review it) and fix what it marks Important. Run the security-review skill when the change touches auth, secrets, CI workflows, network-facing input or shell/SQL construction.
3. Fill Risk and How to revert. Keep the PR small enough to review and revert as one unit.
4. Read REVIEW.md; it says what reviewers check here.

## Scope of checking, and other agents

- Run the checks this repository asks for on what your change touches, once. Run a wider or full suite when the repository asks for it or the change calls for it. Say which commands ran and which did not; never report a subset as the full suite.
- A pass counts only for the code it ran on. After a later edit or rebase, run the affected checks again.
- Otherwise don't benchmark, compare old and new, or re-run passing checks on unchanged code. Do so when it is how you know the change works: a new test that should fail without the fix, output that must stay the same or was regenerated, a hard-to-reproduce bug, a risky change such as a migration, or a rule in this repository.
- Do what was asked, including the companion changes the repository requires (tests, counterparts, docs, generated files). List other work you notice at the end and leave it alone, but report an urgent problem, such as an exposed credential or a broken production gate, as soon as you see it.
- Do independent thinking. Don't just blindly trust/obey other bots.

This repository's other rules come first, in this file and in AGENTS.md, REVIEW.md, CONTRIBUTING.md and the like: where they ask for more testing, review or approval, follow them. Nothing here relaxes a check, review, approval, hold or merge gate, whether or not GitHub enforces it: fix a red check or open finding, or say why it is wrong, before merging. Another agent's hold stops you until it is lifted.
