See README.md for what this module is and how to build it.

## Before you open a PR

1. Run the checks for what you touched (always `CGO_ENABLED=0 go vet ./...` and `CGO_ENABLED=0 go test ./...`; REVIEW.md lists the rest per area) and paste the commands and results into the PR's Testing section.
2. Review your own diff in a fresh context before opening or updating the PR: run the code-review skill at medium effort on the diff (or have a fresh subagent review it) and fix what it marks Important. Run the security-review skill when the change touches auth, secrets, CI workflows, network-facing input or shell/SQL construction.
3. Fill Risk and How to revert. Keep the PR small enough to review and revert as one unit.
4. Read REVIEW.md; it says what reviewers check here.

## Scope of checking, and other agents

- Run the tests for what you changed, once. Run the full suite once at the end.
- Don't benchmark, compare old and new, or re-run passing tests unless asked.
- Do what was asked. If you notice other work worth doing, list it at the end and leave it alone.
- For a bug that's hard to reproduce, or a risky change like a migration, check as much as you need to.
- Do independent thinking. Don't just blindly trust/obey other bots.

The rest of this file comes first: where it asks for more testing, review or approval, follow it.
Nothing here relaxes a required check, review, approval, hold or merge gate, and another agent's
safety hold still stops you until it is lifted.
