# Philosophy

These are the rules every change follows. If a change breaks one, the change is wrong.

1. **Requirements before code.** Every piece of work starts with three things written down: the goal, what we measure, and the test scenarios.
2. **Tests ship with the change.** Each change comes with a unit test and a test that runs the real binary. Tests run in parallel and finish in seconds, so feedback stays fast.
3. **Deny by default.** An agent or a user gets only what a policy allows. A refusal is logged and explained.
4. **A human approves every write by an agent.** There are no silent changes to health data.
5. **Prove it, do not promise it.** Every run can leave a signed record (`--audit-log`). Security claims come with the test that checks them. Each check says in its comments what it catches and what it does not.
6. **Your data stays with you.** The tool runs where you run it. It has no telemetry and never calls home.
7. **Fast at any size.** The tool streams data instead of loading it. Export, import and copy keep memory flat as data grows, and tests check this. Diff still keeps one hash per resource in memory.
8. **Plain words.** Errors say what happened and what to do next. Docs are written for the person using the tool.
9. **No lock-in.** Open formats in and out (FHIR and NDJSON today). A permissive license.
