---
name: tacive-work
description: Coordinate persistent agent work across sessions using tacive Work issues, project memories, activity timelines, and handoffs. Use when picking up an issue, checking project memory or conventions, recording external activity, or handing off work to the next session.
---

# Persistent work coordination with tacive Work

When Work tools are enabled on the tacive grant, use them to keep context, issue ownership, and handoffs continuous across sessions and agents.

## Workflow

1. **Orient at the start of a task.** Call `get_work_context` to inspect ready issues, recent project memories, and the latest handoff before making changes. When the user wants an interactive board view, call `show_work_board`.
2. **Link session and issue.** Start an agent session with `start_session` (including `issue_id` when working on a tracked issue) and claim the issue with `claim_issue` before editing code or running mutations.
3. **Recall and save durable project knowledge.**
   - Use `recall` to look up architectural decisions, conventions, or prior investigation notes.
   - Use `remember` to persist durable facts that future sessions will need—never store secrets, tokens, or credentials in memories.
4. **Report external work when useful.** Use `report_activity` to log notable actions taken outside tacive (such as opening a pull request, running a migration, or deploying a release) so the session timeline stays complete.
5. **Leave a crisp handoff.** Before finishing, call `write_handoff` summarizing what changed, what was verified, and the exact next step, then close the session with `end_session`.
