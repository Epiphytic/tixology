---
name: project-status-dashboard
description: Use when the user asks for a read-only per-project status summary showing in-process and queued tasks, dwell times, phase or task drill-down, or the interactive dashboard URL.
---

Use this read-only skill strictly to view the current per-project status summary and share or open its interactive browser dashboard link.

Do not claim tasks, modify tickets, approve reviews, merge changes, deploy services, or issue invitations with this skill.

## Show the project overview

Run the read-only CLI command from an enrolled checkout (or pass `--origin` and `--project`):

```sh
tix project-status
tix project-status --scope /task/example/
tix project-status --json
```

The output separates **In Process** tasks (`claimed`, `awaiting-review`, `reviewing`, `accepted`) from **Queued** tasks (`ready`, `blocked`, `held`, `deferred`), ordered by priority and phase. Each row shows dwell time in its current state, total age, and exact UTC ISO timestamp.

## Drill down into a phase or task

Use `--phase` or `--task` to inspect one phase overview or one task detail view:

```sh
tix project-status --phase PHASE_ID
tix project-status --task TASK_ID
```

## Share or launch the interactive dashboard

Print only the deep-link URL without querying the server, or open it in the system browser when the user explicitly requests a browser launch:

```sh
tix project-status --url
tix project-status --phase PHASE_ID --url
tix project-status --task TASK_ID --url
tix project-status --open
```

## Errors and findings

If access is denied or a scope is unreadable, stop and report the error. Do not broaden scopes or retry with different credentials. For failures requiring follow-up, use [record-findings](../record-findings/SKILL.md) with sanitized evidence only.
