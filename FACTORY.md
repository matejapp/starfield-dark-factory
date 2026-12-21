# FACTORY.md

A four-seat "dark factory" in Band Desktop: one coordinator plans and merges, two implementers
build in parallel on their own branches, one reviewer independently accepts or rejects every
revision. After the dispatch message no human steers; the band builds each stage from its spec.

## Seats

| Handle | Harness / model | Role |
|---|---|---|
| `coordinator` | Claude Code, `claude-opus-5-5`, effort high | Splits the stage into labelled work items (P0 stated rules, P1 implied cases, P3 speed), writes self-contained handoffs, watches seats for stalls, merges accepted work, is the only seat that pushes `main`. |
| `implementer1` | Claude Code harness, DeepSeek `deepseek-flash` (id `5e6f7b5c-5048-46a2-bfeb-18199c18f01b`, hosted API), effort high | Small, well-specified, self-contained items (about 3 files). |
| `implementer2` | Claude Code, `claude-sonnet-5-5`, effort high | Medium and coupled items, integration, the trickiest module. |
| `reviewer` | Claude Code, `claude-opus-5-5`, effort high | Writes acceptance checks from the requirements before code arrives, reviews the exact pushed commit in its own worktree, posts ACCEPT or REJECT with the hash. |

Full instructions for each seat are in `mandates/`. The mandates describe how the factory
works (ownership, handoffs, priorities, stall handling), not the problem it solves, so they can
be pointed at a different task.

## How a stage runs

1. The dispatch message names the result repository, the base commit, the kickoff commit and the
   spec for that stage. It is the only human input.
2. Coordinator roll call, then the requirements go to the reviewer at once so acceptance checks
   exist before the first line of code.
3. First work item: a verbatim copy of the previous stage folder, merged and pushed to `main`
   so every branch starts from one base.
4. The rest is split into items with disjoint file ownership and handed out in parallel. Every
   handoff is self-contained (task, spec text word for word, branch name, starting hash, owned
   files, priority, acceptance criteria) because the seats run on different computers and share
   only the room and the git remote.
5. Implementers push `<handle>/<item>` branches. The reviewer checks out the exact hash, builds
   from a clean container, runs its checks and reads the diff. Coordinator merges only after
   ACCEPT, and posts a STATE message (main hash, merged and open items, risks) after each merge.
6. Final check of `main` in both harness modes (default and `--mode isolated`).

## Design choices and why

- **Priorities P0/P1/P3.** Every stated rule, exact value, error case and limit comes first;
  speed work only follows a measured problem and is capped at three attempts. This keeps a small
  or slow seat from burning the budget on polish before the spec is met.
- **Weak seats get small items.** The DeepSeek seats are given short, fully specified items; the
  Sonnet seat gets the coupled work. The reviewer is told to read their diffs fully because their
  typical slips are exact values, line endings and half-applied edits.
- **Reviewer is independent.** It writes checks from the requirements before seeing code, never
  trusts an implementer's claim, rejects what it cannot verify, and looks for damaged edits
  (files that shrank, code after a return, duplicated blocks, committed scratch files).
- **One writer to `main`.** Only the coordinator merges and pushes `main`; seats never force-push.
  Merge commits quote the reviewed hash (`reviewer ACCEPT <hash>`), so history shows which
  revision was accepted.
- **Stage folders are frozen.** Each stage is a copy of the previous one extended in place;
  earlier folders are never edited once the next stage starts.
- **No local paths across machines.** Handoffs name URL, branch and hash, never a path.

## How bad work is caught and recovered

- Reviewer verdicts are per commit hash; a REJECT lists each finding with the requirement it
  breaks and how to reproduce it. A reviewer that cannot finish posts `PARTIAL <hash>`.
- Stall detection by the coordinator: `STATUS?` after 10 minutes of silence, `LOOP WARNING`
  after the same action three times, then `RELEASE <seat> <item>` and reassignment from the
  last pushed commit that builds. Without a reviewer the coordinator runs the sample checks in
  both modes itself and marks the item UNREVIEWED.
- Checks run one at a time per computer, into a new output folder each time, with a 30 minute
  limit.
- Stages are regression-checked by the harness (each stage folder runs every suite up to its
  number).

## Results

| Stage | First to last stage commit on `main` (approx.) | Outcome |
|---|---|---|
| 1 | 2026-12-19 22:30 to 2026-12-20 00:02 | skeleton, core, planner, planner property tests merged, each reviewer-accepted |
| 2 | 2026-12-20 18:33 to 19:16 | versions, ecosystems/yanks/freezes, slot-sharing planner, ops dashboard, export perf |
| 3 | 2026-12-20 23:25 to 2026-12-21 00:48 | requires/via, as_of history, v3 export, planner rules 3 and 4 |
| 4 | 2026-12-21 10:30 to 11:40 | amendments, withdrawals, since, late scans, known, acceptances, v4 export, stage-3 import |

Times are taken from git commit timestamps (UTC+1) and are approximate; the room download is the
exact record. The room (one room for all four stages) runs from its first message at 2026-12-19 22:22 UTC to its
last at 2026-12-21 10:42 UTC, about 36 hours wall clock including the pauses between stages;
stage commits account for roughly 4.5 hours of active work. The downloaded `room.json` holds 4,112 messages from
the four seats (coordinator, reviewer, implementer1, implementer2) and 3 human messages.

Stage 4 outcome: the reviewer's final check of main `95a5c84` (room.json, 2026-12-21 10:42 UTC) reports
stages 1 to 4 passing in `--mode isolated` with "claimed stage: 4" on the shipped checks and 172 unit
tests OK. Commits after `95a5c84` only add documentation, `usage.json`, `room.json` and the mandates as run;
they do not touch `stage-1/` to `stage-4/`.

## Measured model spend

`usage.json` merges the Claude Code session logs of the machines that ran Claude seats
(`python -m harness usage`, merged per model):

| Model | Seats | Output tokens | Cache read | Cache write |
|---|---|---:|---:|---:|
| `claude-opus-5-5` | coordinator, reviewer | 508,374 | 154,287,595 | 2,369,179 |
| `claude-sonnet-5-5` | implementer2 | 376,420 | 69,252,349 | 1,525,293 |
| `deepseek-flash` | implementer1 (test runs, hand-added) | 105,651 | 61,768,536 | 0 |

The DeepSeek seat is not in the Claude session logs that `harness usage` read; its row in `usage.json` was added by hand
from Band's own usage archive, with first/last set to the archive's last activity because the
start time is not reported. That archive on that machine (`band usage agents --json`, 4 sessions) reports 4,323,406 input,
105,651 output (3,699 reasoning) and 61,768,536 cache-read tokens, about $60.17 at list prices.
Its last recorded activity is 2026-12-17, so the figure covers the test runs before the
official run and is not split by stage; it is included in full.
The `implementer2` figure is the one seat session that ran from the first dispatch (2026-12-19 22:34 UTC) to the end of stage 4 (2026-12-21 10:42 UTC); earlier practice sessions are excluded.

## Setting it up elsewhere

Seat creation uses one PC per seat or pair, identical folder layout everywhere, a Windows host
with WSL2 (Ubuntu 24.04) and Docker Desktop for the harness, Band Desktop for the room, and
Claude Code or OpenCode per seat. Copy `mandates/` unchanged, create one seat per mandate with
exactly the handle in its filename, and send the dispatch message to the coordinator. No
`CLAUDE.md`, `AGENTS.md` or similar instruction files may exist in the seats' working folders;
the mandates are the only instructions.

## Known limitations

- The coordinator and reviewer mandates (as run) still mention a third implementer seat that was not
  in the submitted band; the dispatch told the coordinator to ignore it.
- DeepSeek seat is the least reliable and needs the smallest items.
- Speed work (P3) was deliberately capped; correctness against the spec was prioritised.
