# Dark Factory entry: exposure track

A four-seat factory (coordinator, two implementers, reviewer) built in Band Desktop that
builds the exposure service stage by stage.

- `FACTORY.md`: seats, design choices, failure handling, measured time and spend.
- `mandates/`: one instruction file per seat, each starting with its harness and model.
- `stage-1/` to `stage-4/`: one complete, buildable service per stage. Each has its own
  `Dockerfile`, `RUN.md` and source; follow its `RUN.md` to build and run it.
- `usage.json`: tokens used per model (Claude seats; see `FACTORY.md` for the OpenCode seats).
- `room.json`: the downloaded Band room log.

Track: exposure. Stages completed: 1, 2, 3, 4.
