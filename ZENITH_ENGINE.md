# Repository-local engine

Vault now has a bounded Python 3.11+ local task engine under `zenith_engine/`. It is a generic execution shell with a Vault-specific adapter, not a credential vault or a production security service.

## Supported tasks
- `digest`: SHA-256 and size of one regular file inside the workspace.
- `inventory`: bounded inventory (maximum 2,000 files) of a local directory.

## Run
```bash
python -m zenith_engine.engine --task examples/digest-task.json
python -m unittest discover -s tests -v
```

Task envelopes are versioned JSON. Outputs are written once under `artifacts/runs/`; duplicate task IDs fail closed. Symlinks and paths outside the workspace are rejected.

## Boundaries
No shell execution, network access, remote intake, cross-repository dispatch, credentials, shared compute, or paid services. Only public/synthetic research data. This document covers only the local engine; private architecture maps and internal routing data are excluded. External archive transfer remains a separate, unconnected workflow.
## Synthetic restore experiment

`snapshot_roundtrip` accepts one public/synthetic file up to 1 MB, builds a ZIP in memory, restores its single fixed entry in memory, and compares SHA-256. It does not write restored files or establish production recovery readiness. Run `python -m zenith_engine.engine --task examples/snapshot-roundtrip.json`.
