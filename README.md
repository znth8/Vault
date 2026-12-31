# Vault

Part of the public research ecosystem. Focus: data storage, preservation, integrity, versioning, backup, recovery, and research-data lifecycle. Read [Research Specialization](RESEARCH_SPECIALIZATION.md) for details.

Independent research into data storage, integrity, versioning, backup and recovery technologies.

## Required components

- Lab: public and synthetic data research and reproducible experiments.
- Build: package validated research outputs with version and SHA-256 manifests.
- Runner: execute bounded, authorized research and tests in this repository.

## Boundaries

Only generic, public-safe code, documentation, and synthetic examples belong here. Do not commit credentials, private data, internal configurations, or confidential results. This is not a credential store or a production security service.

Accept tasks only from the Owner or through a separately authorized task-admission process. Keep nonpublic outputs in approved private channels only; verify receipt and digest before cleanup. Reuse identical artifacts; version actual upgrades. Never publish private material if transfer fails.

## Local engine

Vault has a bounded Python task engine. See [ZENITH_ENGINE.md](ZENITH_ENGINE.md).

Supported tasks:
- `digest`: hash one regular file inside the workspace.
- `inventory`: bounded inventory of a local directory (maximum 2,000 files).
- `snapshot_roundtrip`: synthetic in-memory archive/restore integrity exercise; not a production backup.

Run:
```bash
python -m zenith_engine.engine --task examples/digest-task.json
python -m unittest discover -s tests -v
```

The engine has no shell execution, network access, remote task intake, cross-repository dispatch, credentials, shared compute, or paid services. External archive transfer is not connected.

## Vault research toolkit

The research branch adds an offline snapshot and integrity research engine. It packages a selected folder, records per-file SHA-256 digests, embeds an inventory in a ZIP, verifies the package, and restores to a new destination without overwriting existing data.

```bash
python -m vault_research pack ./research-data --output ./vault-output --snapshot-id study-001
python -m vault_research verify ./vault-output/study-001.zip ./vault-output/study-001.manifest.json
python -m vault_research restore ./vault-output/study-001.zip ./vault-output/study-001.manifest.json --destination ./restored-study
python -m unittest discover -s tests -v
```

The tool is local and offline. It refuses symlinks, sensitive path names, high-confidence credential patterns, oversized inputs and overwrites. It is a research/backup prototype, not a certified production backup system.

## Status

The local engine, offline tests, and example task are implemented. External archive integration and production operation are NOT IMPLEMENTED / NOT TESTED. No production deployment, paid services, or security/permission changes are included.

## Storage experiment

`snapshot_roundtrip` creates and restores a bounded synthetic file in memory, comparing SHA-256. Run `python -m zenith_engine.engine --task examples/snapshot-roundtrip.json`. This is not a production backup or external transfer.


## Public capability manifest

See [capability.json](capability.json) for declared local capabilities, evidence status, supported input/output classes, and the repository-local execution boundary. External task intake and cross-repository dispatch are not enabled.
