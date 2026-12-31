# Vault

Part of the public research ecosystem. Focus: data storage, preservation, integrity, versioning, backup, recovery, and research-data lifecycle. Read [Research Specialization](RESEARCH_SPECIALIZATION.md) for details.

Independent research into data storage, integrity, versioning, backup and recovery technologies.

## Boundaries

Only generic, public-safe code, documentation, and synthetic examples belong here. Do not commit credentials, private data, internal configurations, or confidential results. **This is not a credential store or a production security service.**

The public research implementation supports only explicitly classified public or synthetic content. Classification is recorded in the snapshot and sidecar, and the verifier requires them to agree. This label is metadata supplied by the caller; it does not determine legal rights or authorize disclosure. Never use this public repository for private customer data, personal backups, secrets, or user archives.

## Local engine

Vault has a bounded Python task engine. See [ZENITH_ENGINE.md](ZENITH_ENGINE.md).

Supported tasks: digest one regular file; inventory up to 2,000 local files; or perform a bounded synthetic in-memory snapshot roundtrip (not a production backup).

Run:

~~~bash
python -m zenith_engine.engine --task examples/digest-task.json
python -m unittest discover -s tests -v
~~~

The engine has no shell execution, network access, remote task intake, cross-repository dispatch, credentials, shared compute, or paid services. External archive transfer is not connected.

## Vault research toolkit

The offline snapshot tool packages a selected public/synthetic folder, records per-file SHA-256 digests, embeds an inventory in a ZIP, verifies the archive and sidecar, and restores to a new destination without overwriting existing data.

~~~bash
python -m vault_research pack ./research-data --output ./vault-output --snapshot-id study-001 --data-classification synthetic
python -m vault_research verify ./vault-output/study-001.zip ./vault-output/study-001.manifest.json
python -m vault_research restore ./vault-output/study-001.zip ./vault-output/study-001.manifest.json --destination ./restored-study
python -m unittest discover -s tests -v
~~~

The tool is local and offline. It refuses symlinks and race-swapped source files, duplicate JSON keys, path traversal, noncanonical paths, sensitive path names, high-confidence credential patterns, oversized inputs, and overwrites. It is a research/backup prototype, not a certified production backup system.

## Status

The local engine, offline tests, and synthetic snapshot pack → verify → restore workflow are implemented and tested in CI. External archive integration and production operation are NOT IMPLEMENTED / NOT TESTED. No production deployment, paid services, or security/permission changes are included.

## Storage experiment

The snapshot_roundtrip task creates and restores a bounded synthetic file in memory, comparing SHA-256. This is not a production backup or external transfer.

## Public capability manifest

See [capability.json](capability.json) for declared local capabilities, evidence status, supported input/output classes, and the repository-local execution boundary. External task intake and cross-repository dispatch are not enabled.
