# Vault

Independent research into data storage, integrity, versioning, backup and recovery technologies.

## Local engine

Vault now includes a bounded Python task engine. See [ZENITH_ENGINE.md](ZENITH_ENGINE.md).

Supported tasks:
- `digest`: hash one regular file inside the workspace.
- `inventory`: bounded inventory of a local directory (maximum 2,000 files).

Run:
```bash
python -m zenith_engine.engine --task examples/digest-task.json
python -m unittest discover -s tests -v
```

## Boundaries

Only generic, public-safe code, documentation, and synthetic examples belong here. Do not commit credentials, private data, internal configurations, or confidential results. This is not a credential store or production security service.

The engine has no shell execution, network access, remote task intake, cross-repository dispatch, credentials, shared compute, or paid services. External archive transfer is not connected.

## Status

Local engine implementation and offline tests are present on the working branch. CI verification is pending; no production deployment, paid services, or security/permission changes are included.
