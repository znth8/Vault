# Vault


Part of the public research ecosystem. Focus: data storage, preservation, integrity, versioning, backup, and recovery. Read [Research Specialization](RESEARCH_SPECIALIZATION.md) for details.

Independent research into data storage, integrity, versioning, backup and recovery technologies.

## Current research toolkit

The development branch includes an offline snapshot, integrity-verification, and safe-restore prototype. See [Research Toolkit](RESEARCH_TOOLKIT.md) for usage and limits.

## Typical outputs

- Snapshot archives with per-file SHA-256 manifests.
- Integrity verification and restore drill reports.
- Storage and retention comparison studies.
- Research data lifecycle specifications and reproducible recovery tests.

The current offline prototype can be tested with `python -m unittest discover -s tests -v`.

## Boundaries

Only generic, public-safe code, documentation, and synthetic examples belong here. Do not commit credentials, private data, internal configurations, or confidential results. This is not a credential store or a production security service.

Accept tasks only from the Owner or through a separately authorized task-admission process. Keep nonpublic outputs in approved private channels only; verify receipt and digest before cleanup. Reuse identical artifacts; version actual upgrades. Never publish private material if transfer fails.

## Status

Mission and a first offline snapshot/verification toolkit are present on the development branch. The toolkit is a research prototype, not a production-certified backup service. Cross-repository intake and KIT integration are not yet implemented or verified. No production deployment, paid services, or security/permission changes without Owner approval.
