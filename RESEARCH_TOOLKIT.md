# Vault Research Toolkit

Vault now includes an offline snapshot and integrity research engine.

## Quick start

```bash
python -m vault_research pack ./research-data --output ./vault-output --snapshot-id study-001
python -m vault_research verify ./vault-output/study-001.zip ./vault-output/study-001.manifest.json
python -m vault_research restore ./vault-output/study-001.zip ./vault-output/study-001.manifest.json --destination ./restored-study
python -m unittest discover -s tests -v
```

The packer preflights the source inventory and size bounds before reading files or creating the output directory. Limits are 2,000 files, 50 MiB per file, 200 MiB total source data, and a bounded archive/manifest size. It records per-file SHA-256 digests, embeds an inventory in the ZIP, and writes a sidecar archive digest. Verification hashes the archive incrementally and validates the sidecar, manifest, entry types, inventory, safe paths, declared sizes, and each file digest before restore.

The tool is local and offline. It refuses symlinks, reserved/unsafe paths, sensitive path names, high-confidence credential patterns, oversized inputs, non-regular archive entries and overwrites. Restore writes only to a destination that does not already exist. This is a research/backup prototype, not a certified production backup system.
