# Vault Research Toolkit

Vault now includes an offline snapshot and integrity research engine.

## Quick start

```bash
python -m vault_research pack ./research-data --output ./vault-output --snapshot-id study-001
python -m vault_research verify ./vault-output/study-001.zip ./vault-output/study-001.manifest.json
python -m vault_research restore ./vault-output/study-001.zip ./vault-output/study-001.manifest.json --destination ./restored-study
python -m unittest discover -s tests -v
```

The packer records per-file SHA-256 digests, embeds an inventory in the ZIP, and writes a sidecar archive digest. Verification checks the archive, inventory, safe paths and each file. Restore only writes into a destination that does not already exist.

The tool is local and offline. It refuses symlinks, sensitive path names, high-confidence credential patterns, oversized inputs and overwrites. It is a research/backup prototype, not a certified production backup system.
