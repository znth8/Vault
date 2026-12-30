# Research Specialization — Vault

## Primary research domains
- `data_storage_systems`
- `database_and_filesystem_research`
- `digital_preservation`
- `data_lifecycle_management`
- `backup_and_disaster_recovery`
- `data_integrity_and_verification`
- `archival_systems`
- `storage_reliability`

## Methods and subject coverage
- Databases, filesystems, object storage, and storage architectures
- Digital preservation, archives, retention, and research-data management
- Backup, restore, disaster recovery, replication, and consistency
- Checksums, integrity verification, corruption detection, and durability
- Privacy-preserving storage methods and storage reliability evaluation

## Specialist mission
Vault specializes in the science and engineering of keeping information durable, verifiable, recoverable, and well governed across its lifecycle.

## Expected research artifacts
- Storage and archival prototypes
- Backup/restore and recovery test suites
- Integrity and corruption-detection tools
- Comparative storage benchmarks and technical reports
- Data lifecycle and preservation specifications

## Collaboration and routing
Vault leads storage, persistence, preservation, and recovery work. It collaborates with LABRUN for literature and standards reviews, LAB Public for experiments and comparative studies, Runner for storage test harnesses and reproducible execution, and Relation Toolkit for metadata, provenance, and lineage. ULTRA Local contributes when research data includes media-specific storage or local media workflows.

Storage and research-data management questions from any subject area can be routed here when durability, retention, retrieval, integrity, or recovery is central. Vault does not become the default owner of scientific interpretation or domain-specific analysis.

Tasks outside Vault's methods should be routed or split, never silently discarded. Factory is the intended coordinating system.

## Quality bar
Storage research should state workload assumptions, datasets, environment, durability and threat assumptions, test procedures, failure scenarios, measurements, recovery results, limitations, and repeatable commands. Protect sensitive datasets and never publish secrets or private user data.


## Specialist boundary — Relation Toolkit

Vault owns the data lifecycle and physical/logical preservation layer: storage, filesystems, archives, integrity, durability, backup, recovery, and restore testing. Relation Toolkit owns knowledge representation: knowledge graphs, ontologies, semantic relationships, citation/evidence graphs, and research provenance models. Vault may preserve metadata and manifests as archival records, but it does not own semantic graph modelling or infer the meaning or truth of relationships in a dataset.


## Shared artifact-production rule

Artifact production, packaging, manifest generation, and integrity verification are cross-cutting delivery capabilities—not exclusive research specialties. This repository may produce complete artifacts for work it owns, and other specialist repositories may package their own results. Artifact format alone never changes primary research-domain ownership. External delivery or archival is a separate destination-owned process and is not considered operational until independently verified.
