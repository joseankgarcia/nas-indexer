# NAS-to-Obsidian Indexer

A self-hosted document indexing pipeline that transforms NAS files into searchable Markdown notes for Obsidian while maintaining the original file hierarchy.

<<<<<<< HEAD
**Status:** Phase 4 complete and owner-approved · Containerized MVP (`v0.1.0`)
=======
**Status:** Phase 5 complete and owner-approved · Controlled TrueNAS integration (`v0.2.0`) · Publication pending
>>>>>>> 0381fef (controlled TrueNAS integration)

[Features](#features) · [Technology Stack](#technology-stack) · [Getting Started](#getting-started) · [Development Status](#development-status) · [Repository](#repository)

## Why This Project?

Large NAS collections are useful for storage but can be difficult to navigate and search. This project bridges centralized storage and knowledge management without moving or modifying the original documents, and without requiring cloud infrastructure. 

- **Data engineering:** Document extraction, classification and incremental synchronization.
- **Infrastructure:** Containerized workloads, persistent storage and resource management.
- **Cybersecurity:** Least privilege, fail-closed source validation and read-only source access.
- **Software engineering:** Modular Python, automated regression testing, atomic publication and crash recovery.

TrueNAS remains the authoritative source. The indexer is designed for one-shot Docker Compose execution on Debian, with local SQLite state and a separate generated vault for Obsidian search and discovery. The containerized MVP and controlled TrueNAS pilot have completed approved validation; Obsidian integration remains a separate future phase.

## Features

- Recursive file discovery, hierarchy preservation and extension-preserving Markdown filenames.
- Markdown, TXT and DOCX text extraction, with bounded native PDF extraction through Poppler and enforced timeout handling.
- Metadata-only notes for eligible unsupported, oversized, non-searchable or failed PDF inputs.
- Configurable directory selection, exclusions and disabled indexing; any invalid or empty selections fail closed.
- Source identity and filesystem isolation checks, including rejection of observable nested mounts and same-filesystem bind mounts, with explicit confirmation for unexpected empty sources and mass removals.
- Controlled TrueNAS/SMB pilot validation with read-only source identity, mount, access-isolation and repeat/recovery safeguards.
- Dry-run previews without persistent state or note publication.
- Incremental synchronization using source metadata fingerprints and versioned SQLite state.
- Atomic note publication, crash recovery, concurrent-run locking and protection of edited or unmanaged notes.
- Retention of missing originals' generated notes with visible warnings, stale-status repair and automatic status restoration when originals return.
- Bounded document parsing and a non-root, network-isolated container configuration.

**Planned:** Expanded spreadsheet extraction, OCR, media transcription, content deduplication and optional local AI enrichment.

## Technology Stack

**Python 3.11+** · **SQLite** · **Docker Compose** · **Poppler** · **Debian** · **TrueNAS / SMB** · **Obsidian** · **Proxmox**

The core application uses Python's standard library. <br>
Native PDF extraction uses Poppler's `pdftotext`, provisioned through the Dockerfile, with metadata-only fallback and bounded input/output. No GPU is required for the containerized MVP.

## Getting Started

Run the synthetic regression suite from the repository root on Linux with Python 3.11 or later:

```bash
python3 -B -m unittest discover -s tests -v
```

Run the synthetic performance benchmark:

```bash
python3 -B tests/benchmark.py
```

Inspect available indexing and configuration options:

```bash
python3 -B -m nas_indexer --help
```

> [!IMPORTANT]
> This is a pre-production application. The containerized MVP and controlled TrueNAS/SMB pilot are owner-validated, but release publication, production-scale indexing and Obsidian integration remain separate or pending. Use synthetic data until the relevant production checks are complete. Generated notes do not inherit individual SMB file permissions.

## Development Status

- **Current stage:** Phase 5 — Controlled TrueNAS integration complete and formally approved.
- **Verification:** 63 passing source regression tests and 6 focused preflight tests. Owner validation confirmed read-only CIFS source identity, access isolation, container controls, scan lifecycle, conflict protection, paired recovery and scoped resource limits.
- **Next stage:** Obsidian integration, pending separate authorization.
- **Production readiness:** Not established.

Development progress, verified improvements and version-specific changes are documented through [GitHub Releases](../../releases).

## Repository

- [`nas_indexer/`](nas_indexer/) — Application source
  - [`__main__.py`](nas_indexer/__main__.py) — CLI entry point
  - [`index.py`](nas_indexer/index.py) — Indexing and synchronization
  - [`conversion.py`](nas_indexer/conversion.py) — Document extraction
- [`tests/`](tests/) — Automated tests ([regression suite](tests/test_indexer.py), [benchmark](tests/benchmark.py))
- [`Dockerfile`](Dockerfile) — Container image definition
- [`compose.yaml`](compose.yaml) — Runtime configuration
- [`.gitignore`](.gitignore) and [`.dockerignore`](.dockerignore) — Exclusion policies
