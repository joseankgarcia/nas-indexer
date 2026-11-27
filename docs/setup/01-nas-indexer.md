[!IMPORTANT]
> This guide describes the Phase 1 baseline implementation.
> Synthetic integration tests have passed, but Docker builds,
> TrueNAS integration, and Obsidian integration remain unverified.
> Production deployment is not recommended until security
> hardening and container validation are completed.


# Verify and deploy NAS Indexer

Run the synthetic checks from the repository root on Linux with Python 3.11 or later. Run the deployment steps manually on the Debian VM after authorizing production access and integration.

### Run the synthetic test suite

```bash
python3 -B -m unittest discover -s tests -v
```

### Create a synthetic source tree

```bash
demo_dir="$(mktemp -d "$PWD/.nas-indexer-demo.XXXXXXXX")"
mkdir -p "$demo_dir/source/projects" "$demo_dir/vault" "$demo_dir/state"
printf 'Synthetic project notes\n' > "$demo_dir/source/projects/plan.txt"
```

### Run an initial scan

```bash
python3 -m nas_indexer \
  --source "$demo_dir/source" \
  --output "$demo_dir/vault" \
  --state "$demo_dir/state/index.sqlite3"
cat "$demo_dir/vault/projects/plan.txt.md"
```

The note should contain `projects/plan.txt` and `Synthetic project notes`. Run the same scan again to verify that the unchanged file is skipped. Append a line to the synthetic source, then repeat the scan to verify that the generated note picks up the edit.

### Configure the Debian paths

Replace the example values with absolute paths and the non-root numeric UID and GID for the indexer. Use the existing NAS mount and two separate, pre-created directories for generated notes and local SQLite state. Grant the indexer account read and traversal access to the source, and write access to the vault and state directories. Ensure the Obsidian process can read generated notes and traverse generated directories, for example by sharing the indexer's group for the vault. Restrict access to the state directory to the indexer account.

```bash
export NAS_SOURCE_DIR=/mnt/truenas/example
export NAS_VAULT_DIR=/srv/nas-indexer/vault
export NAS_STATE_DIR=/srv/nas-indexer/state
export NAS_INDEXER_UID=1234
export NAS_INDEXER_GID=1234
```

### Verify the existing mount and Compose configuration

```bash
findmnt --target "$NAS_SOURCE_DIR" --output TARGET,FSTYPE
test -d "$NAS_VAULT_DIR" && test -d "$NAS_STATE_DIR"
realpath -e -- "$NAS_SOURCE_DIR" "$NAS_VAULT_DIR" "$NAS_STATE_DIR"
docker compose config --quiet
```

Make sure `findmnt` shows the expected SMB filesystem before running the scan. An unmounted share can otherwise appear empty. Confirm that the paths refer to distinct, disjoint directory trees on the host. Check the backing paths of any bind mounts for aliases or nesting because `realpath` resolves symbolic links but cannot detect bind aliases. Keep the SQLite state on local storage.

### Build the image and run a controlled initial scan

Run this from the repository directory on Debian. Building the image may need to pull the Python base image. The running container has networking disabled and limits of one CPU and 512 MiB RAM.

```bash
docker compose build nas-indexer
docker compose run --rm nas-indexer
```

Check the scan summary and exit status. Exit `0` indicates a completed run, `1` indicates per-file or traversal errors, and `2` indicates a configuration or runtime failure. Missing originals can indicate a rename, deleted file, or inaccessible share. The indexer preserves previously generated notes.

### Open the generated vault in Obsidian

After approving the existing Obsidian service change, bind the generated vault directory into that service and open it as a vault in the Selkies interface. Keep SQLite state outside the vault. Use a dedicated vault for managed notes and a dedicated state directory, and keep that vault paired with its SQLite database when backing up or restoring. Place handwritten notes in a separate vault. Apply the same access and backup restrictions to the generated vault and SQLite state as you use for NAS document contents and filenames.

Generated notes do not inherit individual SMB file permissions. Anyone who can read the vault can see the indexed text and filenames. Use separate source, vault, and state directories for different access groups. Protect scheduler logs, which can include source paths, and hidden staging files, which can contain document text if a scan was forcibly stopped.

### Schedule incremental scans

Use your existing Debian scheduler to run the following command from the repository directory with the same environment variables. Check the mount before each run. Schedule the command at an interval that allows the initial scan to finish, and retain its output and exit status so you can detect failed runs.

```bash
docker compose run --rm nas-indexer
```

Repeat scans reuse the same SQLite database. The default conversion limit is 16 MiB per file. When using the Python command directly, pass `--max-bytes` to change it. On hosts with `pdftotext` already available, the indexer can extract a PDF's text layer. The supplied image produces metadata-only PDF notes. Image-only PDF files receive metadata-only notes because this pipeline has no OCR.

### Review scan errors

If a generated note path is occupied by a directory or an unrelated note, the scan reports an error. It also reports an error for a generated note edited since the last scan. Keep external editors and sync tools from writing to the generated vault during scans. The indexer skips symbolic links and the `.obsidian`, `.trash`, and `.git` directories.

Validate the Compose build and Obsidian bind on the Debian VM before scheduling production scans.
