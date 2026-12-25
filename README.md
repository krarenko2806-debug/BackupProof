# BackupProof — 0.1.0 (public preview)

An offline, dependency-free Python command-line tool that checks whether a
directory or ZIP backup matches an independently retained SHA-256 manifest, and
can extract a ZIP into a temporary directory to verify that the restored file
tree matches that manifest.

**A successful copy is not the same thing as a successful restore.** BackupProof
separates these two checks and reports them as machine-readable JSON.

## Quick start

Python 3.10+ is required; the preview was tested locally with Python 3.12 on
Linux. No external libraries, credentials, network, telemetry, or cloud
resources are needed. Execute from the cloned or extracted project folder.

1. Freeze or snapshot your original files. Keep the manifest outside that tree:

       python backupproof.py manifest /path/to/original --out original-manifest.json

2. Create your backup using your existing backup tool. Keep the trusted manifest
   independently of the backup. The archive should contain the contents of the
   source directory, not an extra enclosing directory. Include empty directories
   if they matter.

3. Verify the backup against the manifest:

       python backupproof.py verify backup.zip --manifest original-manifest.json

   A backup directory can also be used instead of a ZIP.

4. Test real file restoration from the ZIP (writes only to a new temporary
   directory, checks it, then removes the temporary restored copy):

       python backupproof.py restore-check backup.zip --manifest original-manifest.json

5. To save a report, redirect stdout to a new report file:

       python backupproof.py restore-check backup.zip --manifest original-manifest.json > restore-report.json

   Input errors are emitted as JSON on stderr. Do not overwrite an existing
   report that you intend to keep.

### On Windows

These commands work with quoted Windows paths when run with Python installed:

    py -3 backupproof.py manifest "D:\Example\Source" --out "D:\Example\original-manifest.json"
    py -3 backupproof.py verify "D:\Example\backup.zip" --manifest "D:\Example\original-manifest.json"
    py -3 backupproof.py restore-check "D:\Example\backup.zip" --manifest "D:\Example\original-manifest.json"

Windows execution is planned for CI; it has not been independently tested in this
preview.

## Output contract

| Exit code | Status | Meaning |
| --- | --- | --- |
| 0 | PASS | File paths, directories, sizes and SHA-256 values match (or manifest creation completed). |
| 1 | FAIL | A readable backup differs from the trusted manifest. |
| 2 | ERROR | Input, archive, I/O, unsupported type, limit or CLI error; verification was incomplete. |

Reports contain counts and lists of missing, changed and extra files and
directories. For `restore-check`, the report additionally records the archive
comparison and whether temporary restoration was removed. A report can expose
file names and paths, so keep it private when these are sensitive.

## Design limits

- Supports ordinary file trees and unencrypted ZIP archives only (standard
  Python ZIP compression support). No TAR, RAR, database-specific restore,
  cloud-provider connectors or application startup checks yet.
- Compares paths, empty directories, exact bytes and sizes. Does not attest to
  timestamps, ownership, access permissions, hardlink identity, ACLs, special
  filesystem metadata, or application/database health.
- Build the manifest from the original trusted source or from a known-good
  snapshot. Creating a manifest from an unverified backup cannot establish
  that the backup is complete. SHA-256 is not a signature; protecting the
  independent manifest against replacement is up to the operator.
- Rejects ambiguous, non-portable names, links and special files rather than
  following them; ZIP entries are validated before restoring. Keep input files
  static throughout checks; this is not a defense against a concurrent writer.
- Defaults: 100,000 file/directory entries and 2 GiB total uncompressed content.
  Adjust `--max-entries` and `--max-bytes` per command for larger trusted
  backups. A private temporary directory must have enough free disk space.
  ZIP metadata is parsed by Python before these content limits apply; do not
  treat this preview as a hardened sandbox for arbitrary untrusted archives.
- A PASS verifies file-level restoration only, not disaster recovery of an
  entire system. Retain separate verified backups; do not delete the original
  based on this tool alone.

## Development

    python -m unittest discover -s tests -v

The local test suite covers intact archives, changed/missing/extra files, empty
directories, interrupted/corrupted content, manifest validation, path validation,
links, conflicts, entry limits, and byte limits.

This is a standalone project with no proprietary project code or production
data. Released under the [MIT License](LICENSE). The initial GitHub CI results
are pending at publication.

## Roadmap

- Independent Windows and macOS verification.
- Report schema and optional signed manifests.
- Support for additional archive formats and independently pluggable restore
  adapters (e.g. application/database restore evidence).
- Public usage examples and feedback from actual users.
