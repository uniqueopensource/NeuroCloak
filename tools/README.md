# Check a release folder for accidental secrets

Use [release_audit.py](release_audit.py) on a local, unpacked release directory that you control. It reads file metadata and text, prints a summary and exits. It runs independently of the NeuroCloak package. It does not run project code, write files, contact external services or test credentials.

## Run a check

Use Python 3.11 or newer from the repository root. On Windows, replace `python3` with `py`.

```sh
python3 -IB tools/release_audit.py ./dist --dry-run
python3 -IB tools/release_audit.py ./dist
python3 -IB tools/release_audit.py ./dist --json
```

The dry run counts eligible files using directory entries and file metadata alone. Its JSON findings are `null` because the audit has not read file contents. The other two commands perform the same checks with different output formats. To try them with the included glossary, use `tests/fixtures` in place of `./dist`.

## Read the results

| Exit code | Meaning |
| --- | --- |
| 0 | The inventory completed, or the full check found no matching patterns. |
| 1 | The full check completed with possible exposures to review. |
| 2 | The input was invalid, empty or partially checked. Review the skipped counts even if findings are also present. |

The report contains counts only. It omits paths, source lines, URLs and values. Each file counts once per category. A file in several categories adds one to `flagged_files`. Run the check on a smaller directory to narrow down a finding.

| Category | Reason to review |
| --- | --- |
| `environment_file` | A local environment file such as `.env` or `.env.production` may have been bundled by mistake. |
| `possible_secret_assignment` | A common password, token, key or secret setting appears to contain a literal value. |
| `password_in_url` | A connection URL appears to include a password. |
| `private_key_header` | The text includes a private key header, which may also appear in documentation. |

A template name ending in `.example`, `.sample`, `.template` or `.dist` is exempt from the environment filename check. Its contents still undergo inspection.

## Scope and limitations

Use a stable folder while a check runs. The audit reads UTF-8 text files up to 8 MiB each. It reports skips for links, special files, repository metadata directories, common archives, binary or non-UTF-8 data, oversized files and read errors. It does not unpack archives. Only the full check can recognize binary content.

Pattern matches can be false positives. An empty report cannot prove the absence of secrets. Rebuild with the intended configuration and repeat the check after reviewing a finding.

## Test the audit

```sh
python3 -IB tests/test_release_audit.py -v
```

The tests use temporary files and synthetic data. They compare file hashes, permissions and modification times across runs, check that input code stays unexecuted and verify that the summary omits private details.
