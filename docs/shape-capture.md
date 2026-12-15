# Shape capture

`tools/shape_capture.py` inventories an OBS configuration tree without printing
configuration values. It uses only the Python standard library and opens source files
read-only. Symlinks are skipped. Files larger than 16 MiB are listed by metadata only;
SQLite databases are opened read-only and only their table and column names are reported.

The JSON report records relative file paths, sizes, modification times and detected file
types. JSON, INI and YAML files include key paths, value types, lengths, character classes
and shape flags. URL values include their scheme, host, port, path-segment shapes and
parameter names; query values are never included. PEM blocks report block types only.
Device identifiers are represented by templates and component shapes. OBS camera device
records also include the USB vendor/product IDs and a stable fingerprint for the hidden
instance value, so entries for identical camera models can be distinguished. No raw
instance IDs, serial numbers, URLs, emails or PEM contents are included in the report.

The capture also queries the host's live camera devices. On Windows it uses the built-in
PowerShell CIM interface to read present Camera/Image PnP records. On Linux it follows
`/sys/class/video4linux` device links to USB IDs, product names and manufacturer strings.
The report includes the actual vendor/product IDs and device name/manufacturer reported
by the OS, when available. These fields identify the camera model; names can vary by
driver. Raw PnP instance IDs and USB serials remain private. A truncated SHA-256
fingerprint of the instance value is included to distinguish otherwise identical
devices across entries and captures. Treat fingerprints as pseudonymous identifiers:
they are stable and can be correlated between reports. Instance lengths and character
classes are also included, along with whether same-model cameras have distinct instances.
Multiple video nodes belonging to the same USB camera are collapsed into one device
entry.

Run the script directly on the OS whose attached cameras you want to inspect. A mounted
Windows OBS folder accessed from Linux only provides saved configuration files; it cannot
provide Windows USB device information. Under WSL, the script queries Windows through
`powershell.exe` when interop is available. If that query is unavailable, the report marks
the Windows host inventory unavailable; run the script with Windows Python to capture it.
An unavailable inventory is reported explicitly and does not prevent the saved-file scan.

Run it from a checkout with Python 3.14 or later:

```powershell
python tools/shape_capture.py "$env:APPDATA\obs-studio" > "$env:TEMP\obs-shape.json"
```

```sh
python3 tools/shape_capture.py "$HOME/.config/obs-studio" > "$HOME/obs-shape.json"
```

To write the report straight to a UTF-8 file, use `--output-dir`. The file is named
`NAME-YYYYMMDD-HHMMSS.json` (`--name` sets NAME, default `obs-shape`) and its path is
printed. This avoids PowerShell's `>` redirect, which writes UTF-16.

## What else the report records

- **Source and filter type ids.** For scene collections, each source and filter's `id` is
  listed under `type_ids` by position (`sources[3]`, `sources[3].filters[0]`). Only values
  that look like plain plugin identifiers are kept. Names, settings and anything else stay
  out. This is how a plugin's source type, such as the Lovense browser source, is told
  apart from the others.
- **Cache directories.** Browser and shader caches (`Cache`, `Code Cache`, `GPUCache` and
  similar) are not walked file by file. They appear under `skipped_directories` with a
  file count and total size. Cookie and storage databases outside them are still listed,
  with table and column names.
- **Optional value fingerprints.** `--fingerprint-values` adds a `value_fingerprint`
  (16 hex characters of a SHA-256) to long string values, so two captures can be compared
  for equality without exposing the value. This is how a sign-out and sign-in shows which
  fields the server re-issues. Values shorter than 12 characters are never hashed, because
  short values are cheap to guess from a hash. Fingerprints are stable and pseudonymous:
  someone who can guess a value can confirm it, and reports can be correlated with one
  another. Use the mode only for captures you keep local.

## Capturing in one step on Windows

`make capture-shape` wraps the tool with Python 3.14, the OBS folder under `%APPDATA%`,
and `F:/Downloads/TempestTrace` as the output folder.

`make capture-all` is the one-command capture. It searches `ProgramData`, `APPDATA` and
`LOCALAPPDATA` (up to three levels deep) for folders whose name contains `obs-studio` or
`lovense`, then writes into the output folder:

- `listing-LABEL-TIMESTAMP.json`: every file in those folders with its size and modified
  time (no contents).
- `shape-LABEL-FOLDER-ROOT-TIMESTAMP.json`: one shape report per folder found.

Run it once per application state, changing `CAPTURE_LABEL` each time:

```sh
make capture-all CAPTURE_LABEL=signed-in CAPTURE_FLAGS=--fingerprint-values
# sign out of the application, then
make capture-all CAPTURE_LABEL=signed-out CAPTURE_FLAGS=--fingerprint-values
```

`make capture-listing` writes only the file listing, and `make capture-diff` compares two
listings to show which files an application created, removed or touched:

```sh
make capture-diff BEFORE=F:/Downloads/TempestTrace/listing-a-....json AFTER=F:/Downloads/TempestTrace/listing-b-....json
```

Variables you can override on the command line:

| Variable | Default | Purpose |
| --- | --- | --- |
| `CAPTURE_PYTHON` | `python3.14` | Interpreter. Use `py -3.14` if only the launcher is installed. |
| `CAPTURE_DIR` | `F:/Downloads/TempestTrace` | Output folder. |
| `CAPTURE_LABEL` | `capture` | State name used in file names. |
| `CAPTURE_FLAGS` | empty | Extra tool flags, such as `--fingerprint-values`. |
| `CAPTURE_ENV_ROOTS` | `ProgramData APPDATA LOCALAPPDATA` | Environment variables naming the folders to search. Add `ProgramFiles` to search it too. |
| `CAPTURE_MATCHES` | `obs-studio lovense` | Folder-name fragments to look for (case-insensitive). |
| `CAPTURE_ROOT` | `%APPDATA%/obs-studio` | Folder for `capture-shape`. No default off Windows. |
| `CAPTURE_NAME` | `obs-shape` | File name prefix for `capture-shape`. |

The tools are `tools/shape_capture.py` and `tools/shape_listing.py`. Their library code is
in `src/tempesttrace/shape_capture.py` and `src/tempesttrace/shape_listing.py`.

Run it separately for each OBS tree and plugin-data folder that needs inspection. Keep
the reports local and out of version control. Review them before sharing: although values
are omitted, paths, plugin names, schema names and file metadata can still identify a
machine or account.
