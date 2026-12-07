# Shape capture

`tools/shape_capture.py` inventories an OBS configuration tree without printing
configuration values. It uses only the Python standard library and opens source files
read-only. Symlinks are skipped. Files larger than 16 MiB are listed by metadata only;
SQLite databases are opened read-only and only their table and column names are reported.

The JSON report records relative file paths, sizes, modification times and detected file
types. JSON, INI and YAML files include key paths, value types, lengths, character classes
and shape flags. URL values include their scheme, host, port, path-segment shapes and
parameter names; query values are never included. PEM blocks report block types only.
Device identifiers are represented by templates and component shapes. No scalar values,
URLs, emails, IDs or PEM contents are included in the report.

Run it from a checkout with Python 3.14 or later:

```powershell
python tools/shape_capture.py "$env:APPDATA\obs-studio" > "$env:TEMP\obs-shape.json"
```

```sh
python3 tools/shape_capture.py "$HOME/.config/obs-studio" > "$HOME/obs-shape.json"
```

Run it separately for each OBS tree and plugin-data folder that needs inspection. Keep
the reports local and out of version control. Review them before sharing: although values
are omitted, paths, plugin names, schema names and file metadata can still identify a
machine or account.
