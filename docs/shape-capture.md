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

Run it separately for each OBS tree and plugin-data folder that needs inspection. Keep
the reports local and out of version control. Review them before sharing: although values
are omitted, paths, plugin names, schema names and file metadata can still identify a
machine or account.
