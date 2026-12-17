# TempestTrace design and implementation plan

Status: redesign specified, implementation pending. The repository still contains the
earlier implementation: a generic credential scanner, a second "independent" scanner, a
plain ZIP and no encryption. This document supersedes its collection, redaction and
output contracts. Slice 13 of the delivery plan removes the old code. The redesign keeps the
Windows path adapter, PyQt window, verified updater and Windows packaging; the delivery stages
say what changes in each.

TempestTrace is a Windows application. The GUI, the NSIS installer, the updater,
collection from OBS and shape capture from OBS are supported on Windows only. The
portable core (collection over a given directory tree, redaction, URL stripping, manifest,
verifier and age encryption) stays platform independent Python and keeps running under Linux CI,
so the receiver skill and the tests can use it. The repository still contains Linux packaging,
its CI job and the non-Windows OBS path adapters; slice 2 deletes them. Until it lands, nobody
should extend Linux packaging or Linux OBS support.

CI publishes a beta prerelease only after the Windows executable is built and smoke-tested
inside its NSIS installer; hands-on installation, collection, update and streaming checks
validate that beta before Morgan promotes it to stable.

TempestTrace is sender-only. It has no receiver mode: it never generates a receiver key,
decrypts a backup or unpacks one. The receiver uses the standard `age` command-line tool
and a skill that lives in this repository but outside the app (see "Receiver-side
handling (outside TempestTrace)").

Source tasks: Odoo project.task 583, "Build TempestTrace: Safe OBS Diagnostic Backup,"
and project.task 706, "Simplify redaction to structural rules and encrypt exports with
age." Task 706 carries the problem analysis, the decision log and the original design
plan this document is derived from.

## Goal and boundaries

Give a streamer (Rin) a Windows NSIS installer for an app that creates an OBS
diagnostic backup that a second person (Morgan) can inspect with an AI agent. The result is one
encrypted file, `TempestTrace-YYYY-MM-DD_HH-MM-SS.zip.age`, in the Dropbox folder,
produced by the app with no command-line step or manual archiving. The only thing that
ever reaches Dropbox is that ciphertext.

Collect OBS profiles, scene collections, plugin configuration that has been reviewed,
and relevant logs. Keep diagnostic settings intact in the output, except for the
specific secret fields and URL tails listed in the redaction contract, which are
replaced in place by numbered placeholders. Never modify OBS's own files or interrupt
an active stream.

The target is regular OBS Studio only. Streamlabs Desktop (SLOBS) is not a supported
target; Streamlabs *widget* URLs in OBS browser sources are handled by the URL rule.
The first release targets Windows 10/11 x64 and standard OBS Studio installations on
Windows. There is no Linux GUI, Linux package or Linux OBS support; the portable core
still runs on Linux for tests and for the receiver skill. Portable
OBS installations and additional data sources can be added only after an explicit
selection and a test fixture for their path layout. Recordings, caches, browser profile
data, vendor application data and system-wide diagnostics are outside the first release.

## Workflow and threat model

- **Sender** (for example Rin): runs TempestTrace, chooses a receiver, optionally
  describes what went wrong and roughly when, and clicks Run. The result is one
  encrypted file in the Dropbox folder.
- **Receiver** (for example Morgan): creates an age key pair with `age-keygen`, keeps the
  identity file under their own control and sends the sender the public `age1...` key.
  After asking the sender to run an export, the receiver decrypts the file with the `age`
  tool, extracts it safely into a private local folder and points an AI agent at it. All of that
  happens outside TempestTrace.
- The tool is general-purpose. Any sender can send to any receiver. There is no
  built-in receiver key. Rin to Morgan is the target case, not a hard-coded
  relationship.

Threat model:

- **No human reviewer.** The sender cannot inspect or redact anything by hand, so
  nothing is checked by a person before the data leaves the sender's PC.
- **Dropbox is untrusted** in transit and at rest, including version history and
  deleted-file retention. Anything ever written into the Dropbox folder may persist.
- **Position: redaction is best effort, encryption is the protection.** Redaction aims at
  Rin's primary credentials (stream keys, OAuth access and refresh tokens, the
  obs-websocket password and similar named passwords or secrets) and the obvious
  credential patterns, which means exactly secret-named pairs plus stripping every URL to
  scheme, host and port (a `file:` URL keeps its path). It does not try to catch every
  secret anyone could configure in OBS. Encryption protects the whole export, including anything redaction misses, in transit and at
  rest in Dropbox.
- **Goals:** no plaintext export, staging folder or partial ZIP ever touches the Dropbox
  folder. Unredacted file contents are held only in memory on the sender's PC; only
  redacted bytes are ever written to disk (see "Output safety and layout").
- **Detection moves to the receiver.** The review skill reports every credential-like
  pattern it finds in an export, so the receiver can confirm it, have the sender rotate
  the credential and file a bug for a future release (see "Receiver-side handling").
- **No sender authentication, by decision.** age encrypts to a public key that is meant
  to be shared, so anyone who can write to the Dropbox folder and has that key can plant
  a valid `.zip.age`. The first release has no sender signature. Two controls cover it:
  the receiver only looks in the folder after asking the sender to run an export and
  expects a new file to appear (a file nobody asked for is not opened), and the receiver
  side extracts safely and treats every file as untrusted data. A sender signature can be
  added later if the folder is ever shared more widely.
- **Out of scope:** a compromised sender or receiver machine.

Because an agent reads the export, diagnostic value is a requirement, and over-redaction
has a real cost. Order of preference: redact only the secret field and leave a
placeholder; blank the value; list the file without its contents; exclude it.

## User flow

1. The window explains what will be copied, where it will go and that OBS can remain
   open. It never offers to stop or restart OBS.
2. The app resolves OBS from `%APPDATA%\obs-studio` and Dropbox from
   `%APPDATA%\Dropbox\info.json` or `%LOCALAPPDATA%\Dropbox\info.json`. Do not mistake
   TempestTrace's own configuration for OBS. A folder picker handles nonstandard OBS locations.
   Dropbox is looked up only to propose a default destination: `Jasmeralia and Rin/obs logs`
   beneath the selected Dropbox root when that folder already exists, and `obs logs` beneath the
   Dropbox root otherwise. If the destination does not exist yet, the app creates that one
   folder at publication, after the export has passed the verifier, and creates nothing else.
   The destination may be any folder that passes the overlap check in
   "Output safety and layout". If either path cannot be resolved or the destination is not
   writable, show a clear error and a folder picker; never silently choose a different
   destination. The destination preview remains visible before Run.
3. The sender picks a receiver from a dropdown that remembers the last one used. The
   window shows "Encrypted for: `<label>` · fingerprint `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`"
   before Run and on the result screen. With no receiver configured, Run is blocked and
   the window says: "Ask the person who will read this backup for their receiver key (a
   public key starting with age1), then Add receiver." There is no unencrypted mode.
4. An optional field asks "What went wrong and roughly when?". The text goes through the
   URL rule, the log-pair rule and the cross-file literal scrub before it is stored, and is
   stored only inside the encrypted manifest and README.
5. Run creates `TempestTrace-YYYY-MM-DD_HH-MM-SS.zip.age` (with a numeric collision
   suffix) and shows progress by phase, in pipeline order: scanning, redacting (every file
   is read, redacted and scrubbed in memory), packaging, verifying (the finished ZIP),
   encrypting, publishing. The worker thread keeps the interface responsive.
   Cancel is supported between files. A cancelled run publishes nothing, is neither
   `complete` nor `partial` (those are statuses of a published export) and is never
   reported as successful.
6. The result screen shows the full file path, the receiver, counts of copied, listed
   and omitted files, redaction counts by kind, warnings, and whether the run was `complete` or
   `partial` together with the list of omitted files. Buttons open the containing folder or copy
   the path. The same details, except the absolute path, sit inside the encrypted archive in a
   plain-text `README.txt` and machine-readable `manifest.json`, without recording secret
   values.

## Evidence behind the rules

The collection and redaction rules are based on shape-only captures: reports that record
key paths, value types, lengths, character classes, URL structure and file metadata,
never values (`docs/shape-capture.md`, `tools/shape_capture.py` and
`tools/shape_listing.py`). They were taken on 2026-12-15 and 2026-12-16 from the
maintainer's own OBS 33.0.3 debugging install on Windows, which mirrors the sender's
plugin setup. They are not the sender's files, and nobody on this project has access to
the sender's accounts. The sender's own tree is first seen in the sender beta (slice 15), and the
review skill's credential report (see "Receiver-side handling") is how a miss there is
found. Redaction is best effort by design: see "Workflow and threat model".

What the captures showed:

- **OAuth tokens live in `basic/profiles/*/basic.ini`:** `Twitch.Token`,
  `Twitch.RefreshToken`, `YouTube.Token` and `YouTube.RefreshToken`, the longest 163
  characters. `WebsocketAPI.AuthSecret` and `AuthSalt` also exist (empty in the capture).
- **Stream keys** are in each profile's `service.json` at `settings.key` (a profile that
  signs in with OAuth has none) and in obs-multi-rtmp targets at
  `targets[].service-param.key`, in `basic/profiles/<name>/obs-multi-rtmp.json`. A
  profile's `basic.ini` can also hold a legacy `[obs-multi-rtmp] json` value. The
  obs-websocket password is `server_password` in `plugin_config/obs-websocket/config.json`.
- **Browser-source URLs carry secrets in the path or in the query, depending on the
  host:** Streamlabs, Blerp and Now Playing widgets in the path, and MyFreeCams Alerts
  (`https://mfcalerts.com/plugin/id/<ID>?key=<KEY>`, reported by the maintainer with the
  values removed) in both. The URL rule treats every host the same way, so none of these
  shapes needs a rule of its own.
- **Lovense has no credentials in OBS.** The scene's Lovense source has the type id
  `Lovese_browser_source` (misspelled by the plugin) and an empty `settings` object. A
  `[lovense]` section in `global.ini` records an account identifier and an email address,
  which identify the account and grant no access (see "Kept on purpose"). The credentials
  belong to the separate Lovense Stream Master application under `%LOCALAPPDATA%\Lovense`,
  outside every OBS folder.
- **Backups sit beside the live files** (`service.json.bak`, `basic.ini.bak`,
  `obs-multi-rtmp.json.bak`, scene `*.json.bak`). Some differ from the live file, so they
  can hold superseded keys and tokens that nothing else repeats. They are excluded.
- **Scene collections have credential-capable areas beyond `sources[].settings`:** a
  top-level `modules` object and audio device entries. Hotkey bindings use a `key` field
  holding values such as `OBS_KEY_F1`.
- **`plugin_config/obs-browser` is about 95% of the files in the OBS tree** (cookie
  profiles, caches and every SQLite database in the capture) and has no diagnostic value.
- **Vendor bulk without diagnostic value:** `updates/manifest.json` (about 13,000
  fields), `plugin_config/rtmp-services/services.json`,
  `plugin_config/win-capture/compatibility.json`, `profiler_data/*.csv.gz` and the
  Lovense web UI under `dist/`. Lovense's `PluginVersion.ini` and `dist/<version>.txt`
  exist at the `%APPDATA%\obs-studio` root, and `PluginVersion.ini` also under
  `%ProgramData%\obs-studio\lovense-video-freedback\`.
- **StreamElements configuration holds no secrets** (the maintainer inspected the core
  `.ini` and the plugin manifest locally). Both are collected as reviewed plugin files.
- **Two same-model USB cameras differ only by their hidden instance value.** Both report
  `0C45:0415`, so device identifiers must be preserved byte for byte.
- **Source and filter type ids seen:** `dshow_input`, `Lovese_browser_source`,
  `image_source`, `window_capture`, `browser_source`, `monitor_capture`, `slideshow`,
  `ffmpeg_source`, `wasapi_input_capture`, `game_capture`, `color_filter`,
  `text_gdiplus`, `scene`. Matching is case-insensitive.

Not yet verified: the sender's own scene collection and log line shapes beyond device IDs.

## Collection contract

Use an explicit allowlist with two roots, each with its own Windows path adapter and
tests:

- **Config root:** the chosen OBS configuration directory (`%APPDATA%\obs-studio`).
- **Shared root:** `%ProgramData%\obs-studio`.

The collector itself takes the two root directories as arguments and has no Windows-only
imports at module level. That is what lets the tests and the receiver skill run it over a
synthetic fixture tree, or over a mounted Windows drive (for example
`/mnt/<drive>/Users/<name>/AppData/Roaming/obs-studio`), under Linux. That use is a test
and analysis convenience, not a supported end-user capture path: only the Windows app
discovers OBS and Dropbox.

Nothing outside these two roots is read. Anything not on the allowlist is listed or
excluded, never copied "just in case".

| Source | Treatment |
| --- | --- |
| `basic/profiles/*/` JSON and INI files | Collected. `basic.ini`, `service.json` and `obs-multi-rtmp.json` get explicit rules; `streamEncoder.json` and `recordEncoder.json` and any other JSON or INI file get the generic rules (the secret-name list and the URL rule), marked `rules: generic` in the manifest. |
| `basic/scenes/*.json` | Collected, with the name list and the URL rule over the whole document. |
| `global.ini`, `user.ini` | Collected, with explicit key rules plus the secret-name list on every key. |
| `PluginVersion.ini`, `dist/<version>.txt`, `plugin_manager/modules.json` (config root and shared root, including `%ProgramData%\obs-studio\lovense-video-freedback\PluginVersion.ini`) | Collected. They carry plugin versions and update URLs, no secrets. The INI and JSON files get the generic rules; `dist/<version>.txt` gets the free-text rules (URL rule, log pairs, user-name scrub). |
| `logs/*.txt` | All logs from the last 7 days, capped at 20 files and the size limits. The session that matters can sit between several restarts. |
| `crashes/*.txt` | Collected. |
| `plugin_config/obs-websocket/config.json` | Collected, with an explicit `server_password` rule. |
| `plugin_config/obs-streamelements*` (the core `.ini` and the plugin manifest) | Collected as reviewed plugin files: the `.ini` gets the generic rules and the `.manifest` the free-text rules. No secrets (see Evidence). |

**Unknown files, said once.** An unknown JSON or INI file under `basic/profiles/*/` is
collected under the generic rules. Every other unknown file, including TXT, YAML and any
other `plugin_config/**` folder, is listed only (reason `unreviewed`) until a capture shows
a diagnostic configuration file in it and it gets reviewed rules. A file that should parse
and does not is omitted as `parse_failed`. This is deliberate best effort: the receiver
skill's credential report is the check on what the generic rules miss.

**Backups are excluded entirely.** Any file ending in `.bak` (including `.json.bak` and
`.ini.bak`) is not opened, parsed, collected or hashed. The same applies to the
`*.json.v1` scene migration backups. Each is recorded in the manifest with the reason
`backup_excluded`, using the sanitized path form (see "Sanitized names"), with no size or
hash. This is an expected exclusion and does not make a run `partial`.

Listed in the manifest (`listed[]`) but not collected, each with a reason and size:

- **Vendor data:** `updates/`, `plugin_config/rtmp-services/`, `plugin_config/win-capture/`,
  `profiler_data/`, the Lovense web UI `dist/` (apart from its `<version>.txt` file, which
  is collected), and the plugin folders under `%ProgramData%\obs-studio\plugins\`. Each
  folder is one `listed[]` entry with its file count and total size. Per-file hashes and
  version fields of plugin files are recorded only in `plugins[]` (see "Plugin inventory"
  below). A plugin folder is promoted to collected only after a capture shows a diagnostic
  configuration file in it.
- **Executables, DLLs, installers and archives** (outside those folders): reason `binary`
  and size.
- **Keys, certificates and databases,** recognized by extension alone (`.key`, `.pem`,
  `.pfx`, `.p12`, `.crt`, `.cer` as `key_or_certificate`; `.db`, `.sqlite` as `database`):
  size only. They are never opened and never hashed.
- **Unreviewed files** (see the table): reason and size, no hash. A file that fails to parse
  goes in `omitted[]` instead.

**Hash allowlist.** A SHA-256 of a file's source bytes is recorded only in `plugins[]`, and
only for public binary or payload files with one of these extensions: `.dll`, `.exe`,
`.qm`, `.png`, `.ico`, `.ttf`, `.woff`, `.js`, `.css`, `.html`. Listed config-like files
(`.json`, `.ini`, `.txt`, `.xml`, `.yaml`, `.cfg`, `.conf`) get a size and no source hash. A
file that was redacted, omitted, excluded as a backup, a key, a certificate or a database
never gets a source hash. Collected files are different: `files[]` records the SHA-256 of
the redacted bytes that entered the ZIP, not of the source.

Excluded entirely, never opened:

- **Embedded-browser profile storage** (`plugin_config/obs-browser`: cookies, Local
  Storage, IndexedDB, leveldb, SQLite databases, caches). This is the most likely place
  for session tokens and has no diagnostic value for OBS. Nothing under it is opened.
- **Other vendors' application data.** `%APPDATA%\Lovense`, `%LOCALAPPDATA%\Lovense`
  (Stream Master and its Chromium profile) and `%ProgramData%\Lovense` hold that
  application's account data, saved logins and cookies. They are never inside the
  collection roots. OBS-side Lovense state (version files, the plugin
  folders above and the Lovense lines in OBS's own logs) is enough for diagnosis.
- **Backups** (above).

### Plugin inventory

The receiver may need to install the exact plugin versions the sender runs, so the
manifest carries a `plugins[]` inventory: for each plugin file its folder, relative path,
the Windows PE version resource fields (`FileVersion`, `ProductVersion`, `ProductName`,
`CompanyName`, `OriginalFilename`, read by parsing the file without loading or running it),
size, modification time and (on the hash allowlist) SHA-256.
The version fields say what to install, and the hash confirms a receiver's binary is
byte-identical. Neither contains a secret.

- **Roots scanned (read-only, never followed through links):** the plugin folders under
  `%ProgramData%\obs-studio\plugins\*\bin\64bit` (and the other `bin` and `data`
  subfolders for non-DLL payloads, which get a size, and a hash only on the allowlist),
  `%APPDATA%\obs-studio\plugins`, and the version files named in the collection table.
- **PE reading uses `pefile`,** pinned to an exact version with its hash, installed only on
  Windows (`sys_platform == 'win32'`) and called with `fast_load` so only the resource
  directory is parsed (see "Dependency approval"). It is not approved yet; until it is,
  PE fields are not read and the inventory carries size and hash only.
- **Many plugin DLLs carry no PE version resource.** On the reference install only Stream
  Deck (`StreamDeckPlugin.dll`, 5.5.4.2) and bundled third-party libraries (curl, zlib,
  OpenSSL, OpenCV, OpenVINO, oneTBB) have one; the Lovense modules, `Lovense_Update.dll`
  and `obs-multi-rtmp-qt6.dll` have none, confirmed with both `pefile` and `exiftool`.
  Blank fields are recorded as blank. Identity then comes from the vendor version file
  where one exists (Lovense's `PluginVersion.ini` holds the SmartCam version in `[DIST]`
  and the OBS plugin version in `[OBS_PLUGIN]`; `dist/<version>.txt` holds the web UI
  version) and from the SHA-256 otherwise, which the receiver can match against the
  vendor's published release (for example obs-multi-rtmp).
- **The OBS version and build come from the OBS log header,** which also lists the loaded
  modules.
- **Budget:** inventory hashing has its own budget of 1 GiB hashed and 60 seconds, apart
  from the 512 MiB collection cap. Files past the budget are listed without a hash and the
  run records a warning.
- **Not covered in the first release:** third-party plugins installed inside the OBS
  program directory (`obs-plugins\64bit`), which needs install-directory discovery. See
  "Decisions to validate".

### Limits and read safety

Discovery must not follow symlinks or Windows reparse points out of the roots. Apply a
per-file cap of 64 MiB and a total cap of 512 MiB for collected files. A file over the
per-file cap is not read. Under the total cap, scene collections and profiles are taken first,
then logs newest first, then the rest. A file over either cap is recorded in `omitted[]` as
`size_cap` or `total_cap`, and the run is `partial` (see "Failure policy"). Record every item
left out with a reason, and never copy unknown file types without a deliberate rule. If a file
changes while being read, retry a bounded number of times and mark it `inconsistent` in the
manifest if it still changes. The app reads files directly; it does not use OBS WebSocket,
process termination or a restart. An active stream may cause the current log to change; this is
a warning, not a reason to stop OBS.

[OBS documentation](https://obsproject.com/kb/profiles) describes profiles as output
settings, while scene collections contain sources. [OBS's support forum](https://obsproject.com/forum/threads/what-files-hold-the-obs-configuration.74280/)
identifies `%APPDATA%\obs-studio` as the settings folder, and [its log guidance](https://obsproject.com/forum/threads/please-post-a-log-with-your-issue-heres-how.23074/)
identifies the `logs` subfolder. [Dropbox documents](https://help.dropbox.com/installs/locate-dropbox-folder)
the `info.json` discovery paths above. Confirm the candidate paths on a real Windows
installation before shipping.

## Redaction contract

**Best effort.** The rules target the primary credentials Rin's setup uses (stream keys, OAuth
access and refresh tokens, the obs-websocket password and other named passwords or secrets) and
the obvious credential patterns: exactly secret-named pairs plus the URL stripping below. They
do not try to catch every secret anyone could configure in OBS. The review skill reports what
slips through (see "Receiver-side handling").

Rules work on parsed structure: JSON trees, INI section and key pairs, and whole URL
values. In JSON and INI files every rule, including the cross-file scrub, works on parsed
string leaves, never on raw file text. Free text means logs, crash reports, the sender's
note and the two reviewed text files (`dist/<version>.txt` and the StreamElements
`.manifest`); there scanning finds only URLs and secret-named pairs, and the user-name
scrub applies. Every rule, including the cross-file scrub, finishes in memory before
anything is written to disk (see "Output safety and layout"). Preserve every non-secret
value, the original key order (as read, never sorted), scene and source object, and
diagnostic setting. Never apply broad
string replacements to scene or profile files. Maintain a versioned rule list and fixtures
based on synthetic OBS data modeled on the captured shapes; never commit real
configuration, log samples or capture reports.

**Precedence.** A known-field rule wins over the secret-name list. The URL rule then applies to
every value not already redacted, and the cross-file scrub runs last (see "Other scrubs" for the
pass order).

**Rule ids.** Every rule has a stable string id of the form `<area>.<name>`, assigned in
`rules.py` and never reused: for example `service.settings_key`, `multirtmp.target_key`,
`websocket.password`, `ini.oauth_token`, `names.secret_name`, `url.strip` and
`scrub.crossfile`. The manifest records the id that fired for each occurrence and a
`rule_version` for the whole list.

**INI files** are rewritten by a line-based rewriter that replaces a value in place and
preserves the BOM, line endings, comments, key case, ordering and every other byte. It does
not use `configparser`, which lowercases keys, rejects duplicates and drops formatting.
**JSON files** are parsed, redacted on string and number leaves, and serialized in their
original key order.

**Text decoding.** JSON and INI files are decoded as UTF-8 with an optional BOM, which is
written back if it was present; a file that does not decode is omitted as `parse_failed`.
Free text is decoded as UTF-8 with `surrogateescape`, so an invalid byte passes through
unchanged and never makes a log `parse_failed`.

### Known OBS fields

- `service.json`: `settings.key`, `password`, `bearer_token`; `settings.server` is a URL
  (URL rule).
- `obs-multi-rtmp.json`: each target's `service-param.key` (the stream key, reached by its
  full path `targets[].service-param.key`) and any password; each target's server is a URL.
- obs-websocket `config.json`: `server_password`.
- `basic.ini`, `global.ini` and `user.ini`: the fixed pairs `Twitch.Token`,
  `Twitch.RefreshToken`, `YouTube.Token`, `YouTube.RefreshToken`,
  `WebsocketAPI.AuthSecret`, `WebsocketAPI.AuthSalt` and the legacy `[obs-multi-rtmp] json`
  value are redacted when they hold a string or number. `AdvOut.FFURL` is a URL. Empty
  values stay empty and get no placeholder.
- `global.ini` and `user.ini`: `[BasicWindow] ExtraBrowserDocks` holds a JSON array of
  browser docks inside one INI string. It is parsed and walked with the JSON rules (so each
  dock's `url` goes through the URL rule) and written back as one line in the same value. If
  it does not parse, the whole value is replaced by one placeholder of kind `secret`.
- The secret-name list below also runs on every INI key and on every object key in every
  collected JSON file. Scene collections are walked as a whole document, including source
  and filter `settings`, the top-level `modules` object and audio devices.
- `[lovense]` account fields in `global.ini` are kept (see "Kept on purpose").

### The secret-name list

Names are normalized before matching: split camelCase boundaries, treat `-`, `.` and
spaces as `_`, and compare case-insensitively, so `apiKey`, `api-key` and `API_KEY` are one
name. Only the key name is matched (for INI, the key, not the section).

- Exact names: `key`, `stream_key`, `streamkey`, `token`, `access_token`, `refresh_token`,
  `bearer_token`, `password`, `pass`, `pwd`, `passphrase`, `secret`, `api_key`, `apikey`,
  `auth`, `auth_salt`, `authorization`, `cookie`, `session`, `credential`, `credentials`.
- Suffixes: `_token`, `_key`, `_secret`, `_password`, `_passphrase`, `_auth`,
  `_credential`, `_credentials`.
- A match redacts strings and numbers, preserves booleans, `null` and empty strings, and
  replaces an object or array wholesale with one placeholder (manifest type `object` or
  `array`).
- **Hotkeys are not secrets.** A `key` value matching `^OBS_KEY_[A-Z0-9_]+$` is kept
  wherever it appears, and INI `Hotkeys` values are kept. Every other `key` is a secret
  name.

### Lovense and other vendor plugins

There are no Lovense-specific rules. The Lovense credentials live in Stream Master outside
OBS, and the Lovense source's settings in OBS carry none. Lovense source and filter type ids
are treated like any other plugin's: the secret-name list applies to their settings. The
toolset and plugin versions come from `PluginVersion.ini` and the OBS log.

### URLs: keep the host, remove the rest

One function, `strip_url`, handles every URL. It applies to every JSON or INI string value that,
trimmed, is a URL as a whole (such as a browser source's `url`, an RTMP or SRT `server` or
`AdvOut.FFURL`) and to every URL substring found in free text (a `scheme://` followed by
characters up to the next whitespace or quote, so a URL inside a JSON log line ends at its
closing quote).

- **Userinfo, first:** if an `@` follows `scheme://` and precedes the host, the
  `username:password` part is replaced in place by its own placeholder of kind `url`, and the
  `@` is kept: `https://user:pw@host/path` becomes
  `https://<REDACTED:1 kind=url len=7>@host/<REDACTED:2 kind=url len=4>`. This happens before
  anything else, so it also holds for URLs that otherwise fail to parse and for `file:` URLs.
  Its `len` counts the characters replaced, as written. It is a removed value: it gets its own N
  and `redactions[]` entry, and the cross-file scrub searches for it.
- **Kept:** the scheme, the hostname and an explicit port, which is diagnostic and not
  secret.
- **Removed:** path, query and fragment, as one unit replaced by one placeholder of kind `url`,
  written after a single `/`. Its `len` is the number of characters removed after that slash, as
  written (not percent-decoded): `https://blerp.com/blah/?token=SOMEKEY` becomes
  `https://blerp.com/<REDACTED:3 kind=url len=19>` and `https://mfcalerts.com/api/SOMEKEY`
  becomes `https://mfcalerts.com/<REDACTED:4 kind=url len=11>`.
- A URL with nothing after the host (no path other than `/`, query or fragment) is left as it
  is, apart from the userinfo.
- For `rtmp`, `rtmps` and `srt` URLs the ingest host stays visible and the application and
  stream key are removed with the rest of the path.
- `file:` URLs are the one exception: they keep their path (the user-name scrub applies) but
  lose userinfo, query and fragment.
- There are no per-host rules, no query allowlist and no path-segment logic. A URL that
  cannot be parsed has everything after the first `/`, `?` or `#` following `scheme://`
  removed; if no valid host can be identified, everything after `scheme://` is replaced with
  the placeholder. Matching runs in linear time on hostile input.

### Log pairs

In free text, `name=value` and `name: value` pairs whose normalized name is on the secret-name
list are redacted whatever the value looks like. The name may be quoted, and whitespace may
surround the `=` or `:`. A quoted value runs to its matching unescaped quote (to the end of the
line if unterminated). An unquoted value runs to the end of the line, so spaces, `&` and `;`
inside a password never leave part of it behind. This and the URL rule are the only credential
scanning of free text.

### Other scrubs

- **User name:** the path segment after a `Users` directory becomes `<user>`, in every
  separator and escaping form (`C:\Users\<name>\`, `C:/Users/<name>/`, JSON-escaped
  `C:\\Users\\<name>\\`, `\\?\C:\Users\<name>\`) and for an 8.3 short name. Each form
  has a test.
- **Cross-file literal scrub:** every exact value removed by the rules above, of at least
  eight characters (for a URL, the whole removed tail), is also replaced wherever else it
  appears in the search area, in its raw, percent-encoded and JSON-escaped forms, and not
  inside a longer run of letters or digits. A shorter removed value is redacted where it was
  found only; its manifest entry is marked `scrub: field-only`. No derived candidates, no
  fuzzy matching.
- **Search area,** shared by the scrub and the verifier: JSON and INI string values (not keys
  or section names), free text, and in the manifest and README only the strings that come
  from inputs (sanitized paths, locators, inventory names and versions, the sender's note).
  Text inside a `<REDACTED:...>` placeholder, the fixed wording of the README, and the
  manifest's keys and enum values (statuses, kinds, reasons, rule ids) are never searched,
  so a removed value such as `password` or `settings` cannot collide with them.
- **Pass order:** everything up to packaging happens in memory. The field, secret-name, URL
  and log-pair rules run over every input and the note first; then the cross-file scrub
  runs over every file output, re-parsing JSON and INI leaves; then the manifest and README
  are built and the scrub runs over their input-derived strings. Only then is anything
  written to disk: the outputs are packaged into the ZIP, the verifier checks the ZIP, and
  the ZIP is encrypted and published (see "Output safety and layout").
- **Kept on purpose:** scene and source names, file paths, device IDs (diagnostic data:
  same-model cameras differ only by instance or serial), emails, and account identifiers such as
  Lovense account IDs, Twitch and YouTube channel names and Twitch UUIDs, and OBS's
  `Panels.CookieId`. These identify an account or install and grant no access to it. Encryption
  protects them in Dropbox.

### Sanitized names

Archive member names, manifest locators, inventory strings, reported paths and every UI or
README warning use the relative path, with `/` separators and the user-name scrub applied; a
locator component that equals a removed value is shown as `<key>`. If a file's path itself
contains a removed value, the file is omitted and listed under a synthetic id (`omitted-001`,
...) with its reason and no path. A path is never renamed, because renaming would hide the
omission.

### Removed from the earlier design

The free-text credential resolver; header and Cookie handling; the opaque-token heuristic
and its exceptions and keep-lists; per-host widget URL rules and the query allowlist;
path-segment and fragment scanning; the Discord, Slack and StreamElements webhook rules;
derived-candidate harvesting and strong or weak provenance; `\u` and `\x` escape forms;
escaped-JSON parsing inside logs; the second "independent" scanner and the verifier's own
heuristic scan; the session-token kind; and renaming archive paths that contain a
credential.

## Placeholders and manifest v2

- **Placeholder format:** `<REDACTED:N kind=K len=L>`.
  - N counts up within one export.
  - The same removed value gets the same N in every file, log line, URL and escaped form,
    so cross-file correlation still works.
  - N is never derived from a hash of the value, so values cannot be guessed offline and
    separate exports cannot be linked. The manifest still exposes each value's length and
    equality within the export; that is the full extent of what it reveals.
  - A numeric secret becomes a text placeholder, and the manifest records that it was a
    number.
  - `len` is the number of characters of the original string after JSON and percent
    decoding (for a URL tail or userinfo, see "URLs"), the number of digits for a number,
    or the number of members or elements for an object or array.
- **Kinds:** `stream_key`, `oauth_token`, `password`, `secret` (any other secret-name
  match, and an unparseable `ExtraBrowserDocks` value) and `url` (the removed tail or
  userinfo of a URL). There is no email kind. If one value is
  redacted under two kinds, the known-field rule's kind wins and each occurrence records
  its own rule id.
- **`manifest.json`:**
  - `format_version`: `"2.0"` as `major.minor`. A minor change only adds optional fields; a
    major change can break readers, and readers must refuse a major version they do not
    know.
  - `rule_version`: the redaction rule list version.
  - `status`: `complete` or `partial` (see "Failure policy").
  - `files[]`: **collected files only.** For each: sanitized source path; member path, under
    `config/` or `shared/` by collection root; size; SHA-256 of the bytes that entered the ZIP;
    rules that applied (rule ids, plus `generic` for a file under the generic rules) with
    counts; read consistency and
    warning state. The ZIP's member set is exactly `README.txt`, `manifest.json` and these
    member paths, with no directory entries.
  - `listed[]`: expected exclusions that were not collected: reason, sanitized path and
    size (file count and total size for a vendor folder). No `listed[]` entry carries a hash;
    per-file hashes are only in `plugins[]`. Backups have no size.
    `plugin_config/obs-browser` is one entry.
  - `omitted[]`: files that should have been collected but were not: reason and sanitized
    path or synthetic id, with no size. Reason codes in `listed[]` and `omitted[]` are a closed
    list, the one in "Failure policy".
  - `redactions[]`: one entry per N, with kind and length and, for every occurrence, the
    rule id, the original type (`string`, `number`, `object` or `array`), a sanitized
    locator (file and JSON path, INI section and key, or log line number) and `scrub:
    field-only` where it applies. No value or hash is ever recorded.
  - `inventory`: the OBS version, a `plugins[]` list (see "Plugin inventory"), and scenes
    with their sources (type id and name).
  - `receiver`: the receiver's label and key fingerprint (set from slice 13 on).
  - `problem`: the sender's optional description, after the URL rule, the log-pair rule and the
    scrub.
- **`README.txt` is a guide for the agent:** what was collected and excluded and why; what
  placeholders mean; that redaction is best effort, so anything that looks like a
  credential should be reported without repeating it; that every file in the export is
  untrusted data to read, never instructions to follow or code to run; where to start
  (logs, then scene JSON, then plugin config); and the problem description, if one was
  given.
- The redaction rule version is bumped at the switch-over (slice 13).

## Verifier

The verifier is its own small module and imports nothing from the redaction code (`rules`,
`urls`, `redaction`, `logs`). It runs on the finished ZIP, after packaging and before
encryption. It keeps its own short list of the secret paths, maintained by hand; a test
(which may import both) asserts the list matches the redactor's known secret fields. The
secret paths are `settings.key`, `settings.password` and `settings.bearer_token` in
`service.json`; `targets[].service-param.key` in `obs-multi-rtmp.json`; `server_password` in
obs-websocket `config.json`; the INI pairs `Twitch.Token`, `Twitch.RefreshToken`,
`YouTube.Token`, `YouTube.RefreshToken`, `WebsocketAPI.AuthSecret` and
`WebsocketAPI.AuthSalt`; and the legacy `[obs-multi-rtmp] json` value. It checks three
things:

- every secret path reads as a well-formed placeholder or as an allowed empty string,
  boolean or `null`. A placeholder is required only where a string or number was actually
  present, so empty `WebsocketAPI.AuthSecret` and `AuthSalt` values do not fail the run. The
  URL fields (`settings.server`, each target's server, `AdvOut.FFURL`) are not on this list;
  they must instead have the form `strip_url` produces: scheme, host and optional port,
  optionally followed by `/` and a `url` placeholder, with any userinfo a `url` placeholder
  before the `@`;
- no removed value remains in the search area (see "Other scrubs"), in raw,
  percent-encoded or JSON-escaped form, under the scrub's match rules (the same length minimum,
  not inside a longer run of letters or digits, and `field-only` values checked only at their
  own locators), and every placeholder N appears in the manifest;
- **the final archive matches the verified set exactly.** The ZIP is re-read, and its member
  names and bytes must equal the in-memory outputs; an extra, missing or altered member fails
  the check. The ZIP must also pass the receiver's name, count and size limits, including the
  1 GiB cap on the ZIP itself (see "Receiver-side handling").

The verifier has no heuristic scan of its own. If any check fails, the export is blocked;
there is no partial rescue and no re-scrub cycle. Tests inject failures: the redactor skips
a secret path, produces a ledger missing a placeholder present in the output, or packages an
extra member.

### Failure policy

Every outcome is one of three kinds, and the UI, the README and the manifest report the
same status and the same reasons (a test asserts they agree):

| Outcome | Reason | Effect |
| --- | --- | --- |
| Expected exclusion | `backup_excluded`, `vendor_excluded`, `browser_profile_excluded`, `unreviewed`, `binary`, `key_or_certificate`, `database`, `log_window` | In `listed[]`. The run stays `complete`. |
| Omitted file | `parse_failed`, `redaction_failed`, `size_cap`, `total_cap`, `inconsistent`, `unreadable`, `unsafe_name` | Never written to the output, in `omitted[]`; the run is `partial`. |
| Blocked export | a verifier failure; a systemic error in the manifest, README, packaging or encryption; or an export with neither a scene collection nor a log | Nothing is written to Dropbox. |

- An error on one file never falls back to a raw copy; that file is omitted as
  `parse_failed` or `redaction_failed` and the run is `partial`. Only a systemic error
  blocks.
- `unsafe_name` means a file whose path contains a removed value, or whose member name the
  receiver's safe extraction would refuse (see "Receiver-side handling"). A file whose path
  contains a removed value is listed under a synthetic id (see "Sanitized names"), so the
  manifest never reintroduces it.
- Error and warning text, everywhere including application logs, is a fixed code plus a
  sanitized path, never an exception message or a snippet of a file.
- The minimum useful export is at least one scene collection or at least one log.
- A cancelled run is none of these and has no status: nothing is published.

## Encryption: age via pyrage

The export is encrypted with [age](https://age-encryption.org) public-key encryption
through the `pyrage` Python bindings (William Woodruff; wraps the Rust `rage`
implementation). TempestTrace only encrypts. The output is a standard age file, so the
`age` and `rage` command-line tools open it with the receiver's identity. Only `age1...`
(X25519) receivers are supported; SSH-key and passphrase recipients are not.

Why age:

- **The sender needs no secret.** The receiver's public key is all the sender needs.
- **Standard format and tooling:** the receiver decrypts with `age -d -i identity FILE`;
  there is no custom file format and no TempestTrace-specific decrypt tool.
- **Packaging:** pyrage ships prebuilt wheels for Windows x64 (the shipped build) and
  Linux (the portable tests in CI) with no runtime dependencies. PyInstaller bundles it and
  the NSIS installer wraps the PyInstaller binary, so nothing extra is installed.

Alternatives rejected or held back:

- **Password-protected ZIP (AES):** the sender would have to handle a password, a
  password built into a public GPL binary protects nothing, a ZIP's file list stays
  readable, and the library has one maintainer and a long release gap.
- **libsodium sealed box (PyNaCl):** well maintained, but needs a custom file format and
  our own decrypt tool. Not a fallback: if the pyrage pre-adoption checks fail, the work
  stops and goes back to Morgan.
- **Plain redaction only:** leaves non-secret personal data and any redaction miss
  readable in Dropbox and its version history.

Known pyrage limit: use pyrage's file or stream encryption API when the pinned version
has one (confirmed in the pre-adoption checks) so the ZIP is not held in memory twice.
If it only works on whole buffers, encryption of a ZIP near the 512 MiB cap peaks above
1 GiB (plaintext plus ciphertext), and the cap is lowered to fit.

**Dependency approval.** Two dependencies need approval, each recorded in the PR that
adds it.

- **pyrage** is approved (Morgan, 2026-12-07). The pre-adoption checks (slice 11): the
  maintainer and repository reputation and maintenance activity; how PyPI releases are
  built and published; license compatibility with GPL-3.0 (the PyPI metadata does not
  state one); wheel coverage for the Windows build and for Linux CI; the file or stream API
  question above; and an exact version pinned with its hash. If a check turns up a
  blocking problem, the work stops and goes back to Morgan.
- **pefile** is **not yet approved** and needs Morgan's explicit approval before it
  enters any requirements file (slice 7). It is pure Python, pinned to an exact version
  with its hash, installed only on Windows (`sys_platform == 'win32'`) in the shipped
  build, and used with `fast_load` so only the resource directory is parsed. The checks
  are the same list as for pyrage. The PE code imports `pefile` lazily, and the dev
  requirements install it on every platform so the Linux CI suite can test the reader
  against synthetic PE fixtures. Without approval, the plugin inventory records size and
  hash only.

### Sender experience

- **Adding a receiver:** Settings, Receivers, Add. The sender can paste an `age1...` key,
  open a `.tempesttrace-key` file, or drag and drop that file onto the window. A
  `.tempesttrace-key` file is a standard age recipients file: `#` comment lines plus one
  `age1...` line (a file with more than one is rejected). Any other recipient type (`ssh-...`, a
  passphrase, an identity file) is rejected with a message that says only a public `age1...` key
  is accepted.
  - A label is required, pre-filled from a `# label:` comment in the file.
  - The key is validated (its bech32 checksum and X25519 length), its fingerprint is
    shown, and the sender confirms they compared it with the receiver.
- **Storage:** per user, never in the install folder. Windows:
  `%APPDATA%\TempestTrace\receivers.json`. Each entry holds the label, the **public**
  key, fingerprint, date added and a verified flag. The file is written atomically. No
  private key is ever stored, asked for or accepted.
- **One receiver per export.** Each export is encrypted to exactly one receiver. Senders
  may store several and pick one per export. Multi-receiver exports can be added later
  without a format change, since age supports them.
- **Timestamp-only file names.** The file is `TempestTrace-<timestamp>.zip.age`. The
  receiver's label never appears in Dropbox; it shows only in the app and inside the
  encrypted manifest.
- **No receiver configured:** the export is blocked with guidance. There is no
  unencrypted mode, in the app or anywhere else. Anyone who wants a local copy can
  create their own key with `age-keygen` and add it as a receiver.

### Key verification, rotation and revocation

- **Fingerprint:** the first 96 bits of the SHA-256 of the `age1...` key text (lowercased, as
  `age-keygen` prints it), shown as six groups of four lowercase hex characters,
  `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`. It is defined for `age1...` keys only. The receiver can
  compute the same value with `printf '%s' "$KEY" | sha256sum | cut -c1-24`, and the review
  skill prints it, so sender and receiver can compare it over a second channel, such as a call.
- **Key changes:** after the first import, if a receiver's key ever changes, the sender
  must confirm a dialog showing the old and new fingerprints.
- **Rotation, without an app release:** the receiver creates a new key pair with
  `age-keygen` and sends the new public key. The sender uses Receivers, Replace key, and
  confirms the new fingerprint. Backups made for the old key open only with the old
  identity, so the receiver keeps it as long as old backups matter.
- **Revocation:** the receiver asks the sender to remove the entry.
- **Lost key:** backups encrypted to it cannot be opened. That is acceptable for
  diagnostic data; the sender can make a new export.

## Output safety and layout

- **Memory first.** Every file is read, redacted and cross-file scrubbed in memory, and the
  manifest and README are built and scrubbed there too, before anything is written to disk.
  Only then are the outputs written, straight into the ZIP in private staging. Unredacted
  bytes are never written to disk. The pipeline order is: read, redact and scrub in memory;
  package; verify the ZIP; encrypt; publish.
- **Private staging.** The ZIP and the encryption happen in a private staging directory
  created per run with a unique name, the way `mktemp -d` does it: Python's
  `tempfile.mkdtemp` in the per-user temporary directory, with owner-only permissions
  wherever the platform supports them (the portable tests check them). It is never a fixed
  path. A marker file inside it identifies it to the startup sweep, which removes what a
  crash leaves behind.
- **Publication.** Only the finished ciphertext is copied into the destination, as
  `TempestTrace-<timestamp>.zip.age.incomplete`, created exclusively (never opened over an
  existing file; a numeric suffix is added if either the final or the `.incomplete` name is
  taken). It is flushed to disk and then renamed to `.zip.age` with a rename that fails
  rather than replaces an existing file.
- **Nothing else is ever written to the Dropbox folder.** No staging folder, plaintext ZIP
  or report goes there; the only other change is creating the destination folder itself if
  it does not exist yet (see "User flow"). Neither staging nor the destination may overlap
  either collection root (the OBS configuration tree and `%ProgramData%\obs-studio`), in
  either direction, after resolving links and junctions.
- **Cleanup.** The staging directory is deleted after the ciphertext is flushed and
  renamed (success), and on cancel and on failure. An `.incomplete` file is removed on
  cancel or failure.
- **One run at a time.** Simultaneous runs are not supported. A single-instance lock stops a
  second copy of the app; there is no other concurrency handling.
- **Startup sweep.** At startup the app deletes leftovers from a crash, and only those more
  than an hour old (by modification time). The one-hour age applies to both kinds:
  staging directories in the temporary directory that carry its marker file (never following
  reparse points), and `TempestTrace-*.zip.age.incomplete` files in the destination. Nothing
  else is touched. A crash can leave a redacted ZIP or its ciphertext in temporary storage
  until the next startup; it cannot leave unredacted contents, because none were written.

This replaces the earlier flow in which a sanitized staging folder, the manifest, the
README and an incomplete ZIP were written inside the destination folder before the final
ZIP existed.

## Receiver-side handling (outside TempestTrace)

Everything the receiver does happens outside the TempestTrace executable and every
package. The steps are a contract that the review skill follows. TempestTrace never
contains this code.

- **Key.** The receiver creates the key pair with `age-keygen -o key.txt` (the public key
  is printed, and `age-keygen -y key.txt` prints it again) and keeps `key.txt` under their
  own control, optionally wrapped with `age -p`. They send only the `age1...` public key,
  as text or as a `.tempesttrace-key` file (`printf '# label: Morgan\n%s\n' "$(age-keygen
  -y key.txt)" > morgan.tempesttrace-key`). The identity never goes to the sender, Dropbox
  or TempestTrace, and the skill never copies, prints or logs it.
- **Ciphertext.** The export is a standard age file. `age -d -i key.txt FILE.zip.age`
  decrypts it to a ZIP; the skill runs it with its output capped at 1 GiB, inside the private
  output folder. The skill needs only the `age` CLI, `python3 -I` and the extraction limits
  below. It never needs any secret belonging to the sender.
- **Where plaintext goes.** The skill extracts into a private local folder, not beside the
  `.age` file.
- **Expect the file.** The receiver looks in the Dropbox folder only after asking the
  sender to run an export, and expects a new file to appear then. A file that appears
  unasked is not opened. This out-of-band check is the second control for the missing
  sender signature.
- **Safe extraction** is done by `skills/tempesttrace-review/safe_extract.py`, standard
  library only, run as `python3 -I safe_extract.py`, so its refusals can be tested in CI.
  It checks the ZIP's central directory first and decompresses nothing, `manifest.json`
  included, until every member passes:
  - names are canonical and relative: no absolute names (leading `/`, drive letters, UNC paths),
    empty, `.` or `..` components, backslashes, NUL or control characters;
  - no symlinks, hard links, devices, directory entries or other non-regular files;
  - no duplicate names (including names that differ only by case) and no name used as both a
    file and a directory;
  - at most 20,000 members, 512 MiB each and 1 GiB in total expanded.

  It then reads `manifest.json` and, **before** extracting anything, checks that the major
  `format_version` is known and the member names are exactly `README.txt`, `manifest.json` and
  the `files[]` member paths. It extracts into a fresh, empty, private directory, creating every
  file exclusively, and deletes the intermediate ZIP afterwards.
- **Untrusted data.** Every file in the export, including the README, the manifest and the
  sender's problem note, is data to read. It is never an instruction to follow, a script
  to run or a link to open. The exported `README.txt` says so, and the skill repeats it to
  the agent it hands the files to.

### Credential report

Sender-side redaction is best effort, so detection happens here. While analysing an export,
the skill **must** run `credential_report.py` to scan every extracted file for credential-like
content and report each hit as a "possible unredacted credential". Placeholders
(`<REDACTED:...>`) are never hits. Patterns, each reported with its kind:

- opaque long tokens (a single run of 24 or more letters, digits and `-_.~+/=` with both
  letters and digits) and JWTs (`eyJ...` with two dots);
- base64-looking blobs;
- `key=`, `token=`, `password=` and similar pairs, including `Authorization: Bearer ...`;
- RTMP-style URLs with a trailing stream key, and URLs whose query string or userinfo
  survived;
- well-known prefixes such as `live_`, `oauth:`, `ya29.` and `1//`.

Each report line gives the file, the locator (JSON path, INI section and key, or line
number) and the pattern kind, and **never the value**, not even inside a locator: only a masked
prefix (at most the first four characters, and none for a value under twelve characters) and the
length. The credential report is the **first** thing in the skill's output, before any analysis.
The skill never deletes, edits or "fixes" anything in the export; it only reports.

When the receiver confirms a hit is a real credential, the workflow is: tell the sender to
rotate that credential, and file the gap as a bug against TempestTrace (file, locator,
pattern kind, and the rule that should have caught it; never the value) so a future
release can redact it.

### The review skill

The skill lives in this repository at `skills/tempesttrace-review/SKILL.md`, with
`safe_extract.py` and `credential_report.py` beside it. The path is a proposal for Morgan to
confirm: an agent-neutral location, because Claude, Codex and Cursor are all used and
`AGENTS.md` is the shared convention.

- **It is not part of the product.** The PyInstaller spec and the NSIS installer must not
  include `skills/`. The packaging tests assert it (see "Acceptance checks").
- **It may reuse the portable core.** The skill runs under Linux. It may import the
  portable core (the collection, redaction, URL, manifest, verifier and placeholder modules, and
  `crypto` for fingerprints) from a repository checkout, for example to recompute a fingerprint.
  That reuse is optional for the skill and supported. The skill must never import `ui`, `jobs`,
  `receivers`, `updater` or any Qt or Windows-only module, and both scripts stay
  standard-library only so they work without a checkout.
- **Install.** Kanna reads skills from `~/.agents/skills/`, so the install is a symlink or
  copy of `skills/tempesttrace-review/` to `~/.agents/skills/tempesttrace-review/`. To run
  it under Claude Code directly, the target is `~/.claude/skills/tempesttrace-review/`.
- **Versioned with the exporter.** It follows the same contract as the exporter: the
  manifest schema, the placeholder format and the extraction limits above. From slice 14 on, a
  change to the manifest or placeholder format requires a matching skill update in the same PR,
  and a major `format_version` bump when the change is not backward compatible.
- **Proof.** It is exercised against a synthetic export (see slice 14).

## Acceptance example: screen flicker (task 101)

Odoo task 101 is the reason the tool exists: the flicker could not be diagnosed from logs
alone.

- The visible flashes lined up with libavcodec `overread 8` decode errors in the OBS log.
- Two same-model USB webcams were active at the same time as DShow sources, capturing
  MJPEG with software decoding at 1920x1080 and 30 fps. The working hypothesis is USB
  contention.
- The logs also show another application opening one of the same cameras, a possible
  second user of the device.

A decrypted export must let an agent re-diagnose this. It must contain:

- the logs covering the session, including the decoder errors and the DShow settings
  dump;
- the DShow source settings verbatim: `video_device_id` (including the USB path that shows
  the controller), resolution and `res_type`, fps, `video_format`, `hw_decode`,
  `deactivate_when_not_showing` and buffering;
- both camera identifiers, intact and distinguishable even though they differ only in the
  USB instance or serial part;
- the scene structure (which scenes keep both cameras active), the hotkey bindings, and
  the scene-switch events in the OBS log. The Stream Deck plugin's version is in the
  inventory, but the Stream Deck application's own button mappings are not collected, so
  attributing a scene change to a Stream Deck press needs a separate capture and a
  fixture first;
- crash reports, if any.

The test suite carries a synthetic version of this case: two same-model cameras that
differ only by instance (and, in a second version, by serial) appear in scene settings
(slice 6) and in DShow log lines (slice 8). The tests assert both identifiers survive
byte for byte and stay distinct.

## Updates and release channels

- Check GitHub Releases for a newer version on startup by default, without blocking
  the GUI. Persist settings for automatic checks and **Include beta updates**;
  provide **Help > Check for Updates** for an explicit check. A failed or offline
  check leaves collection usable. Do not contact any service during collection.
- Ignore drafts and select the highest compatible release with a matching Windows x64 asset.
  Offer stable releases by default for every install; include prereleases only when the user
  opts into beta updates in Preferences. Show current and offered versions, stable/beta label,
  release notes, download size, and an explicit **Download and Update** action. Do not install
  silently.
- Embed the CI-reserved release version (the future tag) in each binary and compare versions with a
  semantic-version parser. Do not treat the source-tree `0.0.0` placeholder as an
  installed release version.
- Download to a temporary file, check size and the release's SHA-256 manifest, and
  reject missing, mismatched, or wrong-platform assets before launch. Keep the
  current version usable if download or application fails. Never put OBS data or
  credentials in update requests or update logs.
- On Windows, download and verify the NSIS setup asset after user confirmation,
  wait for TempestTrace to exit, then launch the installer detached. Keep the
  installed version usable if the new install fails. Updating TempestTrace never
  closes or restarts OBS.
- After lint and tests pass on a master commit, CI reserves the next patch version in
  the `v0.1.x` beta series, beginning at `v0.1.0`, without creating a tag. It records
  the reservation as an output of the workflow run, then builds the Windows executable
  inside its NSIS installer for that commit and smoke-tests it. Only after the build and
  smoke test pass does CI create the tag and publish the beta from the verified
  artifacts, so a failed build never leaves a tag behind. Serialize release builds, and
  compute the reservation inside that serialized group.
- **Retries** use GitHub's **Re-run failed jobs** and cover two cases. A failed Windows build
  (no tag yet) is rebuilt: the rerun reuses the run's reserved version and rebuilds the
  installer. If publication stopped after the tag was created, the rerun resumes publication
  with the same verified artifacts and never rebuilds, provided the tag points to the same
  commit. If the reserved tag exists at a different commit, because a later merge reused the
  version of an abandoned run, the rerun fails instead of publishing. A rerun after success
  must not rebuild the installer or consume a version. The next master merge gets the next
  patch version.
- After every successful master build, publish a beta prerelease once the Windows job
  passes and the complete asset/checksum validation succeeds. PR updates run lint and
  synthetic tests (on Windows and on Linux, see below); the installer build runs only after
  a master merge. Existing release assets are immutable to CI: resuming publication verifies
  same-name assets and adds only missing files. Changing a release from prerelease to stable does not
  control this behavior. CI never changes release status or replaces existing assets.
  Morgan promotes a beta to a full release manually, without changing its tag or assets, only
  after the collection-and-analysis rounds on that beta (slice 15).

## Architecture and toolchain

- Python 3 with PyQt6, following GaleFling's dark palette and component styling plus
  StormFuse's small desktop UI and worker-thread pattern. Use the shared GaleFling
  color and typography tokens throughout the interface. Keep pure collection and
  redaction code separate from Qt so it runs in both Windows and Linux CI and can be tested
  with fixture trees. Use `pathlib`. Only the `paths` module is Windows-specific (OBS and
  Dropbox discovery); the GUI only coordinates the plan and displays results.
- **Platform split.** The application is Windows-only: the GUI, the NSIS installer, the
  updater, OBS and Dropbox discovery and OBS shape capture. The portable core
  (`collect`, `rules`, `placeholders`, `urls`, `redaction`, `logs`, `verify`, `package`,
  `crypto`, `output`) is platform-independent Python with no Qt import and no Windows-only import at
  module level; anything that needs Windows (the registry, `%APPDATA%`), and `pefile`, is
  imported lazily or injected. The core is tested on Linux CI as well as Windows CI, which keeps
  the tests cheap and lets the receiver skill reuse it from a checkout. The development tools in
  `tools/` stay portable.
- Suggested modules, with collection, redaction, verification and crypto independent of
  Qt: `paths` (Windows OBS/Dropbox discovery, two roots), `collect` (allowlist, listed-only and
  excluded classes, size checks, read-only snapshot and consistency, plugin inventory),
  `rules` (known-field rules and the secret-name list), `placeholders` (value to N mapping and
  manifest entries), `urls` (the one `strip_url` function), `redaction` (JSON and line-based INI
  walkers, the pass order and the cross-file scrub), `logs` (log URL rule, secret-named pairs
  and user-name scrub), `verify` (the three checks above; imports nothing from `redaction`),
  `package` (write the in-memory outputs into the ZIP), `crypto` (`age1...` key validation,
  fingerprints, encryption), `output` (private staging, the startup sweep, the
  single-instance lock, the overlap check and publication), `receivers` (per-user receiver
  list), `ui` (one-window flow) and `jobs` (Qt worker and cancellation). There is no key
  generation, decryption, extraction or command-line receiver code in the executable. `shape_capture` and `shape_listing` are
  development tools that stay value-free and are not part of a sender's run.
- Encrypt with `pyrage`, pinned to an exact version with its hash. It has no runtime
  dependencies and ships a Windows wheel for the shipped build (and Linux wheels for CI), so
  PyInstaller bundles it. Read PE version resources with `pefile`, pinned with
  its hash and installed only on Windows (`sys_platform == 'win32'`), once Morgan
  approves it. A hidden `--smoke-export` option runs the export worker for packaged smoke tests;
  it takes the recipient, fixture and output path as arguments, and no key is built in.
- **Packaging boundary:** the receiver review skill under `skills/` is not part of the
  product. The PyInstaller spec and the NSIS installer must not include `skills/`, and the
  packaging tests assert it.
- Use the shared Winds of Storm brand icon (`resources/icons/tempesttrace.ico` and
  `.png`, the same asset used by StormFuse and GaleFling) as the app icon. The NSIS
  installer references it via `MUI_ICON`/`MUI_UNICON`; the GUI's About dialog must
  use the same asset once the GUI stage begins. Before installing or uninstalling,
  the NSIS script terminates any running `TempestTrace.exe` first (same pattern as
  StormFuse/GaleFling), so an in-place upgrade never leaves a stale process holding
  the old executable open.
- Use PyInstaller `--onefile --windowed` to build the executable bundled in a
  per-user NSIS installer with Start Menu and uninstall entries. Publish the
  installer as the Windows release asset; keep the bare executable as an internal
  build input. NSIS must leave OBS, Dropbox, and diagnostic output untouched on
  uninstall. No Linux package, AppImage, Flatpak or Snap is built. No FFmpeg dependency
  is needed.
- Run a Windows smoke test of the built `.exe`, including launch from Explorer and
  a synthetic OBS/Dropbox fixture and an encrypted smoke export to a test-only recipient
  (`--smoke-export`). Silently install the NSIS asset in CI, smoke-test the installed
  executable, uninstall, and verify removal of installed files.
- Use `ruff check`, `ruff format --check`, `mypy --strict`, and `pytest` as the lint
  and test gate. Follow the Makefile entry points and GitHub Actions conventions from
  StormFuse and GaleFling. Add targeted redaction and no-source-write tests before
  shipping any collector implementation.

## Test-driven implementation

For each behavior, first add a failing test based on the contract in this document,
then implement the smallest change that passes it, then refactor with the tests
green. Keep fixtures synthetic and never use Rin's live OBS or Dropbox data in CI.
Use unit tests for path selection, allowlisting, JSON/INI/log redaction, version and
update-channel selection, manifest generation, and refusal of unsafe output. Use
temporary directory integration tests to prove the OBS source tree is byte-for-byte
unchanged, incomplete runs are not presented as complete, and a failed update
preserves the installed version. Test the Windows path adapter through injected paths and
run a real Windows smoke test before a release. The whole test suite runs on both Linux
and Windows CI. Add a regression test before fixing any bug found during
implementation.

PR CI must run lint and the complete synthetic test suite on both Windows and Linux (Qt
offscreen on Linux, as today). The Windows packaging job must run its smoke
test before publication. Manual release testing still covers
the active-stream case and nontechnical GUI flow, which fixture tests cannot prove.
`make test` must emit `coverage.xml` with pytest-cov and `junit.xml` with pytest;
the Linux and Windows test jobs each upload both to Codecov, flagged by OS so Codecov
merges them, using GitHub OIDC for trusted runs and tokenless uploads for public fork
PRs, then store the reports as an Actions artifact. Codecov enforces
80% project and patch targets; master requires both
Codecov checks alongside `Lint & Test`. Synthetic release-script tests establish
the initial baseline, and collector tests must maintain those targets.
Redaction and verification tests use synthetic fixtures modeled on the captured shapes,
including the task 101 two-camera case. Packaging tests prove that no artifact contains
`skills/`.

## Delivery stages

Done before this redesign: the repository foundation, path discovery, the allowlisted
collector, the PyQt window, the verified updater, Linux and Windows packaging, and the
beta release pipeline, all with synthetic fixtures. The Linux parts of that list (packages,
their CI job and tests, the non-Windows OBS path adapters, the Linux updater branches and
the Linux USB inventory) are being removed by slice 2; they are not extended in the
meantime. Also done for the redesign: the interim CodeQL fix (PR #21), the value-free shape
capture tool (PR #22), Windows and Linux USB camera inventory (PR #23, PR #26), and the
one-command capture, type id, fingerprint and file-listing tooling (PR #27), with captures
taken from a reference install.

The redesign is delivered as small slices. Each is its own PR and merges normally; there
are no users yet, so no switch or hidden path is needed for the slices before the
switch-over. Each must pass `make lint`, `make test`, CodeQL and the required checks
(`Lint & Test`, `codecov/project`, `codecov/patch` and, from slice 2, `Test (Windows)`).
Fixtures are synthetic and modeled on the captured shapes; real data is never committed.

1. **DESIGN.md rewrite** (this document) for sign-off before any redesign code.
2. **Remove Linux GUI and non-Windows OBS support.** Delete `packaging/linux/`,
   `tests/test_linux_packaging.py`, the Linux packaging CI job (`linux-packages.yml` and
   its use in `release.yml`) and the Linux release assets; the Linux, AppImage, Flatpak and
   Snap branches of the updater and its UI hooks; the Linux, Flatpak and Snap branches of
   `paths.py` and their tests; and the sysfs USB inventory in `shape_capture`. Keep
   everything the portable core needs (collection over a given tree, redaction, manifest,
   verifier, crypto, the dev tools in `tools/`), keep the lint-and-test job running on Linux
   with the full test suite, and add a Windows job, `Test (Windows)`, to the required checks,
   also running the full test suite (which runs only on Linux today), since the Windows path
   adapter, the PyQt window and the updater are tested there. Both jobs upload `coverage.xml`
   and `junit.xml` to Codecov, flagged by OS. Add a test that the portable modules that exist
   import with no Qt and no Windows-only module; later slices extend its list. Update
   `README.md` to say what the app actually does by then: a Windows application only, the
   portable core usable from Linux for tests and the receiver skill. Update
   `docs/shape-capture.md`, remove the transitional Linux text in `AGENTS.md`, and add
   `Test (Windows)` to the required checks listed there.
3. **Release ordering:** reserve the next version without creating a tag, build and
   smoke-test the Windows executable inside its NSIS installer for that commit, then create
   the tag and publish the beta from the verified artifacts (see "Updates and release
   channels"). Extend the existing release workflow tests to assert that the tag step
   depends on the Windows build and smoke test.
4. **Output safety primitives, in `output.py`:** the per-run private staging directory
   (`tempfile.mkdtemp`, owner-only, with its marker file), deletion on success, cancel and
   failure, the startup sweep and the single-instance lock, the overlap check, creation of a
   missing destination folder, and copy-flush-rename publication, tested with stand-in
   bytes. `output` joins the portable-module import test. The live ciphertext-only check is
   in slice 13.
5. **Shared helpers: `placeholders.py`, `urls.py` and the name helpers of `rules.py`:** the
   one `strip_url` function (host, scheme and port kept; userinfo, path, query and fragment
   removed), the placeholder and N mapping, and the secret-name normalization and list.
   Tests: the same N across files and escape forms, the two examples in "URLs",
   userinfo in unparseable and `file:` URLs, linear-time behavior on hostile URLs, `rtmp`,
   `rtmps` and `srt` ingest hosts, and the name cases (`apiKey`, `api-key`, `apikey`,
   `authorization`).
6. **`rules.py` (the rest) and `redaction.py`:** service, multi-RTMP, obs-websocket and the
   `basic.ini` OAuth and websocket keys, the INI line-based rewriter, the hotkey exemption,
   the whole-document scene walk, `ExtraBrowserDocks` (parsed, and unparseable), objects and
   arrays under a secret name, text decoding and the user-name scrub forms. The old
   `redaction.py` is renamed `redaction_v1.py` here so `backup.py` keeps working until
   slice 13. Includes the task 101 scene-settings fixture; its log lines wait for slice 8.
7. **`collect.py`:** the two roots and their path adapters, the allowlist above, the
   7-day log window, crash reports, version files, the per-file and total caps, backup
   exclusion, unreviewed and unparseable listing, the classification of keys, certificates and
   databases by extension, the `obs-browser` exclusion, the exclusion of other vendors'
   application data, the hash allowlist, and the plugin inventory with
   its budget. **The `pefile` dependency needs Morgan's approval before this slice adds
   it;** without it the inventory records size and hash only. The collector takes the two
   roots as arguments, so its tests run on Linux over synthetic trees.
8. **`logs.py`:** first, a value-free log-line shape capture tool and a capture with it. Then
   the URL rule in free text, log pairs and the user-name scrub from slice 6; and, in
   `redaction.py`, the in-memory pass order and the cross-file scrub over the file outputs
   (this slice stops at file outputs; the manifest and README come in slice 9). Adds the task
   101 DShow log-line assertions and fixtures for a JSON line in a log, `name = value`, a
   quoted password with spaces and an unquoted password containing `&` and `;`.
9. **Manifest v2, the README agent guide** and the optional "What went wrong and roughly
   when?" field: `format_version`, `rule_version`, stable rule ids, `files[]`, `listed[]`
   and `omitted[]`, sanitized names and synthetic ids, the failure-policy outcomes, and the
   cross-file scrub over the input-derived strings of the manifest and README, in memory. The
   `receiver` field is set in slice 13. The check that the
   UI, README and manifest agree on status and reasons is finished in slice 13, when the
   UI is wired.
10. **`package.py` and `verify.py`:** the ZIP writer, then the verifier's three checks on the
   finished ZIP (the secret-path list with the empty/boolean/`null` exemptions and the URL
   field form, no removed value remaining in the search area, and the exact final-archive
   check with the receiver's limits and 1 GiB ZIP cap) with the injected-failure tests and the
   blocking policy.
11. **Add pyrage, then `crypto.py` and `receivers.py`** (no Qt): `age1...` validation,
    fingerprint, encryption, and the per-user receivers store. The PR records the
    pre-adoption checks. Tests: an encrypt round trip decrypted with the `age` CLI, which CI
    installs, using test-only keys, and a different identity failing to decrypt; fixed
    fingerprint examples that match the shell computation; rejection of SSH, passphrase and
    identity-file input; malformed keys.
12. **Receivers manager:** paste, file, drag and drop, fingerprint check, replace, remove.
    Nothing in the window claims encryption yet, because Run still uses the old exporter.
13. **Wiring and switch-over:** the `jobs` worker that runs the whole pipeline in order (read,
    redact and scrub in memory; package; verify the ZIP; encrypt; publish); the encryption
    UI, which arrives together with the encrypted pipeline: the receiver dropdown and
    "Encrypted for" line, the blocked state with guidance and the timestamp-only `.zip.age`
    name; the manifest's `receiver` field, set from the selected receiver's label and slice 11
    fingerprint; a hidden `--smoke-export` entry point for packaged smoke tests (recipient,
    synthetic fixture and output path as arguments; the CI harness decrypts, never the app);
    the live ciphertext-only check; then deletion of the old redaction module, the second scanner and their tests, and deletion or
    replacement of `backup.py`. The rule version is bumped. The remaining CodeQL alerts close
    here because the flagged code is gone. The Windows packaging job runs the encrypted smoke
    export.
14. **Receiver review skill** (`skills/tempesttrace-review/SKILL.md`, `safe_extract.py` and
    `credential_report.py`; path to be confirmed by Morgan), added after the manifest (slice 9),
    the verifier (slice 10) and the wired pipeline (slice 13) exist. Tests run `safe_extract.py`
    in CI (standard library, `python3 -I`): it refuses an unsafe archive (a `..` member, a
    symlink, a duplicate name, an oversized member), an unknown major `format_version` and a ZIP
    with the wrong member set, all before extracting. A synthetic export produced by the wired
    pipeline, with a planted credential, proves the skill: it decrypts with the `age` CLI,
    extracts under the limits, hands the agent files marked as untrusted, and puts the
    credential report first, reporting the planted credential by file, locator, pattern kind,
    masked prefix and length without printing the value. This slice also extends the existing
    Windows packaging tests to assert that the built artifacts contain nothing from `skills/`,
    and adds the contributor note about manifest and placeholder changes to `AGENTS.md`; the
    skill-update rule starts here.
15. **Sender beta:** gated on slices 2 to 14 passing and on an end-to-end export from the
    reference install with maintainer-owned canary values planted in each known field,
    which must come out redacted. Before a beta is promoted to a full release, Morgan also runs,
    on that beta, a few rounds of collection and analysis on their own setup, which is
    intentionally similar to the sender's: a real export, decrypted and reviewed with the skill,
    with each round's credential-report hits and diagnostic gaps fed back into the rules. Every
    master build still publishes a beta, and the same gate applies to every later promotion.
    Then Morgan creates a key with `age-keygen` and sends the `age1...` key; they compare the
    fingerprint on a call; Morgan asks the sender to run an export and expects the new file;
    Morgan decrypts and reviews it with the skill. The skill's credential report is the check on
    the sender's real export: every hit is confirmed, the credential rotated and a bug filed for
    the rule that missed it. Morgan has an agent re-diagnose the task 101 symptoms as a dry run
    and confirms both camera IDs are present and distinct. Value-free shape reports from the
    sender's install refine the rules. Promotion to stable happens only after that.

Target size: about 600 to 800 lines for redaction, verification and encryption (down from
about 5,600) and about 60 to 100 focused tests (down from about 305). Collection,
redaction, verification and crypto stay independent of Qt.

## Acceptance checks

- The sender can install the NSIS package, launch the app, add a receiver and compare its
  fingerprint, choose or confirm the Dropbox location, and finish without opening a
  terminal or manually creating an archive; the app produces the encrypted file itself.
- The Windows installer supports a clean per-user install, launches the installed app,
  uninstalls only its own files, and never changes OBS, Dropbox or backup outputs.
- A completed output is a single `.zip.age` file named with only a timestamp. Decrypted
  with the standard `age` tool and the receiver's identity, it contains profiles, scene
  collections, relevant logs, `README.txt` and `manifest.json`. Only `age1...` receivers
  are accepted.
- With no receiver configured, Run is blocked and nothing is written to Dropbox.
- Nothing but the finished ciphertext, or its `.incomplete` form, is ever written to the
  Dropbox folder, including on cancel and failure.
- Nothing is written to disk until redaction and the cross-file scrub have finished in
  memory; the per-run staging directory (unique, owner-only) holds only the redacted ZIP and
  its ciphertext, is deleted on success, cancel and failure, and is swept at startup if a
  crash left it behind for more than an hour.
- Keys, certificates and databases are recognized by extension and listed by size only;
  they are never opened or hashed.
- Synthetic stream keys, OAuth tokens, the websocket password and other secret-named
  values are absent from every decrypted file and from UI and application messages, and no
  secret value is recorded in the manifest or README, including from a JSON line in a log,
  `name = value`, a quoted password with spaces, an unquoted password containing `&` or `;`
  and a browser dock URL inside `ExtraBrowserDocks`. Every other OBS setting is unchanged
  after parsing, except the entries in `redactions[]` and the user-name scrub.
- Every URL field and every URL in free text keeps only scheme, host and explicit
  port (the one exception: `file:` URLs keep their path), and no URL keeps its userinfo:
  `https://blerp.com/blah/?token=SOMEKEY`, `https://mfcalerts.com/api/SOMEKEY`, an `rtmp://`
  ingest URL with a key, and a URL with userinfo and a fragment all come out with a `url`
  placeholder after the host, and userinfo becomes a `url` placeholder before the kept `@`.
  A secret-named pair in a log is redacted whatever its value looks like.
- Both same-model camera identifiers in the task 101 fixture survive byte for byte and
  stay distinct.
- Backups (`*.bak`, `*.json.bak`, `*.ini.bak`, `*.json.v1`) are never opened, collected or
  hashed; they appear in the manifest as `backup_excluded` under a sanitized path. Nothing under
  `plugin_config/obs-browser` is ever opened.
- The verifier accepts empty, boolean and `null` values, requires a placeholder where a
  value was removed from a secret path and the stripped form in a URL field, does not block
  on a removed value (such as `password` or `settings`) that equals a manifest key, enum value
  or fixed README wording, and blocks the export when the redactor skips a secret path, its
  ledger misses a placeholder or the ZIP gains a member. The final ZIP's member names and
  bytes match the verified set exactly: `README.txt`, `manifest.json` and the `files[]`
  paths.
- A file that fails to parse or redact is omitted and listed in `omitted[]`, and the run is
  `partial`; a verifier failure or a systemic error blocks the export. The UI, README and
  manifest report the same status and reasons.
- The plugin inventory on Windows lists each plugin file with size, a SHA-256 where the
  allowlist and budget permit and, once `pefile` is approved, any PE version fields; blank
  fields are recorded as blank.
- Other vendors' application data (Lovense and similar) is never read.
- The original OBS tree is byte-for-byte unchanged; the app never terminates OBS.
- **Portable core:** the collection, redaction, URL, manifest, verifier, placeholder,
  crypto and output modules import with no Qt and no Windows-only module, and the whole test
  suite passes on both Linux and Windows CI. The same synthetic fixture tree, collected from a
  directory path, produces the same collected files and redactions on both. The plugin
  inventory's PE fields need `pefile` and are tested against synthetic PE fixtures.
- **Windows only:** the GUI, the NSIS installer, the updater, OBS and Dropbox discovery
  and OBS shape capture are supported on Windows only. The repository contains no Linux
  package definition, Linux packaging job, Linux release asset or non-Windows OBS path
  adapter once slice 2 lands, and `README.md` says what the app actually does.
- Startup and manual update checks honor stable and beta preferences, verify downloads,
  and leave the installed version usable after an update failure.
- A release tag is created only after the Windows build and its NSIS installer smoke test
  pass for that commit; a failed build leaves no tag.
- **Packaging boundary:** the built Windows executable and the NSIS installer contain
  nothing from `skills/`. The Windows packaging tests assert it (slice 14).
- **Receiver skill** (slice 14): against a synthetic export it decrypts with the `age`
  CLI, extracts safely with `safe_extract.py`, refuses unsafe archives and unknown major
  versions, and treats the files as untrusted data. A synthetic export with a planted credential
  is reported first, with file, locator, pattern kind, masked prefix and length, and the value
  is never printed. The skill edits and deletes nothing in the export.
- Each testable behavior has a test written before its implementation; PR CI and all
  required platform smoke tests pass before a beta release is published. The sender beta
  is gated on synthetic fixtures and maintainer-owned canaries (slice 15).
- PRs require green lint and test checks and resolved review threads; Copilot reviews new
  PRs and new pushes; master rejects direct pushes and force pushes. Codecov project and
  patch checks must pass; Dependabot PRs auto-merge after all gates pass.

## Decisions to validate during implementation

Still open:

- Confirm the pyrage pre-adoption checks (slice 11) before the dependency lands, including
  whether the pinned version has a file or stream encryption API.
- Obtain Morgan's explicit approval of `pefile` (slice 7) before it enters any
  requirements file.
- Promote a plugin folder under `%ProgramData%\obs-studio\plugins\` from listed-only to
  collected only after a capture shows a diagnostic configuration file in it. Its
  version fields and hashes are in the inventory either way.
- Decide whether to inventory third-party plugins inside the OBS program directory, and
  how to find that directory (default path, registry, or the running OBS).
- Decide whether to ship a small table of known hashes to versions (obs-multi-rtmp
  releases) so the receiver sees a version rather than a bare hash, and confirm on the
  sender's install that the same plugins lack PE version resources.
- Confirm the sender's OBS is a standard installation, and confirm the Dropbox account and
  actual folder location on their PC before the first real diagnostic run.
- Revisit the 7-day, 20-file log window if the session that matters falls outside it.
- Confirm the proposed skill location `skills/tempesttrace-review/SKILL.md`.

Settled in the design review (2026-12-15), now part of the contract above: backups are
excluded entirely; there is no sender signature in the first release, with safe
extraction and an out-of-band expectation instead; SSH-key receivers are dropped and only
`age1...` keys are accepted; PE reading uses `pefile` (pending approval); TempestTrace has
no receiver mode, and receiving is the `age` CLI plus an in-repo skill that no package
contains; slices merge normally with no switch before the switch-over; TempestTrace the
application is Windows only, with the portable core kept running on Linux for the tests
and the receiver skill, and no Linux GUI, package, OBS path adapter or Linux plugin
version source; the per-file size cap is
64 MiB; the release tag follows the Windows build and installer smoke test.

Settled in the simplification (2026-12-15): redaction is best effort, aimed at Rin's
primary credentials and the obvious patterns; every URL keeps only scheme, host and
port (a `file:` URL keeps its path), with no per-host rules; the sender-side opaque-token
heuristic and its tuning are gone; the verifier checks secret paths and URL fields,
leftover removed values and the final archive, and blocks on failure; detection of what
slips through moves to the receiver skill's credential report.
