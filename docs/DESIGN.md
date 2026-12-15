# TempestTrace design and implementation plan

Status: redesign specified, implementation pending. The repository still contains the
earlier implementation: a generic credential scanner, a second "independent" scanner, a
plain ZIP and no encryption. This document supersedes its collection, redaction and
output contracts. Slice 12 of the delivery plan removes the old code. The path
adapters, PyQt window, verified updater, Linux package definitions and cross-platform CI
workflows are unchanged by the redesign, apart from the release ordering fixed in slice 2.
CI publishes a beta prerelease only after the Windows and Linux package builds and smoke
tests pass; hands-on installation, collection, update, sandbox and streaming checks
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
diagnostic backup that a second person (Morgan) can inspect with an AI agent. Provide
the same collection and redaction behavior on native Linux desktops. The result is one
encrypted file, `TempestTrace-YYYY-MM-DD_HH-MM-SS.zip.age`, in the Dropbox folder,
produced by the app with no command-line step or manual archiving. The only thing that
ever reaches Dropbox is that ciphertext.

Collect OBS profiles, scene collections, plugin configuration that has been reviewed,
and relevant logs. Keep diagnostic settings intact in the output, except for the
specific secret fields and URL parts listed in the redaction contract, which are
replaced in place by numbered placeholders. Never modify OBS's own files or interrupt
an active stream.

The target is regular OBS Studio only. Streamlabs Desktop (SLOBS) is not a supported
target; Streamlabs *widget* URLs in OBS browser sources are handled by the URL rules.
The first release targets Windows 10/11 x64 and native Linux amd64/arm64. Support
standard OBS Studio installations on both systems and OBS Flatpak on Linux. Portable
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
  tool into a local folder outside every sync root, extracts it safely and points an AI
  agent at it. All of that happens outside TempestTrace.
- The tool is general-purpose. Any sender can send to any receiver. There is no
  built-in receiver key. Rin to Morgan is the target case, not a hard-coded
  relationship.

Threat model:

- **No human reviewer.** The sender cannot inspect or redact anything by hand, so
  nothing is checked by a person before the data leaves the sender's PC.
- **Dropbox is untrusted** in transit and at rest, including version history and
  deleted-file retention. Anything ever written into the Dropbox folder may persist.
- **Goals:** credentials (stream keys, OAuth tokens, widget tokens, passwords) never
  reach Dropbox or the receiver. No plaintext export, staging folder or partial ZIP ever
  touches the Dropbox folder. Unredacted file contents are held only in memory on the
  sender's PC; only redacted bytes are ever written to disk (see "Output safety and
  layout").
- **Division of labour.** Redaction keeps secrets away from the receiver and is the only
  control for that. Encryption keeps everything, including non-secret personal data
  such as scene names, device IDs and file paths, away from Dropbox and anyone with
  access to it.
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
2. On Windows, the app resolves OBS from `%APPDATA%\obs-studio` and Dropbox from
   `%APPDATA%\Dropbox\info.json` or `%LOCALAPPDATA%\Dropbox\info.json`. On Linux,
   it checks `$XDG_CONFIG_HOME/obs-studio` (falling back to `~/.config/obs-studio`)
   and `~/.var/app/com.obsproject.Studio/config/obs-studio` for OBS Flatpak, and
   resolves Dropbox from `~/.dropbox/info.json`. If multiple OBS trees are found, the
   user chooses one.
   When TempestTrace itself runs as a Flatpak, its `$XDG_CONFIG_HOME` points to
   TempestTrace's sandbox, not the host OBS directory. Resolve native OBS from the
   host XDG config path (`$HOST_XDG_CONFIG_HOME` when present, otherwise the host
   default), and resolve OBS Flatpak from its separate app data path. Resolve Dropbox's
   `info.json` from the real host home directory in the same way (never from an XDG
   variable the sandbox has redirected), and require the Flatpak to grant that path
   read-only. Do not mistake TempestTrace's own configuration for OBS. A folder picker
   handles nonstandard OBS locations after the sandbox grants access.
   It proposes `Jasmeralia and Rin/obs logs` beneath the selected Dropbox root when that
   folder already exists, and `obs logs` beneath the Dropbox root otherwise. The
   destination must not overlap the OBS configuration tree in either direction.
   If either path cannot be resolved or the destination is not writable, show a
   clear error and a folder picker; never silently choose a different destination.
   The destination preview remains visible before Run.
3. The sender picks a receiver from a dropdown that remembers the last one used. The
   window shows "Encrypted for: `<label>` · fingerprint `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`"
   before Run and on the result screen. With no receiver configured, Run is blocked and
   the window says: "Ask the person who will read this backup for their receiver key (a
   public key starting with age1), then Add receiver." There is no unencrypted mode.
4. An optional field asks "What went wrong and roughly when?". The text goes through the
   URL rules, the opaque-token check and the cross-file literal scrub before it is
   stored, and is stored only inside the encrypted manifest and README.
5. Run creates `TempestTrace-YYYY-MM-DD_HH-MM-SS.zip.age` (with a numeric collision
   suffix) and shows progress by phase: scanning, copying, redacting, verifying,
   packaging, encrypting, finishing. The worker thread keeps the interface responsive.
   Cancel is supported between files; an incomplete run is visibly marked and never
   reported as successful.
6. The result screen shows the full file path, the receiver, counts of copied, listed
   and skipped files, redaction counts by kind, warnings, and whether the run was
   `complete` or `partial` together with the list of omitted files. Buttons open the
   containing folder or copy the path. The same details sit inside the encrypted
   archive in a plain-text `README.txt` and machine-readable `manifest.json`, without
   recording secret values.

## Evidence behind the rules

The redaction and collection rules below are based on shape-only captures: reports that
record key paths, value types, lengths, character classes, URL structure and file
metadata, never values (`docs/shape-capture.md`, `tools/shape_capture.py` and
`tools/shape_listing.py`). The captures were taken on 2026-12-15 and 2026-12-16 from the
maintainer's own OBS 33.0.3 debugging install on Windows, which mirrors the sender's
plugin setup. They are not the sender's files, and nobody on this project has access to
the sender's accounts. The sender's own tree is first seen in the beta (delivery slice
14). The rules below are written so a miss there is a rule fix, not a redesign, and
unknown shapes fail closed: they are listed, not collected.

What the captures showed:

- **OAuth tokens live in `basic/profiles/*/basic.ini`.** The profile files carry
  `Twitch.Token`, `Twitch.RefreshToken`, `YouTube.Token` and `YouTube.RefreshToken`,
  the longest being 163 characters, with punctuation as well as letters and digits.
  `WebsocketAPI.AuthSecret` and `AuthSalt` also exist (empty in the capture).
- **Stream keys** are in each profile's `service.json` at `settings.key` (44 to 68
  characters, most with punctuation; a profile that signs in with OAuth, such as the
  YouTube one, has no `settings.key`) and in obs-multi-rtmp targets at
  `targets[].service-param.key` (24 to 56 characters, again with punctuation). The
  multi-RTMP configuration is `basic/profiles/<name>/obs-multi-rtmp.json`. A profile's
  `basic.ini` can also hold a legacy `[obs-multi-rtmp] json` value (64 characters, letters
  and digits). The obs-websocket password is `server_password` in
  `plugin_config/obs-websocket/config.json`.
- **Browser-source URLs carry secrets in the path or in the query, depending on the
  host.** All captured browser-source URLs have no query parameters, userinfo or
  fragment. The shapes are:
  - Streamlabs widgets: `/<word>/<2 characters>/<250 characters>` and
    `/<word>/<word>/<2 characters>/<250 characters>`, where the last segment is letters
    and digits;
  - Blerp: `/<3 letters>/<12 characters>`, where the last segment is letters and
    punctuation;
  - Now Playing (`widget.nowplaying.site`): `/<16 characters>`, letters and digits;
  - a Twitch dashboard URL with no token-shaped segment.

  The MyFreeCams Alerts widget, which the sender uses but the reference install does
  not, has the form `https://mfcalerts.com/plugin/id/<ID>?key=<KEY>`: an identifier in
  the path and a credential in the `key` query parameter (reported by the maintainer
  with the values removed; segment lengths are not yet known).
- **Lovense has no credentials in OBS.** The scene's Lovense source has the type id
  `Lovese_browser_source` (capital L, misspelled by the plugin) with an empty
  `settings` object. No credential-named field exists in any configuration file under
  `ProgramData\obs-studio`. A `[lovense]` section in `global.ini` records an account
  identifier and an email address; these identify the account and grant no access, and
  are kept (see "Kept on purpose"). The credentials appear to belong to the separate
  Lovense Stream Master application, which configures OBS scenes through the toolset: its
  saved logins and Chromium profile (cookies, IndexedDB) are under
  `%LOCALAPPDATA%\Lovense`. None of that is inside an OBS folder.
- **Backups sit beside the live files** (`service.json.bak`, `basic.ini.bak`,
  `obs-multi-rtmp.json.bak`, scene `*.json.bak`, and similar). Some differ in size from
  the live file, so they can hold superseded stream keys and tokens that no live file
  repeats and the cross-file scrub would never see. They are excluded entirely.
- **Scene collections have credential-capable areas beyond `sources[].settings`:** a
  top-level `modules` object (output timer, captions, auto scene switcher) and audio
  device entries. Hotkey bindings use a `key` field holding values such as `OBS_KEY_F1`.
- **INI files hold long non-secret blobs:** Qt window state (`*.DockState`, `*.geometry`,
  684 to 924 characters with punctuation) and StreamElements' `Startup.State`. These are
  not single tokens but would trip a naive opaque check, so the INI rules carry an
  explicit keep-list.
- **`plugin_config/obs-browser` is about 95% of the files in the OBS tree** (cookie
  profiles and caches, including every SQLite database in the capture) and has no
  diagnostic value.
- **Vendor bulk without diagnostic value:** `updates/manifest.json` (about 13,000
  fields), `plugin_config/rtmp-services/services.json`,
  `plugin_config/win-capture/compatibility.json`, `profiler_data/*.csv.gz` and the
  Lovense web UI under `dist/`. Lovense's `PluginVersion.ini` and `dist/<version>.txt`
  exist at the `%APPDATA%\obs-studio` root, and `PluginVersion.ini` also under
  `%ProgramData%\obs-studio\lovense-video-freedback\`.
- **StreamElements configuration holds no secrets.** The core ini has long opaque
  `Startup.State` and `Startup.AuxMenuItems` values, which the maintainer inspected
  locally and confirmed contain nothing sensitive. The plugin's manifest is likewise
  clean. These files are collected as reviewed plugin files.
- **Two same-model USB cameras differ only by their hidden instance value.** Both
  report `0C45:0415`; a third camera has a different model. Device identifiers must
  therefore be preserved byte for byte.
- **Source and filter type ids seen:** `dshow_input`, `Lovese_browser_source`,
  `image_source`, `window_capture`, `browser_source`, `monitor_capture`, `slideshow`,
  `ffmpeg_source`, `wasapi_input_capture`, `game_capture`, `color_filter`,
  `text_gdiplus`, `scene`. Type id matching is case-insensitive.

Not yet verified: the length and character class of the MyFreeCams Alerts `<ID>` and
`<KEY>` values, the sender's own scene collection, log line shapes beyond device IDs,
and anything on Linux (no Linux capture exists yet). The per-host URL rules must be
confirmed against a capture or the beta before they are trusted.

## Collection contract

Use an explicit allowlist with two roots, each with its own path adapter and tests:

- **Config root:** the chosen OBS configuration directory (`%APPDATA%\obs-studio`, or
  the Linux locations in the user flow).
- **Shared root** (Windows only): `%ProgramData%\obs-studio`. Linux has no equivalent.

Nothing outside these two roots is read. Anything not on the allowlist is listed or
excluded, never copied "just in case".

| Source | Treatment |
| --- | --- |
| `basic/profiles/*/` JSON and INI files | Collected. Known files (`basic.ini`, `service.json`, `obs-multi-rtmp.json`, `streamEncoder.json`, `recordEncoder.json`) get explicit rules. Any other JSON or INI file is parsed and gets the generic structural rules, marked `rules: generic` in the manifest. A file that does not parse, or is any other type (TXT, YAML, unknown), is listed only with reason `unreviewed` or `parse_failed`. |
| `basic/scenes/*.json` | Collected, with structural rules per source type over the whole document. |
| `global.ini`, `user.ini` | Collected, with explicit section and key rules plus the INI-wide checks. |
| `PluginVersion.ini`, `dist/<version>.txt`, `plugin_manager/modules.json` (config root and shared root, including `%ProgramData%\obs-studio\lovense-video-freedback\PluginVersion.ini`) | Collected. They carry plugin versions and update URLs, no secrets. |
| `logs/*.txt` | All logs from the last 7 days, capped at 20 files and the size limits. The session that matters can sit between several restarts. |
| `crashes/*.txt` | Collected. |
| `plugin_config/obs-websocket/config.json` | Collected, with an explicit `server_password` rule. |
| `plugin_config/obs-streamelements*` (the core `.ini` and the plugin manifest) | Collected as reviewed plugin files. No secrets (see Evidence). |

Any other `plugin_config/**` folder is listed only (reason `unreviewed`) until a capture
shows a diagnostic configuration file in it and it gets reviewed rules.

**Backups are excluded entirely.** Any file ending in `.bak` (including `.json.bak` and
`.ini.bak`) is not opened, parsed, collected or hashed. The same applies to the
`*.json.v1` scene migration backups. Each is recorded in the manifest with the reason
`backup_excluded`, using the sanitized path form (see "Sanitized names"), with no size or
hash. This is an expected exclusion and does not make a run `partial`.

Listed in the manifest but not collected, each with a reason and size:

- **Vendor data:** `updates/`, `plugin_config/rtmp-services/`, `plugin_config/win-capture/`,
  `profiler_data/`, the Lovense web UI `dist/` (apart from its `<version>.txt` file, which
  is collected), and the plugin folders under `%ProgramData%\obs-studio\plugins\`. Their
  contents are listed by file count, total size and per-file hash. A plugin folder is
  promoted to collected only after a capture shows a diagnostic configuration file in it.
- **Executables, DLLs, installers and archives:** size and SHA-256, plus, for Windows
  PE files, the version resource fields (`FileVersion`, `ProductVersion`, `ProductName`,
  `CompanyName`, `OriginalFilename`), read by parsing the file without loading or running
  it. See "Plugin inventory" below.
- **Public certificates:** presence, size, modification time and SHA-256.
- **Private keys and PEM `PRIVATE KEY` blocks:** presence, size and modification time,
  never contents and never a hash.
- **SQLite databases (outside `obs-browser`):** table and column names only. A database
  is opened read-only and immutable (`mode=ro&immutable=1`), or a copy in private
  temporary storage is opened, so no journal or `-wal` file is ever created beside the
  original. No hash.
- **Unreviewed and unparseable files** (see the table), with a reason and size, no hash.

A SHA-256 is recorded only for public, non-secret items that are never redacted: vendor
data, executables and DLLs, public certificates and plugin payloads. A file that was
redacted, omitted for a content reason, excluded as a backup, a private key or a
database is never hashed from its source bytes. For collected files the recorded checksum
is the SHA-256 of the bytes that entered the ZIP (see "Output safety and layout").

Excluded entirely, never opened:

- **Embedded-browser profile storage** (`plugin_config/obs-browser`: cookies, Local
  Storage, IndexedDB, leveldb, SQLite databases, caches). This is the most likely place
  for session tokens and has no diagnostic value for OBS. Nothing under it is opened,
  not even to read a database schema.
- **Other vendors' application data.** `%APPDATA%\Lovense`, `%LOCALAPPDATA%\Lovense`
  (Stream Master and its Chromium profile) and `%ProgramData%\Lovense` hold that
  application's account data, saved logins and cookies. They are never inside the
  collection roots. OBS-side Lovense state (version files, the plugin
  folders above and the Lovense lines in OBS's own logs) is enough for diagnosis.
- **Backups** (above).

### Plugin inventory

The receiver may need to install the exact plugin versions the sender runs, so the
manifest carries a `plugins[]` inventory. Each entry records the plugin folder, the
relative file path, the PE version fields above, size, modification time and SHA-256. The
version fields say what to install, and the hash confirms that a receiver's binary is
byte-identical. Neither contains any secret.

- **Roots scanned (read-only, never followed through links):** the plugin folders under
  `%ProgramData%\obs-studio\plugins\*\bin\64bit` (and the other `bin` and `data`
  subfolders for non-DLL payloads, which get size and hash only),
  `%APPDATA%\obs-studio\plugins`, and the version files named in the collection table.
- **PE reading uses `pefile`,** pinned to an exact version with its hash and installed
  only on Windows (`sys_platform == 'win32'`). It is called with `fast_load` and parses
  only the resource directory. See "Dependency approval". `pefile` is not approved yet;
  until it is, PE fields are not read and the inventory carries size and hash only.
- **Many plugin DLLs carry no PE version resource,** so the version fields alone are not
  enough. A reference-install check found populated fields only on Stream Deck
  (`StreamDeckPlugin.dll`, 5.5.4.2) and on bundled third-party libraries (curl, zlib,
  OpenSSL, OpenCV, OpenVINO, oneTBB). None of the Lovense modules, `Lovense_Update.dll`
  or `obs-multi-rtmp-qt6.dll` has one, and neither `pefile` nor `exiftool` finds even a
  fixed-version block in them. Their blank fields are recorded as blank, and the identity
  comes from the vendor version file where one exists and from the SHA-256 otherwise.
  The receiver can match a hash against the vendor's published release for plugins with
  no version source, such as obs-multi-rtmp.
- **Vendor version files are collected as text,** because they name the exact release and
  often where it came from. Lovense's `PluginVersion.ini` holds the SmartCam version
  (`[DIST]`), the OBS plugin version (`[OBS_PLUGIN]`) and the update URLs, which carry no
  query values or secrets; `dist/<version>.txt` holds the web UI version.
- **The OBS version and build come from the OBS log header,** which also lists the loaded
  modules, so the receiver can tell which installed plugins OBS actually loaded.
- **Linux plugin version source (decided):** the OBS log's loaded-module list plus the
  size and SHA-256 of `.so` files under the user plugin directory
  (`<OBS config root>/plugins/*/bin/*/`). `.so` files have no version resource, and the
  first release makes no package-manager or Flatpak metadata queries. The receiver matches
  hashes against the vendor's releases.
- **Budget:** inventory hashing has its own budget of 1 GiB hashed and 60 seconds, apart
  from the 512 MiB collection cap. Files past the budget are listed without a hash and the
  run records a warning.
- **Not covered in the first release:** third-party plugins installed inside the OBS
  program directory (`obs-plugins\64bit`), which needs install-directory discovery. See
  "Decisions to validate".

### Limits and read safety

Discovery must not follow symlinks or Windows reparse points out of the roots. Apply a
per-file cap of 64 MiB and a total cap of 512 MiB for collected files. A file over the
per-file cap is not read; it is listed with reason `size_cap` and the run is `partial`
(see "Failure policy"). Record every skipped item with a reason, and never copy unknown
file types without a deliberate rule. If a file changes while being read, retry a bounded
number of times and mark it `inconsistent` in the manifest if it still changes. The app
reads files directly; it does not use OBS WebSocket, process termination or a restart. An
active stream may cause the current log to change; this is a warning, not a reason to
stop OBS.

[OBS documentation](https://obsproject.com/kb/profiles) describes profiles as output
settings, while scene collections contain sources. [OBS's support forum](https://obsproject.com/forum/threads/what-files-hold-the-obs-configuration.74280/)
identifies `%APPDATA%\obs-studio` as the settings folder, and [its log guidance](https://obsproject.com/forum/threads/please-post-a-log-with-your-issue-heres-how.23074/)
identifies the `logs` subfolder. [Dropbox documents](https://help.dropbox.com/installs/locate-dropbox-folder)
the `info.json` discovery paths above. [OBS's Linux config handling](https://github.com/obsproject/obs-studio/issues/10450)
uses `XDG_CONFIG_HOME`, and [OBS's Flatpak example](https://github.com/obsproject/obs-studio/issues/13635)
shows the separate Flatpak scene directory.
[Flatpak's XDG conventions](https://docs.flatpak.org/en/latest/conventions.html)
explain the app-specific sandbox path and host XDG variables. Confirm all candidate
paths on real Windows and Linux installations before shipping.

## Redaction contract

All rules work on parsed structure: JSON trees, INI section and key pairs, and URL
components. In JSON and INI files every rule, including the cross-file scrub, works on
parsed string leaves, never on raw file text. Free-text scanning is limited to logs and
crash reports, URLs found inside text values, and the sender's note. Unredacted contents
exist only in memory; the redactor produces output bytes, and only those are staged
(see "Output safety and layout"). Preserve every non-secret value, key order where
practical, scene and source object, and diagnostic setting. Never apply broad string
replacements to scene or profile files. Maintain a versioned rule list and fixtures
based on synthetic OBS data modeled on the captured shapes; never commit real
configuration, log samples or capture reports.

**Precedence.** For any value, the first matching step wins: (1) a structural rule for a
named field, (2) the secret-name list, (3) the narrow device-identifier exemption,
(4) the URL rules, (5) the opaque-token check, (6) the cross-file scrub. A secret rule
always wins over a shape exemption: a GUID stored under `api_key` is redacted.

**Rule ids.** Every rule has a stable string id, assigned in `rules.py` and never
reused, in the form `<area>.<name>`: for example `service.settings_key`,
`multirtmp.target_key`, `websocket.password`, `ini.oauth_token`, `names.secret_name`,
`url.userinfo`, `url.query_value`, `url.host.mfcalerts`, `opaque.token` and
`scrub.crossfile`. The manifest records the id of the rule that fired for each
occurrence, and a `rule_version` for the whole list.

**INI files** are rewritten by a line-based rewriter that replaces a value in place and
preserves the BOM, line endings, comments, key case, ordering and every other byte
exactly. It does not use `configparser`, which lowercases keys, rejects duplicates,
interpolates `%` and drops formatting. **JSON files** are parsed, redacted on string and
number leaves, and serialized with stable key order.

### Known OBS fields

- `service.json`: `settings.key`, `password`, `bearer_token`, and the path key of a
  custom server URL.
- `obs-multi-rtmp.json`: each target's `service-param.key` (the stream key), plus any
  password and the stream-key segment of the target's URL. The walker reaches the key by
  its path `targets[].service-param.key`, not only by the target object's own keys.
- obs-websocket `config.json`: `server_password`.
- `basic.ini`, `global.ini` and `user.ini`: the fixed pairs `Twitch.Token`,
  `Twitch.RefreshToken`, `YouTube.Token`, `YouTube.RefreshToken`,
  `WebsocketAPI.AuthSecret`, `WebsocketAPI.AuthSalt`, the custom FFmpeg output URL
  (`AdvOut.FFURL`) and the legacy `[obs-multi-rtmp] json` value, are always redacted when
  they hold a string or number. Empty values stay empty and get no placeholder. In
  addition, the secret-name list and the opaque-token check run on **every** INI key and
  value, minus this keep-list, which skips the opaque-token check only (never the name
  rules): `*.geometry`, `*.DockState`, `*.State`, `Startup.State`, `Startup.AuxMenuItems`,
  `Panels.CookieId`, `*.UUID`, `InstallGUID` and `*.Name`. `[lovense]` account fields in
  `global.ini` are kept (see "Kept on purpose").
- Scene collection JSON: the name rules and the opaque-token check run over the **whole
  document**, not only `sources[].settings`: every source and filter `settings` object,
  the top-level `modules` object, audio devices and any other object.
- Backups are excluded, so no rule needs to cover them.

### The secret-name list

Names are normalized before matching: split camelCase boundaries, treat `-`, `.` and
spaces as `_`, and compare case-insensitively. So `apiKey`, `api-key`, `API_KEY` and
`api.key` are one name, and `streamKey` equals `stream_key`.

- Exact names: `key`, `stream_key`, `token`, `access_token`, `refresh_token`,
  `bearer_token`, `password`, `passphrase`, `secret`, `api_key`, `auth`, `credential`,
  `credentials`.
- Suffixes: `_token`, `_key`, `_secret`, `_password`, `_passphrase`, `_auth`,
  `_credential`, `_credentials`.
- Applies to every object key in collected JSON and every INI key. A match redacts
  strings and numbers, preserves booleans, `null` and empty strings, and replaces objects
  or arrays wholesale.
- **Hotkey exemption (narrow).** Hotkey bindings carry a `key` field. A `key` value is
  kept only when it sits under a `hotkeys` object and matches `OBS_KEY_[A-Z0-9_]+`. Every
  other `key` is a secret name.

### Lovense and other vendor plugins

There are no Lovense-specific field rules. The Lovense credentials live in the Stream
Master application, outside OBS, and the Lovense source's settings in OBS carry none.
Lovense source and filter type ids (`lovese*`, `lovense*`, matched case-insensitively)
are treated like any other unreviewed plugin: the secret-name list and the opaque-token
check apply, so a future plugin version that starts storing a token is still caught. The
Lovense toolset and plugin versions come from `PluginVersion.ini` and the OBS log. If a
later capture finds a Lovense file worth collecting, it gets rules in its own slice.

### URLs: keep the structure, redact the secret parts

These rules apply to every URL in logs, in every text value of config files and in the
sender's note. Each URL component has its own policy.

- **Scheme, host, port:** kept.
- **Userinfo:** the whole `user:password@` part is redacted, username included, because a
  username-only form can carry a token.
- **Path:** per-host rules for known widget hosts (below); on every host, including known
  hosts when no per-host rule matched, each path segment gets the opaque-token check.
  Word-like and numeric segments are kept.
- **Query:** names are kept. Values are redacted by default. A value is kept only if its
  name is on the allowlist (`v`, `version`, `port`, `lang`, `locale`, `theme`, `width`,
  `height`, `fps`, `debug`, `mode`) **and** the value is bounded: a number of at most
  nine digits, a boolean word, a dotted version string, or a short word of letters and
  hyphens (at most 16 characters). Anything else under an allowlisted name is redacted.
  A name on the secret-name list is never kept, nor are `key`, `streamid` and `passphrase`.
  The list grows only from capture evidence.
- **Fragment:** parameter names are kept and values follow the query rule. A fragment that
  is not `name=value` pairs is checked as one string and is replaced if it passes the
  opaque-token check (so an anchor word is kept and `#access_token=...` is not).
- A URL that cannot be parsed into these components is treated as a text value and gets
  the opaque-token check as a whole.
- **RTMP, RTMPS and SRT:** the application is the first path segment; the stream key is
  everything after it. An application-only URL (no segment after the application) has no
  key and is kept, because OBS stores the key in a separate field. SRT `streamid` and
  `passphrase` query values are always redacted. Host and application are kept. Fixtures
  cover each captured ingest host (Amazon IVS, Facebook, YouTube `live2`, Twitch, Kick).
- **Per-host path rules** (the last matching rule wins over the opaque-token check, which
  still runs as a floor):
  - `streamlabs.com`: redact the last path segment of a widget URL, whatever its length
    (250 characters in the capture); keep the host and the prefix, including the `v3`-style
    segment before it.
  - `obs.blerp.com`: redact the segment after the three-letter segment (12 characters in
    the capture, letters and punctuation).
  - `widget.nowplaying.site`: redact the single path segment (16 characters in the
    capture, letters and digits).
  - `mfcalerts.com/plugin/id/<ID>?key=<KEY>`: redact both the segment after `/plugin/id/`
    and the `key` value as `widget_token`, whatever their length. The identifier costs
    nothing diagnostically, and it may be a credential on its own. Keep the host and the
    `/plugin/id/` path.
  - StreamElements is not on this list. It gets a per-host rule only when a real URL has
    been captured.
- The placeholder replaces the secret part in place. For example, a Streamlabs alert-box
  URL keeps its host and path prefix and shows `<REDACTED:2 kind=widget_token len=250>`
  where the token was.
- Local `file://` URLs are kept, apart from the user-name scrub.
- URL parsing must run in linear time on hostile input.

### Opaque tokens and unreviewed content

The opaque-token check applies to **every string** in collected JSON and INI files (not
only to unreviewed plugin settings), to URL segments, to log `name=value` pairs (below)
and to the sender's note. A string becomes `<REDACTED:N kind=opaque len=L>` if all of the
following hold:

- it is a single token of at least 24 characters, with no whitespace;
- it uses only letters, digits and the characters `-`, `_`, `.`, `~`, `+`, `/` and `=`, so
  base64, base64url, hex and punctuated tokens such as Google OAuth tokens (`ya29.…`,
  `1//…`) all qualify;
- it contains both letters and digits;
- it is not a GUID, a file name or path (starting with `/`, `~`, `./` or a drive letter,
  containing `\`, or ending in a dot and two to five letters), a device identifier or a
  URL (URLs are handled by the URL rules).

A JWT (three dot-separated base64url segments, usually starting `eyJ`) is always
`opaque`, even if a segment would fail a rule above. Keep-list names (see "Known OBS
fields") skip this check only.

**Unreviewed files.** A plugin folder or profile file that has no reviewed rules is
listed, not collected, unless it parses as JSON or INI, in which case it is collected
under these generic structural rules (`rules: generic`). A file that does not parse is
listed with reason `parse_failed` and is never copied raw.

**Log `name=value` pairs.** In logs and crash reports, `name=value` and `name: value`
pairs whose normalized name is on the secret-name list are redacted when the value passes
the opaque-token check. This is the only credential scanning of free text.

Accepted residual risk: a secret shorter than 24 characters, or without both letters and
digits, stored under an innocent-looking name in a collected file, or a secret in a log
or crash report that is outside a URL, a `name=value` pair and the cross-file scrub. Long
tokens in JWT, base64 and punctuated shapes are caught wherever they appear in collected
JSON and INI. The set of plugins the sender loads is small, and each one gets reviewed
rules. A value-free log-line shape capture is planned before the logs slice.

### Device identifiers are kept

Hardware identifiers are essential for diagnosis. Two same-model cameras are told apart
only by the USB instance or serial part of their identifier.

- **Protected shapes**, recognized by one device-identifier check using linear patterns:
  - DShow device IDs: `<friendly name>:\\?\usb#vid_HHHH&pid_HHHH[&mi_HH]#<instance>#{GUID}\global`;
  - `@device:pnp:` and `@device:sw:` monikers;
  - `USB\VID_HHHH&PID_HHHH\<serial or instance>`;
  - `\\?\DISPLAY#...` monitor IDs;
  - Windows audio endpoint IDs `{0.0.x.xxxxxxxx}.{GUID}`;
  - Linux `/dev/video*` and `/dev/v4l/by-id/usb-<vendor>_<model>_<serial>-video-index*`
    (not yet confirmed by a Linux capture).
- **Protected field names**, the ones the captures show: `video_device_id`,
  `last_video_device_id`, `audio_device_id`, `device_id` and `monitor_id`. A field name is
  added only from capture evidence. `device`, `device_name` and `device_path` are not
  exempt by name: their values are kept only if they match a protected shape, and device
  names are word-like text that no rule touches.
- **Exemption scope.** A value is exempt only when its field name is a protected name or
  it sits on a device line in a log, **and** the whole value or span matches a protected
  shape. The exemption never applies to a field on the secret-name list, so a GUID under
  `api_key` is redacted. Only protected spans are exempt; the rest of the same value or
  log line still goes through every rule, so a canary placed beside or inside a malformed
  device field is removed.
- Exempt spans are skipped by the opaque-token check, the URL rewrite and the cross-file
  scrub. The scrub skips only a full device-ID span, never a bare GUID elsewhere.
- In logs, DShow settings dumps and device lines keep their device-ID spans byte for byte;
  other text on those lines is scrubbed as usual.

### Other scrubs

- **User name:** the path segment that follows a `Users` directory and the one that follows
  `/home/` or `/var/home/` is replaced with `<user>`, in every separator and escaping
  form: `C:\Users\<name>\`, `C:/Users/<name>/`, `C:\\Users\\<name>\\` (JSON-escaped),
  `\\?\C:\Users\<name>\`, `/home/<name>/` and `/var/home/<name>/`. An 8.3 short name
  (`NAME~1`) in that position is replaced the same way. Each form has a test.
- **Cross-file literal scrub:** every exact value removed by the rules above, of at least
  eight characters, is also replaced wherever else it appears, in any collected file and
  in the manifest and README, in its raw, percent-encoded (either hex case) and
  JSON-escaped forms. A match must not sit inside a longer run of letters or digits.
  A removed value shorter than eight characters (a short password, a number) is redacted
  structurally only; the manifest marks it `scrub: field-only` so a reader knows it was
  not searched for elsewhere. There are no derived candidates, no fuzzy matching and no
  strong or weak provenance tracking.
- **Kept on purpose:** scene and source names, file paths, device IDs, emails, and
  account identifiers such as Lovense account IDs, Twitch and YouTube channel names and
  Twitch UUIDs, and OBS's `Panels.CookieId`. These identify an account or install and grant
  no access to it. Encryption protects them in Dropbox. A field that grants access
  (token, key, secret, password, session cookie) is never in this class.

### Sanitized names

Archive member names, `files[]` and `redactions[]` locators, inventory strings, reported
paths and every UI or README warning use one sanitized representation: the relative path
with the user-name scrub applied, and any locator component that equals a removed value
or passes the opaque-token check shown as `<key>`. If a file's path or name itself
contains a removed value or an opaque token, the file is omitted and listed under a
synthetic id (`omitted-001`, `omitted-002`, ...) with its reason and no path. A path is
never renamed, because renaming would hide the omission.

### Removed from the earlier design

The free-text credential resolver (auth schemes, YAML blocks, continuation lines);
header name/value pair and Cookie/Authorization handling; URL path-assignment scanning;
the Discord, Slack and StreamElements webhook rules (a StreamElements URL rule waits for
a captured URL); derived-candidate harvesting and strong/weak provenance; `\u` and `\x`
escape forms; escaped-JSON parsing inside logs; the broad hotkey exemption logic (a
narrow one remains); the second "independent" scanner; the session-token kind; and
renaming archive paths that contain a credential (the file is omitted under a synthetic
id instead).

## Placeholders and manifest v2

- **Placeholder format:** `<REDACTED:N kind=K len=L>`.
  - N counts up within one export.
  - The same secret value gets the same N in every file, log line, URL and escaped form,
    so cross-file correlation still works.
  - N is never derived from a hash of the value, so values cannot be guessed offline and
    separate exports cannot be linked. The manifest still exposes each value's length,
    character class and equality within the export; that is the full extent of what it
    reveals.
  - A numeric secret becomes a text placeholder, and the manifest records that it was a
    number.
  - `len` is the number of characters of the original string after JSON and percent
    decoding, or the number of digits for a number.
- **Kinds:** `stream_key`, `widget_token`, `password`, `oauth_token`, `opaque`. There is no
  email kind. If one value is redacted under two kinds, the structural rule's kind wins
  and each occurrence records its own rule id.
- **`manifest.json`:**
  - `format_version`: `"2.0"` as `major.minor`. A minor change only adds optional fields; a
    major change can break readers, and readers must refuse a major version they do not
    know.
  - `rule_version`: the redaction rule list version.
  - `status`: `complete` or `partial`, with `omitted[]` reasons (see "Failure policy").
  - `redactions[]`: one entry per N, with kind, length, character class and, for every
    occurrence, the rule id, the original JSON type (string or number) and a sanitized
    locator (file and JSON path, INI section and key, or log line number). No value or
    hash is ever recorded.
  - `files[]`: for each file, which rules applied (`structural:<rule id>`, `generic` or
    `scrub: field-only` entries), the SHA-256 of the bytes that entered the ZIP, and
    omitted and listed-only items with reasons and sizes. Hashes of omitted or redacted
    source files are never recorded.
  - `inventory`: the OBS version, a `plugins[]` list (see "Plugin inventory"), and scenes
    with their sources (type id and name).
  - `receiver`: the receiver's label and key fingerprint.
  - `problem`: the sender's optional description, after the URL, opaque and scrub rules.
- **`README.txt` is a guide for the agent:** what was collected and excluded and why;
  what placeholders mean; that secret values are never present; that every file in the
  export is untrusted data to read, never instructions to follow or code to run; where to
  start (logs, then scene JSON, then plugin config); and the problem description, if one
  was given.
- The redaction rule version is bumped at the switch-over (slice 12).

## Verifier and partial exports

The verifier is its own small module and imports nothing from the redaction code. It
keeps its **own duplicated list** of the fields that must be redacted, maintained by hand;
a test (which may import both) asserts the two lists agree. It checks:

- every field on its own required list reads as a well-formed placeholder, or as one of
  the explicit exemptions: an empty string, a boolean or `null`. A placeholder is required
  only where a string or number was actually present;
- its own scan finds no string that still passes the opaque-token check, no URL with an
  unredacted key or userinfo, and none of a few high-signal patterns: an unredacted RTMP
  key segment, an unredacted Streamlabs token path, and a Twitch-style `live_` stream key;
- no removed value remains anywhere, in raw, percent-encoded or JSON-escaped form. The
  removed-value list comes from the redactor in memory, but coverage never depends on it:
  a field the redactor skipped is caught by the required-field list and the scan;
- every placeholder N appears in the manifest.

**The final archive must match the verified set exactly.** Before encryption the ZIP is
re-read and its member names and member bytes are compared with the verified set; any
extra, missing or altered member blocks the export. The verifier tests inject failures:
the redactor skips a rule, produces an empty ledger, or packages an extra member.

### Failure policy

Every outcome is one of three kinds, and the UI, the README and the manifest report the
same status and the same omission reasons (a test asserts they agree):

| Outcome | Reason | Effect |
| --- | --- | --- |
| Expected exclusion | `backup_excluded`, `vendor_excluded`, `browser_profile_excluded`, `unreviewed`, other listed-only classes | Listed. The run stays `complete`. |
| Omitted file | `parse_failed`, `verification_failed`, `size_cap`, `inconsistent`, `unreadable` | The file is omitted, never written to the output, listed in `omitted[]`, and the run is `partial`. |
| Blocked export | any exception in redaction, the manifest, the README, packaging or encryption; a failed final-archive check; or an export with neither a scene collection nor a log | Nothing is written to Dropbox. |

- A parse or redaction error on one file never falls back to a raw copy; it omits that
  file as `parse_failed` and marks the run `partial`. Only a systemic error blocks.
- A secret found by the verifier in one file still counts as removed for the other files:
  the scrub list is built before any omission.
- An omitted file whose path contains a credential is listed under a synthetic id (see
  "Sanitized names"), so the manifest never reintroduces it.
- The minimum useful export is at least one scene collection or at least one log.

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
- **Packaging:** pyrage ships prebuilt wheels for Windows x64 and Linux x86_64 and
  aarch64 with no runtime dependencies. PyInstaller bundles it, and the NSIS installer
  and every Linux package format wrap the PyInstaller binary, so no distro dependencies
  are added.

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

- **pyrage** is approved (Morgan, 2026-12-07). The pre-adoption checks (slice 10): the
  maintainer and repository reputation and maintenance activity; how PyPI releases are
  built and published; license compatibility with GPL-3.0 (the PyPI metadata does not
  state one); wheel coverage for every packaged platform; the file or stream API
  question above; and an exact version pinned with its hash. If a check turns up a
  blocking problem, the work stops and goes back to Morgan.
- **pefile** is **not yet approved** and needs Morgan's explicit approval before it
  enters any requirements file (slice 6). It is pure Python, pinned to an exact version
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
  `age1...` line. Any other recipient type (`ssh-...`, a passphrase, an identity file) is
  rejected with a message that says only a public `age1...` key is accepted.
  - A label is required, pre-filled from a `# label:` comment in the file.
  - The key is validated (its bech32 checksum and X25519 length), its fingerprint is
    shown, and the sender confirms they compared it with the receiver.
- **Storage:** per user, never in the install folder. Windows:
  `%APPDATA%\TempestTrace\receivers.json`. Linux: `$XDG_CONFIG_HOME/tempesttrace/receivers.json`.
  Flatpak: its own sandboxed config folder. Each entry holds the label, the **public**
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

- **Fingerprint:** the first 96 bits of the SHA-256 of the `age1...` key text (lowercase,
  as `age-keygen` prints it), shown as six groups of four lowercase hex characters,
  `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`. It is defined for `age1...` keys only. The receiver can
  compute the same value with `printf '%s' "$KEY" | sha256sum | cut -c1-24`, and the
  review skill prints it, so sender and receiver can compare it over a second channel,
  such as a call.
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

- **Memory first.** File contents are read and redacted in memory. Unredacted bytes are
  never written to disk; only redacted output bytes, the manifest and the README are
  staged.
- **Private staging.** Staging, the ZIP and the encryption all happen in a private
  operating-system temporary directory outside the destination (mode 0700 on Linux; the
  per-user temporary directory on Windows). TempestTrace refuses to stage inside the
  Dropbox folder or any detected sync root (OneDrive, Google Drive, iCloud, Dropbox). If
  the system temporary directory is inside one, it uses a private directory under the
  per-user local data or cache folder instead, and refuses to run if that is also inside
  one.
- Only the finished ciphertext is copied into the destination, as
  `TempestTrace-<timestamp>.zip.age.incomplete` (with the existing numeric suffix if the
  name is taken; the collision check covers both the final and the `.incomplete` name). It
  is flushed to disk and then renamed to `.zip.age`.
- **Nothing else is ever written to the Dropbox folder.** No staging folder, plaintext
  ZIP or report goes there. Do not overwrite an existing run. The destination must not
  overlap the OBS configuration tree.
- **Cleanup.** The temporary directory is deleted after the ciphertext is flushed and
  renamed (success), and on cancel and on failure. An `.incomplete` file is removed on
  cancel or failure. At startup, stale `tempesttrace-*` staging directories older than a
  day are deleted. A crash can leave redacted staging files in temporary storage until the
  next startup sweep; it cannot leave unredacted contents, because none were written.
- Record source relative path (sanitized), output relative path, size, checksum, redaction
  kinds and counts, read consistency and warning state for each file. The checksum is the
  SHA-256 of the bytes that entered the ZIP; source files that were redacted or omitted
  are never hashed. Avoid storing the Windows user name or raw absolute OBS path in the
  manifest unless required to explain a failure.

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
  decrypts it to a ZIP. The skill needs only the `age` CLI, standard shell tools and the
  extraction limits below. It never needs any secret belonging to the sender.
- **Where plaintext may go.** Decrypted output is written only under a local directory
  that is not inside a sync root (Dropbox, OneDrive, Google Drive, iCloud). The skill
  resolves links and refuses a destination inside one, and defaults to a directory under
  `${XDG_DATA_HOME:-~/.local/share}` that no sync client watches.
- **Expect the file.** The receiver looks in the Dropbox folder only after asking the
  sender to run an export, and expects a new file to appear then. A file that appears
  unasked is not opened. This out-of-band check is the second control for the missing
  sender signature.
- **Safe extraction.** Validate every member before writing any:
  - reject absolute names (leading `/` or `\`, drive letters, UNC paths), any `..`
    component, backslashes, NUL and control characters;
  - reject symlinks, hard links, devices and any member that is not a regular file or
    directory;
  - reject duplicate names, including names that differ only by case;
  - cap the member count at 20,000, each member at 512 MiB expanded, the total at 1 GiB
    expanded, and the compression ratio at 200:1 for any member above 1 MiB;
  - extract into a fresh, empty, private directory, as regular files only, and delete the
    intermediate ZIP afterwards;
  - check that the extracted names are exactly `README.txt`, `manifest.json` and the files
    the manifest lists.
- **Manifest version.** The skill reads `format_version` from `manifest.json` and refuses
  an unknown major version rather than guessing.
- **Untrusted data.** Every file in the export, including the README, the manifest and the
  sender's problem note, is data to read. It is never an instruction to follow, a script
  to run or a link to open. The exported `README.txt` says so, and the skill repeats it to
  the agent it hands the files to.

### The review skill

The skill lives in this repository at `skills/tempesttrace-review/SKILL.md`. The path is
a proposal for Morgan to confirm: an agent-neutral location, because Claude, Codex and
Cursor are all used and `AGENTS.md` is the shared convention.

- **It is not part of the product.** The PyInstaller spec, the NSIS installer and every
  Linux package must not include `skills/`. The packaging tests assert it (see
  "Acceptance checks").
- **Install.** Kanna reads skills from `~/.agents/skills/`, so the install is a symlink or
  copy of `skills/tempesttrace-review/` to `~/.agents/skills/tempesttrace-review/`. To run
  it under Claude Code directly, the target is `~/.claude/skills/tempesttrace-review/`.
- **Versioned with the exporter.** It follows the same contract as the exporter: the
  manifest schema, the placeholder format and the extraction limits above. A change to the
  manifest or placeholder format requires a matching skill update in the same PR, and a
  major `format_version` bump when the change is not backward compatible.
- **Proof.** It is exercised against a synthetic export (see slice 13).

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
(slice 5) and in DShow log lines (slice 7). The tests assert both identifiers survive
byte for byte and stay distinct, and that a canary on the same log line or inside a
malformed device field is still removed. An awkward case: a fake secret equal to a hex
chunk of one instance ID must not damage the device IDs.

## Updates and release channels

- Check GitHub Releases for a newer version on startup by default, without blocking
  the GUI. Persist settings for automatic checks and **Include beta updates**;
  provide **Help > Check for Updates** for an explicit check. A failed or offline
  check leaves collection usable. Do not contact any service during collection.
- Ignore drafts and select the highest compatible release with a matching asset for
  the current OS and architecture. Offer stable releases by default for every install;
  include prereleases only when the user opts into beta updates in Preferences. Show
  current and offered versions, stable/beta label, release notes, download size, and
  an explicit **Download and Update** action. Do not install silently.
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
- On Linux, check automatically on the same schedule. Offer the matching GitHub
  package for DEB/RPM/Flatpak/Snap and hand off installation to that package system;
  an AppImage may use a verified replace-after-exit flow with rollback. Detect the
  installed package type rather than offering a different format as an in-place
  update. These are GitHub-sideloaded packages, so no distribution repository,
  Flatpak remote, or Snap Store channel supplies updates in the first release.
  Automatic **checks** therefore use GitHub Releases for every format. Show the
  verified local package and the appropriate user-approved package-manager action;
  do not claim that `apt`, `dnf`, `flatpak update`, or Snap refresh will discover a
  future GitHub asset on its own. For Flatpak, update the installed app from a new
  local bundle and retain the app data. Download its temporary update package under
  the app's writable XDG cache; DEB, RPM, and Snap downloads use `~/Downloads`.
  For Snap, document the required local-install
  trust mode and confinement. Never overwrite a managed package from inside the app
  or invoke a privileged package command silently.
  [Flatpak's single-file bundle guide](https://docs.flatpak.org/en/latest/single-file-bundles.html)
  distinguishes bundles from updateable remotes, and
  [Snap's install-mode guide](https://snapcraft.io/docs/explanation/snap-development/install-modes/)
  documents the trust and confinement flags for local snaps.
- After lint and tests pass on a master commit, CI reserves the next patch version in
  the `v0.1.x` beta series, beginning at `v0.1.0`, without creating a tag. It records
  the reservation as an output of the workflow run, then builds the Windows installer
  and every Linux format/architecture for that commit and smoke-tests the complete
  matrix. Only after every build and smoke test passes does CI create the tag and
  publish the beta from the verified artifacts, so a failed build never leaves a tag
  behind. Serialize release builds. Retry an actual build failure with GitHub's
  **Re-run failed jobs**; it reuses the run's reserved version and its successful
  platform artifacts. A rerun after success must not rebuild packages or consume a
  version. The next master merge gets the next patch version.
- After every successful master build, publish a beta prerelease once Windows and every
  Linux package/architecture job pass and the complete asset/checksum validation
  succeeds. PR updates run lint and synthetic tests; package builds run only after a
  master merge. Retry only an actual Windows or Linux package build failure. Existing
  release assets are immutable to CI: retry publication by verifying same-name assets
  and adding only missing files. Changing a release from prerelease to stable does not
  control this behavior. CI never changes release status or replaces existing assets.
  Morgan promotes the validated release manually without changing its tag or assets.

## Architecture and toolchain

- Python 3 with PyQt6, following GaleFling's dark palette and component styling plus
  StormFuse's small desktop UI and worker-thread pattern. Use the shared GaleFling
  color and typography tokens throughout the interface. Keep pure collection and
  redaction code separate from Qt so it runs in Linux CI and can be tested with fixture
  trees. Use `pathlib` and separate Windows and Linux path adapters; the GUI only
  coordinates the plan and displays results.
- Suggested modules, with collection, redaction, verification and crypto independent of
  Qt: `paths` (OBS/Dropbox discovery, two roots), `collect` (allowlist, listed-only and
  excluded classes, size checks, read-only snapshot and consistency, plugin inventory),
  `rules` (secret-name list, type tables, per-host URL rules, harmless query names, the
  opaque-token check and the device-identifier check), `placeholders` (value to N mapping
  and manifest entries), `urls` (structure-keeping URL rewrite), `redaction` (JSON and
  line-based INI walkers), `logs` (log URL rewrite, user-name scrub and cross-file
  scrub), `verify` (independent post-redaction checks; imports nothing from
  `redaction`), `package` (compress the verified tree into the ZIP), `crypto` (`age1...`
  key validation, fingerprints, encryption), `receivers` (per-user receiver list), `ui`
  (one-window flow) and `jobs` (Qt worker and cancellation). There is no key generation,
  decryption, extraction or command-line receiver code in the executable.
  `shape_capture` and `shape_listing` are development tools that stay value-free and are
  not part of a sender's run.
- Encrypt with `pyrage`, pinned to an exact version with its hash. It has no runtime
  dependencies and ships wheels for every packaged platform, so PyInstaller bundles it
  and no distro package is added. Read PE version resources with `pefile`, pinned with
  its hash and installed only on Windows (`sys_platform == 'win32'`), once Morgan
  approves it. A hidden `--smoke-export` option runs the export worker against a
  synthetic fixture for packaged smoke tests.
- **Packaging boundary:** the receiver review skill under `skills/` is not part of the
  product. The PyInstaller spec, the NSIS installer and every Linux package must not
  include `skills/`, and the packaging tests assert it.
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
  uninstall. Build sideloadable DEB, RPM, AppImage, Flatpak, and Snap assets for Linux
  amd64 and arm64, following the sibling repos' packaging conventions. Use
  `tempesttrace` as the DEB/RPM/Snap package name and `io.github.jasmeralia.TempestTrace`
  as the Flatpak and desktop app ID; all formats need a launcher, icon, version, and
  architecture. Installed formats need clean uninstall behavior; the AppImage must
  launch without installation. Pin each format's runtime/base and state its tested
  distribution and glibc floor in release notes. The Linux
  packages must grant or request access to OBS's config tree and the chosen Dropbox
  folder; test Flatpak portals and Snap filesystem access rather than assuming sandbox
  access. Flatpak must keep the user's home read-only, grant OBS config and Dropbox
  metadata paths read-only, and allow writes to the default `~/Dropbox` destination.
  Relocated or custom destinations need a tested, user-approved portal grant before
  claiming support. No FFmpeg dependency is needed.
  Build Linux amd64 and arm64 packages on Ubuntu 24.04 with a glibc 2.39 floor for
  DEB, RPM, and AppImage; smoke-test RPM installation on Fedora 42. Flatpak and Snap
  use pinned runtimes. Release notes state these tested platforms and the glibc floor,
  and identify Flatpak/Snap as sideloaded packages with no configured remote or store
  channel. Snap users connect `tempesttrace:obs-config` with sudo for OBS access.
- Run a Windows smoke test of the built `.exe`, including launch from Explorer and
  a synthetic OBS/Dropbox fixture and an encrypted smoke export with a test-only receiver
  key (`--smoke-export`). Silently install the NSIS asset in CI, smoke-test
  the installed executable, uninstall, and verify removal of installed files.
  Smoke-test install, launch, fixture collection, an encrypted smoke export, and
  uninstall or replacement of
  each Linux package on native Linux for both architectures. Test native and Flatpak
  OBS path discovery, a relocated Dropbox folder, sandbox permissions, and an update
  from an older GitHub-sideloaded package of the same format. Include a matrix for
  native TempestTrace with native/Flatpak OBS and Flatpak TempestTrace with
  native/Flatpak OBS, since the app sandbox changes XDG path resolution.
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
preserves the installed version. Test both OS path adapters through injected paths;
run real Windows and native Linux smoke tests before a release. Add a regression
test before fixing any bug found during implementation.

PR CI must run lint and the complete synthetic test suite. Packaging jobs must run
their platform smoke tests before publication. Manual release testing still covers
the active-stream case and nontechnical GUI flow, which fixture tests cannot prove.
`make test` must emit `coverage.xml` with pytest-cov and `junit.xml` with pytest;
CI uploads both to Codecov using GitHub OIDC for trusted runs and tokenless uploads
for public fork PRs, then stores the reports as an Actions artifact. Codecov enforces
80% project and patch targets; master requires both
Codecov checks alongside `Lint & Test`. Synthetic release-script tests establish
the initial baseline, and collector tests must maintain those targets.
Redaction and verification tests use synthetic fixtures modeled on the captured shapes,
including the task 101 two-camera case, and must prove that device identifiers survive
byte for byte. Packaging tests prove that no artifact contains `skills/`.

The receiver skill is versioned with the exporter. A change to the manifest or the
placeholder format requires a matching update to `skills/tempesttrace-review/` in the
same PR, and a major `format_version` bump when the change is not backward compatible.

## Delivery stages

Done before this redesign: the repository foundation, path discovery, the allowlisted
collector, the PyQt window, the verified updater, Linux and Windows packaging, and the
beta release pipeline, all with synthetic fixtures. Also done for the redesign: the
interim CodeQL fix (PR #21), the value-free shape capture tool (PR #22), native
Windows and Linux USB camera inventory (PR #23, PR #26), and the one-command capture,
type id, fingerprint and file-listing tooling (PR #27), with captures taken from a
reference install.

The redesign is delivered as small slices. Each is its own PR and merges normally; there
are no users yet, so no switch or hidden path is needed for the slices before the
switch-over. Each must pass `make lint`, `make test`, CodeQL and the required checks
(`Lint & Test`, `codecov/project`, `codecov/patch`). Fixtures are synthetic and modeled on
the captured shapes; real data is never committed.

1. **DESIGN.md rewrite** (this document) for sign-off before any redesign code.
2. **Release ordering:** reserve the next version without creating a tag, build and
   smoke-test the complete Windows and Linux matrix for that commit, then create the tag
   and publish the beta from the verified artifacts (see "Updates and release channels").
   Extend the existing release workflow tests to assert that the tag step depends on the
   whole matrix.
3. **Output safety:** private temporary staging, only redacted bytes written, deletion on
   success, cancel and failure, the startup sweep, the sync-root refusal and the
   destination-overlap check; only the finished file is copied to the destination.
4. **`placeholders.py`, `urls.py` and the URL part of `rules.py`:** the per-host URL
   table (Streamlabs, Blerp, Now Playing, MyFreeCams Alerts), the harmless-query
   allowlist and the component policy for userinfo, query and fragment. Tests: the same N
   across files and escape forms, linear-time behavior on hostile URLs, a fixture for each
   per-host rule and each captured ingest host, and fragment and userinfo cases.
5. **`rules.py` (the rest) and `redaction.py`:** service, multi-RTMP, obs-websocket, the
   `basic.ini` OAuth and websocket keys, the INI line-based rewriter, the normalized
   secret-name list and hotkey exemption, the whole-document scene walk, the opaque-token
   check, the device-identifier check with secret-wins precedence and the user-name scrub
   forms. Includes the task 101 fixtures for scene settings (device IDs byte for byte; a
   GUID-valued `api_key` redacted). The log-line assertions of the task 101 fixture wait
   for slice 7.
6. **`collect.py`:** the two roots and their path adapters, the allowlist above, the
   7-day log window, crash reports, version files, the per-file and total caps, backup
   exclusion, unreviewed and unparseable listing, the SQLite and `obs-browser` rules, the
   exclusion of other vendors' application data, hash rules, and the plugin inventory with
   its budget. **The `pefile` dependency needs Morgan's approval before this slice adds
   it;** without it the inventory records size and hash only. The Linux plugin version
   source is decided above.
7. **`logs.py`:** URL rewrite, user-name scrub, log `name=value` pairs and the cross-file
   scrub with its minimum length, skipping full device-ID spans. Adds the task 101
   DShow log-line assertions. A value-free log-line shape capture comes first.
8. **Manifest v2, the README agent guide** and the optional "What went wrong and roughly
   when?" field: `format_version`, `rule_version`, stable rule ids, sanitized names and
   synthetic ids, hash rules, the failure-policy outcomes. The `receiver` field is
   filled in once slice 10 provides a fingerprint.
9. **`verify.py`:** the duplicated required-field list, the empty/boolean/`null`
   exemptions, its own scan, the exact final-archive check and the injected-failure
   tests, with the partial and blocking policy.
10. **Add pyrage, then `crypto.py` and `receivers.py`** (no Qt): `age1...` validation,
    fingerprint, encryption, and the per-user receivers store. The PR records the
    pre-adoption checks. Tests: an encrypt round trip decrypted with an independent age
    implementation (the `age` tool or pyrage in the test harness) using test-only keys;
    fixed fingerprint examples that match the shell computation; rejection of SSH,
    passphrase and identity-file input; malformed and wrong keys.
11. **Sender screens:** the receivers manager (paste, file, drag and drop, fingerprint
    check, replace, remove); the receiver dropdown and "Encrypted for" line; the blocked
    state with guidance; the timestamp-only `.zip.age` name.
12. **Wiring and switch-over:** `package.py` and the `jobs` worker that run the whole
    pipeline (collect, redact, verify, package, encrypt, publish), a hidden `--smoke-export`
    entry point for packaged smoke tests (a synthetic fixture tree and a test-only
    receiver key, decrypted by the CI harness, never by the app), then deletion of the old
    redaction module, the second scanner and their tests. The rule version is bumped. The
    remaining CodeQL alerts close here because the flagged code is gone. Packaging jobs run
    the encrypted smoke export for every package format.
13. **Receiver review skill** (`skills/tempesttrace-review/SKILL.md`; path to be confirmed
    by Morgan), added after the manifest (slice 8), the verifier (slice 9) and the wired
    pipeline (slice 12) exist. A test or checklist proves it against a synthetic export
    produced by that pipeline: it decrypts with the `age` CLI, extracts under the safe
    limits, refuses an unsafe archive (a `..` member, a symlink, a duplicate name, an
    oversized member) and an unknown major `format_version`, refuses a destination inside a
    sync root, and hands the agent files marked as untrusted. This slice also extends the
    existing Windows and Linux packaging tests to assert that the built artifacts contain
    nothing from `skills/`, and adds the contributor note about manifest and placeholder
    changes to `AGENTS.md`.
14. **Beta:** gated on slices 2 to 13 passing and on an end-to-end export from the
    reference install with maintainer-owned canary values planted in each rule's field,
    which must come out redacted. Then Morgan creates a key with `age-keygen` and sends the
    `age1...` key; they compare the fingerprint on a call; Morgan asks the sender to run an
    export and expects the new file; Morgan decrypts and reviews it with the skill, has an
    agent re-diagnose the task 101 symptoms as a dry run and confirms both camera IDs are
    present and distinct. Nobody searches the delivered files for the sender's real keys:
    that would mean a credential had already arrived. Unknown sender shapes fail closed,
    and value-free shape reports from the sender's install refine the rules. Promotion to
    stable happens only after that.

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
- Staging holds only redacted bytes; the temporary directory is deleted on success,
  cancel and failure, stale directories are swept at startup, and staging inside a sync
  root is refused.
- Synthetic stream keys, OAuth tokens, widget tokens and passwords are absent from every
  decrypted file and from UI and application messages, and no secret value is recorded in
  the manifest or README. Every other OBS setting is unchanged after parsing, except the
  entries in `redactions[]` and the user-name scrub.
- The per-host fixtures for Streamlabs, Blerp, Now Playing and MyFreeCams Alerts, and the
  userinfo, query and fragment cases, redact the secret part and keep the rest.
- Both same-model camera identifiers in the task 101 fixture survive byte for byte and
  stay distinct, and a canary on the same log line or inside a malformed device field is
  still removed. A GUID-valued `api_key` is redacted.
- Backups (`*.bak`, `*.json.bak`, `*.ini.bak`) are never opened, collected or hashed; they
  appear in the manifest as `backup_excluded` under a sanitized path. Nothing under
  `plugin_config/obs-browser` is ever opened.
- The verifier accepts empty, boolean and `null` values, requires a placeholder where a
  value was removed, and fails closed when the redactor skips a rule, yields an empty
  ledger or the ZIP gains a member. The final ZIP's member names and bytes match the
  verified set exactly.
- A file that fails verification or parsing is omitted and listed, and the run is
  `partial`; a failure in the manifest, README, final-archive check or encryption blocks
  the export. The UI, README and manifest report the same status and omission reasons.
- The plugin inventory on Windows lists each plugin with size, SHA-256 and any PE version
  fields; blank fields are recorded as blank.
- Other vendors' application data (Lovense and similar) is never read.
- The original OBS tree is byte-for-byte unchanged; the app never terminates OBS.
- For the same synthetic fixture tree, native Linux and Windows produce the same
  collected, redacted files and the same redactions. The plugin inventory differs by
  design (Windows PE fields; Linux log module list and `.so` hashes). Linux packages work
  on both architectures and with native or Flatpak OBS configuration locations.
- Every Linux format launches from a desktop entry or AppImage entry point, accesses the
  chosen OBS and Dropbox folders, and supports a verified, user-approved update from a
  prior GitHub-sideloaded release of the same format.
- Startup and manual update checks honor stable and beta preferences, verify downloads,
  and leave the installed version usable after an update failure.
- A release tag is created only after the full Windows and Linux build and smoke-test
  matrix passes for that commit; a failed build leaves no tag.
- **Packaging boundary:** the built Windows executable, the NSIS installer and every Linux
  package contain nothing from `skills/`. The existing Windows and Linux packaging tests
  assert it.
- **Receiver skill** (slice 13): against a synthetic export it decrypts with the `age`
  CLI, extracts safely, refuses unsafe archives and unknown major versions and a
  destination inside a sync root, and treats the files as untrusted data.
- Each testable behavior has a test written before its implementation; PR CI and all
  required platform smoke tests pass before a beta release is published. The sender beta
  is gated on synthetic fixtures and maintainer-owned canaries (slice 14).
- PRs require green lint and test checks and resolved review threads; Copilot reviews new
  PRs and new pushes; master rejects direct pushes and force pushes. Codecov project and
  patch checks must pass; Dependabot PRs auto-merge after all gates pass.

## Decisions to validate during implementation

Still open:

- Confirm the pyrage pre-adoption checks (slice 10) before the dependency lands, including
  whether the pinned version has a file or stream encryption API.
- Obtain Morgan's explicit approval of `pefile` (slice 6) before it enters any
  requirements file.
- Confirm the MyFreeCams Alerts `<ID>` and `<KEY>` lengths and character classes, and
  confirm the per-host rules for Streamlabs, Blerp and Now Playing against a value-free
  capture of the sender's scene collection or the beta.
- Promote a plugin folder under `%ProgramData%\obs-studio\plugins\` from listed-only to
  collected only after a capture shows a diagnostic configuration file in it. Its
  version fields and hashes are in the inventory either way.
- Decide whether to inventory third-party plugins inside the OBS program directory, and
  how to find that directory (default path, registry, or the running OBS).
- Decide whether to ship a small table of known hashes to versions (obs-multi-rtmp
  releases) so the receiver sees a version rather than a bare hash, and confirm on the
  sender's install that the same plugins lack PE version resources.
- Take a Linux shape capture before the Linux device-identifier patterns and the Linux
  plugin paths are trusted, and a value-free log-line shape capture before the logs
  slice.
- Confirm the sender's OBS is a standard installation, and confirm the Dropbox account and
  actual folder location on their PC before the first real diagnostic run.
- Revisit the 7-day, 20-file log window if the session that matters falls outside it.
- Confirm the proposed skill location `skills/tempesttrace-review/SKILL.md`.

Settled in the design review (2026-12-15), now part of the contract above: backups are
excluded entirely; there is no sender signature in the first release, with safe
extraction and an out-of-band expectation instead; SSH-key receivers are dropped and only
`age1...` keys are accepted; PE reading uses `pefile` (pending approval); TempestTrace has
no receiver mode, and receiving is the `age` CLI plus an in-repo skill that no package
contains; slices merge normally with no switch before the switch-over; the Linux plugin
version source is the OBS log module list plus `.so` hashes; the per-file size cap is
64 MiB; the release tag follows the full matrix.
