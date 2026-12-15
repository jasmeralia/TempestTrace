# TempestTrace design and implementation plan

Status: redesign specified, implementation pending. The repository still contains the
earlier implementation: a generic credential scanner, a second "independent" scanner, a
plain ZIP and no encryption. This document supersedes its collection, redaction and
output contracts. Slice 13 of the delivery plan removes the old code. The path
adapters, PyQt window, verified updater, Linux package definitions and cross-platform CI
workflows are unchanged by the redesign. CI publishes a beta prerelease only after the
Windows and Linux package builds and smoke tests pass; hands-on installation,
collection, update, sandbox and streaming checks validate that beta before Morgan
promotes it to stable.
Source tasks: Odoo project.task 583, "Build TempestTrace: Safe OBS Diagnostic Backup,"
and project.task 706, "Simplify redaction to structural rules and encrypt exports with
age." Task 706 carries the problem analysis, the decision log and the original design
plan this document is derived from.

## Goal and boundaries

Give a streamer (Rin) a Windows NSIS installer for an app that creates an OBS
diagnostic backup that a second person (Morgan) can inspect with an AI agent. Provide
the same collection and redaction behavior on native Linux desktops. The result is one
encrypted file, `TempestTrace-YYYY-MM-DD_HH-MM-SS.zip.age`, under
`Dropbox/Jasmeralia and Rin/obs logs/`, produced by the app with no command-line step
or manual archiving. The only thing that ever reaches Dropbox is that ciphertext.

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
- **Receiver** (for example Morgan): decrypts the file into a local folder outside
  Dropbox, then points an AI agent at it to diagnose the reported problem.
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
  touches the Dropbox folder.
- **Division of labour.** Redaction keeps secrets away from the receiver and is the only
  control for that. Encryption keeps everything, including non-secret personal data
  such as scene names, device IDs and file paths, away from Dropbox and anyone with
  access to it.
- **Out of scope:** a compromised sender or receiver machine, including tampering with
  stored receiver keys.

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
   resolves Dropbox from
   `~/.dropbox/info.json`. If multiple OBS trees are found, the user chooses one.
   When TempestTrace itself runs as a Flatpak, its `$XDG_CONFIG_HOME` points to
   TempestTrace's sandbox, not the host OBS directory. Resolve native OBS from the
   host XDG config path (`$HOST_XDG_CONFIG_HOME` when present, otherwise the host
   default), and resolve OBS Flatpak from its separate app data path. Do not mistake
   TempestTrace's own configuration for OBS. A folder picker handles nonstandard OBS
   locations after the sandbox grants access.
   It proposes `Jasmeralia and Rin/obs logs` beneath the selected Dropbox root.
   If either path cannot be resolved or the destination is not writable, show a
   clear error and a folder picker; never silently choose a different destination.
   The destination preview remains visible before Run.
3. The sender picks a receiver from a dropdown that remembers the last one used. The
   window shows "Encrypted for: `<label>` · fingerprint `XXXX-XXXX-XXXX-XXXX-XXXX`"
   before Run and on the result screen. With no receiver configured, Run is blocked and
   the window says: "Ask the person who will read this backup for their TempestTrace
   receiver key, then Add receiver." There is no unencrypted mode.
4. An optional field asks "What went wrong and roughly when?". The text is scrubbed
   with the cross-file literal list and stored only inside the encrypted manifest and
   README.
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
14), and the rules below are written so a miss there is a rule fix, not a redesign.

What the captures showed:

- **OAuth tokens live in `basic/profiles/*/basic.ini`.** The profile files carry
  `Twitch.Token`, `Twitch.RefreshToken`, `YouTube.Token` and `YouTube.RefreshToken`,
  the longest being 163 characters. `WebsocketAPI.AuthSecret` and `AuthSalt` also exist
  (empty in the capture).
- **Stream keys** are in each profile's `service.json` (`settings.key`, 56 to 68
  characters) and in obs-multi-rtmp targets (`targets[].service-param.key`). The
  obs-websocket password is `server_password` in `plugin_config/obs-websocket/config.json`.
- **Browser-source URLs carry secrets in the path or in the query, depending on the
  host.** All five captured browser-source URLs have no query parameters. Streamlabs
  widget URLs end in a 250-character segment; the Now Playing and Blerp URLs each have
  one 12 to 16 character segment; a Twitch dashboard URL has no token-shaped segment.
  The MyFreeCams Alerts widget, which the sender uses but the reference install does
  not, has the form `https://mfcalerts.com/plugin/id/<ID>?key=<KEY>`: an identifier in
  the path and a credential in the `key` query parameter (reported by the maintainer
  with the values removed; segment lengths are not yet known).
- **Lovense has no credentials in OBS.** The scene's Lovense source has the type id
  `Lovese_browser_source` (capital L, misspelled by the plugin) with an empty
  `settings` object. No credential-named field exists in any configuration file under
  `ProgramData\obs-studio`. The credentials appear to belong to the separate Lovense Stream
  Master application, which configures OBS scenes through the toolset: its account data (a user
  id and an email address) and Chromium profile (cookies, saved logins, IndexedDB) are
  under `%LOCALAPPDATA%\Lovense`. None of that is inside an OBS folder.
- **`plugin_config/obs-browser` is about 95% of the files in the OBS tree** (cookie
  profiles and caches) and has no diagnostic value.
- **Vendor bulk without diagnostic value:** `updates/manifest.json` (about 13,000
  fields), `plugin_config/rtmp-services/services.json`,
  `plugin_config/win-capture/compatibility.json`, `profiler_data/*.csv.gz` and the
  Lovense web UI under `dist/`.
- **StreamElements configuration holds no secrets.** The core ini has long opaque
  `Startup.State` and `Startup.AuxMenuItems` values, which the maintainer inspected
  locally and confirmed contain nothing sensitive. The plugin's manifest is likewise
  clean. These files are collected under the generic rules.
- **Two same-model USB cameras differ only by their hidden instance value.** Both
  report `0C45:0415`; a third camera has a different model. Device identifiers must
  therefore be preserved byte for byte.
- **Source and filter type ids seen:** `dshow_input`, `Lovese_browser_source`,
  `image_source`, `window_capture`, `browser_source`, `monitor_capture`, `slideshow`,
  `ffmpeg_source`, `wasapi_input_capture`, `game_capture`, `color_filter`,
  `text_gdiplus`, `scene`. Type id matching is case-insensitive.

Not yet verified: the length and character class of the MyFreeCams Alerts `<ID>` and
`<KEY>` values, and the sender's own scene collection. The per-host URL rules must be
confirmed against a capture or the beta before they are trusted.

## Collection contract

Use an explicit allowlist rooted in the chosen OBS configuration directory:

| Source | Treatment |
| --- | --- |
| `basic/profiles/**` (JSON, INI, TXT, YAML) | Collected. Known files get explicit rules. Unknown text files get the generic rules and are marked `rules: generic` in the manifest. |
| `basic/scenes/*.json`, `*.json.bak` | Collected, with structural rules per source type. `*.json.v1` migration backups are listed only. |
| `global.ini`, `user.ini` | Collected, with explicit section and key rules. |
| `PluginVersion.ini` (at `%ProgramData%\obs-studio\lovense-video-freedback\`), `plugin_manager/modules.json` | Collected. They carry plugin versions and update URLs, no secrets. |
| `logs/*.txt` | All logs from the last 7 days, capped at 20 files and the size limit. The session that matters can sit between several restarts. |
| `crashes/*.txt` | Collected. |
| `plugin_config/obs-websocket/config.json` | Collected, with an explicit `server_password` rule. |
| `plugin_config/obs-streamelements*` (the core `.ini` and the plugin manifest) | Collected, with the generic rules. Reviewed: no secrets. |
| `plugin_config/obs-multi-rtmp*`, other reviewed `plugin_config/**` text files | Collected, with explicit rules for known plugins (obs-multi-rtmp, obs-websocket) and generic rules otherwise. |

Listed in the manifest but not collected, each with a reason, size and SHA-256:

- **Vendor data:** `updates/`, `plugin_config/rtmp-services/`, `plugin_config/win-capture/`,
  `profiler_data/`, the Lovense web UI `dist/` (apart from its `<version>.txt` file, which is collected), and the plugin
  folders under `%ProgramData%\obs-studio\plugins\`. Their contents are listed by file
  count, total size and per-file hash. A plugin folder is promoted to collected only
  after a capture shows a diagnostic configuration file in it.
- **Executables, DLLs, installers and archives:** size and SHA-256, plus, for Windows
  PE files, the version resource fields (`FileVersion`, `ProductVersion`, `ProductName`,
  `CompanyName`, `OriginalFilename`), read by parsing the file without loading or running
  it. See "Plugin inventory" below.
- **Public certificates:** presence, size, modification time and SHA-256.
- **Private keys and PEM `PRIVATE KEY` blocks:** presence, size and modification time,
  never contents.
- **SQLite databases:** table and column names only.

Excluded entirely, never read:

- **Embedded-browser profile storage** (`plugin_config/obs-browser`: cookies, Local
  Storage, IndexedDB, leveldb, caches). This is the most likely place for session tokens
  and has no diagnostic value for OBS.
- **Other vendors' application data.** `%APPDATA%\Lovense`, `%LOCALAPPDATA%\Lovense`
  (Stream Master and its Chromium profile) and `%ProgramData%\Lovense` hold that
  application's account data, saved logins and cookies. They are never inside the
  collection roots. OBS-side Lovense state (version files, the plugin
  folders above and the Lovense lines in OBS's own logs) is enough for diagnosis.
- **Files over the size cap.**

### Plugin inventory

The receiver may need to install the exact plugin versions the sender runs, so the
manifest carries a `plugins[]` inventory. Each entry records the plugin folder, the
relative file path, the PE version fields above, size, modification time and SHA-256. The
version fields say what to install, and the hash confirms that a receiver's binary is
byte-identical. Neither contains any secret.

- **Roots scanned (read-only, never followed through links):** the plugin folders under
  `%ProgramData%\obs-studio\plugins\*\bin\64bit` (and the other `bin` and `data`
  subfolders for non-DLL payloads, which get size and hash only),
  `%APPDATA%\obs-studio\plugins`, and the single version file
  `%ProgramData%\obs-studio\lovense-video-freedback\PluginVersion.ini`.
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
  often where it came from. Lovense's `PluginVersion.ini` sits beside the plugin folders
  at `%ProgramData%\obs-studio\lovense-video-freedback\PluginVersion.ini`, not inside
  one. It holds the SmartCam version (`[DIST]`), the OBS plugin version (`[OBS_PLUGIN]`)
  and the update URLs, which carry no query values or secrets. Other
  version-file names (`dist/<version>.txt`, `plugin_manager/modules.json`) are collected
  if present.
- **The OBS version and build come from the OBS log header,** which also lists the loaded
  modules, so the receiver can tell which installed plugins OBS actually loaded.
- **Not covered in the first release:** third-party plugins installed inside the OBS
  program directory (`obs-plugins\64bit`), which needs install-directory discovery, and
  Linux plugins (`.so` files have no version resource; use the OBS log module list and
  the package or Flatpak metadata). See "Decisions to validate".

Discovery must not follow symlinks or Windows reparse points out of the OBS root.
Apply a per-file and total-size ceiling (512 MiB total), record any skipped item with a
reason, and never copy unknown file types without a deliberate rule. If a file changes
while being read, retry a bounded number of times and mark it inconsistent in the
manifest if it still changes. The app reads files directly; it does not use OBS
WebSocket, process termination or a restart. An active stream may cause the current log
to change; this is a warning, not a reason to stop OBS.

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
components. Free-text scanning is limited to logs and to URLs found inside text values.
Redact only the staged copies. Preserve every non-secret value, key order where
practical, scene and source object, and diagnostic setting. Never apply broad string
replacements to scene or profile files. Maintain a versioned rule list and fixtures
based on synthetic OBS data modeled on the captured shapes; never commit real
configuration, log samples or capture reports.

### Known OBS fields

- `service.json`: `settings.key`, `password`, `bearer_token`, and the path key of a
  custom server URL.
- obs-multi-rtmp targets: each target's key, password and URL stream-key segment.
- obs-websocket `config.json`: `server_password`.
- `basic.ini` (and `global.ini` and `user.ini`): a fixed list of section and key
  pairs: `Twitch.Token`, `Twitch.RefreshToken`, `YouTube.Token`, `YouTube.RefreshToken`,
  `WebsocketAPI.AuthSecret`, `WebsocketAPI.AuthSalt`, and the custom FFmpeg output URL
  (`AdvOut.FFURL`). Empty values stay empty and get no placeholder.
- Any source or filter `settings` object: keys on a shared secret-name list. Exact
  names: `key`, `stream_key`, `token`, `access_token`, `refresh_token`, `password`,
  `secret`, `api_key`. Suffixes: `_token`, `_key`, `_secret`, `_password`. Hotkey
  bindings live outside `settings`, so no hotkey exemption logic is needed. Preserve
  booleans and `null` under these names; redact strings and numbers, and replace objects
  or arrays wholesale.

### Lovense and other vendor plugins

There are no Lovense-specific field rules. The Lovense credentials live in the Stream
Master application, outside OBS, and the Lovense source's settings in OBS carry none.
Lovense source and filter type ids (`lovese*`, `lovense*`, matched case-insensitively)
are treated like any other unreviewed plugin: the secret-name list and the opaque-token
check below apply, so a future plugin version that starts storing a token is still
caught. The Lovense toolset and plugin versions come from `PluginVersion.ini` and the OBS
log. If a later capture finds a Lovense file worth collecting, it gets rules in its own
slice.

### URLs: keep the structure, redact the secret parts

These rules apply to every URL in logs and in every text value of config files.

- Kept: scheme, host, port, path shape, and query and fragment parameter names.
- Always redacted:
  - the password in `user:password@`;
  - the stream-key segment of RTMP, RTMPS and SRT URLs (host and application are kept).
- Query values are redacted by default, except a small allowlist of harmless names:
  `v`, `version`, `port`, `lang`, `locale`, `theme`, `width`, `height`, `fps`, `debug`,
  `mode`. The list grows only from capture evidence. `key` is not on it, so the
  MyFreeCams Alerts `key` value is redacted by default. The other captured
  browser-source URLs carry no query values at all, so the list starts conservative.
- Path segments: known widget hosts (Streamlabs alert box and widgets, MyFreeCams
  Alerts, Blerp, the Now Playing widget, StreamElements) get per-host rules that name
  exactly which segment or parameter is the secret. Other hosts get the opaque-token
  check per segment. Word-like and numeric segments are kept.
  - `mfcalerts.com/plugin/id/<ID>?key=<KEY>`: redact both the segment after `/plugin/id/`
    and the `key` value as `widget_token`, whatever their length. The identifier costs
    nothing diagnostically, and it may be a credential on its own. Keep the host and the
    `/plugin/id/` path.
- The placeholder replaces the secret part in place. For example, a Streamlabs alert-box
  URL keeps its host and path prefix and shows `<REDACTED:2 kind=widget_token len=250>`
  where the token was.
- Local `file://` URLs are kept, apart from the user-name scrub.
- URL parsing must run in linear time on hostile input.

### Unknown plugins and source types

For source and filter types outside the built-in and reviewed list (reviewed means
Stream Deck, obs-websocket and obs-multi-rtmp), one extra conservative check applies. A
text value becomes `<REDACTED:N kind=opaque len=L>` if all of the following hold:

- it is a single token of at least 24 characters;
- it uses only base64url or hex characters;
- it contains both letters and digits;
- it is not a GUID, path, device identifier or URL.

Unknown text files under `basic/profiles/` and `plugin_config/` get the name rules, URL
rules, this check and the cross-file scrub.

Accepted residual risk: a short secret stored under an innocent-looking name inside a
plugin nobody has reviewed. The set of plugins the sender loads is small, and each one
gets reviewed rules.

### Device identifiers are always kept

Hardware identifiers are essential for diagnosis. Two same-model cameras are told apart
only by the USB instance or serial part of their identifier.

- **Protected shapes**, recognized by one device-identifier check using linear patterns:
  - DShow device IDs: `<friendly name>:\\?\usb#vid_HHHH&pid_HHHH[&mi_HH]#<instance>#{GUID}\global`;
  - `@device:pnp:` and `@device:sw:` monikers;
  - `USB\VID_HHHH&PID_HHHH\<serial or instance>`;
  - `\\?\DISPLAY#...` monitor IDs;
  - Windows audio endpoint IDs `{0.0.x.xxxxxxxx}.{GUID}`;
  - bare `{GUID}`s;
  - Linux `/dev/video*` and `/dev/v4l/by-id/usb-<vendor>_<model>_<serial>-video-index*`.
- **Protected field names**, in any source: `video_device_id`, `last_video_device_id`,
  `audio_device_id`, `device_id`, `device`, `device_name`, `device_path`, `monitor_id`.
  Device names are kept as well.
- These values and spans are exempt from the secret-name rules, the opaque-token check,
  the URL rewrite and the cross-file scrub. They are never collected as secret values,
  and the scrub skips over them.
- In logs, the DShow settings dump and device lines are left untouched.

### Other scrubs

- **Windows user name:** replaced with `<user>`, but only in the profile part of paths
  (`Users\<name>\`, `/home/<name>/`).
- **Cross-file literal scrub:** every exact value removed by the rules above is also
  replaced wherever else it appears, in any collected file and in the manifest and
  README, in its raw, percent-encoded and JSON-escaped forms. There are no derived
  candidates, no fuzzy matching and no strong or weak provenance tracking.
- **Kept on purpose:** scene and source names, file paths, device IDs and emails.
  Encryption protects them in Dropbox.

### Removed from the earlier design

The free-text credential resolver (auth schemes, YAML blocks, continuation lines);
header name/value pair and Cookie/Authorization handling; URL path-assignment, fragment
and userinfo scanning; the Discord, Slack and StreamElements webhook rules
(StreamElements stays only as a per-host URL rule); derived-candidate harvesting and
strong/weak provenance; `\u` and `\x` escape forms; escaped-JSON parsing inside logs;
the hotkey exemption logic; the second "independent" scanner; and renaming archive paths
that contain a credential (a file with a credential in its path is omitted instead).

## Placeholders and manifest v2

- **Placeholder format:** `<REDACTED:N kind=K len=L>`.
  - N counts up within one export.
  - The same secret value gets the same N in every file, log line, URL and escaped form,
    so cross-file correlation still works.
  - N is never derived from a hash of the value, so values cannot be guessed offline and
    separate exports cannot be linked.
  - A numeric secret becomes a text placeholder, and the manifest records that it was a
    number.
- **Kinds:** `stream_key`, `widget_token`, `password`, `oauth_token`, `session_token`,
  `opaque`. There is no email kind.
- **`manifest.json` (format version 2):**
  - `status`: `complete` or `partial`.
  - `redactions[]`: one entry per N, with kind, length, character class, rule id and
    reason, plus every occurrence as file and JSON path, INI section and key, or log line
    number. No value or hash is ever recorded.
  - `files[]`: for each file, which rules applied (`structural:<rule id>` or `generic`),
    plus omitted and listed-only items with reasons, sizes and hashes.
  - `inventory`: the OBS version, a `plugins[]` list (see "Plugin inventory"), and scenes
    with their sources (type id and name).
  - `receiver`: the receiver's label and key fingerprint.
  - `problem`: the sender's optional description, after the cross-file scrub.
- **`README.txt` is a guide for the agent:** what was collected and excluded and why;
  what placeholders mean; that secret values are never present; where to start (logs,
  then scene JSON, then plugin config); and the problem description, if one was given.
- The redaction rule version is bumped at the switch-over (slice 13).

## Verifier and partial exports

The verifier is its own small module and imports nothing from the redaction code. It
checks:

- every field covered by a structural rule reads as a well-formed placeholder;
- no removed value remains anywhere, in raw, percent-encoded or JSON-escaped form;
- every placeholder N appears in the manifest;
- a few high-signal patterns are absent: an unredacted RTMP key segment, an unredacted
  Streamlabs token path, and a Twitch-style `live_` stream key.

Failure policy:

- **A content file that fails the check is omitted.** It is never written to the output.
  It is listed in `files[]` with reason `verification_failed`, and the run is marked
  `partial` in the manifest, the README and the result screen, together with the list of
  omitted files.
- **The whole export is blocked,** and nothing is written to Dropbox, if the manifest,
  the README or the final-archive check (re-reading the ZIP members before encryption)
  fails, or if redaction or encryption raises any exception.

## Encryption: age via pyrage

The export is encrypted with [age](https://age-encryption.org) public-key encryption
through the `pyrage` Python bindings (William Woodruff; wraps the Rust `rage`
implementation).

Why age:

- **The sender needs no secret.** The receiver's public key is all the sender needs.
- **One library covers the whole lifecycle:** key generation, key validation,
  decryption with several keys, passphrase protection of the private key in a standard
  format, and SSH-key receivers.
- **Standard tooling:** files and keys work with the `age` and `rage` command-line tools.
- **Packaging:** pyrage ships prebuilt wheels for Windows x64 and Linux x86_64 and
  aarch64 with no runtime dependencies. PyInstaller bundles it, and the NSIS installer
  and every Linux package format wrap the PyInstaller binary, so no distro dependencies
  are added.

Alternatives rejected or held back:

- **Password-protected ZIP (AES):** the sender would have to handle a password, a
  password built into a public GPL binary protects nothing, a ZIP's file list stays
  readable, and the library has one maintainer and a long release gap.
- **libsodium sealed box (PyNaCl):** well maintained, but needs a custom file format, key
  file and passphrase handling and our own decrypt tool. It is the fallback only if a
  pre-adoption check on pyrage fails.
- **Plain redaction only:** leaves non-secret personal data and any redaction miss
  readable in Dropbox and its version history.

Known pyrage limits, both acceptable: encryption works on whole files in memory, which is
fine under the 512 MiB cap; and there is no ready-made loader for passphrase-protected
keys, so the app decrypts the key file with pyrage's passphrase function and then loads
it.

**Dependency approval.** pyrage is approved (Morgan, 2026-12-07). These pre-adoption
checks are recorded in the PR that adds the dependency (slice 9): the maintainer and
repository reputation and maintenance activity; how PyPI releases are built and
published; license compatibility with GPL-3.0 (the PyPI metadata does not state one);
wheel coverage for every packaged platform; and an exact version pinned with its hash. If
a check turns up a blocking problem, the work stops and goes back to Morgan.

### Sender experience

- **Adding a receiver:** Settings, Receivers, Add. The sender can paste an `age1...` key,
  open a `.tempesttrace-key` file, or drag and drop that file onto the window. A
  `.tempesttrace-key` file is a standard age recipients file: `#` comment lines plus one
  `age1...` line.
  - A label is required, pre-filled from a `# label:` comment in the file.
  - The key is validated, its fingerprint is shown, and the sender confirms they
    compared it with the receiver.
- **Storage:** per user, never in the install folder. Windows:
  `%APPDATA%\TempestTrace\receivers.json`. Linux: `$XDG_CONFIG_HOME/tempesttrace/receivers.json`.
  Flatpak: its own sandboxed config folder. Each entry holds the label, key, fingerprint,
  date added and a verified flag. The file is written atomically.
- **One receiver per export.** Each export is encrypted to exactly one receiver. Senders
  may store several and pick one per export. Multi-receiver exports can be added later
  without a format change, since age supports them.
- **Timestamp-only file names.** The file is `TempestTrace-<timestamp>.zip.age`. The
  receiver's label never appears in Dropbox; it shows only in the app and inside the
  encrypted manifest.
- **No receiver configured:** the export is blocked with guidance. There is no
  unencrypted mode, in the app or on the command line. Anyone who wants a local copy can
  create their own receiver key and encrypt to themselves.

### Receiver experience ("Receive backups")

The window is reachable from the Help menu and offered on first run.

- **Create my receiver key:** generates an X25519 key pair.
  - A passphrase is required. The private key is saved encrypted with it (scrypt), in
    the standard age format that `age -d -i key.age` also accepts (age 1.1 and later).
  - Location: `%APPDATA%\TempestTrace\identities\` or
    `$XDG_DATA_HOME/tempesttrace/identities/`, never Dropbox.
  - It shows the public key and fingerprint with "Copy key" and "Save key file..."
    (which writes a `.tempesttrace-key`), and prompts the receiver to back up the key
    file, warning that losing it makes old backups unreadable.
- **Open backup:** choose a `.zip.age` and enter the passphrase. Every stored key is
  tried, so backups made for older keys still open. The backup is decrypted and unpacked
  into a plain folder, by default `Documents/TempestTrace Received/<name>/`. A
  destination inside a detected Dropbox folder is refused, so plaintext never lands in
  Dropbox. Afterwards it shows the manifest summary.
- **Command line** (same code, no Qt): `tempesttrace keygen`;
  `tempesttrace decrypt FILE -o DIR`, with the passphrase prompted or read from
  `TEMPESTTRACE_PASSPHRASE` for scripted agent workflows; and
  `tempesttrace fingerprint KEY`. On Linux these are subcommands of the same binary. The
  Windows GUI build has no console, so a small console program, `tempesttrace-cli.exe`,
  is installed next to it by NSIS.
- **Using the age tools instead:** a receiver can create a key with `age-keygen` and
  send the `age1...` key; senders import it the same way. To decrypt:
  `age -d -i identity.age FILE > backup.zip`, then unzip.

### Key verification, rotation and revocation

- **Fingerprint:** the first 100 bits of a SHA-256 of the lowercase `age1...` key, shown as
  five groups of four Crockford base32 characters. Both apps display it, and sender and
  receiver compare it over a second channel, such as a call.
- **Key changes:** after the first import, if a receiver's key ever changes, the sender
  must confirm a dialog showing the old and new fingerprints.
- **Rotation, without an app release:** the receiver creates a new key (old keys stay
  stored and still open old backups) and sends the new key file; the sender uses
  Receivers, Replace key, and confirms the new fingerprint.
- **Revocation:** the receiver asks the sender to remove the entry.
- **Lost key:** backups encrypted to it cannot be opened. That is acceptable for
  diagnostic data; the sender can make a new export.

## Output safety and layout

- Collection, redaction, verification, the manifest, the README, the ZIP and the
  encryption all happen in a private operating-system temporary directory outside the
  destination.
- Only the finished ciphertext is copied into the destination, as
  `TempestTrace-<timestamp>.zip.age.incomplete` (with the existing numeric suffix if the
  name is taken). It is flushed to disk and then renamed to `.zip.age`.
- **Nothing else is ever written to the Dropbox folder.** No staging folder, plaintext
  ZIP or report goes there. Do not overwrite an existing run.
- Cancel or failure removes the temporary directory. An incomplete file in Dropbox can
  only ever be ciphertext.
- Record source relative path, output relative path, size, checksum, redaction kinds and
  counts, read consistency and warning state for each file. Avoid storing the Windows
  user name or raw absolute OBS path in the manifest unless required to explain a
  failure.

This replaces the earlier flow in which a sanitized staging folder, the manifest, the
README and an incomplete ZIP were written inside the destination folder before the final
ZIP existed.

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
- the scene structure (which scenes keep both cameras active), plus hotkey and Stream Deck
  scene switching;
- crash reports, if any.

The test suite carries a synthetic version of this case (slice 4): two same-model
cameras that differ only by instance (and, in a second version, by serial) appear in
scene settings and in DShow log lines. The tests assert both identifiers survive byte for
byte and stay distinct. An awkward case: a fake secret equal to a hex chunk of one
instance ID must not damage the device IDs.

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
- Embed the CI-created version tag in each binary and compare versions with a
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
- After lint and tests pass on an untagged master commit, CI allocates and creates the
  next patch tag in the `v0.1.x` beta series, beginning at `v0.1.0`, then builds the
  Windows installer and every Linux format/architecture from that same tag. Serialize
  release builds. Retry an actual build failure with GitHub's **Re-run failed jobs**;
  it reuses the workflow's tag and successful platform artifacts. A rerun after success
  must not rebuild packages or consume a version. The next master merge gets the next
  patch version.
- After every successful master build, publish a beta prerelease once Windows and every
  Linux package/architecture job pass and the complete asset/checksum validation
  succeeds. PR updates run lint and synthetic tests; package builds run only after a
  master merge. A tag may exist without a release if a package build fails; retry only
  an actual Windows or Linux package build failure and reuse that tag. A rerun after
  success does not rebuild packages or consume a version. Existing release assets are
  immutable to CI: retry publication by
  verifying same-name assets and adding only missing files. Changing a release from
  prerelease to stable does not control this behavior. CI never changes release status
  or replaces existing assets. Morgan promotes the validated release manually without
  changing its tag or assets.


## Architecture and toolchain

- Python 3 with PyQt6, following GaleFling's dark palette and component styling plus
  StormFuse's small desktop UI and worker-thread pattern. Use the shared GaleFling
  color and typography tokens throughout the interface. Keep pure collection and
  redaction code separate from Qt so it runs in Linux CI and can be tested with fixture
  trees. Use `pathlib` and separate Windows and Linux path adapters; the GUI only
  coordinates the plan and displays results.
- Suggested modules, with collection, redaction, verification and crypto independent of
  Qt: `paths` (OBS/Dropbox discovery), `collect` (allowlist, listed-only and excluded
  classes, size checks, read-only snapshot and consistency), `rules` (secret-name list,
  type tables, per-host URL rules, harmless query names, the opaque-token check and the
  device-identifier check), `placeholders` (value to N mapping and manifest entries),
  `urls` (structure-keeping URL rewrite), `redaction` (JSON and INI walkers), `logs` (log
  URL rewrite, user-name scrub and cross-file scrub), `verify` (independent
  post-redaction checks; imports nothing from `redaction`), `package` (compress the
  verified tree into the ZIP), `crypto` (key validation, fingerprints, encryption,
  receiver key creation and protection, decryption), `keystore` (per-user receiver and
  key storage), `cli` (`keygen`, `decrypt`, `fingerprint`), `ui` (one-window flow) and
  `jobs` (Qt worker and cancellation). `shape_capture` and `shape_listing` are
  development tools that stay value-free and are not part of a sender's run.
- Encrypt with `pyrage`, pinned to an exact version with its hash. It has no runtime
  dependencies and ships wheels for every packaged platform, so PyInstaller bundles it
  and no distro package is added. Build `tempesttrace-cli.exe` as a second small console
  executable installed by NSIS beside the GUI executable.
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
  a synthetic OBS/Dropbox fixture. Silently install the NSIS asset in CI, smoke-test
  the installed executable, uninstall, and verify removal of installed files.
  Smoke-test install, launch, fixture collection, and uninstall or replacement of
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
byte for byte.

## Delivery stages

Done before this redesign: the repository foundation, path discovery, the allowlisted
collector, the PyQt window, the verified updater, Linux and Windows packaging, and the
beta release pipeline, all with synthetic fixtures. Also done for the redesign: the
interim CodeQL fix (PR #21), the value-free shape capture tool (PR #22), native
Windows and Linux USB camera inventory (PR #23, PR #26), and the one-command capture,
type id, fingerprint and file-listing tooling (PR #27), with captures taken from a
reference install.

The redesign is delivered as small slices. Each is its own PR and must pass `make lint`,
`make test`, CodeQL and the required checks (`Lint & Test`, `codecov/project`,
`codecov/patch`). Fixtures are synthetic and modeled on the captured shapes; real data is
never committed.

1. **DESIGN.md rewrite** (this document) for sign-off before any redesign code.
2. **Output safety:** move staging, the in-progress ZIP and the reports into private
   temporary storage, so only the finished file is copied to the destination.
3. **`placeholders.py` and `urls.py`**, with tests for the same N across files and escape
   forms, linear-time behavior on hostile URLs, and a fixture for each per-host rule.
4. **`rules.py` and `redaction.py`:** service, multi-RTMP, obs-websocket, the `basic.ini`
   OAuth and websocket keys, scene sources with the type tables (case-insensitive), the
   opaque-token check for unreviewed types, and the device-identifier check. Includes the
   task 101 fixtures from the acceptance example.
5. **`collect.py`:** the allowlist above, the 7-day log window, crash reports,
   `PluginVersion.ini` and `plugin_manager/modules.json`, listed-only and excluded classes
   with hashes, the plugin inventory (PE version fields, size, hash) and the exclusion of
   other vendors' application data.
6. **`logs.py`:** URL rewrite, user-name scrub and cross-file scrub, skipping device-ID
   spans.
7. **Manifest v2, the README agent guide** and the optional "What went wrong and roughly
   when?" field.
8. **`verify.py`:** placeholder-aware, with the partial and blocking policy.
9. **Add pyrage, then `crypto.py` and `keystore.py`** (no Qt). The PR records the
   pre-adoption checks. Tests: an encrypt and decrypt round trip with test-only keys;
   fixed fingerprint examples; a passphrase-protected key readable in the age format;
   decryption with several keys; malformed and wrong keys.
10. **Sender screens:** the receivers manager (paste, file, drag and drop, fingerprint
    check, replace, remove); the receiver dropdown and "Encrypted for" line; the blocked
    state with guidance; the timestamp-only `.zip.age` name.
11. **Receiver screens:** the "Receive backups" window (create key, copy or save key file,
    back up key, open backup), refusing destinations inside Dropbox.
12. **`cli.py` and packaging:** subcommands on Linux and `tempesttrace-cli.exe` on Windows
    (PyInstaller spec plus NSIS). CI smoke-tests key creation, encryption and decryption
    for every package format.
13. **Switch over and delete** the old redaction module, the second scanner and their
    tests. The remaining CodeQL alerts close here because the flagged code is gone.
14. **Beta:** Morgan creates a receiver key in TempestTrace and sends the key file to the
    sender; they compare the fingerprint on a call; the sender runs an export; Morgan
    decrypts it, has an agent re-diagnose the task 101 symptoms as a dry run and confirms
    both camera IDs are present and distinct; and Morgan searches the files locally for
    the sender's real keys. Promotion to stable happens only after that.

Target size: about 600 to 800 lines for redaction, verification and encryption (down from
about 5,600) and about 60 to 100 focused tests (down from about 305). Collection,
redaction, verification and crypto stay independent of Qt.

## Acceptance checks

- The sender can install the NSIS package, launch the app, add a receiver and compare its
  fingerprint, choose or confirm the Dropbox location, and finish without opening a
  terminal or manually creating an archive; the app produces the encrypted file itself.
- The Windows installer supports a clean per-user install, launches the installed app,
  uninstalls only its own files, and never changes OBS, Dropbox or backup outputs.
- A completed output is a single `.zip.age` file named with only a timestamp. Decrypted,
  it contains profiles, scene collections, relevant logs, `README.txt` and
  `manifest.json`.
- With no receiver configured, Run is blocked and nothing is written to Dropbox.
- Nothing but the finished ciphertext, or its `.incomplete` form, is ever written to the
  Dropbox folder, including on cancel and failure.
- Synthetic stream keys, OAuth tokens, widget tokens and passwords are absent from every
  decrypted file and from UI and application messages, and no secret value is recorded in
  the manifest or README. Every other OBS setting is unchanged after parsing.
- Both same-model camera identifiers in the task 101 fixture survive byte for byte and
  stay distinct.
- A file that fails verification is omitted and listed, and the run is marked `partial`; a
  failure in the manifest, README, final-archive check or encryption blocks the export.
- The receiver can create a key, decrypt an export in the app and on the command line, and
  decrypt it with the standard `age` tool; a destination inside Dropbox is refused.
- Other vendors' application data (Lovense and similar) is never read.
- The original OBS tree is byte-for-byte unchanged; the app never terminates OBS.
- Native Linux and Windows produce equivalent sanitized output; Linux packages work on
  both architectures and with native or Flatpak OBS configuration locations.
- Every Linux format launches from a desktop entry or AppImage entry point, accesses the
  chosen OBS and Dropbox folders, and supports a verified, user-approved update from a
  prior GitHub-sideloaded release of the same format.
- Startup and manual update checks honor stable and beta preferences, verify downloads,
  and leave the installed version usable after an update failure.
- Each testable behavior has a test written before its implementation; PR CI and all
  required platform smoke tests pass before a beta release is published.
- PRs require green lint and test checks and resolved review threads; Copilot reviews new
  PRs and new pushes; master rejects direct pushes and force pushes. Codecov project and
  patch checks must pass; Dependabot PRs auto-merge after all gates pass.

## Decisions to validate during implementation

- Confirm the pyrage pre-adoption checks (slice 9) before the dependency lands.
- Confirm the per-host rules for Streamlabs, Blerp, Now Playing and MyFreeCams Alerts
  against a capture of the sender's scene collection or the beta, including the length
  and character class of the MyFreeCams Alerts `<ID>` and `<KEY>`.
- Promote a plugin folder under `%ProgramData%\obs-studio\plugins\` from listed-only to
  collected only after a capture shows a diagnostic configuration file in it. Its
  version fields and hashes are in the inventory either way.
- Decide whether to inventory third-party plugins inside the OBS program directory, and
  how to find that directory (default path, registry, or the running OBS), and what
  version source Linux plugins use.
- The PE version check on the reference install is done (see "Plugin inventory"): only
  Stream Deck and the bundled third-party libraries carry version resources. Lovense is
  identified by `PluginVersion.ini` plus hashes, and obs-multi-rtmp by its hash alone. Confirm
  the same holds on the sender's install, and decide whether to ship a small table of known
  hashes to versions (obs-multi-rtmp releases) so the receiver sees a version rather than a
  bare hash.
- Confirm the sender's OBS is a standard installation, and confirm the Dropbox account and
  actual folder location on their PC before the first real diagnostic run.
- Revisit the 7-day, 20-file log window if the session that matters falls outside it.
