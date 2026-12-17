# TempestTrace project instructions

Read [docs/DESIGN.md](docs/DESIGN.md) before changing collection, redaction,
packaging, or the user flow. This is a design-stage repository; do not describe it as
a working OBS backup utility until the acceptance checks are implemented and tested.

The original OBS configuration must remain read-only. Keep collection and redaction
independent of Qt, and test them with synthetic fixtures. Never commit real OBS
profiles, scenes, logs, Dropbox metadata, tokens, or credentials.

Use test-driven development for behavior changes: add a failing synthetic test,
implement the behavior, then refactor with the tests green. Test the Windows OBS and
Dropbox path adapter through injected paths. Add a regression test before fixing a
discovered bug.

## Platforms

Windows is the supported application platform: the GUI, the NSIS installer, the updater,
collecting from OBS and capturing shapes from OBS. Linux is a supported platform for the
portable core (collection over a given directory tree, redaction, URL stripping,
manifest, verifier and age encryption), for the tests and for the receiver skill, which runs
under Linux and may import the core from a checkout. Safe extraction and credential
detection live in `skills/tempesttrace-review/` (standard library); they are not part of the
importable core or the app. Keep the core free of Qt and of Windows-only imports at module
level, and keep `tools/` portable. Running the collector from Linux over synthetic fixtures
or a mounted Windows drive is a test and analysis convenience, not a supported end-user
path.

The repository still contains Linux packaging (`packaging/linux/`,
`tests/test_linux_packaging.py`, the Linux packaging CI job), the non-Windows OBS path
adapters and the Linux updater branches. They are being removed in slice 2 of the delivery
plan in `docs/DESIGN.md`. Do not extend them, and do not add Linux GUI, Flatpak or
non-Windows OBS support.

Before a code PR, run `make lint` and `make test`. On Windows, also smoke-test the
executable and NSIS installer when the packaging target exists. Keep README and
design docs current with user-facing changes.

Successful master builds publish beta prereleases. Morgan promotes a validated
prerelease to a full release manually using the same tag and assets. CI must never
promote a release or downgrade one back to prerelease on rerun. CI must build and
smoke-test the Windows executable inside its NSIS installer before tagging or publishing.
Until slice 2 removes the Linux packaging jobs, they still run and must stay green, but no
release depends on extending them.

PRs require `Lint & Test`, `codecov/project`, and `codecov/patch`. Keep pytest-cov's
`coverage.xml` and pytest's `junit.xml` uploads working (from slice 2 on, the Linux and
Windows test jobs each upload them, flagged by OS). Dependabot auto-merge uses
the dedicated `DEPENDABOT_MERGE_TOKEN` Dependabot secret so its master merge triggers
release CI. Configure it in Settings → Secrets and variables → Dependabot; an Actions
secret is not exposed to Dependabot-triggered workflows.

## Scope discipline

Build for what the maintainer specified, and do not add providers, platforms, checks or
mechanisms for hypothetical cases: only Dropbox was named, so there is no handling of other
sync providers, and the files are encrypted, so the destination folder does not need
policing beyond keeping it out of the collection roots. When a review suggests a new
mechanism, ask the maintainer before adding it.

## Redaction principle

Redaction is best effort. It targets Rin's primary credentials (stream keys, OAuth
tokens, the obs-websocket password and similar named secrets) and the obvious credential
patterns, which means exactly secret-named pairs plus stripping every URL to scheme, host
and port. The one exception is a `file:` URL, which keeps its path (it still loses any
userinfo, query and fragment, and the user-name scrub applies to the path). Encryption is what limits leakage in transit and in Dropbox. Do not add
sender-side heuristics to chase every conceivable secret. Instead, the receiver skill
reports every unredacted credential pattern it finds in an export, so the receiver can
confirm it, have the sender rotate the credential and file a bug for a future release to
redact it.

## Capture environment

The OBS install used for shape captures and manual testing is the maintainer's own
debugging install. It mirrors the sender's plugin setup so problems can be reproduced;
it is not used for streaming. Every account, token and key in it belongs to the
maintainer. Nobody on this project has, or wants, access to the sender's accounts or
credentials, so never ask for them or suggest copying them. Because the install is for
debugging, signing out and in, toggling plugin features and entering canary values are
all safe there.
