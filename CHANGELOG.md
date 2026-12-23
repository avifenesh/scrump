# Changelog

All notable changes to scrump are documented here. Format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/); versions
follow [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- TruffleHog compat: the harness reads `const` values, takes the pattern
  table when a test file has other tables before it, and reads the matches
  of `[]detectors.Result`, `map[string]string` and `expectedPairs` tables.
  A case whose input or expected matches it cannot read is skipped and
  counted, not scored. The December 2026 upstream corpus had pushed it to 115
  failures through cases it misread. It now stands at 80 over the same corpus,
  and that is the new floor.
- TruffleHog compat: upstream corpus drift (November 2026) added the
  `serval` detector, whose `svl_secret_(pk|wk|mk)_` secret carries a
  CRC32 checksum TruffleHog verifies after the regex match. The port's
  auto-extracted rule cannot express that check, so the detector's own
  negative cases (checksum mismatch, checksum valid for another key
  type) tripped it, putting the harness two failures over its floor.
  `serval__secretpat` joins `TH_QUARANTINE` and `trufflehog.yaml` is
  re-extracted; the harness is back at its 99-failure floor. The same
  refresh added `sonarqube__hosturlpat`, which captures the server
  address out of `sonar.host.url=...` config lines — a URL, not a
  credential — so it is quarantined too (`sonarqube__keypat` stays
  active). `fn_marquee` gains a regression for both.

### Security

- `serde_json` 1.0.157, from 1.0.154: fixes a stack overflow when parsing
  untrusted input (RUSTSEC-2026-0650), and RUSTSEC-2026-0649 and
  RUSTSEC-2026-0659.

## [0.2.1] - 2026-11-05

### Changed

- Start-up: a run compiles only the rules its input can match. Each
  embedded rule carries keywords worked out at build time (one of them is
  in every match); one Aho-Corasick search per chunk, or per records
  window, finds them, and a rule's regex is compiled and run only where one
  occurs. A rule without usable keywords runs on every chunk, as before.
  Empty input went from about 0.28 s to 0.012 s with the text profile, and
  `--records` scans skip windows without a rule's keywords. Hits are
  unchanged: `tests/keywords.rs` checks every loaded rule's keywords
  against text generated from its pattern, and the gated engine against
  the ungated one.
- `Detector` has two methods with defaults, `keywords` and `anchored`.
  Wrappers should forward them; one that does not loses only the speed-up.
- rusqlite 0.41 and zip 9.2 (#51, #52). Building from source needs Rust
  1.89 (rusqlite 0.41's floor).

### Fixed

- The text profile's rule tables are statics, so the crate builds on its
  declared Rust version (Rust 1.88 and 1.89 refused the consts that held
  their `OnceLock` cells, so 0.2.0 did not build on 1.88). CI checks the
  declared version.

## [0.2.0] - 2026-10-30

### Changed

- zip 9. `ZipFile::name()` failures are invalid archives. Building from
  source needs Rust 1.88 (zip 9's floor).
- `scrump-format-perf` no longer declares `linux-perf-data`, which no code
  used. zstd-safe 7.2.4 leaves the tree with it, and with it
  RUSTSEC-2026-0395 to 0406.
- Quarantined after the 2026-07 and 2026-08 TruffleHog refreshes, so they
  no longer report: the renamed `cloudflareglobalapikey_v1/_v2` and
  `hashicorpvault_*` rules, both `duo` rules,
  `cloudflareapitoken_v2__accountidpat`, twelve bare hostname and URL
  detectors (#23), `microsoftteamswebhook_v2__urlpat` (the curated rule
  above replaces it) and `newrelicinsightsquerykey__accountidpat` (#28).
  With them the compat failure floor went from 123 to 99.

### Added

- `hooks/pre-push`: a git pre-push hook that scans, with the text profile,
  every version of every file the pushed commits add or change (and blobs
  or trees a ref points at), and blocks the push on a hit. It fails closed
  when git or scrump cannot read what is pushed. See the README.
- `scrump scan` ends with a `top rules:` block, the rules with the most
  hits, after `found:`; `--summary N|all` sets how many (default 10). A
  script that reads scan output gets these extra lines (#23).
- Curated `gitlab_pat` rule for `glpat-` tokens with a 20 to 300 character
  suffix; the auto-extracted rule stops at 22 (#23).
- Curated `microsoft_teams_webhook_v2` rule: a Power Automate webhook URL
  is a finding only with a non-empty `sig` key, as upstream filters (#28).
- `--records`: the input is records separated by the ASCII record
  separator (0x1E), each scanned on its own, so no hit starts in one record
  and reaches into the next ([agent-sh/tacit#84](https://github.com/agent-sh/tacit/issues/84)).
  In one stream a quoted value a cut left open, a candidate the filter
  rejects (`token_url: '…`, `$(vault …)`) or a keyword rule's reach across
  lines ran into the next record, and the scan resumed past that record's
  key and kept its secret. The separators are kept and no mask touches
  them; a text that holds 0x1E itself has to be masked on its own. Records
  are searched in windows of whole records (each closed at 4 KiB or 32
  records): a detector scans alone only the record its leftmost match
  starts in, and no search reads past its window, which is exact for a
  pattern without a `^`, `$`, `\A` or `\z` anchor; an anchored pattern,
  and the rest of a window once a match runs past its record, are scanned
  record by record.
  `Engine::scan_records`, `Passthrough::open_records` and
  `scrump_core::RECORD_SEPARATOR` expose it to library users.
- `--profile text`: the default ruleset plus detectors for secrets in
  human-readable text (agent transcripts, tool output, logs, config):
  `key=value` in every spelling (JSON, escaped JSON, dictionary index,
  `:=`, `=>`), `--flag value`, Go and TypeScript declarations,
  `Bearer`/`token`/`Basic`/`ApiKey`/`Digest` headers, URL userinfo
  passwords, `curl -u`, `mysql -p`, cookies, kubeconfig data, webhooks,
  open private-key blocks and bare base64 key bodies. Post filters read the
  key and the value: credential words decide, setting suffixes
  (`token_url`, `max_tokens`, `tokenizer`), booleans, `$VAR` references,
  counts, code and placeholders are kept. A quoted value a cut left open at
  the end of a text (a truncated tool output, a clipped line, one record of
  a batch) is masked to the end, up to 1,000 bytes, a backslash the cut left
  of an escape kept; it is judged without the whitespace after it. A cut
  text starts anywhere, so a shell prompt whose label ends in a credential
  word is masked to the end too. Every hit is masked with `*`
  (length preserving); `--mask CHAR` overrides it; `scrub -o -` streams to
  stdout with status on stderr; `-` and other streams are read once; under
  the text profile input is never format-sniffed.
- `Detector::post_filter_with_context` receives the bytes surrounding the
  selected match in its format chunk. Existing detectors keep their
  candidate-only `post_filter` behavior by default.
- `scrump scan --fail-on-hit`: exit with status **3** when the scan finds
  at least one hit, so pre-commit hooks and CI gates can block on findings.
  The code is deliberately distinct from 1 (runtime error) and 2 (CLI usage
  error) — a scripted caller can tell "dirty file" from "scanner broke".
  Covered by the phase-0 e2e gate (dirty file exits 3, clean file exits 0).

### Fixed

- TruffleHog corpus refresh 2026-10 (upstream `0e42739`): the auto-extracted
  ruleset is re-extracted; GitLab PAT rules (`gitlab_v2__keypat`,
  `gitlab_v3__keypat`, curated `gitlab_pat`) carry TruffleHog's 3.6
  entropy floor so `glpat-xxxxxxxxxxxxxxxxxxxx` placeholders are not
  findings; the Okta API token rule is replaced by a domain-aware detector
  that reports a token only beside a tenant domain (`okta.com`,
  `oktapreview.com`, `okta-emea.com`, `okta-gov.com`, `okta.mil` at a word
  boundary), as upstream now does. Two rules the refresh brought in are
  quarantined: `microsoftteamswebhook_v2__sigpat` (a bare `sig=` query
  parameter) and `okta__oauthclientidpat` (a public OAuth client id); the
  client secret itself is detected by a hand-coded
  `okta__oauthclientsecretpat` that needs a client id and a tenant beside
  it. A curated `okta_api_token` rule keeps the bare token redacted when
  the tenant sits in another chunk (a SQLite cell, an HPROF record).
  Upstream also dropped `appoptics__keypat` and `bingsubscriptionkey__keypat`,
  renamed `microsoftteamswebhook__keypat`, `sonarcloud__keypat` and
  `weightsandbiases__keypat` to `_v1`, and added about twenty prefix-anchored
  rules (figma v3, humio, kong, newrelic, resend, sonarcloud v2, wandb v2,
  solarwinds). The compat failure floor stays at 99.
- Default Azure rules no longer scrub canonical npm SHA-512 integrity
  fields or Cloudflare Secrets Store resource IDs in complete JSON binding
  objects. Exclusions are scoped to the matched field, preserving detection
  of identical bytes used as credentials, raw Cosmos keys, and legacy
  Grafana tokens. Missing or ambiguous context keeps the finding; no provider
  is quarantined and custom rules retain their behavior.
- Refreshed the auto-extracted TruffleHog mirror against current upstream
  and quarantined the new bare `*.user.com` hostname detector
  (`user__userurlpat`), restoring the compatibility harness to the
  existing 123 known cross-provider false-positive floor.
- Quarantined `surveyanyplace__idpat` — keyword `(?i:survey)`, the English
  word rather than the vendor name, plus `\b([a-z0-9A-Z-]{36})\b`. The hyphen
  inside the class is what makes it unusable: any 36-character hyphenated slug
  within 40 characters of the word "survey" matches, and prose about surveys is
  full of them. Measured by emulating the exact pattern over three real repos:
  **5 hits / 4 files** in a prose-heavy one, **1 / 1** in a second, **0** in a
  third; every capture was English text
  (`engines-kv-oversubscription-20260830`,
  `-what-reads-as-trustworthy-verified-`,
  `direct-subscription-patterns-revenue`), zero credentials.
  - Lower volume than `harvest__idpat` and worse in practice: one hit sat in a
    research index that nearly every change in that repo touches, so the
    pre-commit gate was unpassable without an override, and two lanes typed one
    in a single day. A rule that teaches people to skip the scan is a recall
    bug wearing a precision bug's clothes.
  - `surveyanyplace__keypat` (32 alphanumerics, the provider's only real key
    shape, and 0 hits on all three corpora) is added to
    `STRUCTURAL_ALLOWLIST` in the same change. Without it, marking
    `surveyanyplace` a known-noisy provider lets the structural sweep take the
    key rule too, trading a false-positive fix for a silent credential miss.
  - Both directions are asserted by
    `fn_marquee::survey_key_detected_but_a_lane_slug_is_not` (a runtime-assembled
    key must still fire; the verbatim index row and the two other real captures
    must produce no `surveyanyplace__*` hit) and by both arms of
    `structural_heuristic`. Each assertion was confirmed to fail with its half of
    the change removed.
- Quarantined `harvest__idpat` — keyword `harvest` plus a bare
  `\b([0-9]{4,9})\b`. That capture is Harvest's **account id** (the
  `Harvest-Account-Id` header), not a credential: upstream only ever reports
  it once paired with a verified token, and scrump deliberately does not
  verify, so on its own it can produce nothing but noise. Measured on a
  prose-heavy repo: **450 hits across 421 files, zero credentials** — dates
  inside branch names (`…-harvest-fix-20260820`), upstream issue numbers
  (`harvest fix; … vLLM #47808`), tensor dimensions, tokenizer vocab ids.
  It had made a pre-commit gate in that repo unpassable without an
  override on every commit.
  - `harvest__keypat` (the 97-char bearer token, the provider's only real
    credential) is added to `STRUCTURAL_ALLOWLIST` in the same change.
    Without it, marking `harvest` a known-noisy provider lets the
    structural sweep take the token rule as collateral — verified by
    building it both ways: the token-only build reports a planted 97-char
    Harvest token as **clean**.
  - Zero movement on the TruffleHog compat harness (104 failures before and
    after, 738 providers run / 677 clean both ways, `harvest` in neither
    failure list) — the provider's positive cases never depended on the id
    rule.

## [0.1.8] — 2026-05-20

### Fixed

- Real-artifact iteration rounds 16–20 — the final five of a 20-round
  campaign — across game engines (Godot, Blender), .NET/NuGet, more
  language runtimes (Nim, Crystal, Lua, the .NET SDK), and a wide span
  of production Go binaries (syncthing, rclone, nats, vector, minio,
  tailscale, Spark, Kafka, Elasticsearch, wasmtime, LLVM, gitlab-runner,
  step-ca, packer, nomad, geth-class tools). Added 13 explicit
  quarantine entries; with the structural heuristic the active
  auto-extracted ruleset is now ~889 rules (260 quarantined).
  - Every new broken provider was the same shape: a bare-character-class
    rule firing on compiled-binary symbol tables (.NET method names like
    `BuildArgumentsBaseOnEnumTypeName`, Go string concatenations).
    pepipost, fixerio, karmacrm, typeform, cloudinary, imagekit,
    apimatic, splunkobservability, rabbitmq, demio, sentrytoken,
    accuweather, miro.
  - Convergence is now clear: rounds 16 and several others surfaced zero
    new providers; the residual hits on large binaries are the
    deliberately-kept dual-use rules (`azure_cosmosdb__dbkeypattern`,
    `okta__tokenpat`) plus genuine true positives (the
    `AKIAIOSFODNN7EXAMPLE` / `ACCA…` AWS keys and embedded PEM private
    keys that real artifacts legitimately contain).
  - TruffleHog parity harness: 130 → 123 known cross-provider FPs.
- Per-round false-negative validation continued: marquee secrets planted
  inside each round's tarballs and scrubbed with 0 leaks of 18, on top
  of the permanent `fn_marquee` and `structural_heuristic` guards.

## [0.1.7] — 2026-05-20

### Fixed

- Real-artifact iteration rounds 11–15 (cloud/devops CLIs, database
  engines, mobile/desktop app packages, scientific/firmware images, and
  more language ecosystems): AWS CLI, minikube, argocd, gitleaks, the
  TruffleHog binary, MongoDB/Redis/InfluxDB/ClickHouse/CockroachDB,
  F-Droid/VLC APKs, uBlock Origin, KeePassXC, Miniconda, OpenWRT
  firmware, geth, composer, elixir, bitcoin-core, VictoriaMetrics, jq.
  Added 22 explicit quarantine entries; with the structural heuristic
  the active auto-extracted ruleset is now ~905 rules (244 quarantined).
  - New broken providers were almost all bare-character-class rules
    firing on Go/AWS-SDK symbol tables (geocodio, maxmindlicense,
    sugester, scalr, billomat, textmagic, artsy, customerguru, …) and
    browser-extension filter lists (youtube channel IDs, tracking
    domains).
  - **Policy:** bare-hostname domain/URL detectors (`*.okta.com`,
    `*.zendesk.com`, `cdn.auth0.com`, `*.hashicorp.cloud`) are now
    quarantined — they capture identifiers, not secrets. Credential-
    bearing connection strings (`postgres://`, `mongodb://user:pass@`,
    `ldap://`) stay active.
  - TruffleHog parity harness: 156 → 130 known cross-provider FPs.
  - FP rate on representative real artifacts is at the floor: most Go
    binaries, DB engines, firmware, ML installers, and language runtimes
    scan at 0 hits; the few non-zero outliers are correct detections
    (the `AKIAIOSFODNN7EXAMPLE` doc key in AWS CLI, embedded PEM test
    keys, the dual-use cosmos base64 rule).
- Per-round false-negative validation: marquee secrets planted *inside*
  each round's tarballs (gitleaks, trufflehog, redis, influxdb, geth,
  victoriametrics, bitcoin) and scrubbed — 0 leaks of 18 every time, on
  top of the permanent `fn_marquee` engine-level guard.

## [0.1.6] — 2026-05-20

### Added

- Structural quarantine heuristic in `scrump-rules` — a durable second
  layer beyond the hand-verified `TH_QUARANTINE` list (issue #9). It
  auto-quarantines an auto-extracted rule when (a) the rule's provider
  already has at least one explicitly-quarantined rule and (b) the
  rule's *value* pattern (ignoring the `PrefixRegex` keyword context)
  carries no fixed ≥3-char literal anchor — the bare-character-class
  shape (`\b([0-9a-zA-Z]{32})\b`) that floods compiled binaries and
  minified JS. Once a provider is proven noisy on real artifacts, its
  sibling rules of the same broken shape are swept up without each one
  being named.
  - Deliberately scoped to known-noisy providers: a blanket "no value
    literal" rule would flag ~80% (925/1149) of providers, most of
    which never fire on real inputs — dropping them would only cost
    recall (a silent leak for a scrubber). The provider-scoped form
    sweeps up 39 additional sibling rules and leaves 942 providers
    active.
  - Effect on the TruffleHog parity harness: 184 → 156 known
    cross-provider false positives, with every positive case preserved.
  - Guarded by two tests: `structural_heuristic` (never flags a rule
    with a distinctive literal; always flags bare-charclass siblings)
    and the existing `fn_marquee` (all 21 marquee secret types still
    detected). Dual-use exceptions (`azure_cosmosdb__dbkeypattern`,
    `okta__tokenpat`) are allowlisted.

## [0.1.5] — 2026-05-20

### Fixed

- Continued the issue #9 real-artifact iteration through rounds 6–10,
  expanding `TH_QUARANTINE` from 145 to 170 patterns. New corpus shapes:
  container layers, ONNX/TFLite ML models, JS runtimes (Bun, Deno),
  Firefox, Windows PE binaries (Rust), Jupyter notebooks, k8s manifests,
  Helm charts, CA cert bundles, parquet, Apache PowerShell/.NET, DuckDB,
  Zig, Swift sources, a Haskell binary, SQLite C amalgamation, the
  Terraform AWS provider, and Grafana (Go binary + web assets).
  - Rounds 7 (media/WASM/font/SQL) and 8 (Windows PE/YAML/Jupyter)
    surfaced **zero** new noise — those shapes carry no token-like
    strings.
  - Rounds 6, 9, and 10 surfaced the remaining provider-keyword rules
    that fire on compiled-binary identifier tables and JS bundles
    (`grafana`→`drone.grafana.net`, `roaring`→bitmap-library symbols,
    `polygon`→geometry code, `chatbot`/`customerguru`/`algolia`→AWS-SDK
    Go function names, `redis`→the word `password`, etc.).
  - Worst-case per-MB hit rate on the round 6–10 corpus (excluding the
    deliberately-kept dual-use rules below): media/WASM/PE/source/cert
    artifacts 0/MB; Go binaries ≤0.9/MB.

### Notes

- **Deliberately kept** as real (low-FP, structurally-anchored)
  detectors despite looking broad: `okta__domainpat`, `ldap__uripat`,
  `hashicorpvaultauth__vaulturlpat`, `grafanaserviceaccount__keypat`
  (real `glsa_` tokens), `privatekey__keypat`, `okta__tokenpat` (catches
  real `00…` Okta tokens), and `azure_cosmosdb__dbkeypattern` — the last
  is unanchored (`[A-Za-z0-9]{86}==`) and is the single largest remaining
  hit source on base64-dense artifacts, but it is genuinely dual-use
  (it caught real Grafana API-key JSON blobs in the corpus), so it stays
  pending a keyword-anchored replacement in `default.yaml`.
- The `fn_marquee` false-negative guard continues to pass: all 21
  marquee secret types remain detected after the expanded curation.

## [0.1.4] — 2026-05-20

### Fixed

- Extended the issue #9 rule curation from 82 to 145 quarantined
  patterns by running a download → scan → classify → delete loop across
  ~25 diverse real-world artifacts in five rounds: OSS release tarballs,
  Rust crates, npm packages, Java JARs, Python wheels, a PDF, Debian
  packages, JFR + HPROF dumps, public SQLite databases, pcaps, and Go
  binaries (gh, kubectl, helm, terraform, consul, vault, etcd, k9s,
  prometheus, caddy, restic, the Go + Node.js toolchains). Each round
  used artifact shapes the prior rounds hadn't seen, surfacing new
  broken patterns. The dominant new class was keyword anchors matching
  ordinary identifiers in compiled binaries — e.g. `azure` matching Go
  function names, `secret`/`role` matching UUID-shaped trace IDs, `box`
  matching `inbox`, `lob` matching `global`, `aha` matching `Sahara`,
  and provider keywords matching Go's net/url TLD data tables. Worst-
  case per-MB hit rate on the corpus dropped from 22–509 hits/MB to
  ≤0.27 hits/MB; aggregate ~0.06 hits/MB across ~440 MB of Go binaries.

### Added

- `scrump-rules` integration test `fn_marquee` — a false-negative guard
  that plants real-shaped secrets for all 21 marquee provider types
  (GitHub, HuggingFace, OpenAI, Anthropic, AWS, Google, Slack, NVIDIA,
  WandB, Stripe, JWT) and asserts each is still detected by
  `default_detectors()` after curation. Pins the guarantee that
  quarantining noisy rules never silently turns a true positive into a
  leak. Verified out-of-band that `scrub` removes all 21 from raw text,
  tar members, and SQLite cells with zero leaks.

## [0.1.3] — 2026-05-20

### Fixed

- Suppressed runaway false positives from auto-extracted TruffleHog rules
  on real-world artifacts. `scrump scan` and `scrump scrub` previously
  produced unusable noise on common shapes (~60M hits on a 671 MB
  SQLite log, ~159k hits on a 486 KB public OSS tarball) because a long
  tail of auto-extracted rules either had no keyword anchor, anchored
  on generic tokens like `id`/`name`/`org`/`key`/`password`, used
  unbounded `{N,}` quantifiers that greedy-matched entire alphanumeric
  regions, or matched email / version-string / hostname / fixed-length
  hex shapes that occur throughout any real text. 82 structurally-broken
  rule patterns were moved to a `TH_QUARANTINE` list in `scrump-rules`
  and are no longer loaded into the default detector set. The list was
  derived empirically in three passes:
    1. An in-tree audit (`crates/scrump-rules/tests/noise_audit.rs`) that
       runs every active rule against an ≈ 8 MB synthetic corpus and
       flags any rule firing more than 10 times or capturing more than
       1 KB.
    2. Rescanning a real 682 MB SQLite log artifact end-to-end and
       quarantining any rule with more than 100 hits.
    3. A targeted FP-classification pass using the new `--samples N`
       scan flag to inspect actual matched bytes per rule — that surfaced
       another wave of rules whose captures looked like Go function
       names, git SHA-1 commit hashes, GraphQL identifiers, and
       all-zero UUIDs.
  Post-fix on the same SQLite log: **~300 hits, down from 61,059,863
  (~200,000× reduction)**, with an estimated FP rate of ~1.6% based on
  sample-byte inspection (most remaining hits are valid RS256 JWTs,
  Azure CosmosDB keys, NGC keys, HuggingFace tokens, PayPal IDs, the
  literal `AKIAIOSFODNN7EXAMPLE` test key, and other real-shaped
  provider tokens). Users who depend on any quarantined rule for narrow
  inputs can reintroduce it via `--rules-path FILE.yaml`. (#9)
- The TruffleHog parity harness now honors the same quarantine list when
  reading `provider_map.json`, so a provider whose only rules are
  quarantined is skipped instead of having its positive cases fail
  against an empty engine. Net effect on the harness: 201 → 184 known
  cross-provider FPs.

### Added

- `scrump scan --samples N` flag prints up to N example matched-byte
  slices per rule, printable bytes verbatim and non-printable
  hex-escaped, truncated to 120 chars. Lets users characterize whether
  remaining hits are real tokens or false positives — directly the
  workflow used to converge on the 80-rule quarantine list. (#9)
- `scrump-rules` integration test `fp_regression` asserts the active
  ruleset stays bounded on a synthetic noise corpus (log lines, source
  code, config files, `.env` assignments, alphanumeric blob, real-log
  shapes, tar padding ≈ 8 MB): no rule may fire more than 10 times or
  capture more than 1024 bytes, and `scrub` on the corpus must
  overwrite ≤ 0.1% of the bytes. A separate `noise_audit` test
  (`#[ignore]`d by default) prints the full per-rule distribution for
  diagnosing future regressions.

## [0.1.2] — 2026-05-19

### Added

- Release binary matrix grew from 3 to 7 targets. New: Windows
  `x86_64-pc-windows-msvc`, Windows `aarch64-pc-windows-msvc`, macOS
  Intel `x86_64-apple-darwin`, Linux static `x86_64-unknown-linux-musl`.
  Windows builds package as `.zip`; all others as `.tar.gz`. Each
  artifact ships with a matching `.sha256` sidecar.

No code change — same crates as 0.1.1.

## [0.1.1] — 2026-05-19

### Fixed

- Every published crate now declares `readme = "../../README.md"`, so
  the crates.io page renders the workspace README instead of an empty
  description card. No code change.

## [0.1.0] — 2026-05-19

The first tagged release. Covers every format scrump was designed for,
plus two third-party-compat test corpora.

### Added

- **Workspace skeleton** — 14 crates split by concern: `scrump-core`
  (trait surface), `scrump-detect` (regex + entropy + post-filter
  engine), `scrump-rules` (curated + auto-extracted ruleset),
  `scrump-cli` (the binary), 8 format crates, 2 compat-harness crates,
  and a test-fixture crate that generates spec-compliant inputs at
  runtime.
- **Format coverage** (Phase 0..7 e2e gates pass):
  - `passthrough` — raw scan fallback for any file
  - `perf` — `PERFILE2`, header feature sections + data section
  - `tar` — `tar` / `tar.gz` / `tar.zst` / `zip`, recursively
    dispatched per-member
  - `sqlite` — `SQLite format 3`, TEXT/BLOB cells via `UPDATE` + `VACUUM`
  - `nsys` — `.nsys-rep` / `.ncu-rep`, tar-envelope + inner SQLite
  - `elf-core` — 64-bit LE `ET_CORE`, `PT_NOTE/NT_PRPSINFO` cmdline
    + `PT_LOAD` env pages
  - `hprof` — Java HPROF `JAVA PROFILE`, STRING record stream
  - `jfr` — Java Flight Recorder `FLR\0` chunks (structural-safe)
  - `pcap` — tcpdump pcap + pcapng packet payloads
- **Detection engine** — `regex::bytes` + Shannon entropy floor +
  `capture_index` for group-redact patterns + `post_filter` slot for
  Rust-side semantic checks (currently `JwtHsAware` rejects
  HMAC-signed JWTs to mirror TruffleHog's filter).
- **CLI** — `scan`, `scrub`, `verify`, `explain` subcommands; flags
  for `--format`, `--rule` / `--exclude-rule`, `--rules-path`,
  `--backup`, `--no-recursive`, `--threads`, `-q` / `-v` / `--json`.
- **Atomic in-place redaction** — every format crate's `apply` writes
  to a tmp path and renames over the destination; no half-redacted
  files on crash.
- **TruffleHog compat harness** — auto-extracts patterns +
  `PrefixRegex` keyword sets from `pkg/detectors/` and runs scrump
  against every `*_test.go` test case across **864 providers** (2,536
  cases). 2,335 pass; the 201-failure floor is gated by
  `SCRUMP_TH_MAX_FAILURES` so any regression breaks CI.
- **Presidio cross-format harness** — runs Microsoft Presidio's
  52-recognizer test manifest (671 cases) through every binary format
  scrump supports. 617 pass on each of the 8 formats; the 54 failures
  are uniformly Presidio patterns that use lookbehind / backreferences
  that Rust's `regex` doesn't support.
- **CI** — fmt + clippy + tests; phase 0..7 e2e gates; both compat
  harnesses; release pipeline for `x86_64-linux`, `aarch64-linux`,
  `aarch64-darwin` on `v*.*.*` tags.
- **Docs** — README with format table + install + compat results;
  `CONTRIBUTING.md` with detector + format add-a-new-X checklists;
  `SECURITY.md` private-disclosure policy with scope; this changelog.

### Security

This is a fresh repo — no CVEs against earlier versions to backport.
For the disclosure policy, see [`SECURITY.md`](SECURITY.md).

[Unreleased]: https://github.com/avifenesh/scrump/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/avifenesh/scrump/releases/tag/v0.2.1
[0.2.0]: https://github.com/avifenesh/scrump/releases/tag/v0.2.0
[0.1.8]: https://github.com/avifenesh/scrump/releases/tag/v0.1.8
[0.1.7]: https://github.com/avifenesh/scrump/releases/tag/v0.1.7
[0.1.6]: https://github.com/avifenesh/scrump/releases/tag/v0.1.6
[0.1.5]: https://github.com/avifenesh/scrump/releases/tag/v0.1.5
[0.1.4]: https://github.com/avifenesh/scrump/releases/tag/v0.1.4
[0.1.3]: https://github.com/avifenesh/scrump/releases/tag/v0.1.3
[0.1.2]: https://github.com/avifenesh/scrump/releases/tag/v0.1.2
[0.1.1]: https://github.com/avifenesh/scrump/releases/tag/v0.1.1
[0.1.0]: https://github.com/avifenesh/scrump/releases/tag/v0.1.0
