# Changelog

## Unreleased

### Added

- The project-signal tool inventory also looks in per-user install folders
  (sr-cd14): rustup's cargo bin, Scoop shims and WinGet links on Windows,
  `~/.local/bin`, `~/go/bin` and `~/.elan/bin`, after the machine-wide roots. A
  link there counts when it reaches a regular executable. Git still runs only
  from an image inside a trusted root, and a per-user Git only when no
  machine-wide Git exists.
- Windows: `sr rank --session` and `sr observe --session` read cass sessions
  through a qualified `cass.exe` at `%USERPROFILE%\.local\bin\cass.exe`, with
  cass's Windows database default under `%APPDATA%` (sr-winpar.11). Verified
  against the real cass 0.10.0 Windows release.
- Windows writes the snooze configuration (`sr\snoozes.toml`) owner-only, as
  Unix writes it 0600: `sr snooze --apply` creates missing folders privately
  and the file only you and SYSTEM can open.
- Windows names the folder and the access entry that cause an owner-only
  store refusal, with the `icacls` command that fixes it when you can run it
  yourself. Example: "...\ledger grants Everyone (S-1-1-0) read and execute ...
  Fix with: icacls "...\ledger" /remove:g *S-1-1-0". Unix already named the
  mode and the `chmod`.
- Windows writes calibration policy files owner-only: `sr calibrate ...
  --apply` creates its folders privately (refusing an existing folder that is
  not owner-only, without repairing it) and replaces `config.toml`, policy
  revisions, prior snapshots and monitor state with new files only the user and
  SYSTEM can open. `sr capabilities --json` reports `policy-files` available on
  Windows.
- Windows writes hook-installer and snooze backups owner-only, in
  `%LOCALAPPDATA%\skillranker\backups`. If a backup cannot be made
  owner-only, `install-hook`, `uninstall-hook` and `snooze --apply` fail with
  `storage-failure` before changing anything. Backups that earlier builds left
  in `%USERPROFILE%\.local\state\sr\backups` are not touched; review and
  delete them by hand.
- Windows writes owner-only exports: `sr roster --snapshot` and
  `sr rank --save-case` publish a file only the user and SYSTEM can open, with
  `MoveFileExW` (no replace, write-through), so an existing or raced-in target
  is never overwritten. `sr replay` reads cases and policies only from such
  owner-only regular files. Installer backups and calibration policy files are
  still unprotected on Windows and are now reported separately in
  `sr capabilities --json`.
- Windows enforces the request allowance: `sr budget --apply` writes the guard
  under the configuration root (owner-only, `LockFileEx` lock, write-through
  atomic replacement) and the accounting store sits beside the cache with WAL
  and `synchronous=FULL`, so each send is charged durably before it leaves.
  Revalidation before each store effect now rechecks the held folder by path
  and identity instead of re-walking every ancestor, which halved admission
  time on Windows.
- Windows has the ledger and the hook invocation counter, in
  `%LOCALAPPDATA%\skillranker\ledger`, under the same owner-only policy as the
  cache: `sr ledger`, `observe`, `feedback`, `stats`, `snooze` and recorded
  shadow trials work there, and shadow hooks rank and record when an
  initialized ledger can record. The ledger, stats, trace, observation, snooze,
  learning, onboarding and P8 suites run natively on Windows.
- Windows keeps the response cache, its coordinator leases and the provider
  breaker state in `%LOCALAPPDATA%\skillranker\cache`, under the owner-only
  policy of `docs/windows-private-storage.md`: owned by the user, a protected DACL
  for the user and SYSTEM applied at creation, ancestors that no one else can
  rename or re-permission, single-link files, and local fixed NTFS or ReFS
  volumes. A store that fails the policy is refused, never repaired. The Win32
  calls live in the new `crates/sr-win-sys` package, the only one allowed unsafe
  code; `sr` still forbids it. The ledger, hook counter, allowance, exports and
  installer backups remain refused on Windows until their own ports.
- The cache, coordination and breaker suites run natively on Windows, plus a
  Windows policy suite (`tests/cache_windows_contract.rs`).

- Most of the test suites that were gated to Unix now run on Windows too: link
  fixtures use Windows symbolic links (`tests/support/links.rs`), non-UTF-8
  fixtures use lone UTF-16 surrogates (`tests/support/non_unicode.rs`), and
  Unix-only parts (FIFOs, `/dev/null`, mode bits) are split out. The remaining
  gates in `tests/windows_test_matrix.toml` each name the issue that lifts them or
  a permanent reason.
- The loopback TLS provider stubs run on Windows (shared interpreter lookup in
  `tests/support/stub_python.rs`, dual-stack listeners, queued reports, a timer
  watchdog in place of `SIGALRM`), so `jev_retry`, `jev_transport`,
  `transport_failures` and the library's TLS client tests run natively there.
- Windows collects Git `dirty_paths` and the project tool inventory. Tools are
  found only as regular `.exe` files in fixed roots under `%ProgramFiles%` (Git for
  Windows' images and its `cmd` launcher, Node.js, Go, CMake), never `PATH`, the
  user's profile or the workspace; Git runs with `-C <workspace>` and the same
  fsmonitor, untracked-cache and optional-lock protections as on Unix.
- Windows runs owned subprocesses. `subprocess::run` spawns an exact `.exe` in a
  kill-on-close Job Object through asupersync's `ExactImageCommand`, services its
  blocking pipes on worker threads that are always joined before it returns, and
  keeps the deadline, cancellation, output limits and exact environment (plus
  `SystemRoot`). The child runs in `sr`'s current directory. cass sessions and Git
  `dirty_paths` still wait on their own ports, and `sr capabilities --json` now
  reports a component's own porting status separately from its boundary.
- Windows builds. Ranking, roster discovery, Claude transcript and session reads
  run on Windows through a no-follow, handle-pinned file layer; components that
  need an owner-only private store (cache, ledger, enforced allowance, private
  exports and replay files) and cass sessions fail closed there. `HOME` falls
  back to `USERPROFILE` on Windows only. A tag-triggered GitHub Actions workflow
  builds Linux, macOS and Windows release archives.
- A Windows test suite for the file layer and the `sr` binary, running against real
  symbolic links, junctions, reserved names and Claude Code hook input.
- `tests/windows_test_matrix.toml` lists every test gate that runs on Linux but
  not on Windows (165 gates covering 877 tests), with a reason and the issue that
  lifts it or a justified permanent exclusion; `tests/windows_test_matrix.rs`
  fails when a gate is missing from it or an entry is stale.
- `sr capabilities --json` reports platform availability in a new additive
  `platform` field: which boundaries (private storage, owner-only files, owned
  subprocesses, enforced allowance) this build has, and which components and
  command modes are refused, skipped, omitted, reported empty or written without
  owner-only protection when one is missing. On Windows every boundary is
  reported unavailable; Linux and macOS report them available. Each refusing
  implementation asserts its flag at compile time, so the report cannot drift.

- An offline corpus-to-frame exporter connects validated adjudicated primary
  cases and explicitly recorded outcomes to `sr eval`. It preserves failures
  and unknown judgments, checks case/roster/split bindings, and publishes private
  files without overwriting existing targets. Export integrity is separately
  verifiable; preparing a frame does not establish a relevance or rollout gate.

### Fixed

- `sr observe` no longer restarts a native Claude transcript from byte 0 after
  a pass that read nothing new or ended on records without a `uuid` (sr-j7k5).
  Such a pass stored the placeholder `event-0` as its watermark id instead of
  the last identified record, so the next pass could not prove the watermark,
  treated the file as replaced and re-read it one window at a time. Counts
  stayed correct, but long sessions were read again and again. The watermark
  now keeps the last identified record. A cursor already stored as `event-0`
  is re-read from the start once and then resumes normally.
- Parser fixes now reach transcript records `sr observe` had already read
  (sr-stbr). Observation cursors did not record which parser version read the
  bytes behind them, so after a fix such as sr-4no9, loads recorded earlier
  stayed `attempted`. Ledger schema 3 (`sr ledger migrate --apply`, migration
  `v3-cursor-parser-version`) stores the version with each cursor; a cursor
  from another version, or one written before the migration, is re-read from
  the start once, upgrading earlier rows in place without adding new ones.
  Ledgers at schema 1 or 2 keep working as before without the check;
  `sr ledger status` offers the upgrade.
- Continued Claude sessions have a session identity again (sr-pru1). Claude
  starts a continued session's transcript with the history it inherited, still
  under the earlier session's ID; `sr` required every session ID in the first
  64 KiB to match the file name, so the hook failed every turn with
  `missing-session`, `observe` refused the transcript and discovery reported an
  incomplete inventory. Inherited history may now precede the file's own
  records, and when the first 64 KiB holds only inherited history, the file's
  tail must end under its own ID. `observe` records only the session's own
  loads; inherited ones belong to the earlier session's transcript.
- `sr observe` reads native Claude transcripts: it resolves the active branch
  with the hook's lineage (sr-3l1x), and a Skill result counts as loaded when
  Claude's record-level `toolUseResult.success` reports success (sr-4no9).
- Windows: a stalled stdin read no longer leaves a helper thread behind. When the
  read ends for any reason, including the deadline with the writer still open,
  the pending read is cancelled and the helper joined within 50 ms (sr-winpar.15;
  `crates/sr-win-sys` gains `CancelSynchronousIo`, approved for this use).
- Windows: a folder `sr` reads below can no longer be redirected by renaming
  one of its parent folders mid-read. Each root (and each linked skill folder)
  is held by its final path together with every ancestor of that path, from the
  drive root down, while `sr` uses it (sr-winpar.14). Other programs cannot
  rename those parent folders during that time; their contents are unaffected.
- Skills installed as links are found. A link directly in a skills folder that
  reaches a directory (what a skills manager creates for each skill, and what
  Claude Code loads) is now that folder's skill, named after the link and
  followed one hop wherever it points (sr-winpar.32). Previously every such
  link was skipped, so a personal folder of 53 linked skills gave an empty
  roster. Links below the top level, dangling links and links to files are
  still skipped and reported as `symlinked-directory-skipped`; a linked
  folder is never descended. Discovery, the name proof, revalidation and
  `--roster` import apply the same rule.
- Roster discovery no longer walks version-control metadata (`.git`, `.hg`,
  `.svn`). A skills folder kept under git spent the 10,000-entry discovery
  budget inside `.git`, which made the roster partial and slow; with 303 skills
  on Windows, `sr roster` went from 375 ms to about 258 ms (p50).
- Concurrent rankings no longer time out waiting for the request allowance
  on Windows. Each admission now opens and checks the accounting store
  before taking the shared lock, reads the guard through the lock's
  already-checked folder, and no longer re-checks the lock file on every poll
  while waiting. The lock is held for about half as long. Before, four
  concurrent `sr rank` processes could exceed the 250 ms admission budget
  and get `budget-state`, sometimes after their charge was kept. On Unix the
  store is also opened before the lock; the other checks are unchanged.

- Unix hook-installer and snooze backups are now owner-only or refused. The
  backups directory is walked and created without following symlinks. It must
  be owned by you with mode 0700, under parents nobody else can write to, and
  is never repaired. Each backup is created exclusively with mode 0600 and
  verified. Any failure, including a relative `XDG_STATE_HOME` or no state or
  home directory, is a `storage-failure` before the settings change. Before,
  permission failures were ignored, symlinks were followed, and backups fell
  back to the shared `/tmp/sr-backups`. That fallback no longer exists.

- The loopback provider stub (`tests/fixtures/jev-tls/provider_server.py`) now
  writes fixture files byte-for-byte (Windows text mode turned an "unchanged"
  rewrite into a change), tolerates a client that hung up first
  (`ConnectionAbortedError` on Windows), and waits for a release line without
  `select()` on stdin, which Windows supports only for sockets.
- Windows: a Claude transcript path with a `..` component is refused before
  anything is opened. Win32 resolves `..` lexically, even through a folder that
  does not exist, so `missing\..\session.jsonl` used to open the grandparent as
  its authority and be accepted as a first prompt, where Unix refuses it.
- Windows: an absolute path or link target spelled with different case than its
  authorized root is no longer refused. It matches only when the prefix opens to
  the root's own file identity, so a case-sensitive directory's other spelling
  is still refused.
- `scripts/validate_public_contracts.py` and `tests/platform_boundary_contract.py`
  run on Windows. The validator checks shell examples with Git for Windows' bash
  (never the System32 WSL launcher) and pipes them as bytes, and reports a
  missing bash by name instead of "invalid documentation input". The platform
  probe writes `#[path]` attributes as Rust raw strings, which also keeps
  non-ASCII paths valid.
- Shadow-mode hooks no longer spend provider requests when nothing can be
  recorded. With `--no-ledger`, `--no-persist`, or a ledger that is missing,
  read-only or cannot be opened (always, on Windows), `sr hook claude` in shadow
  mode skips ranking before any provider admission, allowance debit or breaker
  probe, exits 0 with empty stdout and names the reason in one stderr line.
  Advisory mode and `sr rank` are unchanged.
- Windows: ranking no longer fails with exit 9 for lack of `/dev/urandom`; keys,
  tokens and sampling seeds use the OS CSPRNG. `install-hook` writes a command
  Git Bash can run. `sr hook claude` and `--context -` read piped stdin. `sr eval`
  no longer overflows the main thread's stack. Discovery and roster manifests
  assign equal skill IDs. A workspace-relative root stays held against rename.
  Transcript paths refuse reserved names, streams and trailing dots or spaces.
  Piped `rank` input without a mode reports the mode error rather than discovery.
- Hook installation no longer tells Windows users to run `sr ledger init`.
- An oversized file read by `sr eval` reports exit 7 with `oversized-input`,
  matching the documented mapping, rather than exit 8.

- Queued blocking work rechecks cancellation and its work deadline before
  starting filesystem, regex or SQLite callbacks. Work that already started
  still drains, and late results remain withheld.
- Offline corpus, export and paired-cohort preparation reject invalid JSON
  whitespace and escaped unpaired surrogates, including unused metadata and
  object keys. Evaluation case, label and live-case imports also reject non-JSON
  edge whitespace and duplicate keys with equivalent escaped spellings. Their
  decoded-key checks now use the existing shared JSON decoder. Valid JSON
  whitespace and Unicode remain supported.
- Claude's first prompt now reaches ranking even when the harness has not yet
  created its workspace transcript directory. Absence is checked without
  widening transcript-read authority or creating native files.
- Paired-cohort freezes now bind the agent, selector and adjudicator registry.
  Changed participants fail validation; older unbound artifacts retain observed
  counts without a confidence-bound claim.
- A final CLI timeout now discloses when its returned outcome could not be
  reconciled with a prepared ledger success. The diagnostic preserves usage
  and bounded warnings without overwriting another delivery's durable record.
- Product e2e reports reconcile summary counts with individual test results
  and require each target to run tests. Missing result lines, empty targets
  and ambiguous test names can no longer produce a passing complete-suite report.
- Runtime shutdown drives owned cancellation before bounded thread teardown.
  Timely rankings retain their completion timestamp across a delayed CLI
  continuation; genuinely late work remains withheld.
- Product coverage now includes the five recent boundary repairs and references
  current production cache tests. Catalog validation catches undeclared ignored
  tests before execution.
- Successful ranking also reports unconfirmed optional ledger finalization when
  storage is busy or unavailable, preserving advice and measured provider usage.
- Replay keeps missing fits unknown, uses only locally admitted shortlisted fits
  for abstention reasons, and preserves live shortlist order for floating-point
  reductions. Frozen imports validate stage order, rerank size and chosen
  probability projections; each local policy weight is checked independently.
- Success-ledger recording follows fallible result preparation and required case
  export, so export failure records the unavailable outcome with incurred usage.
  Failure finalization uses its existing bounded clock budget and reports
  unconfirmed recording without replacing the original failure or usage.
- Legacy replay preserves declared roster coverage and retrieval provenance; a
  captured Quill subset is no longer reported as a complete roster.
- Private replay capture uses case schema 2 (legacy cases remain readable)
  and retains versioned frozen logical requests, full
  validated responses, final provider wire requests and option maps, complete local binding membership, actual
  eligibility verdicts and numeric adjustments. Replay checks artifact consistency
  and the computation/numeric profile before claiming exact parity. Legacy inputs,
  additional redaction, missing gates/stages and incompatible profiles are explicit.
- JSON import preserves floating-point bits through serialization/deserialization,
  including gate values that otherwise changed by one ULP and invalidated a case.
- Replay rejects duplicate fit definitions and preserves workflow/unknown-kind
  eligibility. Legacy loaded-reference suppression requires an available matching
  revision. A partial policy comparison now reports partial status in its JSON
  envelope; a matching decision label alone no longer passes the parity gate.
- `sr rank --save-case` redacts explicit request text and candidate descriptions
  before retaining them, including before truncating the prompt summary. Both
  explicit and provider-backed cases record wall-clock milliseconds in
  `local_evidence.as_of_unix_ms`; they previously recorded process elapsed time.
  Serialization and export use the invocation's completion checks, withholding
  late success, and reported latency includes export work. Serialized bytes,
  including JSON escaping, are capped before growing the capture buffer.
- `sr rank` preserves measured and unknown provider usage when work or cleanup
  exceeds the deadline. Existing failures keep their complete receipts; late
  successful decisions become timeouts without suggestions.
- `sr rank` reads configured `roster.roots` as `sr roster` does. Their
  skills can be suggested or requested, are reported as unverified, and rank
  below Claude's own directories. Previously a configured skill was listed
  by `sr roster` but invisible to rank. A session from a harness other than
  Claude Code is now refused (`unusable-roster`, exit 5) unless it supplies
  `--roster`, instead of being ranked against Claude's skills.
- The response cache and single-flight leases now also key on where a
  session came from (native transcript, normalized import or cass), its
  producer, its agent and the active native branch. Identical redacted
  requests from different producers, agents or forks of one session could
  share a cached answer; a normalized import can no longer join a native
  session's cache by reusing its IDs.
- `sr rank` accepts Jev Choice distributions whose total is within 0.1 of
  one and renormalizes them, keeping the raw values. The live provider
  returns totals such as 0.99 for large Choices, and the previous 1e-4 bound
  rejected every such answer, so live ranking of large rosters failed.
- `sr rank` on a Claude transcript ranks the latest prompt the user
  submitted. Claude also writes `user` records nobody typed: injected meta
  content, compaction summaries, task notifications, interrupt markers and
  local command output. About one real session in six ended with one, and
  rank took it as the request. Such records are now kept as context only.
- A Claude transcript read only in part now says so. Reading just the
  bounded 2 MiB tail sets `quality.history_windowed`. An unfinished last
  record, unread backlog, oversized or duplicate-key records, or tool results
  whose invocations the read window does not explain set `quality.source_gaps`
  and make `context_quality` `partial`. These were reported as complete, and
  `source_gaps` was never set.
- `sr rank --transcript` no longer gives every native transcript the same
  session identity. Two sessions with identical content could share a cached
  response, and the latest request was sent to Jev twice, once as the request
  and again as history. The current request now keeps its native event
  identity. A transcript that does not attribute itself to a session of this
  workspace keeps its cache and single-flight namespace private to that run.
- `sr rank` honors `--timeout-ms`, `SR_TIMEOUT_MS` and trusted
  `ranking.timeout_ms`. The deadline still runs from process entry. Before
  this fix every rank used the 3,000 ms default, whatever was configured.
- Concurrent identical `sr rank` runs share one provider evaluation even when
  they open a new cache at the same moment. A run that met SQLite busy while
  opening the response cache or the lease store, or while reading the
  leader's lease, used to send its own evaluation. It now retries briefly
  within its budget, and a failed lease read no longer ends a follower's wait.
- User exclusions reach every rank path. "Don't use skill X" in the prompt
  or in an earlier turn now removes X before any provider request. A request
  for a skill that is also excluded, by configuration or directive, is refused
  as a conflicting directive (`unresolved-explicit`, exit 5), not granted.
- `sr rank` retries transient provider failures (429, 5xx, connection errors)
  within one per-invocation allowance of two logical requests and four HTTP
  attempts. It honors `Retry-After` and the entry deadline, and never retries
  authentication or invalid answers. Trusted policy is re-authorized before
  every attempt, retries included. Each rank had made exactly one attempt per
  stage with no allowance.
- A rank failure after its input is admitted is a full `unavailable` decision.
  This covers a superseded policy, withdrawn consent, a roster change, a
  timeout and a provider failure. The decision keeps the stages that ran and
  every request, attempt and token already incurred. An attempt that started
  but returned no usage is counted as unknown usage, not zero.
- `sr rank --offline` with no cached result reports `cache-miss` (exit 11), as
  documented, instead of `network-denied`. Provider admission uses the shared
  admission check for both stages.
- `sr rank` discovers and revalidates Claude user skills in
  `$HOME/.claude/skills`, as `sr roster` does. It had looked under the
  configuration root, so personal skills were invisible to ranking.
- Rank decisions report what actually ran. Abstentions after a wide or rerank
  call carry their real usage, stage estimates and returned models instead of
  zeros and nulls. Ranked output reports real candidate counts, digests of the
  evaluated candidate sets rather than fixed placeholders, and the provider's
  returned model next to the requested alias.
- Withdrawing trusted network consent before a pending send refuses it as
  `network-denied` (exit 8), as documented, rather than `superseded`.
- `sr rank` reads `--context`, stdin and `--roster` as bounded regular files:
  an oversized context is `oversized-input`, and a FIFO, device or symlink
  leaving its directory is refused with a typed error instead of blocking or
  being read. The trusted `context.profile` and configured ranking weights now
  apply (both were hard-coded), every effect restriction comes from the effect
  gate, and the wide request fingerprint binds the exact request bytes and
  effective endpoint under a fresh random key rather than a fixed one.
- Scoped roster authority withholding to affected invocation names and continue
  past per-file read errors during Claude plan resolution (`sr-fzia`). Individual
  malformed or escaping skill files now withhold authority only for the callable
  names they could claim, leaving the remaining valid skills advisory and
  inspectable, while unknowable layouts and root-level failures remain globally
  withheld.
- Several test fixtures keep their temporary trees after the run. They named
  them only by process ID and a counter, so a reused process ID on a build
  worker could pick up an earlier run's tree. The names now include a
  timestamp, and the trees are created exclusively.
- Matrix source-reference validation rejects unittest methods overwritten or
  deleted in the class body instead of counting their earlier declarations as
  test evidence. A surviving method still makes the class reference eligible;
  declaration validation remains distinct from an execution receipt.

### Added
- `sr rank --session PATH` ranks an exact cass session. It needs no setup:
  `sr` finds an installed cass 0.8.0 in the standard bin directories, uses
  cass's own database (or `CASS_DB_PATH`), and computes the binary's digest.
  The path must be a session cass records for this workspace, and its agent
  decides the harness. It was refused as unavailable before.
- Bare `sr rank` discovers the workspace's Claude Code session under
  `$HOME/.claude/projects` and trusted-user `context.transcript_roots`:
  - A transcript counts only when its own records name this workspace as
    their first working directory and carry its file name as the session ID.
  - One session is used and disclosed as `discovered-session`. Several
    sessions need `--latest` (now accepted), which picks the one with the
    latest recorded activity and discloses it as `latest-session`. No session is
    `missing-session`.
  - An explicit `--transcript` with the same attribution gets a durable
    session identity, so its exact repeats are served from the cache.
  - An unreadable or unresolved transcript makes discovery incomplete rather
    than being skipped. A stub Claude leaves with only session metadata and no
    working directory, read in full, is not a session and blocks nothing.
- `sr rank --dry-run` prints a non-actionable `preview` artifact:
  - the exact redacted wide request a matching `--no-persist` run would send,
    with its byte count, disclosure receipt and effect receipt; or
  - the local decision (explicit, abstain or unavailable) that ends the run
    before any request.
  `--dry-run --shortlist-ids ID,...` also previews the rerank request for a
  supplied shortlist. Dry runs were reported as an `abstain` decision carrying
  only the request size.
- `sr rank` keeps an exact response cache in the owner-only platform cache
  directory. An identical request in the same session is answered without
  contacting Jev, with zero new usage, for up to ten minutes; `--offline` can
  serve a complete cached pair. Fingerprints use a random key kept in the
  store. The cache never crosses sessions, and a cached wide answer is never
  paired with a fresh rerank. `--no-cache`, `--no-persist` and `--dry-run`
  never touch it. The cache store schema is now version 2; a version 1 store
  is refused and ranking continues uncached.
- `sr capabilities --json` prints this build's capability registry
  (`sr.capabilities.v1`): every command as implemented or planned, flags
  refused until their phase, adapter evidence, schema versions, features,
  limits and exit codes. The foundation document and `limits`/`ErrorKind`
  supply it. Planned commands are refused, `rank --save-case` is refused until
  P5, and bare `sr` now ranks as documented.
- A catalog-driven product e2e runner, `scripts/e2e/product.sh`, runs any
  suite in `scripts/e2e/product/`. A complete run may leave ignored only opt-in
  tests the catalog declares with a reason. A test's own `--exact` child run
  neither counts as a target nor rescues a failure. The roster suite now uses
  the same runner.
- Product e2e case evidence. `scripts/e2e/product/roster.json` maps each P2
  e2e case to the real Rust tests that establish it. `scripts/e2e/product_cases.py`
  checks the mapping against the sources and the contract matrix, and evaluates
  each case from the actual test log. The roster suite now runs Quill-query,
  local-inspection and P2 gate targets too, and it passes only if every case
  passes. `tests/p2_gate.rs` checks that every admitted option maps to a
  currently authorized file whose bytes match the record. An import test shows
  that importing a roster changes nothing on disk. Stale P2 matrix test
  references now name the tests that exist.
- `sr doctor` readiness report: configuration validity with a policy
  fingerprint, roster counts and causes, key presence (never "verified"),
  network consent, transport evidence state, ledger and hook mode. Each is
  reported separately, with one next step per failed check and no request,
  installation, migration or state write. `sr doctor --config` now includes the
  policy fingerprint. Only a valid configuration has one. Historical transport
  evidence is invalidated by any change in version, runtime, endpoint, model or
  timeout. No live check writes it yet.
- Central `effects::EffectGate`. One validated set of effect flags now derives
  the context source policy, response-cache, ledger and runtime-state access,
  history availability, network consent and a printable effective-mode
  receipt. A disabled ledger reports history as withheld (unknown), not empty.
  Tests observe cache files, cass child starts and loopback provider sockets
  for every valid flag combination. No shipped command consumes the gate yet.
- Shared bounded configuration loading and effective-policy file refresh through
  `cli::ConfigFiles`, retaining invocation CLI/environment overrides and typed
  receipt comparisons. CLI precedence and real-file refresh cases are exercised;
  rank admission/publication integration remains pending.
- Optional local `context::signals` collection: bounded allowlisted filenames
  and trusted executable presence, safe Git 2.36+ status with fsmonitor disabled,
  private relative paths, omission counts, and a 250 ms stage budget. No tool
  probing, network calls, or provider/CLI integration is added.
- Pure `context::parse_normalized_context` decoding with a 1 MiB input bound,
  depth-64 JSON validation, duplicate-key and definition rejection, and fixed
  diagnostics. Parsed identities and paths remain local declarations, not
  filesystem, network, or native-observation authority.
- Owned bounded subprocess execution under `subprocess`: trusted-resolved
  argv executables with canonical-path authority grants, empty-by-default
  environments that reject provider/proxy/loader variables, independently
  bounded pipes, deadline cancellation with Unix process-group kill and
  reaping, and no shell interpolation or detached workers. Requires `nix`
  signal/process support on Linux/macOS; other platforms refuse before spawn.
- Pure TypeSafe Jev Choice/Noul codecs with bounded JSON, duplicate-key
  rejection, exact question/option matching, validated usage and distributions,
  and separate raw versus rounding-normalized probabilities. One consented
  synthetic-content live capture (model jev-1.13.0 at capture time) is recorded
  with provenance; it is a time-bounded wire observation, not a model pin, and
  establishes no transport readiness or ranking gate.
- Standalone bounded secret redaction under `privacy::redaction`, with
  whole-field-before-excerpt scanning, merged-match counts and final JSON
  payload inspection. Pattern/test provenance is recorded in
  [third-party notices](THIRD_PARTY_NOTICES.md). This library boundary does
  not yet establish live ranking or hook integration.

- Rust 2024 package with a pinned toolchain/lockfile, help/version bootstrap CLI,
  identity/provenance types, bounded resource accounting, and frozen evaluation
  fixtures. [Initial verification](docs/verification-p0.md) and the
  [foundation audit](docs/verification-foundation-audit.md) identify the exact
  source and focused checks; they do not certify product ranking.
- Versioned [adapter/capability contracts](docs/adapter-contract.md) and
  [decision, error, trace and report contracts](docs/output-contract.md), with
  synthetic examples kept separate from real-harness or live-provider evidence.
- Pure [configuration and authority contracts](docs/config-contract.md) for
  trusted layers, disclosure restrictions, consent, persistence modes and
  effective-policy revalidation. Filesystem loading and runtime effects retain
  their separate integration gates.
- Bounded offline test runner, sanitized evidence records and phase-specific
  contract coverage scaffolding. These validate the test infrastructure;
  future product cases remain planned until their own execution evidence exists.
- Comprehensive SkillRanker design: live-session context, two-pass Jev ranking,
  local calibration, hook integration, and an inline terminal interface.
- Product and CLI documentation, repository engineering rules, and development
  file conventions.
- MIT License with the OpenAI/Anthropic Rider.
