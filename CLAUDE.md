# infralight/kics

Firefly's fork of [Checkmarx/kics](https://github.com/Checkmarx/kics). The Go module path is still
`github.com/Checkmarx/kics/v2`, so imports are unchanged.

This repo is consumed in exactly three ways, by two services:

| Consumer | Form | What it runs | Code line |
|---|---|---|---|
| **iac-ci** (kics-worker) | **Binary** | `kics scan`, one process per scan | `main`, release `v<N>` |
| **iac-ci** (kics-worker) | **Library** | `pkg/scan`, imported and run inside the worker process | `main`, by module tag |
| **governance** (governance-runner) | **SDK** | the Go packages, imported and run in-process | tags `v2.1.21-infralight.N` |

iac-ci uses the binary and the library; governance uses the SDK. The two services run different code
lines, so check which one a change reaches before assuming it affects a service.

## 1. Binary in iac-ci: kics-worker (in production)

- **Line:** `main`, which branched from upstream on 2024-10-01 (the v2.1.3 era) plus our own commits.
- **Release:** every push to `main` runs `.github/workflows/release-binary.yaml`, which builds only
  `cmd/console` (`kics` for arm64, `kics-amd64`) and publishes it as release `v<run_number>`.
- **Consumer:** `iac-ci/components/kics-worker/Dockerfile` pins `KICS_VERSION`, `KICS_COMMIT` and
  `KICS_SHA256` together. Merging here changes nothing in production until those three are bumped.
- **Queries ship from here too:** the image copies `assets/queries/terraform` from the same tag into
  `/rules`. A query or library change on `main` is a behaviour change for the worker.
- **How it is run:** one `kics scan` process per scan (the plan scan and the changed `.tf` scan are
  separate processes), with `--type Terraform`, `-q <account rules>,/rules`, `--max-file-size 50`,
  `--secrets-regexes-path`, `--exclude-queries`, and the default 60 s query timeout.
- **Contract the worker depends on:**
  - Exit codes: 0 and 20-60 are success (60 = critical findings), 126 is an engine error.
  - The JSON report: `line` (used to cut the code snippet), `resource_type` and `resource_name`
    (joined as `type.name` to match plan resources), severity counters.
  - Changing search keys, resource names or similarity IDs changes what the worker stores.

## 2. SDK in governance (Go library)

- **Line:** tags `v2.1.21-infralight.N`, which are upstream v2.1.21 plus a few engine fixes
  (branch `INFL-15889-failed-queries-and-decode-timeout`). This line shares nothing with `main` after
  the 2024 base.
- **Consumer:** `infralight/governance` `go.mod` has
  `replace github.com/Checkmarx/kics/v2 => github.com/infralight/kics/v2 v2.1.21-infralight.N`.
  The pin is by tag and `go.sum` hash: never move or delete these tags.
- **How it is used:** `internal/producer/kics` builds a Terraform document from inventory resources,
  parses it with `pkg/parser/terraform`, and evaluates rules with a pool of in-process
  `engine.Inspector`s inside the governance-runner. No CLI, no report file.
- **API it calls:** `engine.NewInspector`, `engine.Inspector`, `engine.DefaultVulnerabilityBuilder`,
  `engine.Tracker`, `source.NewFilesystemSource`, `source.RegoLibraries`, `parser.NewBuilder`,
  `terraformParser.NewDefaultWithVarsPath`, `assets.GetEmbeddedLibrary`, `pkg/model`, `pkg/utils`.
  Keep these signatures stable on the tag line.
- **Changes on `main` do not reach governance**, and fixes on the tag line do not reach the worker.
  An engine fix that both need has to be made on both lines.

## 3. Library in iac-ci: kics-worker (replacing the binary in production)

- **What it is:** the kics-worker imports this module and runs each scan in its own process through
  `pkg/scan` (`scan.NewClient`, `Client.PerformScan`), the same code path as `kics scan`, with
  `scan.Parameters.Embedded` set. The stock Terraform queries are compiled once per process
  (`engine.WarmShared`, `pkg/engine/qcache.go`). It replaces the per-scan `kics scan` exec, so treat it
  as the production path for iac-ci scans, not as an experiment.
- **Line:** `main`, pinned in iac-ci by a module tag cut from `main`. That tag series is separate from
  `v2.1.21-infralight.N`; never tag `main` with a name from the governance series.
- **Status:** landing through the `INFL-23346-*` PRs. Until the rollout is complete the binary in
  section 1 is still what runs; check `components/kics-worker/go.mod` and the Dockerfile in iac-ci to
  see which one is live.
- **Same contract as the binary:** the queries from `assets/queries/terraform` and the report fields in
  section 1 still apply. There is no exit code: the worker gets the returned error and reads the JSON
  report, which is always written.
- **What changes compared with the binary:**
  - Scans share the worker's process, so package-level state, an unrecovered panic, a
    `log.Fatal`/`os.Exit`, or a concurrent map write in engine code ends the worker and every scan in
    flight. Treat any global in `pkg/` as shared between tenants.
  - The process stdout is the worker's log stream. With `Embedded` a scan writes nothing to stdout;
    keep it that way and send messages to the zerolog global logger, which the worker owns.
  - This repo's `go.mod` becomes a build input of iac-ci. A dependency bump here moves the versions
    the worker is built with, and through the iac-ci workspace those of its other components. Say so
    in the PR when `go.mod` changes.
- **API it calls:** `scan.Parameters`, `scan.NewClient`, `Client.PerformScan`,
  `progress.InitializePbBuilder`, `printer.NewPrinter`, `source.NewFilesystemSource`,
  `engine.WarmShared`. Keep these signatures stable on `main`, or change iac-ci in step.

## Not using this fork

- `kics-evaluator` builds upstream Checkmarx KICS from source.
- iac-ci imports `github.com/Checkmarx/kics v1.7.13` only for the `model.Summary` type.

## Rule: every change must work for all three consumers

Before changing anything under `pkg/`, `internal/` or `assets/`, check it against the binary, the SDK
and the library, and say in the PR description how each one is affected (or why it is not).

- **Binary (one process per scan):** CLI flags, exit codes and the JSON report fields listed in
  section 1 must not change meaning. Stock query or Rego library edits change production findings.
- **SDK and library (governance and the worker import the packages):** do not change or remove the
  exported signatures listed in sections 2 and 3 without a matching change in the service that calls
  them. Behaviour must not depend on `cmd/` setup such as flag parsing, `InitShouldIgnoreArg` or a
  working directory containing `assets/`. Return errors; never
  `os.Exit`, `log.Fatal` or panic from library code. New behaviour that a library caller did not ask
  for (caches, background goroutines, global settings) must be off unless explicitly enabled.
- **Library (many scans in the worker's process):** no new package-level mutable state; put state on
  the instance (parser, inspector, service). Anything shared needs a lock and a `go test -race` test
  that runs scans concurrently. Bound memory per process, not per scan.
- **Both code lines:** an engine fix usually applies to `main` and to the `v2.1.21-infralight` line.
  Make it on both, or note in the PR which line is missing it. When the lines are merged, each side's
  fixes must survive: decode timeout failing the query, the locked `failedQueries` map and
  `ResetFailedQueries` from the SDK line; the instance-owned Terraform variable map, the secrets
  metadata lock and the compiled-query cache from `main`.
- **Tests:** a change to shared engine code needs a test that exercises it the way each consumer does:
  through `kics scan`, through `engine.NewInspector` directly, and through `pkg/scan` with scans
  running concurrently in one process.

## Working here

- **Upstream:** `main` is several hundred commits behind Checkmarx `master`. Do not merge upstream
  wholesale: upstream keys Terraform plan resources by address, which changes resource names, line
  detection and similarity IDs for the worker. Cherry-pick and compare reports on a plan first.
- **Tests:** helpers call `test.ChangeCurrentDir("kics")`, so the checkout directory must be named
  `kics` (a worktree with another name hangs).
- **Concurrency changes:** run the affected packages with `go test -race`.
