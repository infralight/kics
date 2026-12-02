// kics-serve: a long-lived KICS process. Stock queries are compiled once at start (engine.WarmShared);
// each job is a normal KICS scan (pkg/scan, same code path and JSON report as `kics scan`) run in-process.
//
//	kics-serve -socket /tmp/kics.sock -queries-path /queries/terraform
//
// It listens on a unix socket only, readable and writable by its own user: a job is trusted like the
// arguments of `kics scan`, so only a local caller that could run the CLI itself can send one.
//
// POST /scan  body: JSON with `kics scan` flag names, e.g.
//
//	{"path":["/work/plan.json"],"queries-path":["/work/rules","/queries/terraform"],
//	 "output-path":"/work","output-name":"results","report-formats":["json"],"type":["Terraform"]}
//
// path and output-path are required; other fields left out take the `kics scan` defaults, and queries-path
// defaults to the stock queries. The report is written to <output-path>/<output-name>.json as by the CLI.
// The JSON report is always written, output-name must not contain a dot, and a job gets 409 while another
// running job has the same output-path and output-name. reply:
//
//	{"durationSec":..,"error":"","exitCode":50,"queriesFailed":0}
//
// exitCode is what `kics scan` would exit with: 0, 20-60 by the highest severity found, 126 when the scan
// failed (error is then set). queriesFailed counts the queries that failed or timed out.
// GET /healthz -> 200 once warm; GET /stats -> heap and cache counters.
//
// Scans are CPU-bound and the query timeout counts wall-clock time, so scans that share a CPU stretch
// each other's queries towards that timeout. -scan-workers sets the query workers of each parser of a
// scan (a Terraform job has two parsers: plans and .tf files), -max-concurrent the scans at once. Keep
// the workers of all running scans within the CPUs of the machine.
//
// A scan runs in this process: a panic in one of its goroutines, or the process running out of memory,
// ends every scan in flight. The caller has to be able to start kics-serve again and run those jobs again.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	consoleHelpers "github.com/Checkmarx/kics/v2/internal/console/helpers"
	"github.com/Checkmarx/kics/v2/internal/constants"
	"github.com/Checkmarx/kics/v2/pkg/engine"
	"github.com/Checkmarx/kics/v2/pkg/engine/source"
	"github.com/Checkmarx/kics/v2/pkg/model"
	consolePrinter "github.com/Checkmarx/kics/v2/pkg/printer"
	"github.com/Checkmarx/kics/v2/pkg/progress"
	"github.com/Checkmarx/kics/v2/pkg/scan"
	"github.com/google/uuid"
	"github.com/rs/zerolog"
)

type job struct {
	Path               []string `json:"path"`
	QueriesPath        []string `json:"queries-path"`
	OutputPath         string   `json:"output-path"`
	OutputName         string   `json:"output-name"`
	ReportFormats      []string `json:"report-formats"`
	Type               []string `json:"type"`
	MaxFileSize        int      `json:"max-file-size"`
	SecretsRegexesPath string   `json:"secrets-regexes-path"`
	Timeout            int      `json:"timeout"`
	ExcludeQueries     []string `json:"exclude-queries"`
	CloudProvider      []string `json:"cloud-provider"`

	workers int // query workers per parser, from the process settings
}

// defaults are the settings of the process that a job leaves out or cannot set.
type defaults struct {
	stock   string // queries of a job that names none
	workers int    // query workers per parser of a scan; 0 = one per CPU
}

// prepare rejects a job that cannot produce a report and gives the fields it leaves out the `kics scan`
// defaults; queries default to the stock queries the process was started with.
func (j *job) prepare(d defaults) error {
	if len(j.Path) == 0 {
		return errors.New("path is required")
	}
	if j.OutputPath == "" {
		return errors.New("output-path is required")
	}
	if len(j.QueriesPath) == 0 {
		j.QueriesPath = []string{d.stock}
	}
	if j.OutputName == "" {
		j.OutputName = "results"
	}
	j.OutputName = filepath.Base(j.OutputName) // as the CLI: a file name inside output-path
	if strings.Contains(j.OutputName, ".") {
		// every report format adds its own extension to a plain name; with a dot in it some formats
		// keep the name as it is and two formats of one job can end up writing the same file
		return errors.New("output-name must not contain a dot")
	}
	if j.MaxFileSize == 0 {
		j.MaxFileSize = 5 // MB; 0 would skip every non-empty file
	}
	if j.Timeout == 0 {
		j.Timeout = 60 // seconds; 0 would cancel the scan at once
	}
	if len(j.CloudProvider) == 0 {
		j.CloudProvider = []string{""}
	}
	if len(j.Type) == 0 {
		j.Type = []string{""} // all platforms; the analyzer reads the first element
	}
	formats := consoleHelpers.ListReportFormats()
	if slices.ContainsFunc(j.ReportFormats, func(f string) bool { return strings.EqualFold(f, "all") }) {
		j.ReportFormats = formats // as the CLI
	}
	for _, f := range j.ReportFormats {
		if !slices.Contains(formats, strings.ToLower(f)) {
			return fmt.Errorf("unknown report format %q, supported: %s", f, strings.Join(formats, ", "))
		}
	}
	if !slices.ContainsFunc(j.ReportFormats, func(f string) bool { return strings.EqualFold(f, "json") }) {
		j.ReportFormats = append(j.ReportFormats, "json") // the reply is filled from the JSON report
	}
	j.workers = d.workers
	return nil
}

// reportFile is the JSON report of a prepared job.
func (j *job) reportFile() string {
	return filepath.Join(j.OutputPath, j.OutputName+".json")
}

// result is the reply to a job.
type result struct {
	DurationSec float64 `json:"durationSec"`
	Error       string  `json:"error"`
	// ExitCode is what `kics scan` would exit with: 0, 20-60 by the highest severity found,
	// 126 when the scan failed.
	ExitCode int `json:"exitCode"`
	// QueriesFailed counts the queries that failed or timed out; the CLI only writes it to the report.
	QueriesFailed int `json:"queriesFailed"`
}

// fromReport fills the exit code and the failed queries from the JSON report of a finished scan:
// pkg/scan does not return its summary.
func (r *result) fromReport(j job) error {
	raw, err := os.ReadFile(j.reportFile())
	if err != nil {
		return err
	}
	var report struct {
		model.Counters
		model.SeveritySummary
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		return err
	}
	r.ExitCode = consoleHelpers.ResultsExitCode(&model.Summary{SeveritySummary: report.SeveritySummary})
	r.QueriesFailed = report.FailedToExecuteQueries
	return nil
}

// scanJob runs a prepared job and reports it the way `kics scan` does through its exit code.
func scanJob(ctx context.Context, j job) result {
	var r result
	t := time.Now()
	err := run(ctx, j)
	if err == nil {
		err = r.fromReport(j)
	}
	if err != nil {
		r.Error, r.ExitCode = err.Error(), constants.EngineErrorCode
	}
	r.DurationSec = time.Since(t).Seconds()
	return r
}

// reportResultsWithoutExit sets the two `kics scan` exit options a server needs. With ignore-on-exit
// "results" a scan with findings returns; without it pkg/scan ends the process with the results code.
// With the default fail-on, ResultsExitCode still gives that code for the reply.
func reportResultsWithoutExit() error {
	if err := consoleHelpers.InitShouldIgnoreArg("results"); err != nil {
		return err
	}
	return consoleHelpers.InitShouldFailArg(nil)
}

// scanHandler runs one job per request, at most cap(sem) of them at a time.
func scanHandler(sem chan struct{}, d defaults) http.HandlerFunc {
	var writing sync.Map // reports of the jobs accepted and not finished yet
	return func(w http.ResponseWriter, r *http.Request) {
		var j job
		if err := json.NewDecoder(r.Body).Decode(&j); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := j.prepare(d); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// two jobs with one output path and name would write the same files, and each would be
		// answered from the other's report
		report := j.reportFile()
		if _, taken := writing.LoadOrStore(report, struct{}{}); taken {
			http.Error(w, "another job is writing "+report, http.StatusConflict)
			return
		}
		defer writing.Delete(report)
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		case <-r.Context().Done():
			return // the caller has gone while the job waited for a slot
		}
		if r.Context().Err() != nil {
			return // a free slot and a gone caller were both ready; a scan must not start cancelled
		}
		_ = json.NewEncoder(w).Encode(scanJob(r.Context(), j))
	}
}

func main() {
	socket := flag.String("socket", "/tmp/kics.sock", "unix socket to listen on")
	stock := flag.String("queries-path", "./assets/queries/terraform", "stock queries compiled at start")
	maxConc := flag.Int("max-concurrent", 8, "scans running at once")
	workers := flag.Int("scan-workers", 0, "query workers per parser of a scan; 0 = one per CPU, as kics scan --parallel 0")
	customCache := flag.Int("custom-query-cache", engine.DefaultCustomQueryCacheSize,
		"compiled custom queries kept; each takes about 1-2 MB of memory")
	logLevel := flag.String("log-level", "error", "zerolog level; debug prints per-query durations")
	sharedCompiler := flag.Bool("shared-compiler", true, "compile stock queries once at start; false = compile per scan like the CLI")
	flag.Parse()
	if *maxConc < 1 {
		fatal(errors.New("-max-concurrent must be at least 1"))
	}
	if *workers < 0 {
		fatal(errors.New("-scan-workers must not be negative"))
	}
	lvl, err := zerolog.ParseLevel(*logLevel)
	fatal(err)
	zerolog.SetGlobalLevel(lvl)
	fatal(reportResultsWithoutExit())

	t := time.Now()
	src := source.NewFilesystemSource([]string{*stock}, []string{"terraform"}, []string{""}, source.LibrariesDefaultBasePath, false)
	queries, err := src.GetQueries(&source.QueryInspectorParameters{})
	fatal(err)
	common, err := src.GetQueryLibrary("common")
	fatal(err)
	platform, err := src.GetQueryLibrary("terraform")
	fatal(err)
	n := 0
	if *sharedCompiler {
		n, err = engine.WarmShared(queries, common, platform, *customCache)
		fatal(err) // self-check failed: refuse to serve with fewer queries
	}
	fmt.Fprintf(os.Stderr, `{"msg":"warm","queries":%d,"sec":%.3f,"gomaxprocs":%d}`+"\n", n, time.Since(t).Seconds(), runtime.GOMAXPROCS(0))

	sem := make(chan struct{}, *maxConc)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") })
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, _ *http.Request) {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		st := engine.CacheStats()
		_ = json.NewEncoder(w).Encode(map[string]any{"heapInuseMB": ms.HeapInuse >> 20, "sysMB": ms.Sys >> 20,
			"numGC": ms.NumGC, "stockPrepared": st.StockPrepared, "customCached": st.CustomCached,
			"stockMisses": st.StockMisses})
	})
	mux.HandleFunc("POST /scan", scanHandler(sem, defaults{stock: *stock, workers: *workers}))

	_ = os.Remove(*socket)
	ln, err := net.Listen("unix", *socket)
	fatal(err)
	fatal(os.Chmod(*socket, 0o600))
	fatal(http.Serve(ln, mux))
}

// run mirrors what `kics scan` builds from its flags (internal/console/scan.go getScanParameters)
// for a prepared job.
func run(ctx context.Context, j job) error {
	if err := os.MkdirAll(j.OutputPath, 0o755); err != nil {
		return err
	}
	p := &scan.Parameters{
		Path: j.Path, QueriesPath: j.QueriesPath, ExcludeQueries: j.ExcludeQueries,
		OutputPath: j.OutputPath, OutputName: j.OutputName, ReportFormats: j.ReportFormats,
		Platform: j.Type, ExcludePlatform: []string{""}, CloudProvider: j.CloudProvider, MaxFileSizeFlag: j.MaxFileSize,
		SecretsRegexesPath: j.SecretsRegexesPath, QueryExecTimeout: j.Timeout,
		PreviewLines: 3, MaxResolverDepth: 15, LibrariesPath: "./assets/libraries",
		ChangedDefaultQueryPath: true, ParallelScanFlag: j.workers, ScanID: uuid.NewString(),
	}
	c, err := scan.NewClient(p, progress.InitializePbBuilder(true, false, true), consolePrinter.NewPrinter(true))
	if err != nil {
		return err
	}
	return c.PerformScan(ctx)
}

func fatal(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "kics-serve:", err)
		os.Exit(1)
	}
}
