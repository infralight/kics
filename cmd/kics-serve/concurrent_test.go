package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"testing"

	"github.com/Checkmarx/kics/v2/internal/constants"
	"github.com/Checkmarx/kics/v2/pkg/engine"
	"github.com/Checkmarx/kics/v2/pkg/engine/source"
	"github.com/stretchr/testify/require"
)

const stockQueries = "../../assets/queries/terraform"

// scanInputs are different on purpose: a plan, .tf with variables, and query samples of three clouds.
var scanInputs = []string{
	"../../test/fixtures/tfplan",
	"../../test/fixtures/test_terraform_variables",
	"../../assets/queries/terraform/aws/sensitive_port_is_exposed_to_entire_network/test",
	"../../assets/queries/terraform/azure/admin_user_enabled_for_container_registry/test",
	"../../assets/queries/terraform/gcp/cloud_storage_anonymous_or_publicly_accessible/test",
}

// fewQueries keeps the scans that compile per scan short: the queries of the samples above.
var fewQueries = []string{
	stockQueries + "/aws/sensitive_port_is_exposed_to_entire_network",
	stockQueries + "/azure/admin_user_enabled_for_container_registry",
	stockQueries + "/gcp/cloud_storage_anonymous_or_publicly_accessible",
	stockQueries + "/general",
}

// findings reads a JSON report and returns what the scan found, without the fields that differ between
// two runs of the same scan (times, scan id).
func findings(t *testing.T, dir string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "results.json"))
	require.NoError(t, err)
	var report struct {
		QueriesTotal  int `json:"queries_total"`
		QueriesFailed int `json:"queries_failed_to_execute"`
		FilesScanned  int `json:"files_scanned"`
		Queries       []struct {
			ID    string `json:"query_id"`
			Files []struct {
				FileName     string `json:"file_name"`
				SimilarityID string `json:"similarity_id"`
				Line         int    `json:"line"`
				SearchKey    string `json:"search_key"`
				IssueType    string `json:"issue_type"`
				Actual       string `json:"actual_value"`
			} `json:"files"`
		} `json:"queries"`
	}
	require.NoError(t, json.Unmarshal(raw, &report))
	out := []string{fmt.Sprintf("queries %d failed %d files %d", report.QueriesTotal, report.QueriesFailed, report.FilesScanned)}
	for _, q := range report.Queries {
		for _, f := range q.Files {
			out = append(out, fmt.Sprint(q.ID, f.FileName, f.Line, f.SimilarityID, f.SearchKey, f.IssueType, f.Actual))
		}
	}
	sort.Strings(out[1:])
	return out
}

func newJob(t *testing.T, input, out string, queries []string) job {
	t.Helper()
	j := job{Path: []string{input}, OutputPath: out, QueriesPath: queries, Type: []string{"Terraform"}}
	require.NoError(t, j.prepare(defaults{stock: stockQueries}))
	return j
}

// Scans that run at the same time in one process report what each reports when it runs alone, and a
// scan with findings returns instead of ending the process.
func testConcurrentScans(t *testing.T, queries []string) {
	const copies = 3
	want := make([][]string, len(scanInputs))
	withFindings := 0
	for i, input := range scanInputs {
		out := filepath.Join(t.TempDir(), strconv.Itoa(i))
		r := scanJob(context.Background(), newJob(t, input, out, queries))
		require.Empty(t, r.Error, input)
		want[i] = findings(t, out)
		if len(want[i]) > 1 {
			withFindings++
			require.GreaterOrEqual(t, r.ExitCode, 20, input)
		} else {
			require.Zero(t, r.ExitCode, input)
		}
	}
	require.GreaterOrEqual(t, withFindings, 3, "fixture assumption: the three query samples have findings")

	type done struct {
		input  int
		out    string
		result result
	}
	results := make(chan done, copies*len(scanInputs))
	var wg sync.WaitGroup
	for c := 0; c < copies; c++ {
		for i, input := range scanInputs {
			j := newJob(t, input, filepath.Join(t.TempDir(), fmt.Sprintf("%d-%d", c, i)), queries)
			wg.Add(1)
			go func() {
				defer wg.Done()
				results <- done{i, j.OutputPath, scanJob(context.Background(), j)}
			}()
		}
	}
	wg.Wait()
	close(results)
	for r := range results {
		require.Empty(t, r.result.Error, scanInputs[r.input])
		require.Equal(t, want[r.input], findings(t, r.out), scanInputs[r.input])
	}
}

func TestConcurrentScans(t *testing.T) {
	if testing.Short() {
		t.Skip("runs real scans")
	}
	stdout := os.Stdout // a scan prints its results
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	require.NoError(t, err)
	os.Stdout = devNull
	t.Cleanup(func() { os.Stdout = stdout })

	t.Run("compiling per scan", func(t *testing.T) { testConcurrentScans(t, fewQueries) })

	src := source.NewFilesystemSource([]string{stockQueries}, []string{"terraform"}, []string{""}, source.LibrariesDefaultBasePath, false)
	queries, err := src.GetQueries(&source.QueryInspectorParameters{})
	require.NoError(t, err)
	common, err := src.GetQueryLibrary("common")
	require.NoError(t, err)
	platform, err := src.GetQueryLibrary("terraform")
	require.NoError(t, err)
	_, err = engine.WarmShared(queries, common, platform, 0)
	require.NoError(t, err)
	t.Cleanup(engine.DropShared)
	t.Run("shared compiler", func(t *testing.T) { testConcurrentScans(t, []string{stockQueries}) })
	require.Equal(t, engine.Stats{StockPrepared: len(queries)}, engine.CacheStats(), "every query came from the shared compiler")
}

// A scan that fails is reported like the CLI reports an engine error, and the process keeps serving.
func TestScanJobReportsAFailedScan(t *testing.T) {
	j := newJob(t, filepath.Join(t.TempDir(), "missing"), t.TempDir(), fewQueries)
	r := scanJob(context.Background(), j)
	require.NotEmpty(t, r.Error)
	require.Equal(t, constants.EngineErrorCode, r.ExitCode)
}
