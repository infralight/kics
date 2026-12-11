package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	consolePrinter "github.com/Checkmarx/kics/v2/pkg/printer"
	"github.com/Checkmarx/kics/v2/pkg/progress"
	"github.com/stretchr/testify/require"
)

// writePlan writes an indented Terraform plan with n public buckets and n public, unencrypted databases
func writePlan(t *testing.T, n int) string {
	var resources []map[string]interface{}
	for i := 0; i < n; i++ {
		resources = append(resources,
			map[string]interface{}{"address": fmt.Sprintf("aws_s3_bucket.b%d", i), "mode": "managed", "type": "aws_s3_bucket",
				"name": fmt.Sprintf("b%d", i), "values": map[string]interface{}{"bucket": fmt.Sprintf("bucket-%d", i), "acl": "public-read"}},
			map[string]interface{}{"address": fmt.Sprintf("aws_db_instance.d%d", i), "mode": "managed", "type": "aws_db_instance",
				"name": fmt.Sprintf("d%d", i), "values": map[string]interface{}{"publicly_accessible": true, "storage_encrypted": false}})
	}
	plan := map[string]interface{}{"format_version": "1.2", "terraform_version": "1.5.7",
		"resource_changes": []interface{}{}, "configuration": map[string]interface{}{},
		"planned_values": map[string]interface{}{"root_module": map[string]interface{}{"resources": resources}}}
	content, err := json.MarshalIndent(plan, "", "  ")
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "plan.json")
	require.NoError(t, os.WriteFile(path, content, 0o600))
	return path
}

// Embedded scans in one process share nothing but must find every line: run with -race.
// Two of the queries look their lines up by searchLine and one by searchKey, all in the same file.
func TestConcurrentEmbeddedScans(t *testing.T) {
	const scans, resources = 4, 20
	plan := writePlan(t, resources)
	queries := "./../../assets/queries/terraform/aws/"
	results := make([]map[string]interface{}, scans)
	var wg sync.WaitGroup
	for i := range scans {
		wg.Add(1)
		go func() {
			defer wg.Done()
			params := Parameters{
				Embedded:  true,
				LineCache: true,
				Path:      []string{plan},
				QueriesPath: []string{queries + "s3_bucket_acl_allows_read_or_write_to_all_users",
					queries + "db_instance_storage_not_encrypted", queries + "rds_db_instance_publicly_accessible"},
				Platform:                []string{"terraform"},
				ChangedDefaultQueryPath: true,
				MaxFileSizeFlag:         10,
				QueryExecTimeout:        60,
				PreviewLines:            3,
				DisableFullDesc:         true,
				OutputPath:              t.TempDir(),
				OutputName:              "results",
				ReportFormats:           []string{"json"},
			}
			c, err := NewClient(&params, &progress.PbBuilder{}, consolePrinter.NewPrinter(false))
			if !assertNoError(t, err) || !assertNoError(t, c.PerformScan(context.Background())) {
				return
			}
			content, err := os.ReadFile(filepath.Join(params.OutputPath, "results.json"))
			if assertNoError(t, err) {
				assertNoError(t, json.Unmarshal(content, &results[i]))
			}
		}()
	}
	wg.Wait()
	if t.Failed() {
		return // a scan failed and left no report to compare
	}

	lines := func(r map[string]interface{}) map[string]float64 {
		found := map[string]float64{}
		for _, q := range r["queries"].([]interface{}) {
			for _, f := range q.(map[string]interface{})["files"].([]interface{}) {
				file := f.(map[string]interface{})
				found[fmt.Sprint(q.(map[string]interface{})["query_name"], " ", file["search_key"])] = file["line"].(float64)
			}
		}
		return found
	}
	first := lines(results[0])
	require.Len(t, first, 3*resources)
	for _, line := range first {
		require.Greater(t, line, float64(1), "a finding fell back to line 1: its line was not found")
	}
	for _, r := range results[1:] {
		require.Equal(t, first, lines(r))
	}
}

func assertNoError(t *testing.T, err error) bool {
	t.Helper()
	if err != nil {
		t.Error(err)
		return false
	}
	return true
}
