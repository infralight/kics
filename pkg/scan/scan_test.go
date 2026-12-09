package scan

import (
	"context"
	"github.com/Checkmarx/kics/v2/assets"
	consoleHelpers "github.com/Checkmarx/kics/v2/internal/console/helpers"
	"github.com/Checkmarx/kics/v2/pkg/engine/source"
	"github.com/Checkmarx/kics/v2/pkg/model"
	consolePrinter "github.com/Checkmarx/kics/v2/pkg/printer"
	"github.com/Checkmarx/kics/v2/pkg/progress"
	"github.com/Checkmarx/kics/v2/test"
	"github.com/stretchr/testify/require"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func Test_ExecuteScan(t *testing.T) {
	tests := []struct {
		name                 string
		scanParams           Parameters
		ctx                  context.Context
		expectedResultsCount int
		expectedSeverity     model.Severity
		expectedLine         int
	}{
		{
			name: "test exec scan",
			scanParams: Parameters{
				ExcludePaths: []string{
					"./../../test/fixtures/test_scan_cloudfront_logging_disabled/metadata.json",
					"./../../test/fixtures/test_scan_cloudfront_logging_disabled/test/positive_expected_result.tf",
				},
				Path:                    []string{"./../../test/fixtures/test_scan_cloudfront_logging_disabled/test/positive1.yaml"},
				QueriesPath:             []string{"./../../test/fixtures/test_scan_cloudfront_logging_disabled"},
				PreviewLines:            3,
				CloudProvider:           []string{"aws"},
				Platform:                []string{"CloudFormation"},
				ChangedDefaultQueryPath: true,
				MaxFileSizeFlag:         100,
				QueryExecTimeout:        60,
			},
			ctx:                  context.Background(),
			expectedResultsCount: 1,
			expectedSeverity:     "MEDIUM",
			expectedLine:         5,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := NewClient(&tt.scanParams, &progress.PbBuilder{}, &consolePrinter.Printer{})

			if err != nil {
				t.Fatalf(`NewClient failed for path %s with error: %v`, tt.scanParams.Path[0], err)
			}

			r, err := c.executeScan(tt.ctx)

			if err != nil {
				t.Fatalf(`ExecuteScan failed for path %s with error: %v`, tt.scanParams.Path[0], err)
			}

			resultsCount := len(r.Results)
			require.Equal(t, tt.expectedResultsCount, resultsCount)

			firstResult := &r.Results[0]
			require.Equal(t, tt.expectedSeverity, firstResult.Severity)
		})
	}
}

func Test_GetSecretsRegexRules(t *testing.T) {
	tests := []struct {
		name           string
		scanParams     Parameters
		expectedError  bool
		expectedOutput string
	}{
		{
			name: "default value",
			scanParams: Parameters{
				SecretsRegexesPath: "",
			},
			expectedOutput: assets.SecretsQueryRegexRulesJSON,
			expectedError:  false,
		},
		{
			name: "custom value",
			scanParams: Parameters{
				SecretsRegexesPath: filepath.Join("..", "..", "assets", "queries", "common", "passwords_and_secrets", "regex_rules.json"),
			},
			expectedOutput: assets.SecretsQueryRegexRulesJSON,
			expectedError:  false,
		},
		{
			name: "invalid path value",
			scanParams: Parameters{
				SecretsRegexesPath: filepath.Join("invalid", "path"),
			},
			expectedOutput: "",
			expectedError:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Client{}
			c.ScanParams = &tt.scanParams
			v, err := getSecretsRegexRules(c.ScanParams.SecretsRegexesPath)

			require.Equal(t, tt.expectedOutput, v)
			if tt.expectedError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func Test_CreateQueryFilter(t *testing.T) {
	tests := []struct {
		name           string
		scanParams     Parameters
		expectedOutput source.QueryInspectorParameters
	}{
		{
			name: "test empty filter",
			scanParams: Parameters{
				ExcludeQueries:    []string{},
				ExcludeCategories: []string{},
				ExcludeSeverities: []string{},
				IncludeQueries:    []string{},
				InputData:         "",
				BillOfMaterials:   false,
			},
			expectedOutput: source.QueryInspectorParameters{
				ExcludeQueries: source.ExcludeQueries{
					ByIDs:        []string{},
					ByCategories: []string{},
					BySeverities: []string{},
				},
				IncludeQueries: source.IncludeQueries{
					ByIDs: []string{},
				},
				InputDataPath: "",
				BomQueries:    false,
			},
		},
		{
			name: "test query filter with some fields and BoM",
			scanParams: Parameters{
				ExcludeQueries:    []string{"c065b98e-1515-4991-9dca-b602bd6a2fbb"},
				ExcludeCategories: []string{},
				ExcludeSeverities: []string{"info"},
				IncludeQueries:    []string{},
				InputData:         "",
				BillOfMaterials:   true,
			},
			expectedOutput: source.QueryInspectorParameters{
				ExcludeQueries: source.ExcludeQueries{
					ByIDs:        []string{"c065b98e-1515-4991-9dca-b602bd6a2fbb"},
					ByCategories: []string{},
					BySeverities: []string{"info"},
				},
				IncludeQueries: source.IncludeQueries{
					ByIDs: []string{},
				},
				InputDataPath: "",
				BomQueries:    true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Client{}
			c.ScanParams = &tt.scanParams

			v := c.createQueryFilter()

			require.Equal(t, tt.expectedOutput, *v)
		})
	}
}

// A whole scan of a fixture with one finding, from the files to the report.
func Test_PerformScan(t *testing.T) {
	cases := []struct {
		name       string
		embedded   bool
		wantStdout string
	}{
		// The builder passed in would draw bars; an embedded scan must not use it.
		{name: "an embedded scan leaves stdout empty", embedded: true},
		{name: "a scan in a terminal prints its findings", wantStdout: "Results Summary"},
	}
	// The second case has a finding: keep it from ending the test process with its exit code.
	require.NoError(t, consoleHelpers.InitShouldIgnoreArg("results"))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			outputPath := t.TempDir()
			params := Parameters{
				Embedded: tc.embedded,
				ExcludePaths: []string{
					"./../../test/fixtures/test_scan_cloudfront_logging_disabled/metadata.json",
					"./../../test/fixtures/test_scan_cloudfront_logging_disabled/test/positive_expected_result.tf",
				},
				Path:                    []string{"./../../test/fixtures/test_scan_cloudfront_logging_disabled/test/positive1.yaml"},
				QueriesPath:             []string{"./../../test/fixtures/test_scan_cloudfront_logging_disabled"},
				PreviewLines:            3,
				CloudProvider:           []string{"aws"},
				Platform:                []string{"CloudFormation"},
				ChangedDefaultQueryPath: true,
				MaxFileSizeFlag:         100,
				QueryExecTimeout:        60,
				DisableFullDesc:         true,
				OutputPath:              outputPath,
				OutputName:              "results",
				ReportFormats:           []string{"json"},
			}

			var err error
			stdout, captureErr := test.CaptureOutput(func() error {
				var c *Client
				if c, err = NewClient(&params, &progress.PbBuilder{}, consolePrinter.NewPrinter(false)); err != nil {
					return nil
				}
				err = c.PerformScan(context.Background())
				return nil
			})

			require.NoError(t, captureErr)
			require.NoError(t, err)
			require.FileExists(t, filepath.Join(outputPath, "results.json"))
			if tc.wantStdout == "" {
				require.Empty(t, stdout)
				return
			}
			require.Contains(t, stdout, tc.wantStdout)
		})
	}
}

func Test_InitScan(t *testing.T) {
	const fixture = "./../../test/fixtures/test_scan_cloudfront_logging_disabled"
	newClient := func(path, queries []string) *Client {
		c, err := NewClient(&Parameters{
			Path:                    path,
			QueriesPath:             queries,
			PreviewLines:            3,
			CloudProvider:           []string{"aws"},
			Platform:                []string{"CloudFormation"},
			ChangedDefaultQueryPath: true,
			MaxFileSizeFlag:         100,
			QueryExecTimeout:        60,
			Embedded:                true,
		}, &progress.PbBuilder{Silent: true}, &consolePrinter.Printer{})
		require.NoError(t, err)
		return c
	}
	// The first scan of a process starts goroutines that live as long as the process (OpenCensus, os/signal).
	_, err := newClient([]string{fixture + "/test/positive1.yaml"}, []string{fixture}).initScan(context.Background())
	require.NoError(t, err)

	tests := []struct {
		name     string
		path     []string
		queries  []string
		wantScan bool
		wantErr  bool
	}{
		{name: "a scan starts", path: []string{fixture + "/test/positive1.yaml"}, queries: []string{fixture}, wantScan: true},
		{name: "a scan fails to start", path: []string{fixture + "/test/positive1.yaml"}, queries: []string{fixture + "/missing"}, wantErr: true},
		{name: "a scan has no files", queries: []string{fixture}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newClient(tt.path, tt.queries)
			running := runtime.NumGoroutine()

			scan, err := c.initScan(context.Background())

			require.Equal(t, tt.wantErr, err != nil, "error: %v", err)
			require.Equal(t, tt.wantScan, scan != nil)
			for deadline := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > running; {
				require.True(t, time.Now().Before(deadline), "the scan left its progress bar running")
				time.Sleep(time.Millisecond)
			}
		})
	}
}
