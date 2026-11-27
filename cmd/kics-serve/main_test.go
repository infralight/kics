package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	// as main does: without it a scan with findings would end the test binary
	if err := reportResultsWithoutExit(); err != nil {
		panic(err)
	}
	zerolog.SetGlobalLevel(zerolog.ErrorLevel)
	os.Exit(m.Run())
}

func TestJobPrepare(t *testing.T) {
	const stock = "/queries/terraform"
	tests := []struct {
		name    string
		in      job
		want    job
		wantErr string
	}{
		{
			name:    "path is required",
			in:      job{OutputPath: "/work"},
			wantErr: "path is required",
		},
		{
			name:    "output-path is required",
			in:      job{Path: []string{"/work/plan.json"}},
			wantErr: "output-path is required",
		},
		{
			name: "fields left out take the defaults",
			in:   job{Path: []string{"/work/plan.json"}, OutputPath: "/work"},
			want: job{
				Path: []string{"/work/plan.json"}, OutputPath: "/work", QueriesPath: []string{stock},
				OutputName: "results", MaxFileSize: 5, Timeout: 60, CloudProvider: []string{""}, Type: []string{""}, ReportFormats: []string{"json"},
			},
		},
		{
			name: "fields that are set are kept",
			in: job{
				Path: []string{"/work/plan.json"}, OutputPath: "/work", QueriesPath: []string{"/work/rules", stock},
				OutputName: "plan", MaxFileSize: 50, Timeout: 120, CloudProvider: []string{"aws"}, Type: []string{"Terraform"},
				ReportFormats: []string{"JSON", "sarif"},
			},
			want: job{
				Path: []string{"/work/plan.json"}, OutputPath: "/work", QueriesPath: []string{"/work/rules", stock},
				OutputName: "plan", MaxFileSize: 50, Timeout: 120, CloudProvider: []string{"aws"}, Type: []string{"Terraform"},
				ReportFormats: []string{"JSON", "sarif"},
			},
		},
		{
			name: "the JSON report is always written",
			in:   job{Path: []string{"/work/plan.json"}, OutputPath: "/work", ReportFormats: []string{"sarif"}},
			want: job{
				Path: []string{"/work/plan.json"}, OutputPath: "/work", QueriesPath: []string{stock},
				OutputName: "results", MaxFileSize: 5, Timeout: 60, CloudProvider: []string{""}, Type: []string{""},
				ReportFormats: []string{"sarif", "json"},
			},
		},
		{
			name: "output-name is a file name inside output-path",
			in:   job{Path: []string{"/work/plan.json"}, OutputPath: "/work", OutputName: "../../etc/results"},
			want: job{
				Path: []string{"/work/plan.json"}, OutputPath: "/work", QueriesPath: []string{stock},
				OutputName: "results", MaxFileSize: 5, Timeout: 60, CloudProvider: []string{""}, Type: []string{""}, ReportFormats: []string{"json"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			j := tt.in
			err := j.prepare(stock)
			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, j)
		})
	}
}

func TestResultFromReport(t *testing.T) {
	tests := []struct {
		name    string
		report  string
		want    result
		wantErr bool
	}{
		{
			name:   "no findings",
			report: `{"queries_failed_to_execute": 0, "severity_counters": {"HIGH": 0, "MEDIUM": 0}, "queries": []}`,
			want:   result{},
		},
		{
			name:   "the highest severity found gives the code",
			report: `{"queries_failed_to_execute": 0, "severity_counters": {"HIGH": 1, "MEDIUM": 3, "INFO": 7}}`,
			want:   result{ExitCode: 50},
		},
		{
			name:   "failed queries are counted",
			report: `{"queries_failed_to_execute": 2, "severity_counters": {"LOW": 4}}`,
			want:   result{ExitCode: 30, QueriesFailed: 2},
		},
		{
			name:    "a report that cannot be read is an error",
			report:  `{"queries_failed_to_execute": `,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			j := job{OutputPath: t.TempDir(), OutputName: "results"}
			require.NoError(t, os.WriteFile(filepath.Join(j.OutputPath, "results.json"), []byte(tt.report), 0o600))
			var got result
			err := got.fromReport(j)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

// A job that waits for a free slot gives up when its caller has gone.
func TestScanHandlerStopsWaitingForASlot(t *testing.T) {
	sem := make(chan struct{}, 1)
	sem <- struct{}{} // the only slot is taken
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	body := `{"path":["/nowhere"],"output-path":"` + t.TempDir() + `"}`
	req := httptest.NewRequest(http.MethodPost, "/scan", strings.NewReader(body)).WithContext(ctx)
	rec := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		defer close(done)
		scanHandler(sem, "/queries/terraform")(rec, req)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the job is still waiting for a slot")
	}
	require.Empty(t, rec.Body.String(), "no scan ran")
	require.Len(t, sem, 1, "the slot of the running job is untouched")
}
