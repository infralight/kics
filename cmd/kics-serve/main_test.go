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

	consoleHelpers "github.com/Checkmarx/kics/v2/internal/console/helpers"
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
			name: "all report formats, as the CLI",
			in:   job{Path: []string{"/work/plan.json"}, OutputPath: "/work", ReportFormats: []string{"ALL"}},
			want: job{
				Path: []string{"/work/plan.json"}, OutputPath: "/work", QueriesPath: []string{stock},
				OutputName: "results", MaxFileSize: 5, Timeout: 60, CloudProvider: []string{""}, Type: []string{""},
				ReportFormats: consoleHelpers.ListReportFormats(),
			},
		},
		{
			name:    "an unknown report format is rejected",
			in:      job{Path: []string{"/work/plan.json"}, OutputPath: "/work", ReportFormats: []string{"docx"}},
			wantErr: `unknown report format "docx", supported: ` + strings.Join(consoleHelpers.ListReportFormats(), ", "),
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

func TestJobReportFile(t *testing.T) {
	tests := []struct {
		name       string
		outputName string
		want       string
	}{
		{name: "a plain name gets the extension", outputName: "results", want: "/work/results.json"},
		{name: "a name with a dot is kept, as the report writer keeps it", outputName: "results.v1", want: "/work/results.v1"},
		{name: "a name that already ends in .json", outputName: "report.json", want: "/work/report.json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			j := job{OutputPath: "/work", OutputName: tt.outputName}
			require.Equal(t, filepath.FromSlash(tt.want), j.reportFile())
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
			require.NoError(t, os.WriteFile(j.reportFile(), []byte(tt.report), 0o600))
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

// A job is refused while another accepted job writes the same report.
func TestScanHandlerRefusesAReportInUse(t *testing.T) {
	sem := make(chan struct{}, 1)
	sem <- struct{}{} // the only slot is taken, so the first job stays accepted and waiting
	handler := scanHandler(sem, "/queries/terraform")
	body := `{"path":["/nowhere"],"output-path":"` + t.TempDir() + `"}`
	post := func(ctx context.Context) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		handler(rec, httptest.NewRequest(http.MethodPost, "/scan", strings.NewReader(body)).WithContext(ctx))
		return rec
	}

	first, leave := context.WithCancel(context.Background())
	waiting := make(chan struct{})
	go func() {
		defer close(waiting)
		post(first)
	}()
	gone, cancel := context.WithCancel(context.Background())
	cancel() // a second job that does not wait: refused once the first one is accepted
	require.Eventually(t, func() bool { return post(gone).Code == http.StatusConflict }, 10*time.Second, 10*time.Millisecond)

	leave()
	<-waiting
	require.Equal(t, http.StatusOK, post(gone).Code, "the report is free again")
}
