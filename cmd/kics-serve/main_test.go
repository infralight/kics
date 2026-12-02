package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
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
		workers int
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
			name:    "the query workers of the process are set on the job",
			in:      job{Path: []string{"/work/plan.json"}, OutputPath: "/work"},
			workers: 1,
			want: job{
				Path: []string{"/work/plan.json"}, OutputPath: "/work", QueriesPath: []string{stock},
				OutputName: "results", MaxFileSize: 5, Timeout: 60, CloudProvider: []string{""}, Type: []string{""}, ReportFormats: []string{"json"},
				workers: 1,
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
			name:    "an output-name with a dot is rejected",
			in:      job{Path: []string{"/work/plan.json"}, OutputPath: "/work", OutputName: "results.sarif"},
			wantErr: "output-name must not contain a dot",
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
			err := j.prepare(defaults{stock: stock, workers: tt.workers})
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

// oneSlotServer runs one job at a time with run in place of a real scan.
func oneSlotServer(run func(context.Context, job) result) *server {
	return &server{defaults: defaults{stock: "/queries/terraform"}, slots: make(chan struct{}, 1), runJob: run,
		draining: make(chan struct{})}
}

// A job whose caller has gone does not start, whether it was waiting for a slot or one was free.
func TestHandleScanSkipsAGoneCaller(t *testing.T) {
	tests := []struct {
		name      string
		slotTaken bool
	}{
		{name: "the only slot is taken", slotTaken: true},
		{name: "a slot is free", slotTaken: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := oneSlotServer(scanJob)
			if tt.slotTaken {
				s.slots <- struct{}{}
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			body := `{"path":["/nowhere"],"output-path":"` + t.TempDir() + `"}`
			// a free slot and a gone caller are both ready, and the handler picks either: try it many times
			for range 50 {
				req := httptest.NewRequest(http.MethodPost, "/scan", strings.NewReader(body)).WithContext(ctx)
				rec := httptest.NewRecorder()
				done := make(chan struct{})
				go func() {
					defer close(done)
					s.handleScan(rec, req)
				}()
				require.Eventually(t, func() bool {
					select {
					case <-done:
						return true
					default:
						return false
					}
				}, 10*time.Second, time.Millisecond, "the job is still waiting for a slot")
				require.Empty(t, rec.Body.String(), "no scan ran")
			}
			if tt.slotTaken {
				require.Len(t, s.slots, 1, "the slot of the running job is untouched")
			} else {
				require.Empty(t, s.slots, "the slot is free again")
			}
		})
	}
}

// A job is refused while another accepted job writes the same report.
func TestHandleScanRefusesAReportInUse(t *testing.T) {
	s := oneSlotServer(scanJob)
	s.slots <- struct{}{} // the only slot is taken, so the first job stays accepted and waiting
	body := `{"path":["/nowhere"],"output-path":"` + t.TempDir() + `"}`
	post := func(ctx context.Context) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		s.handleScan(rec, httptest.NewRequest(http.MethodPost, "/scan", strings.NewReader(body)).WithContext(ctx))
		return rec
	}

	first, leave := context.WithCancel(context.Background())
	waiting := make(chan struct{})
	go func() {
		defer close(waiting)
		// a probe below can hold the report for a moment, so the first job comes back until it is accepted
		for first.Err() == nil && post(first).Code == http.StatusConflict {
		}
	}()
	gone, cancel := context.WithCancel(context.Background())
	cancel() // a second job that does not wait: refused once the first one is accepted
	require.Eventually(t, func() bool { return post(gone).Code == http.StatusConflict }, 10*time.Second, 10*time.Millisecond)

	leave()
	<-waiting
	require.Equal(t, http.StatusOK, post(gone).Code, "the report is free again")
}
