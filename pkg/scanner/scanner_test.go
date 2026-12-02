package scanner

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Checkmarx/kics/v2/assets"
	"github.com/Checkmarx/kics/v2/internal/storage"
	"github.com/Checkmarx/kics/v2/internal/tracker"
	"github.com/Checkmarx/kics/v2/pkg/engine"
	"github.com/Checkmarx/kics/v2/pkg/engine/provider"
	"github.com/Checkmarx/kics/v2/pkg/engine/secrets"
	"github.com/Checkmarx/kics/v2/pkg/engine/source"
	"github.com/Checkmarx/kics/v2/pkg/kics"
	"github.com/Checkmarx/kics/v2/pkg/parser"
	"github.com/Checkmarx/kics/v2/pkg/progress"
	"github.com/Checkmarx/kics/v2/pkg/resolver"
	"github.com/Checkmarx/kics/v2/pkg/resolver/helm"
	"github.com/stretchr/testify/require"

	dockerParser "github.com/Checkmarx/kics/v2/pkg/parser/docker"
	jsonParser "github.com/Checkmarx/kics/v2/pkg/parser/json"
	terraformParser "github.com/Checkmarx/kics/v2/pkg/parser/terraform"
	yamlParser "github.com/Checkmarx/kics/v2/pkg/parser/yaml"
)

var (
	sourcePath = []string{filepath.FromSlash("../../assets/queries")}
)

type testContext struct {
	ctx    context.Context
	cancel context.CancelFunc
}

func TestScanner_StartScan(t *testing.T) {
	type args struct {
		scanID     string
		noProgress bool
	}
	type fields struct {
		types          []string
		cloudProviders []string
	}

	ctx := context.Background()
	tests := []struct {
		name   string
		args   args
		fields fields
		ctx    testContext
	}{
		{
			name: "testing_start_scan_no_ctx_timeout",
			args: args{
				scanID:     "console",
				noProgress: true,
			},
			fields: fields{
				types:          []string{""},
				cloudProviders: []string{""},
			},
			ctx: createContext(ctx, time.Second*99999),
		},
		{
			name: "testing_start_scan_with_ctx_timeout",
			args: args{
				scanID:     "console",
				noProgress: true,
			},
			fields: fields{
				types:          []string{""},
				cloudProviders: []string{""},
			},
			ctx: createContext(ctx, time.Second*1),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defer tt.ctx.cancel()
			services, store, err := createServices(tt.fields.types, tt.fields.cloudProviders)
			require.NoError(t, err)
			err = StartScan(tt.ctx.ctx, tt.args.scanID, progress.PbBuilder{}, services)
			require.NoError(t, err)
			require.NotEmpty(t, &store)
		})
	}
}

// Both Terraform parsers (.tf and .json) fail in every case, so the scan gets another error after it
// has returned the first one.
func TestScanner_PrepareAndScan(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		name    string
		path    string
		wantErr error
	}{
		{name: "the_path_does_not_exist", path: "missing", wantErr: fs.ErrNotExist},
		{name: "the_scan_is_cancelled", path: "../../test/fixtures/all_auth_users_get_read_access/test", wantErr: context.Canceled},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			services, _, err := createServices([]string{"terraform"}, []string{""})
			require.NoError(t, err)
			require.Len(t, services, 2)
			files, err := provider.NewFileSystemSourceProvider([]string{filepath.FromSlash(tt.path)}, []string{})
			require.NoError(t, err)
			for _, service := range services {
				service.SourceProvider = files
				service.MaxFileSize = 5
				// its own storage and tracker: the services write them at the same time
				service.Storage = storage.NewMemoryStorage()
				service.Tracker, err = tracker.NewTracker(3)
				require.NoError(t, err)
			}
			running := runtime.NumGoroutine()
			err = PrepareAndScan(cancelled, "console", false, 15, progress.PbBuilder{Silent: true}, services)
			require.ErrorIs(t, err, tt.wantErr)
			// The other service reports its error after the scan has returned: wait for all of it to end.
			for deadline := time.Now().Add(10 * time.Second); runtime.NumGoroutine() > running; {
				require.True(t, time.Now().Before(deadline), "the scan left goroutines running")
				time.Sleep(time.Millisecond)
			}
		})
	}
}

func TestScanner_FirstError(t *testing.T) {
	failure := errors.New("a service failed")
	tests := []struct {
		name     string
		reported []error
		returned bool
		wantErr  error
	}{
		{name: "a_service_fails_while_others_run", reported: []error{failure}, wantErr: failure},
		{name: "a_service_fails_and_all_have_returned", reported: []error{failure}, returned: true, wantErr: failure},
		{name: "no_service_fails", returned: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// With an error waiting and the services done, select may take either: repeat to see both.
			for range 50 {
				errCh := make(chan error, len(tt.reported))
				for _, err := range tt.reported {
					errCh <- err
				}
				done := make(chan bool)
				if tt.returned {
					close(done)
				}
				require.Equal(t, tt.wantErr, firstError(errCh, done))
			}
		})
	}
}

func createServices(types, cloudProviders []string) (serviceSlice, *storage.MemoryStorage, error) {
	filesSource, err := provider.NewFileSystemSourceProvider([]string{filepath.FromSlash("../../test")}, []string{})
	if err != nil {
		return nil, nil, err
	}

	t := &tracker.CITracker{}
	querySource := source.NewFilesystemSource(sourcePath, types, cloudProviders, filepath.FromSlash("../../assets/libraries"), true)

	inspector, err := engine.NewInspector(context.Background(),
		querySource, engine.DefaultVulnerabilityBuilder,
		t, &source.QueryInspectorParameters{}, map[string]bool{}, 60, true, true, 1, false)
	if err != nil {
		return nil, nil, err
	}

	secretsInspector, err := secrets.NewInspector(
		context.Background(),
		map[string]bool{},
		t,
		&source.QueryInspectorParameters{},
		false,
		60,
		assets.SecretsQueryRegexRulesJSON,
		false,
	)
	if err != nil {
		return nil, nil, err
	}

	combinedParser, err := parser.NewBuilder().
		Add(&jsonParser.Parser{}).
		Add(&yamlParser.Parser{}).
		Add(terraformParser.NewDefault()).
		Add(&dockerParser.Parser{}).
		Build(types, cloudProviders)
	if err != nil {
		return nil, nil, err
	}

	combinedResolver, err := resolver.NewBuilder().
		Add(&helm.Resolver{}).
		Build()
	if err != nil {
		return nil, nil, err
	}

	store := storage.NewMemoryStorage()

	services := make([]*kics.Service, 0, len(combinedParser))

	for _, parser := range combinedParser {
		services = append(services, &kics.Service{
			SourceProvider:   filesSource,
			Storage:          store,
			Parser:           parser,
			Inspector:        inspector,
			SecretsInspector: secretsInspector,
			Tracker:          t,
			Resolver:         combinedResolver,
		})
	}
	return services, store, nil
}

func createContext(ctx context.Context, timeout time.Duration) testContext {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	return testContext{
		ctx,
		cancel,
	}
}
