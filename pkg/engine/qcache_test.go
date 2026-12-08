package engine

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Checkmarx/kics/v2/pkg/engine/source"
	"github.com/Checkmarx/kics/v2/pkg/model"
	"github.com/Checkmarx/kics/v2/test"
	"github.com/open-policy-agent/opa/ast"
	"github.com/open-policy-agent/opa/rego"
	"github.com/stretchr/testify/require"
)

func stockTerraform(t *testing.T) ([]model.QueryMetadata, source.RegoLibraries, source.RegoLibraries) {
	t.Helper()
	// paths are relative to the repository root, as in the other tests of this package
	require.NoError(t, test.ChangeCurrentDir("kics"))
	src := source.NewFilesystemSource([]string{filepath.FromSlash("./assets/queries/terraform")},
		[]string{"terraform"}, []string{""}, source.LibrariesDefaultBasePath, false)
	queries, err := src.GetQueries(&source.QueryInspectorParameters{})
	require.NoError(t, err)
	common, err := src.GetQueryLibrary("common")
	require.NoError(t, err)
	platform, err := src.GetQueryLibrary("terraform")
	require.NoError(t, err)
	return queries, common, platform
}

func resetShared(t *testing.T) {
	t.Cleanup(DropShared)
}

func eval(t *testing.T, q *rego.PreparedEvalQuery, input string) interface{} {
	t.Helper()
	rs, err := q.Eval(context.Background(), rego.EvalParsedInput(ast.MustParseTerm(input).Value))
	require.NoError(t, err)
	require.Len(t, rs, 1)
	return rs[0].Bindings["result"]
}

// Every stock query must be served from the shared compiler, including the ones whose
// directory name repeats across clouds, and must evaluate like the stock per-query compile.
func TestWarmSharedServesEveryStockQuery(t *testing.T) {
	resetShared(t)
	queries, common, platform := stockTerraform(t)
	loader := QueryLoader{commonLibrary: common, platformLibraries: map[string]source.RegoLibraries{"terraform": platform}}

	names := map[string]int{}
	for i := range queries {
		names[queries[i].Query]++
	}
	var repeated []int
	for i := range queries {
		if names[queries[i].Query] > 1 {
			repeated = append(repeated, i)
		}
	}
	require.NotEmpty(t, repeated, "fixture assumption: some query directory names repeat across clouds")

	const input = `{"document": [{"id": "d1", "file": "f.tf", "resource": {
		"aws_security_group": {"sg": {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]}},
		"azurerm_network_security_rule": {"r": {"access": "Allow", "direction": "Inbound", "protocol": "TCP",
			"destination_port_range": "22", "source_address_prefix": "*"}}}}]}`
	stock := map[int]interface{}{}
	for _, i := range repeated {
		q, err := loader.LoadQuery(context.Background(), &queries[i]) // cache off: upstream compile
		require.NoError(t, err)
		stock[i] = eval(t, q, input)
	}

	n, err := WarmShared(queries, common, platform, 0)
	require.NoError(t, err)
	require.Equal(t, len(queries), n)
	for i := range queries {
		_, err := loader.LoadQuery(context.Background(), &queries[i])
		require.NoError(t, err, queries[i].Query)
	}
	require.Equal(t, Stats{StockPrepared: len(queries)}, CacheStats())

	findings := 0
	for _, i := range repeated {
		q, err := loader.LoadQuery(context.Background(), &queries[i])
		require.NoError(t, err)
		got := eval(t, q, input)
		require.Equal(t, stock[i], got, queries[i].Query)
		findings += len(got.([]interface{}))
	}
	require.Positive(t, findings, "the input should trigger at least one of the repeated-name queries")
}

// Custom queries stay out of the shared compiler: a broken one fails alone, an unsafe one is
// rejected, and a cancelled scan does not leave a cached error behind.
func TestCustomQueriesAreIsolated(t *testing.T) {
	resetShared(t)
	queries, common, platform := stockTerraform(t)
	loader := QueryLoader{commonLibrary: common, platformLibraries: map[string]source.RegoLibraries{"terraform": platform}}
	_, err := WarmShared(queries, common, platform, 2)
	require.NoError(t, err)

	custom := func(body string) *model.QueryMetadata {
		return &model.QueryMetadata{Query: "custom", Platform: "terraform", InputData: "{}", Content: "package Cx\n\n" + body}
	}
	_, err = loader.LoadQuery(context.Background(), custom("CxPolicy[result] { this is not rego }"))
	require.Error(t, err)
	_, err = loader.LoadQuery(context.Background(), custom(`CxPolicy[result] { result := http.send({"method": "get", "url": "http://x"}) }`))
	require.ErrorContains(t, err, "unsafe built-in")

	good := custom(`CxPolicy[result] { result := {"documentId": input.document[i].id} }`)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = loader.LoadQuery(cancelled, good)
	require.ErrorIs(t, err, context.Canceled)
	q, err := loader.LoadQuery(context.Background(), good)
	require.NoError(t, err)
	require.Len(t, eval(t, q, `{"document": [{"id": "d1"}]}`), 1)

	require.Equal(t, 2, CacheStats().CustomCached, "LRU keeps at most the configured number of custom queries")
	_, err = loader.LoadQuery(context.Background(), &queries[0])
	require.NoError(t, err, "stock queries still load after custom failures")
}

// Two stock queries with the same content share one module and are both served from the shared compiler.
func TestWarmSharedWithRepeatedContent(t *testing.T) {
	resetShared(t)
	queries, common, platform := stockTerraform(t)
	loader := QueryLoader{commonLibrary: common, platformLibraries: map[string]source.RegoLibraries{"terraform": platform}}
	twice := []model.QueryMetadata{queries[0], queries[0], queries[1]}
	twice[1].Query = "the_same_rule_under_another_name"

	n, err := WarmShared(twice, common, platform, 0)
	require.NoError(t, err)
	require.Equal(t, len(twice), n)
	for i := range twice {
		_, err := loader.LoadQuery(context.Background(), &twice[i])
		require.NoError(t, err, twice[i].Query)
	}
	require.Equal(t, Stats{StockPrepared: 2}, CacheStats())
}

// A stock query loaded with other libraries or input data than the warmed ones is compiled with them,
// like a custom query, and counted.
func TestStockQueryWithOtherLibrariesIsCounted(t *testing.T) {
	queries, common, platform := stockTerraform(t)
	otherLibrary := platform
	otherLibrary.LibraryCode += "\n# a local change\n"
	otherData := platform
	otherData.LibraryInputData = `{"a_local_key": true}`
	tests := []struct {
		name     string
		platform source.RegoLibraries
		want     Stats
	}{
		{name: "warmed libraries", platform: platform, want: Stats{StockPrepared: 1}},
		{name: "another platform library", platform: otherLibrary, want: Stats{CustomCached: 1, StockMisses: 1}},
		{name: "other input data", platform: otherData, want: Stats{CustomCached: 1, StockMisses: 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetShared(t)
			_, err := WarmShared(queries, common, platform, 0)
			require.NoError(t, err)
			loader := QueryLoader{commonLibrary: common, platformLibraries: map[string]source.RegoLibraries{"terraform": tt.platform}}
			_, err = loader.LoadQuery(context.Background(), &queries[0])
			require.NoError(t, err)
			require.Equal(t, tt.want, CacheStats())
		})
	}
}

// A custom query named like a library module takes that library's place and cannot use it, while the
// same content under another name compiles. Neither may get the other's cached result.
func TestCustomQueriesWithTheSameContent(t *testing.T) {
	queries, common, platform := stockTerraform(t)
	var content string
	for i := range queries {
		if strings.Contains(queries[i].Content, "common_lib.") {
			content = queries[i].Content + "\n# a custom copy\n"
			break
		}
	}
	require.NotEmpty(t, content, "fixture assumption: some stock query uses the common library")
	tests := []struct {
		name       string
		order      []string
		concurrent bool
	}{
		{name: "the library's name first", order: []string{"Common", "rule"}},
		{name: "the ordinary name first", order: []string{"rule", "Common"}},
		{name: "both names from scans that overlap", concurrent: true,
			order: []string{"Common", "rule", "rule", "Common", "Common", "rule", "rule", "Common"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetShared(t)
			_, err := WarmShared(queries, common, platform, 0)
			require.NoError(t, err)
			loader := QueryLoader{commonLibrary: common, platformLibraries: map[string]source.RegoLibraries{"terraform": platform}}
			errs := make([]error, len(tt.order))
			var wg sync.WaitGroup
			for i, name := range tt.order {
				load := func() {
					_, errs[i] = loader.LoadQuery(context.Background(),
						&model.QueryMetadata{Query: name, Platform: "terraform", InputData: "{}", Content: content})
				}
				if !tt.concurrent {
					load()
					continue
				}
				wg.Go(load)
			}
			wg.Wait()
			for i, name := range tt.order {
				if name == "Common" {
					require.Error(t, errs[i])
					continue
				}
				require.NoError(t, errs[i])
			}
		})
	}
}

// Input data that is not a JSON object is an error for the caller, not a panic.
func TestInputDataThatIsNotJSON(t *testing.T) {
	queries, common, platform := stockTerraform(t)
	badLibrary := platform
	badLibrary.LibraryInputData = "{not json"
	custom := model.QueryMetadata{Query: "custom", Platform: "terraform", InputData: "{not json",
		Content: "package Cx\n\nCxPolicy[result] { result := {\"documentId\": input.document[i].id} }"}
	tests := []struct {
		name     string
		platform source.RegoLibraries
		load     *model.QueryMetadata
	}{
		{name: "the library data at warm-up", platform: badLibrary},
		{name: "the data of a custom query", platform: platform, load: &custom},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetShared(t)
			_, err := WarmShared(queries, common, tt.platform, 0)
			if tt.load == nil {
				require.ErrorContains(t, err, "not a JSON object")
				require.Equal(t, Stats{}, CacheStats(), "the cache stays off")
				return
			}
			require.NoError(t, err)
			loader := QueryLoader{commonLibrary: common, platformLibraries: map[string]source.RegoLibraries{"terraform": tt.platform}}
			_, err = loader.LoadQuery(context.Background(), tt.load)
			require.ErrorContains(t, err, "not a JSON object")
		})
	}
}

// newStore takes what OPA's own store reader takes, and returns an error where that reader panics.
func TestNewStore(t *testing.T) {
	tests := []struct {
		name    string
		data    string
		wantErr bool
	}{
		{name: "an object", data: `{"a": {"b": 1}}`},
		{name: "an empty object", data: `{}`},
		{name: "null is empty data", data: `null`},
		{name: "a number outside float64", data: `{"n": 1e400}`},
		{name: "broken JSON", data: `{not json`, wantErr: true},
		{name: "no data at all", data: ``, wantErr: true},
		{name: "an array", data: `[1]`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store, err := newStore(tt.data)
			if tt.wantErr {
				require.ErrorContains(t, err, "not a JSON object")
				return
			}
			require.NoError(t, err)
			require.NotNil(t, store)
		})
	}
}
