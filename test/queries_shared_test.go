package test

import (
	"io"
	"testing"

	"github.com/Checkmarx/kics/v2/pkg/engine"
	"github.com/Checkmarx/kics/v2/pkg/engine/source"
	"github.com/Checkmarx/kics/v2/pkg/model"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
)

// The terraform part of TestQueries again, with every query served from the shared compiler:
// each query must give the expected results of its samples from its own package there.
func TestQueriesFromSharedCompiler(t *testing.T) {
	log.Logger = log.Output(zerolog.ConsoleWriter{Out: io.Discard})

	if testing.Short() {
		t.Skip("skipping queries test in short mode.")
	}

	var entries []queryEntry
	var queries []model.QueryMetadata
	for _, entry := range loadQueries(t) {
		if entry.platform != "terraform" {
			continue
		}
		q, err := source.ReadQuery(entry.dir)
		require.NoError(t, err)
		entries = append(entries, entry)
		queries = append(queries, q)
	}
	common, err := readLibrary("common")
	require.NoError(t, err)
	platform, err := readLibrary("terraform")
	require.NoError(t, err)

	_, err = engine.WarmShared(queries, common, platform, 0)
	require.NoError(t, err)
	t.Cleanup(engine.DropShared) // the other tests of this package compile per query

	for _, entry := range entries { // without the line cache, as library callers run until they turn it on
		testPositiveAndNegativeQueries(t, entry)
	}
	require.Equal(t, engine.Stats{StockPrepared: len(queries)}, engine.CacheStats(),
		"every query was served from the shared compiler")
}
