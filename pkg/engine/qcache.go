package engine

// Compiled-query cache for long-lived processes (kics serve).
//
// Stock KICS compiles every query, each with its own copy of the common and platform libraries,
// on every scan. WarmShared compiles the libraries and all stock queries once into one compiler
// (each query moved from `package Cx` to its own package) and LoadQuery then reuses prepared queries.
// Custom queries are never added to the shared compiler, so a bad rule fails
// alone as before; they are compiled on first use and kept in a bounded LRU.
// Without WarmShared (the CLI), LoadQuery behaves exactly as upstream.

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Checkmarx/kics/v2/pkg/engine/source"
	"github.com/Checkmarx/kics/v2/pkg/model"
	"github.com/open-policy-agent/opa/ast"
	"github.com/open-policy-agent/opa/rego"
	"github.com/open-policy-agent/opa/storage"
	"github.com/open-policy-agent/opa/storage/inmem"
	"github.com/open-policy-agent/opa/util"
	"github.com/rs/zerolog/log"
)

// DefaultCustomQueryCacheSize caps compiled custom queries (~1-2 MB each: they carry their own libraries).
const DefaultCustomQueryCacheSize = 256

type sharedQueries struct {
	compiler *ast.Compiler
	store    storage.Store
	pkgOf    map[string]string // stock query content key -> package name in the shared compiler
	// what the stock queries were compiled with; a query is served from the compiler only with the same
	common, platform, data string

	mu       sync.Mutex
	prepared map[string]*compiled
	custom   *lru

	stockMisses atomic.Int64
	missLogged  sync.Once
}

type compiled struct {
	once sync.Once
	q    rego.PreparedEvalQuery
	err  error
}

var (
	sharedMu sync.RWMutex
	shared   *sharedQueries
)

// queryKey identifies a compiled query by everything it was compiled from.
func queryKey(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%d:", len(p))
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func mergedInputData(q *model.QueryMetadata, common, platform source.RegoLibraries) string {
	// the same merge as LoadQuery
	d, _ := source.MergeInputData(platform.LibraryInputData, q.InputData)
	d, _ = source.MergeInputData(common.LibraryInputData, d)
	return d
}

// newStore builds the data store of a query. inmem.NewFromReader panics on data that is not a JSON
// object, so the data is decoded here, the way that function decodes it, and the caller gets an error.
// JSON null is empty data, as in source.MergeInputData.
func newStore(data string) (storage.Store, error) {
	var object map[string]interface{}
	if err := util.NewJSONDecoder(strings.NewReader(data)).Decode(&object); err != nil {
		return nil, fmt.Errorf("input data is not a JSON object: %w", err)
	}
	if object == nil {
		object = map[string]interface{}{}
	}
	return inmem.NewFromObject(object), nil
}

// WarmShared compiles libraries + stock queries once and enables the cache for this process.
// It fails unless every query compiled, so a bad build cannot silently run with fewer queries.
// A failed call leaves the cache as it was: off, or the one an earlier call enabled.
func WarmShared(queries []model.QueryMetadata, common, platform source.RegoLibraries, customCacheSize int) (int, error) {
	if len(queries) == 0 {
		return 0, fmt.Errorf("no stock queries")
	}
	data := mergedInputData(&queries[0], common, platform)
	store, err := newStore(data)
	if err != nil {
		return 0, fmt.Errorf("stock queries: %w", err)
	}
	mods := map[string]*ast.Module{}
	pkgOf := map[string]string{}
	if mods["Common"], err = ast.ParseModule("Common", common.LibraryCode); err != nil {
		return 0, err
	}
	if mods["Generic"], err = ast.ParseModule("Generic", platform.LibraryCode); err != nil {
		return 0, err
	}
	for i := range queries {
		q := &queries[i]
		if mergedInputData(q, common, platform) != data {
			return 0, fmt.Errorf("query %s brings its own input data; not supported by the shared compiler", q.Query)
		}
		key := queryKey(q.Content)
		if _, same := pkgOf[key]; same {
			continue // the same content as an earlier stock query: one module serves both
		}
		// q.Query is the directory name and repeats across clouds, so packages are numbered
		pkg := fmt.Sprintf("Cx_%d", i)
		m, perr := ast.ParseModule(pkg, q.Content)
		if perr != nil {
			return 0, fmt.Errorf("query %s: %w", q.Query, perr)
		}
		m.Package.Path = ast.Ref{ast.DefaultRootDocument, ast.StringTerm(pkg)}
		mods[pkg] = m
		pkgOf[key] = pkg
	}
	c := ast.NewCompiler().WithUnsafeBuiltins(unsafeRegoFunctions)
	if c.Compile(mods); c.Failed() {
		return 0, c.Errors
	}
	// self-check: every stock query has its module in the compiler
	for _, pkg := range pkgOf {
		if _, ok := c.Modules[pkg]; !ok {
			return 0, fmt.Errorf("shared compiler self-check: module %s is missing", pkg)
		}
	}
	if customCacheSize <= 0 {
		customCacheSize = DefaultCustomQueryCacheSize
	}
	s := &sharedQueries{
		compiler: c,
		store:    store,
		pkgOf:    pkgOf,
		common:   common.LibraryCode,
		platform: platform.LibraryCode,
		data:     data,
		prepared: map[string]*compiled{},
		custom:   newLRU(customCacheSize),
	}
	sharedMu.Lock()
	shared = s
	sharedMu.Unlock()
	return len(queries), nil
}

// DropShared turns the cache off again: LoadQuery compiles per query as before WarmShared.
func DropShared() {
	sharedMu.Lock()
	shared = nil
	sharedMu.Unlock()
}

// loadCached returns a cached prepared query, or ok=false when the cache is off (CLI).
func loadCached(common, platform source.RegoLibraries, inputData string,
	query *model.QueryMetadata) (q *rego.PreparedEvalQuery, ok bool, err error) {
	sharedMu.RLock()
	s := shared
	sharedMu.RUnlock()
	if s == nil {
		return nil, false, nil
	}
	key := queryKey(query.Content)
	pkg, stock := s.pkgOf[key]
	if stock && (common.LibraryCode != s.common || platform.LibraryCode != s.platform || inputData != s.data) {
		// a stock query with other libraries or input data than it was compiled with: compiled and kept
		// like a custom query. Seen on every scan, it means the cache is not used for stock queries.
		stock = false
		s.stockMisses.Add(1)
		s.missLogged.Do(func() {
			log.Warn().Msgf("query %s: libraries or input data differ from the shared compiler's, compiling it per scan", query.Query)
		})
	}
	var e *compiled
	build := func() (rego.PreparedEvalQuery, error) { // custom query: stock compile, kept in the LRU
		store, storeErr := newStore(inputData)
		if storeErr != nil {
			return rego.PreparedEvalQuery{}, storeErr
		}
		return rego.New(
			rego.Query(regoQuery),
			rego.Module("Common", common.LibraryCode),
			rego.Module("Generic", platform.LibraryCode),
			rego.Module(query.Query, query.Content),
			rego.Store(store),
			rego.UnsafeBuiltins(unsafeRegoFunctions),
		).PrepareForEval(context.Background())
	}
	if stock {
		s.mu.Lock()
		if e = s.prepared[key]; e == nil {
			e = &compiled{}
			s.prepared[key] = e
		}
		s.mu.Unlock()
		build = func() (rego.PreparedEvalQuery, error) {
			return rego.New(
				rego.Query(fmt.Sprintf("result = data.%s.CxPolicy", pkg)),
				rego.Compiler(s.compiler),
				rego.Store(s.store),
				rego.UnsafeBuiltins(unsafeRegoFunctions),
			).PrepareForEval(context.Background())
		}
	} else {
		// the name is part of the key: it is the id of the query's module, so the same content can
		// compile under one name and fail under another
		e = s.custom.get(queryKey(common.LibraryCode, platform.LibraryCode, inputData, query.Query, query.Content))
	}
	// background ctx in build: a cancelled scan must not leave a cached error
	e.once.Do(func() { e.q, e.err = build() })
	if e.err != nil {
		return nil, true, e.err
	}
	prepared := e.q // PreparedEvalQuery.Eval is safe for concurrent use
	return &prepared, true, nil
}

// Stats are the counters of the compiled-query cache.
type Stats struct {
	StockPrepared int // stock queries prepared from the shared compiler
	CustomCached  int // compiled custom queries kept in the LRU
	// StockMisses counts loads of a stock query that could not use the shared compiler because the
	// libraries or input data differ from the warmed ones. It should stay at 0.
	StockMisses int64
}

// CacheStats reports the cache counters; all zero when the cache is off.
func CacheStats() Stats {
	sharedMu.RLock()
	s := shared
	sharedMu.RUnlock()
	if s == nil {
		return Stats{}
	}
	s.mu.Lock()
	stock := len(s.prepared)
	s.mu.Unlock()
	return Stats{StockPrepared: stock, CustomCached: s.custom.len(), StockMisses: s.stockMisses.Load()}
}

// lru is a mutex-guarded LRU of compiled custom queries.
type lru struct {
	mu    sync.Mutex
	cap   int
	order *list.List // front = most recent; values are keys
	items map[string]*lruItem
}

type lruItem struct {
	el *list.Element
	c  *compiled
}

func newLRU(capacity int) *lru {
	return &lru{cap: capacity, order: list.New(), items: map[string]*lruItem{}}
}

func (l *lru) get(key string) *compiled {
	l.mu.Lock()
	defer l.mu.Unlock()
	if it, ok := l.items[key]; ok {
		l.order.MoveToFront(it.el)
		return it.c
	}
	it := &lruItem{el: l.order.PushFront(key), c: &compiled{}}
	l.items[key] = it
	for l.order.Len() > l.cap {
		old := l.order.Back()
		l.order.Remove(old)
		delete(l.items, old.Value.(string))
	}
	return it.c
}

func (l *lru) len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.items)
}
