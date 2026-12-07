package scanner

import (
	"context"
	"fmt"
	"sync"

	"github.com/Checkmarx/kics/v2/internal/metrics"
	"github.com/Checkmarx/kics/v2/pkg/kics"
	"github.com/Checkmarx/kics/v2/pkg/progress"
)

type serviceSlice []*kics.Service

// scanErrorsPerService is how many errors kics.Service.StartScan can report: one each for the secrets
// inspection, the query inspection and saving the results.
const scanErrorsPerService = 3

func PrepareAndScan(
	ctx context.Context,
	scanID string,
	openAPIResolveReferences bool,
	maxResolverDepth int,
	proBarBuilder progress.PbBuilder,
	services serviceSlice,
) error {
	metrics.Metric.Start("prepare_sources")
	var wg sync.WaitGroup
	wgDone := make(chan bool)
	// PrepareSources reports at most one error per service
	errCh := make(chan error, len(services))
	var wgProg sync.WaitGroup

	for _, service := range services {
		wg.Add(1)
		go service.PrepareSources(ctx, scanID, openAPIResolveReferences, maxResolverDepth, &wg, errCh)
	}

	go func() {
		defer func() {
			close(wgDone)
		}()
		wg.Wait()
		wgProg.Wait()
	}()

	if err := firstError(errCh, wgDone); err != nil {
		return err
	}
	metrics.Metric.Stop()
	return StartScan(ctx, scanID, proBarBuilder, services)
}

// StartScan will run concurrent scans by parser
func StartScan(ctx context.Context, scanID string,
	proBarBuilder progress.PbBuilder, services serviceSlice) error {
	defer metrics.Metric.Stop()
	metrics.Metric.Start("start_scan")
	var wg sync.WaitGroup
	wgDone := make(chan bool)
	errCh := make(chan error, scanErrorsPerService*len(services))
	currentQuery := make(chan int64, 1)
	var wgProg sync.WaitGroup

	total := services.GetQueriesLength()
	if total != 0 {
		startProgressBar(total, &wgProg, currentQuery, proBarBuilder)
	}

	for _, service := range services {
		wg.Add(1)
		go service.StartScan(ctx, scanID, errCh, &wg, currentQuery)
	}

	go func() {
		defer func() {
			close(wgDone)
			if !proBarBuilder.Quiet {
				fmt.Println("\r")
			}
		}()
		wg.Wait()
		// Every service has returned: end the progress bar, which a failed service leaves short of its total.
		close(currentQuery)
		wgProg.Wait()
	}()

	return firstError(errCh, wgDone)
}

// firstError returns the first error a service reports, or nil when all of them have returned without one.
// errCh has room for every error the services can send and is never closed, so a service that is still
// running after the first error neither blocks nor panics when it reports its own.
func firstError(errCh <-chan error, done <-chan bool) error {
	select {
	case err := <-errCh:
		return err
	case <-done:
	}
	// A buffered send does not wait for a receiver: done can be closed with an error still in errCh.
	select {
	case err := <-errCh:
		return err
	default:
		return nil
	}
}

// GetQueriesLength returns the Total of queries for all Services
func (s serviceSlice) GetQueriesLength() int {
	count := 0
	for _, service := range s {
		count += service.Inspector.LenQueriesByPlat(service.Parser.Platform)
		count += service.SecretsInspector.GetQueriesLength()
	}
	return count
}

func startProgressBar(total int, wg *sync.WaitGroup, progressChannel chan int64, proBarBuilder progress.PbBuilder) {
	wg.Add(1)
	progressBar := proBarBuilder.BuildCounter("Executing queries: ", total, wg, progressChannel)
	go progressBar.Start()
}
