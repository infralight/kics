package detector

import (
	"strings"
	"sync"

	"github.com/Checkmarx/kics/v2/pkg/model"
)

// fileCache keeps, per file of one scan, which lines contain each string line detection looked for,
// instead of scanning every line again for every finding. The query workers of the scan share it.
// A file is known by its lines, not its ID, which may be empty or shared; the lines must not change
// while the cache is in use.
type fileCache struct {
	mu    sync.Mutex
	files map[*[]string]*fileData
}

type fileData struct {
	mu   sync.Mutex
	hits map[string][]int
}

func (c *fileCache) get(file *model.FileMetadata) *fileData {
	c.mu.Lock()
	defer c.mu.Unlock()
	f, ok := c.files[file.LinesOriginalData]
	if !ok {
		f = &fileData{hits: make(map[string][]int)}
		c.files[file.LinesOriginalData] = f
	}
	return f
}

// linesWith returns, in order, the lines that contain s once their leading whitespace is trimmed:
// the only lines checkLine can match when s is the first substring of a key part
func (f *fileData) linesWith(s string, lines []string) []int {
	f.mu.Lock()
	hits, ok := f.hits[s]
	f.mu.Unlock()
	if ok {
		return hits
	}
	// Scan unlocked so workers looking for other strings do not wait; two workers that look for the
	// same new string both scan and store the same list.
	for i, line := range lines {
		if strings.Contains(strings.TrimLeft(line, leadingSpaces), s) {
			hits = append(hits, i)
		}
	}
	f.mu.Lock()
	f.hits[s] = hits
	f.mu.Unlock()
	return hits
}
