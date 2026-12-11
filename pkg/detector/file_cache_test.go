package detector

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/Checkmarx/kics/v2/pkg/model"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
)

// planFile writes n resources the way an indented Terraform plan lays them out, twice like a plan does
func planFile(id string, n int) *model.FileMetadata {
	var b strings.Builder
	for _, section := range []string{"planned_values", "resource_changes"} {
		fmt.Fprintf(&b, "\"%s\": [\n", section)
		for i := 0; i < n; i++ {
			t := []string{"aws_s3_bucket", "aws_security_group", "aws_instance"}[i%3]
			fmt.Fprintf(&b, "  {\n    \"address\": \"%s.r%d\",\n    \"type\": \"%s\",\n    \"name\": \"r%d\",\n", t, i, t, i)
			fmt.Fprintf(&b, "    \"acl\": \"public-read\",\n    \"monitoring\": false,\n")
			fmt.Fprintf(&b, "    \"ingress\": [\n      {\n        \"cidr_blocks\": [\"0.0.0.0/0\"], ")
			fmt.Fprintf(&b, "\"description\": \"ingress r%d\"\n      }\n    ]\n  },\n", i)
		}
		b.WriteString("],\n")
	}
	return &model.FileMetadata{ID: id, FilePath: id + ".json", Kind: model.KindJSON, OriginalData: b.String(),
		LinesOriginalData: &[]string{}, LineInfoDocument: map[string]interface{}{"id": id}}
}

func withLines(f *model.FileMetadata) *model.FileMetadata {
	lines := strings.Split(f.OriginalData, "\n")
	f.LinesOriginalData = &lines
	return f
}

// Every key must land on the line the detector finds without the cache, from goroutines sharing it.
func TestWithFileCacheFindsTheSameLines(t *testing.T) {
	// The last two have the same ID, the second one shorter: files are told apart by their lines
	files := []*model.FileMetadata{withLines(planFile("a", 30)), withLines(planFile("b", 7)),
		withLines(planFile("", 30)), withLines(planFile("", 2))}
	keys := []string{
		"aws_security_group[r4].ingress",             // both substrings shared by many findings
		"aws_security_group[r4].ingress.cidr_blocks", // a third part, after the second
		"aws_instance.r5.monitoring",                 // a part only this finding has
		"aws_instance.{{r5}}.monitoring",             // a part in curly brackets
		"aws_s3_bucket[r6].acl=public-read",          // a part with a value
		"aws_s3_bucket[r6].no_such_attribute",        // the last part is not found
		"no_such_type[r1]",                           // nothing is found
		"aws_s3_bucket[r27].ingress",                 // a resource only file a has
		" \"description\": \"ingress r4\"",           // a part that starts with a space, found mid-line
		"",                                           // no key
	}
	plain := NewDetectLine(3)
	cached := NewDetectLine(3).WithFileCache()
	logger := zerolog.Nop()

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, file := range files {
				for _, key := range keys {
					assert.Equal(t, plain.DetectLine(file, key, &logger), cached.DetectLine(file, key, &logger), "file %s key %q", file.ID, key)
				}
			}
		}()
	}
	wg.Wait()
}

func BenchmarkDetectLine(b *testing.B) {
	file := withLines(planFile("a", 1000))
	logger := zerolog.Nop()
	for name, det := range map[string]*DetectLine{"plain": NewDetectLine(3), "cached": NewDetectLine(3).WithFileCache()} {
		b.Run(name, func(b *testing.B) {
			for i := 0; b.Loop(); i++ {
				det.DetectLine(file, fmt.Sprintf("aws_security_group[r%d].ingress", i%1000/3*3+1), &logger)
			}
		})
	}
}
