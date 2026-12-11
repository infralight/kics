package detector

import (
	"encoding/json"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Checkmarx/kics/v2/pkg/model"
	"github.com/tidwall/gjson"
)

// searchLineDetector is the struct used to get the line from the payload with lines information
// content - payload with line information
// resolvedPath - string created from pathComponents, used to create gjson paths
// resolvedArrayPath - string created from pathComponents containing an array used to create gjson paths
// targetObj - key of the interface{}, we want the line from
type searchLineDetector struct {
	doc               map[string]interface{}
	content           []byte
	err               error
	resolvedPath      string
	resolvedArrayPath string
	targetObj         string
}

// GetLineBySearchLine finds the line of a key in the original file with it's path given by a slice of
// strings: the line gjson finds in the file's line information as JSON
func GetLineBySearchLine(pathComponents []string, file *model.FileMetadata) (int, error) {
	detector := &searchLineDetector{
		doc: file.LineInfoDocument,
	}
	line := detector.preparePath(pathComponents)
	if detector.err != nil {
		return -1, detector.err
	}
	return line, nil
}

// preparePath resolves the path components and retrives important information
// for the creation of the paths to search
func (d *searchLineDetector) preparePath(pathItems []string) int {
	if len(pathItems) == 0 {
		return 1
	}
	// Escaping '.' in path components so it doesn't conflict with gjson pkg
	objPath := strings.ReplaceAll(pathItems[0], ".", "\\.")
	ArrPath := strings.ReplaceAll(pathItems[0], ".", "\\.")

	obj := pathItems[len(pathItems)-1]

	arrayObject := ""

	// Iterate reversely through the path components and get the key of the last array in the path
	// needed for cases where the fields in the array are <"key": "value"> type and not <object>
	foundArrayIdx := false
	for i := len(pathItems) - 1; i >= 0; i-- {
		if _, err := strconv.Atoi(pathItems[i]); err == nil {
			foundArrayIdx = true
			continue
		}
		if foundArrayIdx {
			arrayObject = pathItems[i]
			break
		}
	}

	if arrayObject == objPath {
		ArrPath = "_kics_lines._kics_" + arrayObject + "._kics_arr"
	}

	var treatedPathItems []string
	if len(pathItems) > 1 {
		treatedPathItems = pathItems[1 : len(pathItems)-1]
	}

	// Create a string based on the path components so it can be later transformed in a gjson path
	for _, pathItem := range treatedPathItems {
		// In case of an array present
		if pathItem == arrayObject {
			ArrPath += "._kics_lines._kics_" + strings.ReplaceAll(pathItem, ".", "\\.") + "._kics_arr"
		} else {
			ArrPath += "." + strings.ReplaceAll(pathItem, ".", "\\.")
		}
		objPath += "." + strings.ReplaceAll(pathItem, ".", "\\.")
	}

	d.resolvedPath = objPath
	d.resolvedArrayPath = ArrPath
	d.targetObj = obj

	return d.getResult()
}

// getResult creates the paths to be used by gjson pkg to find the line in the content
func (d *searchLineDetector) getResult() int {
	pathObjects := []string{
		d.resolvedPath + "._kics_lines._kics_" + d.targetObj + "._kics_line",
		d.resolvedPath + "." + d.targetObj + "._kics_lines._kics__default._kics_line",
		d.resolvedArrayPath + "." + d.targetObj + "._kics__default._kics_line",
		d.resolvedArrayPath + "._kics_" + d.targetObj + "._kics_line",
	}

	result := -1
	for _, pathItem := range pathObjects {
		line, ok := lineInDocument(d.doc, pathItem)
		if !ok {
			// run gjson pkg
			if d.content == nil && d.err == nil {
				d.content, d.err = json.Marshal(d.doc)
			}
			if d.err != nil {
				return -1
			}
			line = gjson.GetBytes(d.content, pathItem).Int()
		}
		if int(line) > 0 {
			result = int(line)
			break
		}
	}
	return result
}

// lineInDocument returns what gjson.GetBytes(json.Marshal(doc), path).Int() returns without marshaling
// the whole file for every lookup: it walks doc while the values are plain maps, slices and scalars,
// and gives gjson only the value it stops at. ok is false for a path with gjson syntax beyond keys,
// indexes and escaped dots, which the caller then looks up the old way.
func lineInDocument(doc map[string]interface{}, path string) (line int64, ok bool) {
	if strings.ContainsAny(path, `|*?#@![{`) || !utf8.ValidString(path) || strings.ContainsRune(path, utf8.RuneError) {
		return 0, false
	}
	var v interface{} = doc
	for start, i := 0, 0; i <= len(path); i++ {
		if i < len(path) && path[i] == '\\' {
			if i+1 == len(path) || path[i+1] != '.' {
				return 0, false
			}
			i++
			continue
		}
		if i < len(path) && path[i] != '.' {
			continue
		}
		key := strings.ReplaceAll(path[start:i], `\.`, ".")
		if key == "" {
			return 0, false
		}
		child, found, walked := jsonChild(v, key)
		if !walked {
			return gjsonInt(v, path[start:])
		}
		if !found {
			return 0, true
		}
		v, start = child, i+1
	}
	switch t := v.(type) {
	case int:
		return int64(t), true
	case nil, map[string]interface{}, model.Document, []interface{}, map[string]*model.LineObject,
		map[string]model.LineObject, *model.LineObject, model.LineObject, []map[string]*model.LineObject:
		return 0, true // gjson's Int of an object, an array or null
	}
	return gjsonInt(v, "")
}

// jsonChild returns the member key of v as gjson finds it in v's JSON; walked is false for a type it
// leaves to gjson, such as a struct or a value with its own MarshalJSON. The parsers keep line information
// in LineObject maps, so those are walked too.
func jsonChild(v interface{}, key string) (child interface{}, found, walked bool) {
	switch t := v.(type) {
	case map[string]interface{}:
		child, found = t[key]
	case model.Document:
		child, found = t[key]
	case map[string]*model.LineObject:
		child, found = t[key]
	case map[string]model.LineObject:
		child, found = t[key]
	case *model.LineObject:
		if t != nil { // a nil one is null
			child, found = lineObjectChild(*t, key)
		}
	case model.LineObject:
		child, found = lineObjectChild(t, key)
	case []interface{}:
		return sliceChild(t, key)
	case []map[string]*model.LineObject:
		return sliceChild(t, key)
	case nil, string, bool, int, float64:
	default:
		return nil, false, false
	}
	return child, found, true
}

// lineObjectChild is the member key of a LineObject's JSON, which leaves out an empty _kics_arr
func lineObjectChild(o model.LineObject, key string) (interface{}, bool) {
	switch {
	case key == "_kics_line":
		return o.Line, true
	case key == "_kics_arr" && len(o.Arr) > 0:
		return o.Arr, true
	}
	return nil, false
}

// sliceChild is the element key of s as gjson finds it in s's JSON
func sliceChild[T any](s []T, key string) (child interface{}, found, walked bool) {
	if len(key) > 9 {
		// gjson reads an index of any length, zero-padded ones included: leave it to gjson
		return nil, false, false
	}
	if i, isIndex := jsonIndex(key, len(s)); isIndex {
		return s[i], true, true
	}
	return nil, false, true
}

// jsonIndex is gjson's array index of at most 9 characters: digits only
func jsonIndex(key string, length int) (int, bool) {
	if strings.Trim(key, "0123456789") != "" {
		return 0, false
	}
	i, _ := strconv.Atoi(key)
	return i, i < length
}

// gjsonInt is gjson's Int for path in v as JSON, or for v itself when path is empty
func gjsonInt(v interface{}, path string) (int64, bool) {
	content, err := json.Marshal(v)
	if err != nil {
		return 0, false
	}
	if path == "" {
		return gjson.ParseBytes(content).Int(), true
	}
	return gjson.GetBytes(content, path).Int(), true
}
