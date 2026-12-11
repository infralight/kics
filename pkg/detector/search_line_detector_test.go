package detector

import (
	"encoding/json"
	"math"
	"slices"
	"strconv"
	"testing"

	"github.com/Checkmarx/kics/v2/pkg/model"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestGetLineBySearchLine(t *testing.T) { //nolint
	type args struct {
		pathComponents []string
		file           *model.FileMetadata
	}
	tests := []struct {
		name    string
		args    args
		want    int
		wantErr bool
	}{
		{ //nolint
			name: "test simple search line",
			args: args{
				pathComponents: []string{"father", "son", "grandson"},
				file: &model.FileMetadata{
					LineInfoDocument: map[string]interface{}{
						"_kics_lines": map[string]interface{}{
							"_kics__default": map[string]interface{}{
								"_kics_line": 0,
							},
							"_kics_father": map[string]interface{}{
								"_kics_line": 3,
							},
						},
						"father": map[string]interface{}{
							"_kics_lines": map[string]interface{}{
								"_kics__default": map[string]interface{}{
									"_kics_line": 3,
								},
								"_kics_son": map[string]interface{}{
									"_kics_line": 4,
								},
							},
							"son": map[string]interface{}{
								"_kics_lines": map[string]interface{}{
									"_kics__default": map[string]interface{}{
										"_kics_line": 4,
									},
									"_kics_grandson": map[string]interface{}{
										"_kics_line": 5,
									},
								},
								"grandson": "value",
							},
						},
					},
				},
			},
			want:    5,
			wantErr: false,
		},
		{
			name: "test with similar array elements",
			args: args{
				pathComponents: []string{"father", "1", "son"},
				file: &model.FileMetadata{
					LineInfoDocument: map[string]interface{}{
						"_kics_lines": map[string]interface{}{
							"_kics__default": map[string]interface{}{
								"_kics_line": 0,
							},
							"_kics_father": map[string]interface{}{
								"_kics_arr": []interface{}{
									map[string]interface{}{
										"_kics__default": map[string]interface{}{
											"_kics_line": 2,
										}, "_kics_son": map[string]interface{}{
											"_kics_line": 4,
										},
									},
									map[string]interface{}{
										"_kics__default": map[string]interface{}{
											"_kics_line": 2,
										},
										"_kics_son": map[string]interface{}{
											"_kics_line": 7,
										},
									},
									map[string]interface{}{
										"_kics__default": map[string]interface{}{
											"_kics_line": 2,
										},
										"_kics_son": map[string]interface{}{
											"_kics_line": 10,
										},
									},
								},
								"_kics_line": 2,
							},
						},
						"father": []interface{}{
							map[string]interface{}{
								"son": "son_1",
							},
							map[string]interface{}{
								"son": "son_2",
							},
							map[string]interface{}{
								"son": "son_3",
							},
						},
					},
				},
			},
			want:    7,
			wantErr: false,
		},
		{ //nolint
			name: "test with dots on keys",
			args: args{
				pathComponents: []string{"father", "son.name", "grandson"},
				file: &model.FileMetadata{
					LineInfoDocument: map[string]interface{}{
						"_kics_lines": map[string]interface{}{
							"_kics__default": map[string]interface{}{
								"_kics_line": 0,
							},
							"_kics_father": map[string]interface{}{
								"_kics_line": 2,
							},
						},
						"father": map[string]interface{}{
							"_kics_lines": map[string]interface{}{
								"_kics__default": map[string]interface{}{
									"_kics_line": 2,
								},
								"_kics_son.name": map[string]interface{}{
									"_kics_line": 3,
								},
							},
							"son.name": map[string]interface{}{
								"_kics_lines": map[string]interface{}{
									"_kics__default": map[string]interface{}{
										"_kics_line": 3,
									},
									"_kics_grandson": map[string]interface{}{
										"_kics_line": 4,
									},
								},
								"grandson": "value",
							},
						},
					},
				},
			},
			want:    4,
			wantErr: false,
		},
		{ //nolint
			name: "test number issue with key",
			args: args{
				pathComponents: []string{"father", "1", "grandson"},
				file: &model.FileMetadata{
					LineInfoDocument: map[string]interface{}{
						"_kics_lines": map[string]interface{}{
							"_kics__default": map[string]interface{}{
								"_kics_line": 0,
							},
							"_kics_father": map[string]interface{}{
								"_kics_line": 2,
							},
						},
						"father": map[string]interface{}{
							"_kics_lines": map[string]interface{}{
								"_kics__default": map[string]interface{}{
									"_kics_line": 2,
								},
								"_kics_son.name": map[string]interface{}{
									"_kics_line": 3,
								},
							},
							"1": map[string]interface{}{
								"_kics_lines": map[string]interface{}{
									"_kics__default": map[string]interface{}{
										"_kics_line": 3,
									},
									"_kics_grandson": map[string]interface{}{
										"_kics_line": 4,
									},
								},
								"grandson": "value",
							},
						},
					},
				},
			},
			want:    4,
			wantErr: false,
		},
		{
			name: "test number issue with array",
			args: args{
				pathComponents: []string{"father", "son", "3"},
				file: &model.FileMetadata{
					LineInfoDocument: map[string]interface{}{
						"_kics_lines": map[string]interface{}{
							"_kics__default": map[string]interface{}{
								"_kics_line": 0,
							},
							"_kics_father": map[string]interface{}{
								"_kics_line": 2,
							},
						},
						"father": map[string]interface{}{
							"_kics_lines": map[string]interface{}{
								"_kics__default": map[string]interface{}{
									"_kics_line": 2,
								},
								"_kics_son": map[string]interface{}{
									"_kics_arr": []interface{}{
										map[string]interface{}{
											"_kics__default": map[string]interface{}{
												"_kics_line": 4,
											},
										}, map[string]interface{}{
											"_kics__default": map[string]interface{}{
												"_kics_line": 5,
											},
										}, map[string]interface{}{
											"_kics__default": map[string]interface{}{
												"_kics_line": 6,
											},
										}, map[string]interface{}{
											"_kics__default": map[string]interface{}{
												"_kics_line": 7,
											},
										},
									},
									"_kics_line": 3,
								},
							},
							"son": []interface{}{
								1,
								2,
								3,
								0,
							},
						},
					},
				},
			},
			want:    7,
			wantErr: false,
		},
		{
			name: "test a document that cannot be marshaled, on a path left to gjson",
			args: args{
				pathComponents: []string{"resource", "@odata.type"},
				file:           &model.FileMetadata{LineInfoDocument: unmarshalableDocument()},
			},
			want:    -1,
			wantErr: true,
		},
		{
			name: "test a document that cannot be marshaled, on a path the walk resolves",
			args: args{
				pathComponents: []string{"resource", "name"},
				file:           &model.FileMetadata{LineInfoDocument: unmarshalableDocument()},
			},
			want:    3,
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := GetLineBySearchLine(tt.args.pathComponents, tt.args.file)
			if (err != nil) != tt.wantErr {
				t.Errorf("GetLineBySearchLine() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("GetLineBySearchLine() = %v, want %v", got, tt.want)
			}
		})
	}
}

// unmarshalableDocument has a value json.Marshal rejects next to the line of resource.name
func unmarshalableDocument() map[string]interface{} {
	return map[string]interface{}{
		"nan": math.NaN(),
		"resource": map[string]interface{}{
			"_kics_lines": map[string]*model.LineObject{"_kics_name": {Line: 3}},
			"name":        "x",
		},
	}
}

// Walking the document must give what gjson gives on the document as JSON, for every path it walks.
func TestLineInDocumentMatchesGjson(t *testing.T) {
	line := func(n int) *model.LineObject { return &model.LineObject{Line: n} }
	doc := map[string]interface{}{
		"_kics_lines": map[string]*model.LineObject{"_kics_resource": line(1), "_kics_nil": nil},
		"resource": model.Document{
			"a.b": map[string]interface{}{"_kics_lines": map[string]model.LineObject{"_kics_c": {Line: 4}}},
			"0":   map[string]interface{}{"_kics_line": 5},
			"list": []interface{}{
				map[string]interface{}{"_kics_line": float64(6)},
				map[string]interface{}{"_kics_line": "7", "flag": true, "none": nil, "big": 1e300},
			},
			"arr": map[string]interface{}{"_kics_lines": map[string]*model.LineObject{
				"_kics_x": {Line: 8, Arr: []map[string]*model.LineObject{{"_kics_y": line(9)}, nil, {"_kics_z": nil}}},
				"_kics_e": {Line: 10, Arr: []map[string]*model.LineObject{}},
			}},
			"a*b":             map[string]interface{}{"_kics_line": 11},
			"raw":             json.RawMessage(`{"x": {"_kics_line": 12}, "list": [13]}`),
			"str":             map[string]string{"_kics_line": "14"},
			"<a>&\"b\"\u2028": map[string]interface{}{"_kics_line": 15},
			"ключ з пробілом": map[string]interface{}{"_kics_line": 16},
			"a:b=c]d}e~f%g$h": map[string]interface{}{"_kics_line": 17},
		},
	}
	content, err := json.Marshal(doc)
	require.NoError(t, err)
	walked := []string{
		"_kics_lines._kics_resource._kics_line", "_kics_lines._kics_nil._kics_line", "_kics_lines._kics_nil",
		`resource.a\.b._kics_lines._kics_c._kics_line`, "resource.a.b._kics_lines._kics_c._kics_line",
		"resource.0._kics_line", "resource.list.0._kics_line", "resource.list.1._kics_line", "resource.list.01._kics_line",
		"resource.list.+1._kics_line", "resource.list.2._kics_line", "resource.list.x._kics_line", "resource.list.1.flag",
		"resource.list.1.none", "resource.list.1.big", "resource.list.1", "resource.list.0._kics_line.deeper",
		"resource.arr._kics_lines._kics_x._kics_line", "resource.arr._kics_lines._kics_x._kics_arr.0._kics_y._kics_line",
		"resource.arr._kics_lines._kics_e._kics_arr", "resource.arr._kics_lines._kics_e._kics_line", "missing._kics_line",
		"resource.list.99999999999._kics_line", "resource.list.0000000001._kics_line", "resource.raw.x._kics_line", "resource.raw.list.0", "resource.raw.y",
		"resource.str._kics_line", "resource.str._kics_line.deeper",
		"_kics_lines._kics_resource", "_kics_lines._kics_resource._kics_arr", "_kics_lines._kics_resource.other",
		"resource.a.b._kics_lines._kics_c", "resource.a.b._kics_lines._kics_c._kics_arr", "resource.a.b._kics_lines",
		"resource.arr._kics_lines._kics_x._kics_arr", "resource.arr._kics_lines._kics_x._kics_arr.0",
		"resource.arr._kics_lines._kics_x._kics_arr.1._kics_y._kics_line", "resource.arr._kics_lines._kics_x._kics_arr.2._kics_z",
		"resource.arr._kics_lines._kics_x._kics_arr.2._kics_z._kics_line", "resource.arr._kics_lines._kics_x._kics_arr.3",
		"resource.arr._kics_lines._kics_x._kics_arr.0000000001._kics_y._kics_line", "resource.arr._kics_lines._kics_x._kics_line.deeper",
		"resource.<a>&\"b\"\u2028._kics_line", "resource.ключ з пробілом._kics_line", "resource.a:b=c]d}e~f%g$h._kics_line",
	}
	declined := []string{
		`resource.a*b._kics_line`, "resource.a?b._kics_line", "resource.list.#", "resource.@this", "resource|0",
		`resource.a\*b._kics_line`, "resource..0", "resource.0.", "resource.�", "!true", "[resource]", "{resource}",
	}
	for _, path := range append(walked, declined...) {
		got, ok := lineInDocument(doc, path)
		require.Equal(t, !slices.Contains(declined, path), ok, "path %q", path)
		if ok {
			require.Equal(t, gjson.GetBytes(content, path).Int(), got, "path %q", path)
		}
	}
}

// A JSON document with a large root array: the root line information has an entry per element, and the line is found
// through it.
func BenchmarkGetLineBySearchLine(b *testing.B) {
	const n = 5000
	items := make([]interface{}, n)
	arr := make([]map[string]*model.LineObject, n)
	for i := range n {
		items[i] = map[string]interface{}{"name": "item"}
		arr[i] = map[string]*model.LineObject{"_kics_name": {Line: i + 2}}
	}
	file := &model.FileMetadata{LineInfoDocument: map[string]interface{}{
		"_kics_lines": map[string]*model.LineObject{"_kics_items": {Line: 1, Arr: arr}},
		"items":       items,
	}}
	path := []string{"items", strconv.Itoa(n - 1), "name"}
	for b.Loop() {
		if line, err := GetLineBySearchLine(path, file); err != nil || line != n+1 {
			b.Fatalf("line %d, err %v", line, err)
		}
	}
}
