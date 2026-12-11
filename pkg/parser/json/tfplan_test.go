package json

import (
	"strings"
	"testing"

	"github.com/Checkmarx/kics/v2/pkg/model"
	"github.com/stretchr/testify/require"
)

func TestJson_parseTFPlan(t *testing.T) {
	type args struct {
		doc model.Document
	}

	tests := []struct {
		name    string
		args    args
		want    model.Document
		wantErr bool
	}{
		{
			name: "test - parse as tfplan",
			args: args{
				doc: model.Document{
					"format_version":    "0.2",
					"terraform_version": "1.0.5",
					"variables":         map[string]interface{}{},
					"planned_values": map[string]interface{}{
						"root_module": map[string]interface{}{
							"resources": []map[string]interface{}{
								{
									"address":        "fakewebservices_database.prod_db",
									"mode":           "managed",
									"type":           "fakewebservices_database",
									"name":           "prod_db",
									"provider_name":  "registry.terraform.io/hashicorp/fakewebservices",
									"schema_version": 0,
									"values": map[string]interface{}{
										"name": "Production DB",
										"size": 256,
									},
									"sensitive_values": map[string]interface{}{},
								},
							},
						},
					},
					"resource_changes": []map[string]interface{}{},
					"configuration":    map[string]interface{}{},
				},
			},
			want: model.Document{
				"resource": map[string]interface{}{
					"fakewebservices_database": map[string]interface{}{
						"prod_db": map[string]interface{}{
							"name": "Production DB",
							"size": (float64)(256),
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "test - keep resources of one type and name in sibling and nested modules",
			args: args{
				doc: planDoc(map[string]interface{}{
					"resources": []map[string]interface{}{bucket("aws_s3_bucket.this", "this", "root")},
					"child_modules": []map[string]interface{}{
						{
							"address":   "module.a",
							"resources": []map[string]interface{}{bucket("module.a.aws_s3_bucket.this", "this", "a")},
							"child_modules": []map[string]interface{}{
								{
									"address":   "module.a.module.n",
									"resources": []map[string]interface{}{bucket("module.a.module.n.aws_s3_bucket.this", "this", "n")},
								},
							},
						},
						{
							"address":   "module.b",
							"resources": []map[string]interface{}{bucket("module.b.aws_s3_bucket.this", "this", "b")},
						},
					},
				}),
			},
			want: model.Document{
				"resource": map[string]interface{}{
					"aws_s3_bucket": map[string]interface{}{
						"aws_s3_bucket_this":                   map[string]interface{}{"acl": "root"},
						"module_a_aws_s3_bucket_this":          map[string]interface{}{"acl": "a"},
						"module_a_module_n_aws_s3_bucket_this": map[string]interface{}{"acl": "n"},
						"this":                                 map[string]interface{}{"acl": "b"},
					},
				},
			},
		},
		{
			name: "test - keep every instance of a count and a for_each",
			args: args{
				doc: planDoc(map[string]interface{}{
					"resources": []map[string]interface{}{
						bucket("aws_s3_bucket.c[0]", "c", "c0"),
						bucket("aws_s3_bucket.c[1]", "c", "c1"),
						bucket(`aws_s3_bucket.e["us-east-1"]`, "e", "e1"),
						bucket(`aws_s3_bucket.e["eu-west-1"]`, "e", "e2"),
						bucket("aws_s3_bucket.solo", "solo", "solo"),
					},
				}),
			},
			want: model.Document{
				"resource": map[string]interface{}{
					"aws_s3_bucket": map[string]interface{}{
						"aws_s3_bucket_c_0":         map[string]interface{}{"acl": "c0"},
						"c":                         map[string]interface{}{"acl": "c1"},
						"aws_s3_bucket_e_us_east_1": map[string]interface{}{"acl": "e1"},
						"e":                         map[string]interface{}{"acl": "e2"},
						"solo":                      map[string]interface{}{"acl": "solo"},
					},
				},
			},
		},
		{
			name: "test - keep resources whose addresses in snake case collide with each other or with a name",
			args: args{
				doc: planDoc(map[string]interface{}{
					"resources": []map[string]interface{}{
						bucket("aws_s3_bucket.aws_s3_bucket_c_0", "aws_s3_bucket_c_0", "named"),
						bucket("aws_s3_bucket.c[0]", "c", "c0"),
						bucket("aws_s3_bucket.c[1]", "c", "c1"),
						bucket(`aws_s3_bucket.e["EU"]`, "e", "eu"),
						bucket(`aws_s3_bucket.e["a-b"]`, "e", "dash"),
						bucket(`aws_s3_bucket.e["a_b"]`, "e", "underscore"),
						bucket("aws_s3_bucket.aws_s3_bucket_e_a_b_3", "aws_s3_bucket_e_a_b_3", "named3"),
						bucket(`aws_s3_bucket.e["a.b"]`, "e", "dot"),
						bucket(`aws_s3_bucket.e["z"]`, "e", "z"),
					},
				}),
			},
			want: model.Document{
				"resource": map[string]interface{}{
					"aws_s3_bucket": map[string]interface{}{
						"aws_s3_bucket_c_0":     map[string]interface{}{"acl": "named"},
						"aws_s3_bucket_c_0_2":   map[string]interface{}{"acl": "c0"},
						"c":                     map[string]interface{}{"acl": "c1"},
						"aws_s3_bucket_e_eu":    map[string]interface{}{"acl": "eu"},
						"aws_s3_bucket_e_a_b":   map[string]interface{}{"acl": "dash"},
						"aws_s3_bucket_e_a_b_2": map[string]interface{}{"acl": "underscore"},
						"aws_s3_bucket_e_a_b_3": map[string]interface{}{"acl": "named3"},
						"aws_s3_bucket_e_a_b_4": map[string]interface{}{"acl": "dot"},
						"e":                     map[string]interface{}{"acl": "z"},
					},
				},
			},
		},
		{
			name: "test - should not parse tfplan",
			args: args{
				doc: model.Document{
					"resource": map[string]interface{}{
						"name": "martin",
					},
				},
			},
			want:    model.Document{},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseTFPlan(tt.args.doc)
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tt.want, got)
		})
	}
}

func planDoc(rootModule map[string]interface{}) model.Document {
	return model.Document{
		"format_version":    "1.2",
		"terraform_version": "1.5.7",
		"planned_values":    map[string]interface{}{"root_module": rootModule},
		"resource_changes":  []map[string]interface{}{},
		"configuration":     map[string]interface{}{},
	}
}

func bucket(address, name, acl string) map[string]interface{} {
	return map[string]interface{}{
		"address":       address,
		"mode":          "managed",
		"type":          "aws_s3_bucket",
		"name":          name,
		"provider_name": "registry.terraform.io/hashicorp/aws",
		"values":        map[string]interface{}{"acl": acl},
	}
}

// Many addresses that collide in snake case: each gets the next free number without rechecking the earlier ones.
func BenchmarkParseTFPlanAliasCollisions(b *testing.B) {
	resources := []map[string]interface{}{bucket("aws_s3_bucket.e", "e", "kept")}
	for i := 1; i <= 5000; i++ {
		resources = append(resources, bucket(`aws_s3_bucket.e["a`+strings.Repeat("-", i)+`"]`, "e", "x"))
	}
	doc := planDoc(map[string]interface{}{"resources": resources})
	for b.Loop() {
		if _, err := parseTFPlan(doc); err != nil {
			b.Fatal(err)
		}
	}
}
