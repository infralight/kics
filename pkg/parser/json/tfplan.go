package json

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/Checkmarx/kics/v2/pkg/model"
	hcl_plan "github.com/hashicorp/terraform-json"
)

var nonAlphanumeric = regexp.MustCompile(`[^a-z0-9]+`)

// KicsPlan is an auxiliary structure for parsing tfplans as a KICS Document
type KicsPlan struct {
	Resource map[string]KicsPlanResource `json:"resource"`
}

// KicsPlanResource is an auxiliary structure for parsing tfplans as a KICS Document
type KicsPlanResource map[string]KicsPlanNamedResource

// KicsPlanNamedResource is an auxiliary structure for parsing tfplans as a KICS Document
type KicsPlanNamedResource map[string]interface{}

// parseTFPlan unmarshals Document as a plan so it can be rebuilt with only
// the required information
func parseTFPlan(doc model.Document) (model.Document, error) {
	var plan *hcl_plan.Plan
	b, err := json.Marshal(doc)
	if err != nil {
		return model.Document{}, err
	}
	// Unmarshal our Document as a plan so we are able retrieve planned_values
	// in a easier way
	err = json.Unmarshal(b, &plan)
	if err != nil {
		// Consider as regular JSON and not tfplan
		return model.Document{}, err
	}

	parsedPlan := readPlan(plan)
	return parsedPlan, nil
}

// readPlan will get the information needed and parse it in a way KICS understands it
func readPlan(plan *hcl_plan.Plan) model.Document {
	kp := KicsPlan{
		Resource: make(map[string]KicsPlanResource),
	}

	resources := moduleResources(plan.PlannedValues.RootModule)
	// Resources of one type and name in different modules, or instances of one count or for_each, would overwrite each
	// other. The last one keeps its name as before. The others are keyed by their address in snake case, which
	// "Name Is Not Snake Case" accepts, after every kept name is in place so that no alias replaces a resource.
	lastAddress := make(map[string]string, len(resources))
	for _, resource := range resources {
		lastAddress[resource.Type+"."+resource.Name] = resource.Address
		if _, ok := kp.Resource[resource.Type]; !ok {
			kp.Resource[resource.Type] = make(KicsPlanResource)
		}
	}
	var renamed []*hcl_plan.StateResource
	for _, resource := range resources {
		if lastAddress[resource.Type+"."+resource.Name] != resource.Address {
			renamed = append(renamed, resource)
			continue
		}
		kp.Resource[resource.Type][resource.Name] = resource.AttributeValues
	}
	next := make(map[string]int)
	for _, resource := range renamed {
		named := kp.Resource[resource.Type]
		named[freeAlias(named, next, resource)] = resource.AttributeValues
	}

	doc := model.Document{}

	tmpDocBytes, err := json.Marshal(kp)
	if err != nil {
		return model.Document{}
	}
	err = json.Unmarshal(tmpDocBytes, &doc)
	if err != nil {
		return model.Document{}
	}

	return doc
}

// freeAlias returns the address in snake case, with a number appended if a resource of the type already has that key.
// next holds, per type and alias, the first number not yet tried: keys are only added, so the numbers below it are
// still taken, and many addresses with one alias take linear time.
func freeAlias(named KicsPlanResource, next map[string]int, resource *hcl_plan.StateResource) string {
	alias := strings.Trim(nonAlphanumeric.ReplaceAllString(strings.ToLower(resource.Address), "_"), "_")
	if _, taken := named[alias]; !taken {
		return alias
	}
	counter := resource.Type + "." + alias
	for i := max(next[counter], 2); ; i++ {
		key := fmt.Sprintf("%s_%d", alias, i)
		if _, taken := named[key]; !taken {
			next[counter] = i + 1
			return key
		}
	}
}

// moduleResources returns the resources of a module and of its child modules, the module's own first
func moduleResources(module *hcl_plan.StateModule) []*hcl_plan.StateResource {
	var resources []*hcl_plan.StateResource
	resources = append(resources, module.Resources...)
	for _, childModule := range module.ChildModules {
		resources = append(resources, moduleResources(childModule)...)
	}
	return resources
}
