//
//  Copyright 2026 The InfiniFlow Authors. All Rights Reserved.
//
//  Licensed under the Apache License, Version 2.0 (the "License");
//  you may not use this file except in compliance with the License.
//  You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
//  Unless required by applicable law or agreed to in writing, software
//  distributed under the License is distributed on an "AS IS" BASIS,
//  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
//  See the License for the specific language governing permissions and
//  limitations under the License.
//

package kg

import (
	"context"
	"strings"
)

// Vertex identifies a node within a dataset. A zero template groups by name.
type Vertex struct{ Template, Name string }

func Key(template, name string) Vertex { return Vertex{template, strings.ToLower(name)} }

// Frontier expands each vertex once but retains its spellings for exact term queries.
type Frontier map[Vertex][]string

// Adjacency resolves one step in a bound dataset. The reader determines
// eligible rows, edge identity and how to handle backend errors.
type Adjacency interface {
	Relations(context.Context, Frontier, int) ([]Relation, error)
	Neighbors(context.Context, Frontier) ([]Entity, error)
}

type WalkResult struct {
	Seeds     Frontier
	Entities  []Entity
	Relations []Relation
}

// Walk expands the chosen seeds breadth first, loading endpoints even on
// the last hop. A vertex is expanded at most once per dataset.
func Walk(ctx context.Context, reader Adjacency, seeds []Entity, hops int) (WalkResult, error) {
	var result WalkResult
	// Document walks need local rows for attribution even when another
	// document already expanded the vertex. Untemplated tools use name only.
	seen := make(map[Vertex]map[string]bool)
	add := func(entities []Entity) Frontier {
		added := make(Frontier)
		for _, e := range entities {
			k := Key(e.TemplateID, e.Name)
			if seen[k] == nil {
				seen[k] = make(map[string]bool)
				added[k] = []string{e.Name}
			} else if k.Template == "" {
				continue
			} else if added[k] != nil {
				added[k] = append(added[k], e.Name)
			}
			seen[k][e.DocID] = true
			result.Entities = append(result.Entities, e)
		}
		return added
	}
	result.Seeds = add(seeds)
	frontier := result.Seeds
	for hop := 1; hop <= hops && len(frontier) > 0; hop++ {
		edges, err := reader.Relations(ctx, frontier, hop)
		if err != nil {
			return WalkResult{}, err
		}
		result.Relations = append(result.Relations, edges...)
		next := make(Frontier)
		for _, edge := range edges {
			for _, name := range []string{edge.From, edge.To} {
				k := Key(edge.TemplateID, name)
				if seen[k] == nil || (k.Template != "" && !seen[k][edge.DocID]) {
					next[k] = append(next[k], name)
				}
			}
		}
		if len(next) == 0 {
			break
		}
		found, err := reader.Neighbors(ctx, next)
		if err != nil {
			return WalkResult{}, err
		}
		frontier = add(found)
	}
	return result, nil
}
