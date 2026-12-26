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
	"errors"
	"slices"
	"testing"
)

type testGraph struct {
	relations func(Frontier, int) ([]Relation, error)
	neighbors func(Frontier) ([]Entity, error)
}

func (g testGraph) Relations(_ context.Context, f Frontier, hop int) ([]Relation, error) {
	return g.relations(f, hop)
}
func (g testGraph) Neighbors(_ context.Context, f Frontier) ([]Entity, error) { return g.neighbors(f) }

func TestWalkBoundsCyclesAndPreservesTemplateIdentity(t *testing.T) {
	seeds := []Entity{{TemplateID: "one", Name: "A", Type: "site"}, {TemplateID: "two", Name: "A", Type: "site"}}
	graph := testGraph{
		relations: func(f Frontier, hop int) ([]Relation, error) {
			switch hop {
			case 1:
				if len(f) != 2 || f[Key("one", "A")] == nil || f[Key("two", "A")] == nil {
					t.Fatalf("seeds: %v", f)
				}
				return []Relation{{TemplateID: "one", From: "B", To: "a"}}, nil
			case 2:
				if len(f) != 1 || !slices.Equal(f[Key("one", "b")], []string{"B", "b"}) {
					t.Fatalf("frontier: %v", f)
				}
				return []Relation{{TemplateID: "one", From: "B", To: "A"}, {TemplateID: "one", From: "B", To: "C"}}, nil
			default:
				t.Fatal("walk exceeded hop limit")
				return nil, nil
			}
		},
		neighbors: func(f Frontier) ([]Entity, error) {
			if len(f) != 1 {
				t.Fatalf("revisited vertex: %v", f)
			}
			if f[Key("one", "B")] != nil {
				return []Entity{{TemplateID: "one", Name: "B", Type: "site"}, {TemplateID: "one", Name: "b", Type: "person"}}, nil
			}
			if f[Key("one", "C")] == nil {
				t.Fatalf("unexpected endpoints: %v", f)
			}
			return []Entity{{TemplateID: "one", Name: "C"}}, nil
		},
	}
	got, err := Walk(t.Context(), graph, seeds, 2)
	if err != nil || len(got.Entities) != 5 || len(got.Relations) != 3 || got.Entities[3].Type != "person" {
		t.Fatalf("got %+v, err %v", got, err)
	}
}

func TestFrontierFiltersNamesWithinEachTemplate(t *testing.T) {
	f := Frontier{Key("one", "Acme"): {"Acme", "ACME"}, Key("two", "Bob"): {"Bob"}}
	for i, q := range (Scope{}).Incident(f, 32) {
		field := []string{"from_entity_kwd", "to_entity_kwd"}[i]
		clauses := q.Filter["or"].([]map[string]any)
		if len(clauses) != 2 || clauses[0]["compilation_template_ids"] != "one" || clauses[1]["compilation_template_ids"] != "two" ||
			!slices.Equal(clauses[0][field].([]string), []string{"ACME", "Acme", "acme"}) || !slices.Equal(clauses[1][field].([]string), []string{"Bob", "bob"}) {
			t.Fatalf("mixed templates: %v", q.Filter)
		}
	}
}

func TestWalkLoadsMissingDocumentWithoutReexpandingSeed(t *testing.T) {
	graph := testGraph{
		relations: func(f Frontier, hop int) ([]Relation, error) {
			if hop != 1 {
				t.Fatal("re-expanded a known vertex")
			}
			return []Relation{{TemplateID: "t", DocID: "b", From: "Jordan", To: "Amman"}}, nil
		},
		neighbors: func(f Frontier) ([]Entity, error) {
			if len(f) != 1 || f[Key("t", "Jordan")] == nil {
				t.Fatalf("missing local lookup: %v", f)
			}
			return []Entity{{TemplateID: "t", DocID: "b", Name: "Jordan", Type: "country"}}, nil
		},
	}
	seeds := []Entity{{TemplateID: "t", DocID: "a", Name: "Jordan", Type: "person"}, {TemplateID: "t", DocID: "b", Name: "Amman"}}
	got, err := Walk(t.Context(), graph, seeds, 2)
	if err != nil || len(got.Entities) != 3 || got.Entities[2].Type != "country" {
		t.Fatalf("lost conflict: %+v, %v", got, err)
	}
}

func TestWalkDiscardsIncompleteResult(t *testing.T) {
	fail := errors.New("lookup failed")
	graph := testGraph{
		relations: func(Frontier, int) ([]Relation, error) { return []Relation{{From: "A", To: "B"}}, nil },
		neighbors: func(Frontier) ([]Entity, error) { return nil, fail },
	}
	got, err := Walk(t.Context(), graph, []Entity{{Name: "A"}}, 2)
	if !errors.Is(err, fail) || len(got.Seeds)+len(got.Entities)+len(got.Relations) != 0 {
		t.Fatalf("partial result: %+v, err %v", got, err)
	}
}
