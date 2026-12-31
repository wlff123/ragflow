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

package graphretrieval

import (
	"math"
	"slices"
	"testing"
)

func TestBudgetAndDiversity(t *testing.T) {
	rows := []*record{{id: "x", doc: "a", refs: []string{"1", "2", "3"}}, {id: "y", doc: "b", refs: []string{"4"}}}
	got := sourceKeys(rows, 3, nil)
	if !slices.Equal(got, []key{{"a", "1"}, {"b", "4"}, {"a", "2"}}) || !rows[0].truncated || rows[1].truncated {
		t.Fatalf("wrong allocation: %v", got)
	}
	group := map[string][]*record{"b": {{doc: "b", score: 0.5}}}
	for range perName {
		group["a"] = append(group["a"], &record{doc: "a", score: 0.9})
	}
	selected := diversify(group)
	if len(selected) != perName || selected[1].doc != "b" {
		t.Fatal("one document monopolized the window")
	}
}

func TestRestartAndPropagation(t *testing.T) {
	var edges, entities []*record
	texts := map[key]passage{}
	for _, doc := range []string{"a", "b", "c"} {
		k := key{doc, "p"}
		texts[k] = passage{body: doc}
		e := &record{id: doc, doc: doc, from: "name", to: doc, score: 0.8}
		e.hits[0] = []key{k}
		edges = append(edges, e)
		entities = append(entities, &record{doc: doc, from: "name", fromType: "org", hits: e.hits})
	}
	g := buildGraph(edges[:1], edges[1:], entities)
	id := func(doc string) int { return g.ids[node{doc: doc, name: "name", kind: "org"}] }
	for _, d := range []string{"b", "c"} {
		if g.edges[id("a")][id(d)] != 0.125 {
			t.Fatal("wrong cross-document weight")
		}
	}
	g.vertex(node{name: "dangling"})
	p := g.restart(texts, map[key]float64{{"a", "p"}: 1})
	if math.Abs(p[id("a")]-0.8) > 1e-12 {
		t.Fatalf("bad restart distribution %v", p)
	}
	r, err := g.pagerank(t.Context(), p, 20)
	again, _ := g.pagerank(t.Context(), p, 20)
	if err != nil || !slices.Equal(r, again) {
		t.Fatal("non-deterministic walk", err)
	}
	sum := 0.0
	for _, w := range r {
		sum += w
	}
	if math.Abs(sum-1) > 1e-12 || r[len(r)-1] != 0 || r[id("b")] <= 0 {
		t.Fatalf("invalid mass: %v", r)
	}
}

func TestDeduplicateSources(t *testing.T) {
	a, b := key{"a", "p"}, key{"b", "p"}
	texts := map[key]passage{a: {body: "same\r\ntext "}, b: {body: "same\ntext"}}
	x := &record{id: "1", doc: "a", from: "same", to: "text"}
	x.hits[0] = []key{a}
	y := *x
	y.id = "2"
	y.doc = "b"
	y.hits[0] = []key{b}
	if len(distinct([]*record{x, &y}, texts)) != 1 || !y.duplicate {
		t.Fatal("duplicate consumed a seed slot")
	}
	y.truncated = true
	if len(distinct([]*record{x, &y}, texts)) != 2 {
		t.Fatal("partial set should not be merged")
	}
	g := buildGraph([]*record{x, &y}, nil, nil)
	pos, seen := ordinary([]row{{"compile_kwd": "graph", "content": "same\ntext"}})
	scores := make([]float64, len(g.nodes))
	if rows := g.selectRows(texts, pos, seen, scores); len(rows) != 1 || rows[0]["doc_id"] != "a" {
		t.Fatalf("tie or duplicate: %v", rows)
	}
	if rows := g.selectRows(texts, pos, seen, scores); len(rows) != 0 {
		t.Fatalf("repeated passage %v", rows)
	}
	texts[a] = passage{body: "child", parent: "parent"}
	if rows := g.selectRows(texts, pos, seen, scores); len(rows) != 0 {
		t.Fatalf("repeated child %v", rows)
	}
}
