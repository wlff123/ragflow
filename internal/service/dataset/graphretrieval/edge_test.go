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
	"maps"
	"math"
	"slices"
	"testing"
)

func TestDynamicWeights(t *testing.T) {
	for i, want := range []float64{0, 0, 0, 0, .2, .25, .3, 2, 2.5, 3, 5} {
		if math.Abs(multiplier(i)-want) > 1e-7 {
			t.Fatal(i)
		}
	}
	g := &graph{edges: []map[int]float64{{1: .5, 2: 1, 3: .3}, {0: .5}, {0: 1}, {0: .3}}}
	before := maps.Clone(g.edges[0])
	a := []arc{{0, 1}, {0, 2}}
	for _, bad := range [][]int{{1}, {9, 11}, {-1, 5}} {
		if g.reweight(a, nil, nil, bad) == nil || !maps.Equal(before, g.edges[0]) {
			t.Fatal("partial mutation")
		}
	}
	if err := g.reweight(a, nil, nil, []int{9, 1}); err != nil || g.edges[0][1] != 1.5 || g.edges[1][0] != .5 || g.edges[0][2] != 0 || g.edges[0][3] != .3 {
		t.Fatal(g.edges)
	}
	p := []float64{1, 0, 0, 0}
	r, err := g.pagerank(t.Context(), p, 20)
	if err != nil || r[1] <= r[2] || !slices.Equal(p, []float64{1, 0, 0, 0}) {
		t.Fatal(r)
	}
}

// The input to the scoring service must be independent of map traversal
// order. A root with many neighbors cannot consume the other roots' quota.
func TestCandidateBudgetAndDirection(t *testing.T) {
	var seeds, others, entities []*record
	for i := 0; i < 6; i++ {
		n := string(rune('a' + i))
		e := &record{id: n, doc: "d", from: n, to: "common", predicate: "p", score: .9}
		e.hits[0] = []key{{"d", n}}
		seeds = append(seeds, e)
		entities = append(entities, &record{doc: "d", from: n, fromType: "person", hits: e.hits})
	}
	for j := 0; j < 17; j++ {
		n := string(rune('A'+j)) + "z"
		others = append(others, &record{id: n, doc: "d", from: "a", to: n, predicate: "q", score: .6})
	}
	g := buildGraph(seeds, others, entities)
	p := make([]float64, len(g.nodes))
	for i, n := range g.nodes {
		if n.kind == "person" {
			p[i] = 1
		}
	}
	b, selected, tail := g.candidates(p, seeds, others, entities)
	if len(b.Facts) != 6 || len(selected) != 19 || len(tail) != 3 {
		t.Fatalf("facts=%d selected=%d tail=%d", len(b.Facts), len(selected), len(tail))
	}
	for i := range 10 {
		_, again, weak := g.candidates(p, seeds, others, entities)
		if !slices.Equal(again, selected) || !slices.Equal(weak, tail) {
			t.Fatal("unstable choices", i)
		}
	}
	for _, a := range append(selected, tail...) {
		if g.nodes[a.from].kind != "person" || g.nodes[a.to].source.id != "" {
			t.Fatalf("non-relation candidate: %v", a)
		}
	}
}

func TestAnchorPreservesMassAndInput(t *testing.T) {
	g := graph{nodes: []node{{name: "lumen"}, {name: "lumen"}, {name: "rum"}, {name: "长河"}, {source: key{"a", "p"}}}, seeds: map[int]float64{0: 1, 1: 1, 2: 1, 3: 1}}
	p := []float64{.2, .2, .2, .2, .2}
	before := slices.Clone(p)
	out := g.anchor(p, "Lumen 长河的 drum")
	for i, w := range []float64{.2, .2, .16, .24, .2} {
		if math.Abs(out[i]-w) > 1e-9 {
			t.Fatalf("wrong anchor distribution %v", out)
		}
	}
	if !slices.Equal(p, before) || !slices.Equal(g.anchor(p, "drum"), p) {
		t.Fatal("changed base weights")
	}
}

func TestEvidenceAtomicAndDirectional(t *testing.T) {
	k := key{"doc", "chunk"}
	g := graph{nodes: []node{{name: "a"}, {name: "b"}, {source: k}}, ids: map[node]int{{source: k}: 2}, edges: []map[int]float64{{1: .5, 2: 1}, {0: .5, 2: .5}, {0: 1, 1: .5}}}
	g.passages = map[key]float64{k: .7}
	a := []arc{{0, 1}}
	for _, bad := range [][]int{{9}, {8, -1}, {11, 7}, {9, 11}, {5, 1, 2}} {
		if g.reweight(a, nil, []key{k}, bad) == nil || g.edges[0][1] != .5 || g.edges[0][2] != 1 || g.passages[k] != .7 {
			t.Fatal("invalid ratings changed graph")
		}
	}
	if err := g.reweight(a, nil, []key{k}, []int{9, 7}); err != nil {
		t.Fatal(err)
	}
	if g.edges[0][1] != 1.5 || g.edges[1][0] != .5 || g.edges[0][2] != 3.5 || g.edges[1][2] != 1.75 || g.edges[2][0] != 1 {
		t.Fatal(g.edges)
	}
}

func TestNeighborContextUsesLocalFacts(t *testing.T) {
	a := &record{doc: "a", id: "r", from: "river", to: "port", score: .9, predicate: "ends"}
	a.hits[0] = []key{{"a", "p"}}
	a.hits[1] = a.hits[0]
	other := &record{doc: "a", id: "s", from: "port", to: "bay", score: .8, predicate: "in"}
	entities := []*record{{doc: "a", from: "river", fromType: "place", hits: a.hits}, {doc: "a", from: "port", fromType: "place", hits: a.hits}}
	seeds := []*record{a}
	rest := []*record{other}
	g := buildGraph(seeds, rest, entities)
	p := make([]float64, len(g.nodes))
	for i, n := range g.nodes {
		if n.name == "river" {
			p[i] = 1
		}
	}
	b, _, _ := g.candidates(p, seeds, rest, entities)
	if len(b.Options) != 1 || b.Options[0].Neighbor != "port" || !slices.Equal(b.Options[0].Context, [][3]string{{"port", "in", "bay"}}) {
		t.Fatal(b)
	}
}

func TestEvidenceEligibility(t *testing.T) {
	strong, weak, low, unrated := key{"d", "a"}, key{"d", "b"}, key{"d", "c"}, key{"d", "d"}
	g := graph{ids: map[node]int{}, passages: map[key]float64{}}
	root := g.vertex(node{name: "root"})
	for _, k := range []key{strong, weak, low, unrated} {
		g.connect(root, []key{k}, 1, .8)
	}
	if err := g.reweight(nil, nil, []key{weak, strong, low}, []int{6, 7, 3}); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(g.passages, map[key]float64{strong: .8}) {
		t.Fatalf("eligible passages: %v", g.passages)
	}
	for k, want := range map[key]float64{strong: 3.5, weak: 1, low: .2, unrated: 1} {
		if got := g.edges[root][g.ids[node{source: k}]]; got != want {
			t.Fatalf("%v: weight %v, want %v", k, got, want)
		}
	}
}
