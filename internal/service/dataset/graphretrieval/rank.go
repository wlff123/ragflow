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
	"cmp"
	"context"
	"maps"
	"math"
	"slices"
	"strings"

	"ragflow/internal/common"
)

type node struct {
	doc, name, kind, isolated string
	source                    key
}

type graph struct {
	ids      map[node]int
	nodes    []node
	edges    []map[int]float64
	passages map[key]float64
	seeds    map[int]float64
}

func (g *graph) vertex(n node) int {
	if i, ok := g.ids[n]; ok {
		return i
	}
	i := len(g.nodes)
	g.ids[n] = i
	g.nodes = append(g.nodes, n)
	g.edges = append(g.edges, make(map[int]float64))
	return i
}

func (g *graph) link(i, j int, w float64) {
	if i == j {
		return
	}
	w = max(w, g.edges[i][j])
	g.edges[i][j] = w
	g.edges[j][i] = w
}

func (g *graph) connect(i int, hits []key, weight, score float64) {
	for _, k := range hits {
		g.link(i, g.vertex(node{source: k}), weight/float64(len(hits)))
		g.passages[k] = max(g.passages[k], score)
	}
}

type identity struct{ doc, name string }
type evidence struct {
	kind      string
	ambiguous bool
	sources   []key
}

// Check the complete name group before considering its usable sources. Even
// a stamped relation type may only be the first type encountered at compile time.
func identities(entities []*record) map[identity]evidence {
	out := map[identity]evidence{}
	for _, x := range entities {
		k := identity{x.doc, x.from}
		e := out[k]
		if x.fromType == "" || x.fromType == "other" || e.kind != "" && e.kind != x.fromType {
			e.ambiguous = true
		}
		e.kind = x.fromType
		for _, src := range x.hits[0] {
			if !slices.Contains(e.sources, src) {
				e.sources = append(e.sources, src)
			}
		}
		out[k] = e
	}
	return out
}

func endpoint(x *record, name, typ string, lookup map[identity]evidence) node {
	n := node{doc: x.doc, name: norm(name)}
	e := lookup[identity{n.doc, n.name}]
	if len(e.sources) == 0 || e.ambiguous || typ != "" && typ != "other" && typ != e.kind {
		n.isolated = x.id
	} else {
		n.kind = e.kind
	}
	return n
}

func buildGraph(seeds, others, entities []*record) *graph {
	g := &graph{ids: map[node]int{}, passages: map[key]float64{}, seeds: map[int]float64{}}
	lookup := identities(entities)
	var candidates []int
	supported := map[int]bool{}
	for pos, x := range append(slices.Clone(seeds), others...) {
		ns := [2]node{endpoint(x, x.from, x.fromType, lookup), endpoint(x, x.to, x.toType, lookup)}
		seed := pos < len(seeds)
		var links [2][]int
		if !seed {
			for j, n := range ns {
				if n.isolated != "" {
					continue
				}
				for i := range g.seeds {
					anchor := g.nodes[i]
					if anchor == n || (anchor.doc != n.doc && anchor.name == n.name && anchor.kind == n.kind && supported[i] && len(x.hits[j]) > 0) {
						links[j] = append(links[j], i)
					}
				}
			}
			if len(links[0])+len(links[1]) == 0 {
				continue
			}
		}
		a, b := g.vertex(ns[0]), g.vertex(ns[1])
		g.link(a, b, x.score)
		for j, i := range []int{a, b} {
			if seed {
				g.seeds[i] = max(g.seeds[i], x.score)
				supported[i] = supported[i] || len(x.hits[j]) > 0
			}
			if !seed && len(links[j]) > 0 && g.seeds[i] == 0 {
				candidates = append(candidates, i)
			}
			g.connect(i, x.hits[j], x.score, x.score)
			if ns[j].isolated == "" {
				e := lookup[identity{x.doc, ns[j].name}]
				g.connect(i, e.sources, 1, x.score)
			}
		}
	}
	// Allocate a fixed total weight per seed, independent of neighbour count.
	slices.Sort(candidates)
	candidates = slices.Compact(candidates)
	for i := range g.seeds {
		if !supported[i] {
			continue
		}
		anchor := g.nodes[i]
		var targets []int
		for _, j := range candidates {
			n := g.nodes[j]
			if anchor.doc != n.doc && anchor.name == n.name && anchor.kind == n.kind {
				targets = append(targets, j)
			}
		}
		for _, j := range targets {
			g.link(i, j, 0.25/float64(len(targets)))
		}
	}
	return g
}

func ordinary(page []row) (map[key]float64, map[string]bool) {
	positions := map[key]float64{}
	seen := map[string]bool{}
	for i, r := range page {
		if field(r, "compile_kwd") != "" {
			continue
		}
		k := key{field(r, "document_id"), field(r, "id")}
		positions[k] = max(positions[k], 1/float64(i+1))
		seen[body(field(r, "content"))] = true
	}
	return positions, seen
}

// Group only restart mass. Identity and provenance always remain document-local.
func (g *graph) restart(texts map[key]passage, positions map[key]float64) []float64 {
	type group struct{ name, typ, isolated string }
	members := map[group][]int{}
	counts := map[group]map[string]bool{}
	starts := map[group]float64{}
	owners := map[key][]int{}
	p := make([]float64, len(g.nodes))
	for i, n := range g.nodes {
		if n.source.id != "" {
			k := n.source
			if parent := texts[k].parent; parent != "" {
				k.id = parent
			}
			if positions[k] > 0 {
				owners[k] = append(owners[k], i)
			}
			continue
		}
		k := group{n.name, n.kind, n.isolated}
		connected := false
		for j := range g.edges[i] {
			if src := g.nodes[j].source; src.id != "" {
				if counts[k] == nil {
					counts[k] = map[string]bool{}
				}
				counts[k][body(texts[src].body)] = true
				connected = true
			}
		}
		if connected && g.seeds[i] > 0 {
			members[k] = append(members[k], i)
			starts[k] = max(starts[k], g.seeds[i])
		}
	}
	for k, ids := range members {
		score := starts[k] / (1 + math.Log1p(float64(len(counts[k])))) / float64(len(ids))
		for _, i := range ids {
			p[i] = score
		}
	}
	best := map[string]int{}
	for k, ids := range owners {
		for _, i := range ids {
			txt := body(texts[g.nodes[i].source].body)
			w := positions[k] / float64(len(ids))
			if j, ok := best[txt]; ok {
				if p[j] > w || p[j] == w && j < i {
					continue
				}
				p[j] = 0
			}
			best[txt] = i
			p[i] = w
		}
	}
	var entities, passages float64
	for i, w := range p {
		if g.nodes[i].source.id == "" {
			entities += w
		} else {
			passages += w
		}
	}
	ratio := 0.0
	if passages > 0 {
		ratio = 0.2
	}
	for i, w := range p {
		if w == 0 {
			continue
		}
		if g.nodes[i].source.id == "" {
			p[i] = w * (1 - ratio) / entities
		} else {
			p[i] = w * ratio / passages
		}
	}
	return p
}

// pagerank iterates in a stable order; only the bounded request graph is touched.
func (g *graph) pagerank(ctx context.Context, p []float64, iterations int) ([]float64, error) {
	neighbours := make([][]int, len(p))
	sums := make([]float64, len(p))
	for i, edges := range g.edges {
		neighbours[i] = slices.Sorted(maps.Keys(edges))
		for _, j := range neighbours[i] {
			sums[i] += edges[j]
		}
	}
	r := slices.Clone(p)
	next := make([]float64, len(p))
	for range iterations {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		clear(next)
		reset := 0.15
		for i, w := range r {
			if sums[i] == 0 {
				reset += 0.85 * w
				continue
			}
			for _, j := range neighbours[i] {
				next[j] += 0.85 * w * g.edges[i][j] / sums[i]
			}
		}
		var delta float64
		for i := range next {
			next[i] += reset * p[i]
			delta += math.Abs(next[i] - r[i])
		}
		r, next = next, r
		if delta < 1e-6 {
			break
		}
	}
	return r, nil
}

func (g *graph) selectRows(texts map[key]passage, visible map[key]float64, seen map[string]bool, scores []float64) []row {
	var out []row
	for _, k := range g.topPassages(texts, visible, seen, scores, 2) {
		item := texts[k]
		out = append(out, row{"chunk_id": k.id, "doc_id": k.doc, "docnm_kwd": item.title, "content_with_weight": item.body, "chunk_type": "graph_evidence"})
	}
	return out
}

func (g *graph) topPassages(texts map[key]passage, visible map[key]float64, seen map[string]bool, scores []float64, limit int) []key {
	keys := slices.Collect(maps.Keys(g.passages))
	slices.SortFunc(keys, func(a, b key) int {
		if scores != nil {
			if c := cmp.Compare(scores[g.ids[node{source: b}]], scores[g.ids[node{source: a}]]); c != 0 {
				return c
			}
		}
		return cmp.Or(cmp.Compare(g.passages[b], g.passages[a]), strings.Compare(a.doc, b.doc), strings.Compare(a.id, b.id))
	})
	var out []key
	for _, k := range keys {
		item := texts[k]
		txt := body(item.body)
		if visible[k] > 0 || seen[txt] || item.parent != "" {
			continue
		}
		seen[txt] = true
		out = append(out, k)
		if len(out) == limit {
			break
		}
	}
	return out
}

func (s *Scope) rank(ctx context.Context, seeds, others, entities []*record, texts map[key]passage, page []row) ([]row, error) {
	g := buildGraph(seeds, others, entities)
	pos, seen := ordinary(page)
	p := g.restart(texts, pos)
	if s.socket != "" && s.question != "" {
		anchored := g.anchor(p, s.question)
		b, selected, tail := g.candidates(anchored, seeds, others, entities)
		if len(selected) > 0 {
			b.Question = s.question
			sources := g.topPassages(texts, pos, maps.Clone(seen), nil, maxEvidence)
			for _, k := range sources {
				b.Passages = append(b.Passages, clip(texts[k].body, 320))
			}
			ratings, err := scoreBatch(ctx, s.socket, b)
			if err == nil && g.reweight(selected, tail, sources, ratings) == nil {
				p = anchored
			} else {
				common.Warn("Graph edge scoring unavailable; using unchanged ranking")
			}
		}
	}
	if len(g.passages) == 0 {
		return nil, ctx.Err()
	}
	scores, err := g.pagerank(ctx, p, 20)
	if err != nil {
		return nil, err
	}
	return g.selectRows(texts, pos, seen, scores), nil
}
