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
	"encoding/json"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type edgeFact struct{ From, Relation, To, Description string }
type option struct {
	Seed     string
	Fact     edgeFact
	Neighbor string
	Context  [][3]string
}
type batch struct {
	Question string
	Facts    []edgeFact
	Options  []option
	Passages []string
}
type arc struct{ from, to int }
type step struct {
	pair arc
	rel  *record
}

const (
	maxRoots         = 5
	maxEdges         = 15
	maxEvidence      = 12
	minEvidenceScore = 7
)

func clip(s string, n int) string {
	if utf8.RuneCountInString(s) > n {
		return string([]rune(s)[:n])
	}
	return s
}

// Match whole names for space-separated languages and allow adjoining Han text.
func mentions(q, name string) bool {
	if utf8.RuneCountInString(name) < 2 {
		return false
	}
	word := func(r rune) bool { return unicode.IsDigit(r) || unicode.IsLetter(r) && !unicode.Is(unicode.Han, r) }
	first, _ := utf8.DecodeRuneInString(name)
	last, _ := utf8.DecodeLastRuneInString(name)
	for {
		i := strings.Index(q, name)
		if i < 0 {
			return false
		}
		prev, _ := utf8.DecodeLastRuneInString(q[:i])
		q = q[i+len(name):]
		next, _ := utf8.DecodeRuneInString(q)
		if !(word(first) && word(prev)) && !(word(last) && word(next)) {
			return true
		}
	}
}

// Reserve a fifth of the existing entity restart mass for explicitly named
// seeds. Repeated mentions in different documents share a single name budget.
func (g *graph) anchor(p []float64, question string) []float64 {
	q := norm(question)
	matches := map[string]int{}
	var mass float64
	for i, n := range g.nodes {
		if n.source.id != "" || p[i] <= 0 {
			continue
		}
		mass += p[i]
		if g.seeds[i] > 0 && mentions(q, n.name) {
			matches[n.name]++
		}
	}
	if len(matches) == 0 {
		return p
	}
	out := slices.Clone(p)
	for i, n := range g.nodes {
		if n.source.id != "" || p[i] <= 0 {
			continue
		}
		out[i] *= 0.8
		if count := matches[n.name]; count > 0 && g.seeds[i] > 0 {
			out[i] += 0.2 * mass / float64(len(matches)*count)
		}
	}
	return out
}

// Enumerate directional relation options. Only use a neighbor’s own local facts as context.
func (g *graph) candidates(p []float64, seeds, others, entities []*record) (batch, []arc, []arc) {
	var b batch
	roots := make([]int, 0, len(g.seeds))
	for i := range g.seeds {
		if p[i] > 0 {
			roots = append(roots, i)
		}
	}
	slices.SortFunc(roots, func(a, b int) int { return cmp.Or(cmp.Compare(p[b], p[a]), cmp.Compare(a, b)) })
	roots = roots[:min(len(roots), maxRoots)]
	lookup := identities(entities)
	choices := map[int][]step{}
	pairs := map[arc]*record{}
	contextFacts := map[int][]*record{}
	fact := func(x *record) edgeFact { return edgeFact{x.from, x.predicate, x.to, clip(x.description, 180)} }
	for _, x := range seeds {
		b.Facts = append(b.Facts, fact(x))
	}
	for _, group := range [][]*record{seeds, others} {
		for _, x := range group {
			i, ok := g.ids[endpoint(x, x.from, x.fromType, lookup)]
			if !ok {
				continue
			}
			j, ok := g.ids[endpoint(x, x.to, x.toType, lookup)]
			if !ok || g.edges[i][j] <= 0 {
				continue
			}
			for _, k := range []arc{{i, j}, {j, i}} {
				contextFacts[k.from] = append(contextFacts[k.from], x)
				if slices.Contains(roots, k.from) && (pairs[k] == nil || compareRecords(x, pairs[k]) < 0) {
					pairs[k] = x
				}
			}
		}
	}
	for a, x := range pairs {
		choices[a.from] = append(choices[a.from], step{a, x})
	}
	var selected, tail []arc
	for _, i := range roots {
		xs := choices[i]
		slices.SortFunc(xs, func(a, b step) int { return cmp.Or(compareRecords(a.rel, b.rel), cmp.Compare(a.pair.to, b.pair.to)) })
		for j, x := range xs {
			if j >= maxEdges {
				tail = append(tail, x.pair)
				continue
			}
			selected = append(selected, x.pair)
			opt := option{Seed: g.nodes[i].name, Fact: fact(x.rel), Neighbor: g.nodes[x.pair.to].name}
			for _, r := range contextFacts[x.pair.to] {
				t := [3]string{clip(r.from, 80), clip(r.predicate, 48), clip(r.to, 80)}
				if r != x.rel && !slices.Contains(opt.Context, t) {
					opt.Context = append(opt.Context, t)
				}
				if len(opt.Context) == 4 {
					break
				}
			}
			b.Options = append(b.Options, opt)
		}
	}
	return b, selected, tail
}

func multiplier(score int) float64 {
	switch {
	case score <= 3:
		return 0
	case score <= 6:
		return 0.2 + float64(score-4)*0.05
	case score <= 9:
		return 2 + float64(score-7)*0.5
	default:
		return 5
	}
}

// Scores are ordered by relation direction, then passage. Validate both
// before touching the graph so a failed batch can fall back to plain PPR.
func (g *graph) reweight(selected, tail []arc, sources []key, scores []int) error {
	if len(scores) != len(selected)+len(sources) {
		return errors.New("incorrect score count")
	}
	for _, score := range scores {
		if score < 0 || score > 10 {
			return errors.New("invalid score")
		}
	}
	for i, a := range selected {
		g.edges[a.from][a.to] *= multiplier(scores[i])
	}
	for _, a := range tail {
		g.edges[a.from][a.to] *= 0.2
	}

	// Only strong evidence can be returned. Other nodes still carry rank.
	eligible := make(map[key]float64, len(sources))
	for i, k := range sources {
		var factor float64
		switch score := scores[len(selected)+i]; {
		case score >= minEvidenceScore:
			eligible[k] = g.passages[k]
			factor = 3.5
		case score <= 3:
			factor = 0.2
		default:
			continue
		}
		j := g.ids[node{source: k}]
		for src := range g.edges[j] {
			g.edges[src][j] *= factor
		}
	}
	g.passages = eligible
	return nil
}

// EnableEdgeScoring attaches the local, operator-controlled scoring sidecar
// to this request only. Empty socket leaves the reference ranking intact.
func (s *Scope) EnableEdgeScoring(question, socket string) { s.question = question; s.socket = socket }

func scoreBatch(ctx context.Context, socket string, b batch) ([]int, error) {
	ctx, cancel := context.WithTimeout(ctx, 50*time.Second)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err = c.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if err = json.NewEncoder(c).Encode(b); err != nil {
		return nil, err
	}
	var result []int
	err = json.NewDecoder(io.LimitReader(c, 4096)).Decode(&result)
	return result, err
}
