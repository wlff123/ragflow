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
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	enginetypes "ragflow/internal/engine/types"
	"ragflow/internal/kg"
)

func TestRelatedPassagesPreserveScopeAndSourcePairs(t *testing.T) {
	ctx := t.Context()
	// The same joins and ordering must work after renaming both the entity and attribute.
	for _, tc := range []struct{ name, attribute string }{{"Amber Vale", "capacity"}, {"北岭站", "吞吐量"}, {"Delta 42", "voltage"}} {
		t.Run(tc.name, func(t *testing.T) {
			req := strictWalk()
			req.DocScope = []string{"a", "b", "c", "d"}
			req.Query = tc.name + " " + tc.attribute
			hits := []kg.Passage{
				{DatasetID: "other", DocID: "a", ChunkID: "extra", Content: tc.name},
				{DatasetID: "kb", DocID: "a", ChunkID: "start", Content: tc.name + " Beacon"},
			}
			graph := Result{
				Entities: []kg.Entity{{Name: tc.name, Type: "object", TemplateID: "tpl"}},
				Passages: []kg.Passage{{DocID: "d", ChunkID: "cite"}},
			}
			entity := func(doc, id string) map[string]any {
				row := graphTestRow("entity", doc, id)
				row["content_with_weight"] = fmt.Sprintf(`{"name":%q,"type":"object"}`, tc.name)
				return row
			}
			beacon := func(doc, id string) map[string]any {
				row := entity(doc, id)
				row["content_with_weight"] = `{"name":"Beacon","type":"object"}`
				return row
			}
			eng := &scopedGraphEngine{search: func(q *enginetypes.SearchRequest) ([]map[string]any, error) {
				if !slices.Equal(q.KbIDs, []string{req.DatasetID}) || !slices.Equal(q.IndexNames, []string{"ragflow_owner"}) {
					t.Fatal("escaped owner")
				}
				docs := q.Filter["doc_id"].([]string)
				if ids, ok := q.Filter["source_chunk_ids"].([]string); ok {
					if !slices.Equal(ids, []string{"start"}) || !slices.Equal(docs, []string{"a"}) {
						t.Fatalf("seed filter: %+v", q.Filter)
					}
					return []map[string]any{entity("a", "start"), beacon("a", "start")}, nil
				}
				if names, ok := q.Filter["name_kwd"].([]string); ok {
					if !q.IncludeUnavailable || !slices.Contains(names, tc.name) || !slices.Equal(docs, []string{"b", "c"}) {
						t.Fatalf("name filter: %+v", q.Filter)
					}
					wrongType := entity("b", "type")
					wrongType["content_with_weight"] = fmt.Sprintf(`{"name":%q,"type":"place"}`, tc.name)
					wrongTemplate := entity("b", "template")
					wrongTemplate["compilation_template_ids"] = []string{"other"}
					return []map[string]any{
						entity("a", "new"), entity("d", "evidence"), beacon("c", "other"),
						entity("b", "right"), entity("foreign", "x"), wrongTemplate, wrongType,
					}, nil
				}
				if q.IncludeUnavailable || q.Filter["available_int"] != 1 ||
					!slices.Equal(q.Filter["id"].([]string), []string{"right", "other"}) || !slices.Equal(docs, []string{"b", "c"}) {
					t.Fatalf("source filter: %+v", q.Filter)
				}
				row := map[string]any{
					"kb_id": "kb", "doc_id": "b", "id": "right", "available_int": 1,
					"content_with_weight": req.Query + strings.Repeat("。", kg.PassageRunes),
				}
				var result []map[string]any
				for k, v := range map[string]any{
					"doc_id": "c", "id": "other", "kb_id": "other", "source_doc_ids": []string{"wrong"},
					"available_int": 0, "type_kwd": "entity", "compile_kwd": "graph", "compilation_template_kind_kwd": "wiki",
				} {
					bad := maps.Clone(row)
					bad[k] = v
					bad["content_with_weight"] = req.Query + " invalid"
					result = append(result, bad)
				}
				return append(result, row, row), nil
			}}
			got, err := testRetriever(eng).RelatedPassages(ctx, req, hits, graph)
			if err != nil || eng.calls != 3 || req.Budget.Used != 3 || len(got) != 1 ||
				got[0].ChunkID != "right" || got[0].DocID != "b" || !got[0].Truncated || !strings.HasSuffix(got[0].Content, "...") {
				t.Fatalf("got=%+v, err=%v, calls=%d", got, err, eng.calls)
			}
		})
	}
}

func TestRelatedPassagesGraphFallbackAndLimits(t *testing.T) {
	ctx := t.Context()
	graph := Result{Entities: []kg.Entity{{TemplateID: "tpl", Name: "Alice", Type: "person"}}, Passages: []kg.Passage{{DocID: "a"}}}
	eng := &scopedGraphEngine{search: func(q *enginetypes.SearchRequest) ([]map[string]any, error) {
		if q.Filter["name_kwd"] != nil {
			return []map[string]any{graphTestRow("entity", "b", "c")}, nil
		}
		if q.Filter["id"] == nil {
			t.Fatal("unexpected seed lookup")
		}
		return []map[string]any{{"kb_id": "kb", "doc_id": "b", "id": "c", "available_int": 1, "content_with_weight": "Alice exhibits sculptures"}}, nil
	}}
	adapter := testRetriever(eng)
	for _, change := range []func(*Request){
		func(r *Request) { r.DocScope = []string{" "} },
		func(r *Request) { r.TenantID = "intruder" },
		func(r *Request) { r.DatasetID = "other" },
		func(r *Request) { r.DatasetID = "" },
		func(r *Request) { r.Budget = nil },
	} {
		req := strictWalk()
		change(&req)
		if _, err := adapter.RelatedPassages(ctx, req, nil, graph); !errors.Is(err, ErrInvalidScope) || eng.calls != 0 {
			t.Fatalf("scope error=%v calls=%d", err, eng.calls)
		}
	}
	req := strictWalk()
	req.DocScope = []string{"a"}
	if got, err := adapter.RelatedPassages(ctx, req, nil, graph); err != nil || got != nil || eng.calls != 0 {
		t.Fatal("empty unseen set must not issue an unscoped search")
	}
	req = strictWalk()
	req.Budget.Limit = 1
	if got, err := adapter.RelatedPassages(ctx, req, nil, graph); !errors.Is(err, ErrBudget) || got != nil || eng.calls != 1 {
		t.Fatal("did not stop at shared budget")
	}
	req = strictWalk()
	req.Query = "Alice sculptures"
	if got, err := adapter.RelatedPassages(ctx, req, nil, graph); err != nil || len(got) != 1 || req.Budget.Used != 2 {
		t.Fatalf("graph-only fallback: %+v, %v", got, err)
	}
}

func TestRelatedRankingRequiresLocalIndependentClues(t *testing.T) {
	first := sourceKey{"a", "s1"}
	second := sourceKey{"a", "s2"}
	anchor := func(name string, graph bool, seeds ...sourceKey) *relatedAnchor {
		a := &relatedAnchor{phrase: kgPhrase(name), graph: graph, seeds: map[sourceKey]bool{}}
		for _, seed := range seeds {
			a.seeds[seed] = true
		}
		return a
	}
	main := relatedKey{kg.Key("tpl", "North Bay"), "site"}
	other := relatedKey{kg.Key("tpl", "Atlas"), "team"}
	for _, tc := range []struct {
		name, text, query, template string
		extra                       *relatedAnchor
		graph, want                 bool
	}{
		{"bare name", "North Bay", "North Bay", "", nil, true, false},
		{"different sentences", "North Bay. Capacity 100", "capacity", "", nil, true, false},
		{"substring", "North Bayou capacity", "capacity", "", nil, true, false},
		{"repeated term", "North Bay team", "team", "", nil, false, false},
		{"graph agreement", "North Bay team", "team", "", nil, true, true},
		{"unconfirmed single", "NORTH BAY capacity", "capacity", "", nil, false, false},
		{"nested names", "North Bay", "location", "tpl", anchor("Bay", false, first), false, false},
		{"different templates", "North Bay Atlas", "location", "other", anchor("Atlas", false, first), false, false},
		{"different seeds", "North Bay Atlas", "location", "tpl", anchor("Atlas", false, second), false, false},
		{"shared seed", "North Bay Atlas", "location", "tpl", anchor("Atlas", false, second, first), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			links := relatedLinks{{"b", "c"}: {main: anchor("North Bay", tc.graph, first)}}
			if tc.extra != nil {
				k := other
				k.Template = tc.template
				links[sourceKey{"b", "c"}][k] = tc.extra
			}
			out, err := rankRelated(t.Context(), tc.query, []kg.Passage{{DocID: "b", ChunkID: "c", Content: tc.text}}, links)
			if err != nil || (len(out) > 0) != tc.want {
				t.Fatalf("got %+v err=%v", out, err)
			}
		})
	}
	if documentTerms("东，西")[kgPhrase("东西")] {
		t.Fatal("unexpected match across punctuation")
	}
}

func TestRelatedRankingStableAndOnePerDocument(t *testing.T) {
	key := relatedKey{kg.Key("tpl", "Quartz"), "material"}
	a := &relatedAnchor{phrase: kgPhrase("Quartz"), graph: true, seeds: map[sourceKey]bool{{"a", "start"}: true}}
	links := relatedLinks{}
	var ps []kg.Passage
	for _, source := range []sourceKey{{"c", "a"}, {"b", "z"}, {"b", "y"}} {
		name := "Quartz"
		if source.doc == "c" {
			name = "Calcite"
		}
		key.Name = strings.ToLower(name)
		anchor := *a
		anchor.phrase = kgPhrase(name)
		links[source] = map[relatedKey]*relatedAnchor{key: &anchor}
		ps = append(ps, kg.Passage{DocID: source.doc, ChunkID: source.chunk, Content: name + " density"})
	}
	for range 2 {
		got, err := rankRelated(t.Context(), "density", ps, links)
		if err != nil || len(got) != 2 || got[0].ChunkID != "y" || got[1].DocID != "c" {
			t.Fatalf("got %+v %v", got, err)
		}
		slices.Reverse(ps)
	}
}

func TestRelatedSourcesRejectFanoutAndBoundReads(t *testing.T) {
	key := relatedKey{kg.Key("tpl", "Alice"), "person"}
	anchors := map[relatedKey]*relatedAnchor{key: {phrase: kgPhrase("Alice")}}
	a, b := graphTestRow("entity", "a", "s1"), graphTestRow("entity", "b", "s2")
	if links, ids, err := relatedSources([]map[string]any{a, b, a}, anchors); err != nil || len(links) != 0 || len(ids) != 0 {
		t.Fatal("repeated rows must not undo ambiguity")
	}
	delete(b, "source_chunk_ids")
	if _, ids, err := relatedSources([]map[string]any{b, a}, anchors); err != nil || len(ids) != 0 {
		t.Fatal("missing provenance must not make another destination unique")
	}
	b["content_with_weight"] = "invalid"
	if _, ids, err := relatedSources([]map[string]any{a, b}, anchors); !errors.Is(err, ErrIncompleteNames) || len(ids) != 0 {
		t.Fatal("unparseable name accepted as a complete lookup")
	}
	var sources []string
	for i := 0; i < relatedSourceLimit+10; i++ {
		sources = append(sources, fmt.Sprint(i))
	}
	a["source_chunk_ids"] = sources
	if links, ids, err := relatedSources([]map[string]any{a, a}, anchors); err != nil || len(ids) != relatedSourceLimit || len(links) != len(ids) {
		t.Fatalf("limit or dedup failed: %v", ids)
	}
}

func TestRelatedOrdinarySeedsDoNotDependOnGraphResults(t *testing.T) {
	ctx := t.Context()
	req := strictWalk()
	req.Query = "route"
	var hits []kg.Passage
	for _, id := range []string{"first", "second", "third", "fourth"} {
		hits = append(hits, kg.Passage{DatasetID: "kb", DocID: "a", ChunkID: id, Content: "Redwood Dock connects to Juniper"})
	}
	eng := &scopedGraphEngine{search: func(q *enginetypes.SearchRequest) ([]map[string]any, error) {
		if q.Filter["id"] != nil {
			return []map[string]any{{"kb_id": "kb", "doc_id": "b", "id": "dst", "available_int": 1, "content_with_weight": "Juniper serves Redwood Dock"}}, nil
		}
		doc, id := "b", "dst"
		if ids, ok := q.Filter["source_chunk_ids"].([]string); ok {
			if !slices.Equal(ids, []string{"first", "second", "third"}) {
				t.Fatalf("incorrect window %v", ids)
			}
			doc, id = "a", "second"
		}
		var rows []map[string]any
		for _, name := range []string{"Redwood Dock", "Juniper", "Not mentioned"} {
			row := graphTestRow("entity", doc, id)
			row["content_with_weight"] = fmt.Sprintf(`{"name":%q,"type":"station"}`, name)
			rows = append(rows, row)
		}
		if names, ok := q.Filter["name_kwd"].([]string); ok && slices.Contains(names, "Not mentioned") {
			t.Fatal("invisible anchor")
		}
		return rows, nil
	}}
	out, err := testRetriever(eng).RelatedPassages(ctx, req, hits, Result{})
	if err != nil || len(out) != 1 || out[0].ChunkID != "dst" {
		t.Fatalf("expected shared names: %+v %v", out, err)
	}
}

func TestRelatedPassagesSkipIncompleteNameLookup(t *testing.T) {
	ctx := t.Context()
	req := strictWalk()
	graph := Result{Entities: []kg.Entity{{TemplateID: "tpl", Name: "Alice", Type: "person"}}}
	eng := &scopedGraphEngine{total: neighborLimit + 1, search: func(q *enginetypes.SearchRequest) ([]map[string]any, error) {
		if q.Filter["name_kwd"] == nil || q.Limit != neighborLimit {
			t.Fatal("must not fetch unverified sources")
		}
		return slices.Repeat([]map[string]any{graphTestRow("entity", "b", "c")}, neighborLimit), nil
	}}
	hits, err := testRetriever(eng).RelatedPassages(ctx, req, nil, graph)
	if !errors.Is(err, ErrIncompleteNames) || len(hits) != 0 || eng.calls != 1 || req.Budget.Used != 1 {
		t.Fatalf("partial window: %v %v %d", hits, err, eng.calls)
	}
}
