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
	"slices"
	"testing"

	enginetypes "ragflow/internal/engine/types"
	"ragflow/internal/kg"
)

func TestDocumentSeedsPreferFullNamesAndAliases(t *testing.T) {
	row := func(payload string) map[string]any {
		r := graphTestRow("entity", "a", "c")
		r["content_with_weight"] = payload
		return r
	}
	noise := row(`{"name":"AI","description":"paid"}`)
	noise["mention_count_int"] = 100
	title := row(`{"name":"天河大会"}`)
	person := row(`{"name":"Ada Lin","aliases":["艾达·林"]}`)
	same := row(`{"name":"天河大会"}`)
	same["doc_id"] = "b"
	abbr := row(`{"name":"天河"}`)
	conflict := row(`{"name":"天河大会","type":"person"}`)
	other := maps.Clone(conflict)
	other["compilation_template_ids"] = []string{"other"}
	rows := []map[string]any{noise, abbr, title, same, person}
	for _, tc := range []struct {
		query string
		rows  []map[string]any
		want  []string
	}{
		{"艾达·林参加天河大会了吗？", rows, []string{"天河大会", "天河大会", "Ada Lin"}},
		{"Has ADA LIN paid?", rows, []string{"Ada Lin"}},
		{"天河大会", []map[string]any{title, conflict, other, noise}, []string{"天河大会"}},
		{"天河大会", []map[string]any{title, conflict, same, noise}, nil},
		{"unknown", rows, []string{"AI", "天河"}},
		{"empty", nil, nil},
	} {
		got := documentSeeds(tc.query, tc.rows)
		var names []string
		for _, e := range got {
			names = append(names, e.Name)
		}
		if !slices.Equal(names, tc.want) {
			t.Errorf("%q: got %v, want %v", tc.query, names, tc.want)
		}
		if len(got) == 1 && tc.query == "天河大会" && got[0].TemplateID != "other" {
			t.Fatal("conflicting types survived deduplication")
		}
	}
}

func TestDocumentSeedSearchUsesRelevancePool(t *testing.T) {
	eng := &scopedGraphEngine{search: func(q *enginetypes.SearchRequest) ([]map[string]any, error) {
		expr := q.MatchExprs[0].(*enginetypes.MatchTextExpr)
		if q.Limit != seedPool || q.OrderBy != nil || !slices.Contains(expr.Fields, "name_kwd") {
			t.Fatal("truncated or reordered before name matching")
		}
		return nil, nil
	}}
	if _, err := testRetriever(eng).Retrieve(t.Context(), strictWalk()); err != nil || eng.calls != 1 {
		t.Fatalf("unexpected seed query: %v, calls=%d", err, eng.calls)
	}
}

func TestDocumentRelationsPreferSharedNeighborWithinTemplate(t *testing.T) {
	seeds := kg.Frontier{kg.Key("x", "A"): {"A"}, kg.Key("x", "B"): {"B"}, kg.Key("y", "B"): {"B"}}
	edges := []kg.Relation{
		{TemplateID: "x", Hop: 1, From: "A", To: "Noise", Type: "other"},
		{TemplateID: "x", Hop: 1, From: "Noise", To: "A", Type: "other"},
		{TemplateID: "y", Hop: 1, From: "B", To: "Noise", Type: "other"},
		{TemplateID: "x", Hop: 1, From: "A", To: "C", Type: "other"},
		{TemplateID: "x", Hop: 1, From: "c", To: "B", Type: "other"},
		{TemplateID: "x", Hop: 1, From: "A", To: "D", Type: "负责"},
		{TemplateID: "x", Hop: 2, From: "C", To: "Next", Type: "负责"},
	}
	rankDocumentRelations("谁负责？", seeds, edges)
	if edges[0].To != "C" || edges[1].From != "c" || edges[2].To != "D" || edges[6].Hop != 2 {
		t.Fatalf("incorrect path ranking: %+v", edges)
	}
}

func TestDocumentRelationLabelMatchesWholeWords(t *testing.T) {
	seeds := kg.Frontier{kg.Key("t", "Cedar"): {"Cedar"}}
	edges := []kg.Relation{{Hop: 1, Type: "other"}, {Hop: 1, Type: "owns"}, {Hop: 1, Type: "managed"}, {Hop: 1, Type: "located_in"}}
	rankDocumentRelations("Which towns is mismanaged Cedar located in?", seeds, edges)
	if edges[0].Type != "located_in" || edges[1].Type != "other" {
		t.Fatalf("incorrect keyword ranking: %+v", edges)
	}
}

func TestDocumentEvidenceReservesRoomForBothEdges(t *testing.T) {
	eng := &scopedGraphEngine{search: func(q *enginetypes.SearchRequest) ([]map[string]any, error) {
		if !slices.Equal(q.Filter["doc_id"].([]string), []string{"a", "b"}) || q.Limit != 7 || q.Filter["available_int"] != 1 {
			t.Fatalf("wrong batch %+v", q)
		}
		var hits []map[string]any
		for _, id := range q.Filter["id"].([]string) {
			doc := "a"
			if id == "bridge" {
				doc = "b"
			}
			hits = append(hits, map[string]any{"id": id, "doc_id": doc, "kb_id": "kb", "available_int": 1, "content_with_weight": id})
		}
		slices.Reverse(hits)
		return hits, nil
	}}
	ctx := t.Context()
	r, err := testRetriever(eng).reader(strictWalk())
	if err != nil {
		t.Fatal(err)
	}
	hits, err := r.evidence(ctx, []kg.Relation{
		{DocID: "a", SourceChunkIDs: []string{"1", "2", "3", "4", "5", "6"}},
		{DocID: "b", SourceChunkIDs: []string{"bridge"}},
	})
	if err != nil || len(hits) != passageLimit || eng.calls != 1 || hits[0].ChunkID != "1" || hits[1].ChunkID != "bridge" || hits[5].ChunkID != "5" {
		t.Fatalf("missing bridge evidence: %+v", hits)
	}
}

func TestDocumentPathSurvivesBusyFirstHop(t *testing.T) {
	seeds := kg.Frontier{kg.Key("tpl", "纸鹤计划"): {"纸鹤计划"}}
	edge := func(id, from, kind, to string, hop int) kg.Relation {
		return kg.Relation{TemplateID: "tpl", ID: id, From: from, Type: kind, To: to, Hop: hop, DocID: id, SourceChunkIDs: []string{id}}
	}
	var edges []kg.Relation
	for _, id := range []string{"1", "2", "3", "4", "5", "6", "7"} {
		edges = append(edges, edge(id, "纸鹤计划", "协办", id, 1))
	}
	// Neither predicate is a literal substring of the question. The first
	// edge is traversed backwards and the shared endpoint differs in case.
	edges = append(edges, edge("a", "Delta", "负责运营", "纸鹤计划", 1), edge("b", "delta", "创立于", "林城", 2))
	rankDocumentRelations("纸鹤计划的运营方在哪座城市创立？", seeds, edges)
	if got := relationSources(edges); len(got) != 9 || got[0].doc != "a" || got[1].doc != "b" {
		t.Fatalf("missing connected sources: %v", got)
	}
	for i, e := range edges[2:] {
		if e.ID != string(rune('1'+i)) {
			t.Fatalf("lost or reordered fallback: %+v", edges)
		}
	}
}

func TestDocumentPathRequiresIndependentClues(t *testing.T) {
	seeds := kg.Frontier{kg.Key("t", "Cedar"): {"Cedar"}, kg.Key("t", "Elm"): {"Elm"}}
	first := kg.Relation{ID: "first", Hop: 1, From: "Cedar", To: "Oak", Type: "managed by", TemplateID: "t", SourceChunkIDs: []string{"a"}}
	second := kg.Relation{ID: "second", Hop: 2, From: "Birch", To: "Oak", Type: "founded", TemplateID: "t", SourceChunkIDs: []string{"b"}}
	for _, tc := range []struct {
		name, query string
		change      func(*kg.Relation)
		want        bool
	}{
		{"reverse", "Who founded the group that managed Cedar?", nil, true},
		{"unrelated", "Who founded the group that managed Cedar?", func(e *kg.Relation) { e.To = "Pine" }, false},
		{"template", "Who founded the group that managed Cedar?", func(e *kg.Relation) { e.TemplateID = "other" }, false},
		{"cycle", "Who founded the group that managed Cedar?", func(e *kg.Relation) { e.From = "Cedar" }, false},
		{"self", "Who founded the group that managed Cedar?", func(e *kg.Relation) { e.From = "Oak" }, false},
		{"no source", "Who founded the group that managed Cedar?", func(e *kg.Relation) { e.SourceChunkIDs = nil }, false},
		{"repeated", "Who managed Cedar?", func(e *kg.Relation) { e.Type = "managed" }, false},
		{"seed is not a predicate", "Who managed Cedar?", func(e *kg.Relation) { e.Type = "Cedar" }, false},
		{"substring", "Who co-founded and mismanaged Cedar?", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			end := second
			if tc.change != nil {
				tc.change(&end)
			}
			edges := []kg.Relation{{ID: "direct", Hop: 1, From: "Elm", To: "Cedar", TemplateID: "t"}, {ID: "other", Hop: 1, From: "Cedar", To: "A", TemplateID: "t"}, first, end}
			rankDocumentRelations(tc.query, seeds, edges)
			if edges[0].ID != "direct" || (edges[1].ID == "first" && edges[2].ID == "second") != tc.want || (!tc.want && edges[3].ID != "second") {
				t.Fatalf("order: %+v", edges)
			}
		})
	}
}

func TestDocumentPathDoesNotSubstituteAnotherSeed(t *testing.T) {
	seeds := kg.Frontier{kg.Key("t", "North"): {"North"}, kg.Key("t", "South"): {"South"}}
	edges := []kg.Relation{
		{Hop: 1, From: "North", To: "A", Type: "designed", TemplateID: "t", SourceChunkIDs: []string{"a"}},
		{Hop: 1, From: "South", To: "B", Type: "built", TemplateID: "t", SourceChunkIDs: []string{"b"}},
		{Hop: 2, From: "West", To: "A", Type: "built", TemplateID: "t", SourceChunkIDs: []string{"c"}},
	}
	rankDocumentRelations("Which site was designed by North and built by South?", seeds, edges)
	if edges[0].From != "North" || edges[1].From != "South" || edges[2].From != "West" {
		t.Fatalf("unrelated builder promoted ahead of a named seed: %+v", edges)
	}
}

func TestDocumentPathPrefersDistinctCoverage(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"", "original", 0},
		{"same text", "text", 0},
		{"same", "same language", 0},
		{"same one", "same two", 3},
		{"A B", "C D", 0},
	} {
		if got := pathCoverage(documentTerms(tc.a), documentTerms(tc.b)); got != tc.want {
			t.Errorf("coverage(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestDocumentPathUsesOnlyCitedClauses(t *testing.T) {
	seeds := kg.Frontier{kg.Key("t", "月泉剧院"): {"月泉剧院"}}
	first := kg.Relation{TemplateID: "t", Hop: 1, From: "春林协会", To: "月泉剧院", Type: "负责经营", DocID: "a", SourceChunkIDs: []string{"1"}}
	second := kg.Relation{TemplateID: "t", Hop: 2, From: "春林协会", To: "白云路", Type: "located_in", DocID: "b", SourceChunkIDs: []string{"2"}}
	other := second
	other.To = "清水路"
	const question = "经营月泉剧院的协会在哪条路设有分部？"
	const text = "春林协会在白云路设有分部。"
	for _, tc := range []struct {
		name, source string
		change       func(*kg.Relation, *kg.Passage)
		want         bool
	}{
		{"specific source", text + "春林协会在清水路设有仓库。", nil, true},
		{"ambiguous", text + "春林协会在清水路设有分部。", nil, false},
		{"different clause", "春林协会在白云路办公，东海协会设有分部。", nil, false},
		{"different sentence", "春林协会设有分部。白云路正在施工。", nil, false},
		{"incidental word", "春林协会在白云路设有实验室。", nil, false},
		{"repeated clue", "春林协会经营白云路。", nil, false},
		{"same chunk other doc", text, func(_ *kg.Relation, p *kg.Passage) { p.DocID = "a" }, false},
		{"different template", text, func(e *kg.Relation, _ *kg.Passage) { e.TemplateID = "other" }, false},
		{"nested names", "春林协会设有分部。", func(e *kg.Relation, _ *kg.Passage) { e.To = "春林" }, false},
		{"name is not a predicate", "春林协会管理白云分部。", func(e *kg.Relation, _ *kg.Passage) { e.To = "白云分部" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			edges := []kg.Relation{first, {Hop: 1, From: "月泉剧院", To: "青河", Type: "建于"}, second, other}
			passages := []kg.Passage{{DocID: "a", ChunkID: "1", Content: "春林协会经营月泉剧院。"}, {DocID: "b", ChunkID: "2", Content: tc.source}}
			if tc.change != nil {
				tc.change(&edges[2], &passages[1])
			}
			if rankDocumentRelations(question, seeds, edges) {
				t.Fatal("generic label matched before reading evidence")
			}
			if promoteDocumentPath(question, seeds, edges, passages) != tc.want || (edges[1].To == second.To) != tc.want {
				t.Fatalf("unexpected path: %+v", edges)
			}
		})
	}
}

func TestDocumentPathClauseBoundaries(t *testing.T) {
	e := kg.Relation{Hop: 2, DocID: "a", SourceChunkIDs: []string{"1", "2"}, From: "AI", To: "Birch"}
	terms := documentTerms("acquired assets")
	clauses := pathClauses([]kg.Passage{
		{DocID: "a", ChunkID: "1", Content: "Paid Birch acquired assets. AI acquired Birch."},
		{DocID: "a", ChunkID: "2", Content: "Birch assets of ai."},
	})
	if got := pathTerms(e, terms, clauses); !maps.Equal(got, documentTerms("acquired")) {
		t.Fatalf("pooled clues or matched part of a word: %v", got)
	}
	e.Hop, e.Type = 1, "sold"
	if len(pathTerms(e, terms, clauses)) != 0 {
		t.Fatal("first label did not match the question")
	}
}

func TestDocumentPathSingleCueNeedsSpecificSource(t *testing.T) {
	e := kg.Relation{Hop: 2, DocID: "a", SourceChunkIDs: []string{"1"}, From: "绿舟", To: "山城"}
	for _, tc := range []struct {
		clause string
		want   bool
	}{
		{"绿舟归属于山城。", true},
		{"绿舟的维修站归属于山城。", false},
	} {
		clauses := pathClauses([]kg.Passage{{DocID: "a", ChunkID: "1", Content: tc.clause}})
		if got := pathTerms(e, documentTerms("归属"), clauses); (len(got) > 0) != tc.want {
			t.Errorf("%q: unexpected terms %v", tc.clause, got)
		}
	}
}
