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

package agentic_rag

import (
	"context"
	"errors"
	"slices"
	"testing"

	"ragflow/internal/engine"
	enginetypes "ragflow/internal/engine/types"
)

type exploreEngine struct {
	engine.DocEngine
	search func(*enginetypes.SearchRequest) ([]map[string]any, error)
}

func (e exploreEngine) Search(_ context.Context, q *enginetypes.SearchRequest) (*enginetypes.SearchResult, error) {
	rows, err := e.search(q)
	return &enginetypes.SearchResult{Chunks: rows}, err
}

func TestExploreKeywordWalkUsesToolPolicy(t *testing.T) {
	ctx := WithDatasetTenants(t.Context(), map[string]string{"kb": "owner"})
	const text = "Alice + Project?"
	eng := exploreEngine{search: func(q *enginetypes.SearchRequest) ([]map[string]any, error) {
		if !slices.Equal(q.IndexNames, []string{"ragflow_owner"}) || q.Filter["compile_kwd"] != nil || q.Filter["scope_kwd"] != nil {
			t.Fatalf("tool inherited retrieval filters: %+v", q)
		}
		switch {
		case len(q.MatchExprs) > 0:
			match, ok := q.MatchExprs[0].(*enginetypes.MatchTextExpr)
			if !ok || match.MatchingText != text || !slices.Equal(match.Fields, []string{"content_ltks", "content_sm_ltks"}) || q.Limit != 2 ||
				q.OrderBy == nil || !slices.Equal(q.OrderBy.Fields, []enginetypes.OrderByField{{Field: "mention_count_int", Type: enginetypes.SortDesc}}) {
				t.Fatalf("unexpected keyword seed request: %+v", q)
			}
			return []map[string]any{{"content_with_weight": `{"name":"Alice"}`, "doc_id": "d", "source_chunk_ids": []string{"seed"}}}, nil
		case q.Filter["knowledge_graph_kwd"] == "relation":
			if q.Limit != 32 {
				t.Fatal("changed per-direction limit")
			}
			edge := map[string]any{"id": "edge", "from_entity_kwd": "Project", "to_entity_kwd": "Alice",
				"content_with_weight": `{"type":"member","relation_label":"joined"}`}
			return []map[string]any{edge, edge}, nil
		case q.Filter["name_kwd"] != nil:
			if q.Limit != 1 {
				t.Fatal("unexpected neighbor count")
			}
			return []map[string]any{{"content_with_weight": `{"name":"Project"}`}}, nil
		case q.Filter["id"] != nil:
			if !slices.Equal(q.Filter["id"].([]string), []string{"seed"}) {
				t.Fatal("missing entity source")
			}
			return []map[string]any{{"id": "seed", "doc_id": "d", "content_with_weight": "Source text"}}, nil
		default:
			t.Fatalf("unexpected search: %+v", q)
			return nil, nil
		}
	}}
	adapter := NewKgAdapter(eng)
	adapter.SetSeedEncoder(func(context.Context, string, string) []float64 { panic("encoder unavailable") })
	got, err := adapter.Explore(ctx, KgExploreRequest{DatasetIDs: []string{"kb"}, Query: text})
	if err != nil || len(got.Entities) != 2 || len(got.Relations) != 2 || len(got.Passages) != 1 || got.Passages[0].Content != "Source text" {
		t.Fatalf("walk = %+v, error = %v", got, err)
	}
	// The same row survives once per hop, in its original direction and type.
	for _, edge := range got.Relations {
		if edge.From != "Project" || edge.To != "Alice" || edge.Type != "member" || edge.Hop != 0 {
			t.Fatalf("edge = %+v", edge)
		}
	}
}

func TestExploreDenseSeedsReuseTenantEncodingAndTolerateMissingEdges(t *testing.T) {
	ctx := WithDatasetTenants(t.Context(), map[string]string{"a": "owner", "b": "owner"})
	encodes, seeds := 0, 0
	eng := exploreEngine{search: func(q *enginetypes.SearchRequest) ([]map[string]any, error) {
		if q.Filter["scope_kwd"] != "doc" || !slices.Equal(q.Filter["doc_id"].([]string), []string{"doc"}) {
			t.Fatal("dropped tool scope")
		}
		if q.Filter["knowledge_graph_kwd"] == "relation" {
			return nil, errors.New("edge read failed")
		}
		seeds++
		match, ok := q.MatchExprs[0].(*enginetypes.MatchDenseExpr)
		if !ok || match.TopN != 64 || q.Limit != 64 || match.ExtraOptions["similarity"] != 0.8 {
			t.Fatalf("dense seeds = %+v", q)
		}
		return []map[string]any{
			{"content_with_weight": `{"name":"Low"}`, "mention_count_int": 1},
			{"content_with_weight": `{"name":"Medium"}`, "mention_count_int": 2},
			{"content_with_weight": `{"name":"High"}`, "mention_count_int": 3},
		}, nil
	}}
	adapter := NewKgAdapter(eng)
	adapter.SetSeedEncoder(func(_ context.Context, tenant, text string) []float64 {
		if tenant != "owner" || text != "find" {
			t.Fatalf("encoding for %s: %s", tenant, text)
		}
		encodes++
		return []float64{1, 2}
	})
	got, err := adapter.Explore(ctx, KgExploreRequest{TenantID: "caller", DatasetIDs: []string{"a", "b"}, DocScope: []string{"doc"}, Query: "find"})
	if err != nil || encodes != 1 || seeds != 2 || len(got.Entities) != 4 || got.GraphAbsent {
		t.Fatalf("walk = %+v, error = %v, encodes=%d seeds=%d", got, err, encodes, seeds)
	}
	for i, e := range got.Entities {
		if e.Name != []string{"High", "Medium"}[i%2] {
			t.Fatalf("seed order = %+v", got.Entities)
		}
	}
}
