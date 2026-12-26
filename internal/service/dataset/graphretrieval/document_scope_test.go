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
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"ragflow/internal/engine"
	enginetypes "ragflow/internal/engine/types"
	"ragflow/internal/kg"
)

type scopedGraphEngine struct {
	engine.DocEngine
	calls  int
	total  int64
	search func(*enginetypes.SearchRequest) ([]map[string]any, error)
}

func (e *scopedGraphEngine) Search(_ context.Context, req *enginetypes.SearchRequest) (*enginetypes.SearchResult, error) {
	e.calls++
	rows, err := e.search(req)
	return &enginetypes.SearchResult{Chunks: rows, Total: e.total}, err
}

func testRetriever(eng engine.DocEngine) Retriever {
	return Retriever{Engine: eng, Owners: map[string]string{"kb": "owner"}}
}

func strictWalk() Request {
	return Request{TenantID: "owner", DatasetID: "kb", DocScope: []string{"a", "b"}, Query: "alice", Budget: &Budget{Limit: 32}}
}

func graphTestRow(kind, doc, chunk string) map[string]any {
	return map[string]any{"doc_id": doc, "kb_id": "kb", "scope_kwd": "doc", "compile_kwd": "graph", "type_kwd": kind, "compilation_template_ids": []string{"tpl"}, "source_doc_ids": []string{doc}, "source_chunk_ids": []string{chunk}, "content_with_weight": `{"name":"Alice","type":"person"}`}
}

func TestStrictRetrievalScopeAndProvenance(t *testing.T) {
	ctx := t.Context()
	req := strictWalk()
	seed := graphTestRow("entity", "a", "c1")
	project := graphTestRow("entity", "a", "c1")
	project["content_with_weight"] = `{"name":"Project"}`
	edge := graphTestRow("relation", "a", "c1")
	edge["from_entity_kwd"], edge["to_entity_kwd"] = "Alice", "Project"
	edge["content_with_weight"] = `{"type":"other","relation_label":"joined"}`
	otherKind := maps.Clone(edge)
	otherKind["content_with_weight"] = `{"type":"funded"}`
	otherTemplate := maps.Clone(edge)
	otherTemplate["compilation_template_ids"] = []string{"tpl2"}
	otherDoc := maps.Clone(edge)
	otherDoc["source_doc_ids"] = []string{"a", "b"}
	eng := &scopedGraphEngine{search: func(q *enginetypes.SearchRequest) ([]map[string]any, error) {
		if !q.RequireComplete || !q.OmitQueryLog || (q.TieBreakByStoredID != (q.Filter["id"] == nil)) {
			t.Fatalf("unexpected completeness or ordering policy: %+v", q)
		}
		if !slices.Equal(q.KbIDs, []string{req.DatasetID}) || !slices.Equal(q.IndexNames, []string{"ragflow_owner"}) {
			t.Fatal("walk escaped its tenant")
		}
		docs := q.Filter["doc_id"].([]string)
		if ids, ok := q.Filter["id"].([]string); ok {
			if q.IncludeUnavailable || !slices.Equal(docs, []string{"a"}) || !slices.Equal(ids, []string{"c1"}) || !slices.Contains(q.SelectFields, "knowledge_graph_kwd") || !slices.Contains(q.SelectFields, "scope_kwd") {
				t.Fatal("unscoped passage lookup")
			}
			src := map[string]any{"id": ids[0], "doc_id": docs[0], "kb_id": "kb", "available_int": 1, "content_with_weight": strings.Repeat("原", kg.PassageRunes)}
			rows := []map[string]any{src}
			for k, v := range map[string]any{"id": "bad", "doc_id": "other", "kb_id": "other", "available_int": 0, "compile_kwd": "graph", "source_doc_ids": []string{"foreign"}, "content_with_weight": " "} {
				wrong := maps.Clone(src)
				wrong[k] = v
				rows = append(rows, wrong)
			}
			return rows, nil
		}
		if !q.IncludeUnavailable || !slices.Equal(docs, req.DocScope) || q.Filter["compile_kwd"] != "graph" || q.Filter["scope_kwd"] != "doc" {
			t.Fatal("incorrect compiled scope")
		}
		if len(q.MatchExprs) == 0 && q.Filter["compilation_template_ids"] != "tpl" {
			t.Fatal("template must be applied before the row limit")
		}
		if q.Filter["type_kwd"] == "relation" {
			return []map[string]any{edge, edge, otherKind, otherTemplate, otherDoc}, nil
		}
		if q.Filter["name_kwd"] != nil {
			return []map[string]any{project}, nil
		}
		return []map[string]any{seed}, nil
	}}
	got, err := testRetriever(eng).Retrieve(ctx, req)
	if err != nil || len(got.Entities) != 2 || len(got.Relations) != 2 || len(got.Passages) != 1 {
		t.Fatalf("walk counts = %d/%d/%d, err=%v", len(got.Entities), len(got.Relations), len(got.Passages), err)
	}
	if got.Relations[0].Type != "joined" || got.Relations[1].Type != "funded" || got.Relations[0].Hop != 1 || got.Relations[0].TemplateID != "tpl" {
		t.Fatalf("edges=%+v", got.Relations)
	}
	if got.Passages[0].Truncated || got.Passages[0].ChunkID != "c1" || req.Budget.Used != eng.calls || eng.calls > 8 {
		t.Fatal("incorrect relation source or search accounting")
	}
}

func TestStrictRetrievalRejectsEmptyScopeAndStopsOnError(t *testing.T) {
	ctx := t.Context()
	fail := errors.New("search failed")
	eng := &scopedGraphEngine{search: func(q *enginetypes.SearchRequest) ([]map[string]any, error) {
		if len(q.MatchExprs) > 0 {
			return []map[string]any{graphTestRow("entity", "a", "c1")}, nil
		}
		return nil, fail
	}}
	adapter := testRetriever(eng)
	req := strictWalk()
	req.DocScope = []string{" "}
	if _, err := adapter.Retrieve(ctx, req); !errors.Is(err, ErrInvalidScope) || eng.calls != 0 {
		t.Fatalf("empty scope: %v", err)
	}
	req = strictWalk()
	req.TenantID = "caller"
	if _, err := adapter.Retrieve(ctx, req); !errors.Is(err, ErrInvalidScope) || eng.calls != 0 {
		t.Fatalf("mismatched tenant: %v", err)
	}
	req = strictWalk()
	req.Budget.Limit = 1
	if _, err := adapter.Retrieve(ctx, req); !errors.Is(err, ErrBudget) || eng.calls != 1 {
		t.Fatalf("budget: %v", err)
	}
	if _, err := adapter.Retrieve(ctx, strictWalk()); !errors.Is(err, fail) || eng.calls != 3 {
		t.Fatalf("engine failure: %v, reads=%d", err, eng.calls)
	}
	req = strictWalk()
	req.Budget = nil
	if _, err := adapter.Retrieve(ctx, req); !errors.Is(err, ErrInvalidScope) || eng.calls != 3 {
		t.Fatalf("unbounded walk: %v", err)
	}
}

func TestStrictPassageFailureAndCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	fail := errors.New("passage read failed")
	eng := &scopedGraphEngine{search: func(q *enginetypes.SearchRequest) ([]map[string]any, error) {
		if len(q.MatchExprs) > 0 {
			return []map[string]any{graphTestRow("entity", "a", "c1")}, nil
		}
		if q.Filter["type_kwd"] == "relation" {
			row := graphTestRow("relation", "a", "c1")
			row["from_entity_kwd"], row["to_entity_kwd"] = "Alice", "Bob"
			return []map[string]any{row}, nil
		}
		if q.Filter["id"] != nil {
			return nil, fail
		}
		return nil, nil
	}}
	defer cancel()
	adapter := testRetriever(eng)
	if g, err := adapter.Retrieve(ctx, strictWalk()); !errors.Is(err, fail) || len(g.Entities) > 0 {
		t.Fatalf("unexpected partial result or failure: %v", err)
	}
	before := eng.calls
	cancel()
	if _, err := adapter.Retrieve(ctx, strictWalk()); !errors.Is(err, context.Canceled) || eng.calls != before {
		t.Fatalf("cancelled walk did not stop: %v", err)
	}
}

func TestStrictBatchedSourcesRestoreOrderAndRejectCrossPairs(t *testing.T) {
	ctx := t.Context()
	row := func(doc, id string) map[string]any {
		return map[string]any{"kb_id": "kb", "doc_id": doc, "id": id, "available_int": 1, "content_with_weight": doc + id}
	}
	eng := &scopedGraphEngine{search: func(q *enginetypes.SearchRequest) ([]map[string]any, error) {
		if q.Limit != 2*passageLimit || !slices.Equal(q.Filter["doc_id"].([]string), []string{"a", "b"}) || slices.Contains(q.Filter["id"].([]string), "extra") {
			t.Fatalf("unbounded batch: %+v", q)
		}
		hidden := row("a", "0")
		hidden["available_int"] = 0
		legacy, dataset := row("a", "2"), row("a", "3")
		legacy["knowledge_graph_kwd"], dataset["scope_kwd"] = "entity", "dataset"
		return []map[string]any{row("a", "shared"), row("b", "0"), row("a", "1"), row("a", "1"), hidden, legacy, dataset, row("b", "shared"), row("a", "extra")}, nil
	}}
	budget := &Budget{Limit: 1}
	req := strictWalk()
	req.Budget = budget
	r, err := testRetriever(eng).reader(req)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := r.evidence(ctx, nil); err != nil || len(got) > 0 || eng.calls != 0 {
		t.Fatalf("empty relations read evidence: %v, %v", got, err)
	}
	rels := []kg.Relation{{DocID: "a", SourceChunkIDs: []string{"0", "shared", "1"}}, {DocID: "b", SourceChunkIDs: []string{"shared"}}}
	for i := 1; i < 30; i++ {
		rels = append(rels, kg.Relation{DocID: "a", SourceChunkIDs: []string{fmt.Sprint(i)}})
	}
	// "shared" in a is outside the bounded window. The two IDs in (b,0)
	// occur separately in the request, but that pair was never requested.
	got, err := r.evidence(ctx, rels)
	if err != nil || eng.calls != 1 || budget.Used != 1 || len(got) != 2 || got[0].Content != "bshared" || got[1].Content != "a1" {
		t.Fatalf("unexpected evidence: %+v err=%v", got, err)
	}
}

func TestStrictFourWalksFitSharedBudget(t *testing.T) {
	budget := &Budget{Limit: 32}
	for _, kb := range []string{"north", "east", "south", "west"} {
		ctx := t.Context()
		req := strictWalk()
		req.DatasetID = kb
		req.Budget = budget
		req.DocScope = []string{"a", "b", "c"}
		eng := &scopedGraphEngine{search: func(q *enginetypes.SearchRequest) ([]map[string]any, error) {
			var rows []map[string]any
			switch {
			case q.Filter["id"] != nil:
				for _, doc := range req.DocScope {
					rows = append(rows, map[string]any{"id": doc + "-id", "doc_id": doc, "available_int": 1, "content_with_weight": doc})
				}
			case q.Filter["type_kwd"] == "relation":
				for i, doc := range req.DocScope {
					row := graphTestRow("relation", doc, doc+"-id")
					row["from_entity_kwd"], row["to_entity_kwd"] = "Alice", "Bridge"
					if i == 2 {
						row["from_entity_kwd"], row["to_entity_kwd"] = "Bridge", "Terminal"
					}
					rows = append(rows, row)
				}
			default:
				for _, name := range []string{"Alice", "Bridge", "Terminal"} {
					if len(q.MatchExprs) > 0 && name != "Alice" {
						continue
					}
					row := graphTestRow("entity", "a", "a-id")
					row["content_with_weight"] = fmt.Sprintf("{\"name\":%q}", name)
					rows = append(rows, row)
				}
			}
			for _, row := range rows {
				row["kb_id"] = kb
			}
			return rows, nil
		}}
		adapter := Retriever{Engine: eng, Owners: map[string]string{kb: "owner"}}
		got, err := adapter.Retrieve(ctx, req)
		if err != nil || eng.calls != 8 || len(got.Passages) != 3 || len(got.Relations) != 3 || got.Relations[2].Hop != 2 {
			t.Fatalf("%s calls=%d result=%+v err=%v", kb, eng.calls, got, err)
		}
	}
	if budget.Used != budget.Limit {
		t.Fatalf("unexpected searches: %d", budget.Used)
	}
}

func TestCompiledReadsCannotWidenScope(t *testing.T) {
	eng := &scopedGraphEngine{search: func(*enginetypes.SearchRequest) ([]map[string]any, error) {
		t.Fatal("invalid scope reached engine")
		return nil, nil
	}}
	req := strictWalk()
	r, err := testRetriever(eng).reader(req)
	if err != nil {
		t.Fatal(err)
	}
	for field, value := range map[string]any{"knowledge_graph_kwd": nil, "scope_kwd": "dataset", "doc_id": []string{"a", "outside"}} {
		q := r.scope.Rows("entity", 1, nil)
		q.Filter[field] = value
		if _, err := r.compiled(t.Context(), q); !errors.Is(err, ErrInvalidScope) {
			t.Errorf("%s: %v", field, err)
		}
	}
	for _, docs := range []any{nil, "a", []string{}} {
		q := r.scope.Rows("entity", 1, nil)
		q.Filter["doc_id"] = docs
		if _, err := r.compiled(t.Context(), q); !errors.Is(err, ErrInvalidScope) {
			t.Errorf("documents %v: %v", docs, err)
		}
	}
	if _, err := r.sourcePassages(t.Context(), []sourceKey{{"outside", "raw"}}); !errors.Is(err, ErrInvalidScope) || req.Budget.Used != 0 {
		t.Fatalf("source scope: %v, searches=%d", err, req.Budget.Used)
	}
}
