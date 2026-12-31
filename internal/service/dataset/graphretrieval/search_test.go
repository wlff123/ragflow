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
	"math"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"ragflow/internal/common"
	"ragflow/internal/engine/types"
)

type fixtureStore struct {
	t       *testing.T
	batches [][]row
	calls   int
}

func (f *fixtureStore) VerifyReadOnlyIndex(_ context.Context, index, uuid string) error {
	if index != "ragflow_t" || uuid != "u" {
		return errors.New("wrong snapshot")
	}
	return nil
}

func (f *fixtureStore) Search(_ context.Context, req *types.SearchRequest) (*types.SearchResult, error) {
	f.t.Helper()
	if !req.RequireComplete || !slices.Equal(req.KbIDs, []string{"kb"}) || !slices.Equal(req.IndexNames, []string{"ragflow_t"}) ||
		!slices.Equal(stringsOf(req.Filter["doc_id"]), []string{"a", "b"}) {
		f.t.Fatalf("missing scope: %+v", req)
	}
	if req.Filter["compile_kwd"] == "graph" {
		if req.Filter["scope_kwd"] != "doc" || req.Filter["compilation_template_ids"] != "tmpl" || req.Filter["compilation_template_version_int"] != 1 || !req.IncludeUnavailable {
			f.t.Fatalf("graph scope: %v", req.Filter)
		}
		if (req.Filter["type_kwd"] == "relation") != (len(req.MatchExprs) == 1) {
			f.t.Fatal("only relations use kNN")
		}
	} else if req.IncludeUnavailable || req.Filter["available_int"] != 1 {
		f.t.Fatal("source scope")
	}
	if f.calls >= len(f.batches) {
		f.t.Fatal("unexpected search")
	}
	r := f.batches[f.calls]
	f.calls++
	return &types.SearchResult{Total: int64(len(r)), Chunks: r}, nil
}

func fixture(t *testing.T, batches ...[]row) (*Scope, *fixtureStore) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "manifest.json")
	const data = `{"tenant":"t","dataset":"kb","model_id":"model","model":"test","index_uuid":"u","template":"tmpl","version":1,"dimension":2}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RAGFLOW_KG_MANIFEST", path)
	f := &fixtureStore{t: t, batches: batches}
	s, err := Open(t.Context(), f, "t", "kb", []string{"a", "b"}, "model", "test")
	if err != nil {
		t.Fatal(err)
	}
	return s, f
}

func graphRow(doc, id, kind, src string) row {
	return row{"id": id, "kb_id": "kb", "doc_id": doc, "scope_kwd": "doc", "type_kwd": kind, "compile_kwd": "graph",
		"compilation_template_ids": []any{"tmpl"}, "compilation_template_version_int": 1, "source_doc_ids": []string{doc}, "source_chunk_ids": []any{src},
		"name_kwd": "alex", "entity_type_kwd": "person", "from_entity_kwd": "Alex", "from_type_kwd": "person",
		"to_entity_kwd": "city " + doc, "content_with_weight": `{"relation_label":"visited"}`, "_score": 0.85}
}

func sourceRow(doc, id, content string) row {
	return row{"id": id, "kb_id": "kb", "doc_id": doc, "available_int": 1, "content_with_weight": content}
}

func query() *types.MatchDenseExpr {
	return &types.MatchDenseExpr{VectorColumnName: common.VectorColumnName(2), EmbeddingData: []float64{1, 0}}
}

func TestRetrieveDocumentBridge(t *testing.T) {
	for _, tc := range []string{"same type", "different type", "missing source conflict", "overflow", "full window"} {
		t.Run(tc, func(t *testing.T) {
			seed := graphRow("a", "r1", "relation", "s")
			seed["source_chunk_ids"] = []string{"x", "y", "s"}
			neighbour := graphRow("b", "r2", "relation", "p")
			entities := []row{graphRow("a", "one", "entity", "s"), graphRow("b", "two", "entity", "p")}
			want := 1
			switch tc {
			case "different type":
				entities[1]["entity_type_kwd"] = "location"
				want = 0
			case "missing source conflict":
				conflict := graphRow("a", "three", "entity", "x")
				conflict["entity_type_kwd"] = "location"
				delete(conflict, "source_chunk_ids")
				entities = append(entities, conflict)
				want = 0
			case "overflow":
				entities = make([]row, entityLimit+1)
				for i := range entities {
					entities[i] = graphRow("a", "dup", "entity", "s")
				}
				want = 0
			}
			batches := [][]row{{seed}, {sourceRow("a", "x", "unrelated"), sourceRow("a", "y", "unknown"), sourceRow("a", "s", "Alex visited City A")}}
			if tc == "full window" {
				bad := make([]row, neighbourWindow)
				for i := range bad {
					bad[i] = graphRow("a", "bad", "relation", "s")
					bad[i]["_score"] = 0.4
				}
				batches = append(batches, bad)
			}
			batches = append(batches, []row{neighbour}, entities)
			if tc != "overflow" {
				batches = append(batches, []row{sourceRow("b", "p", "Alex visited City B")})
			}
			s, f := fixture(t, batches...)
			page := []row{{"document_id": "a", "id": "s", "content": "already returned"}}
			got, err := s.Retrieve(t.Context(), query(), page)
			if err != nil || len(got) != want || f.calls != len(batches) || f.calls > 6 {
				t.Fatalf("got %+v, calls %d, err %v", got, f.calls, err)
			}
			if want > 0 && (got[0]["chunk_id"] != "p" || got[0]["chunk_type"] != "graph_evidence" || got[0]["kb_id"] != "kb" || len(got[0]) != 6) {
				t.Fatalf("unexpected public fields: %v", got)
			}
		})
	}
}

func TestRejectScopeAndVectorBeforeSearch(t *testing.T) {
	s, f := fixture(t)
	if _, err := Open(t.Context(), f, "t", "kb", []string{"a"}, "other", "test"); err == nil {
		t.Fatal("wrong embedding model accepted")
	}
	if _, err := Open(t.Context(), f, "t", "kb", nil, "model", "test"); err == nil {
		t.Fatal("empty grant accepted")
	}
	for _, v := range [][]float64{{0, 0}, {1}, {math.NaN(), 0}, {math.Inf(1), 1}} {
		q := query()
		q.EmbeddingData = v
		if _, err := s.Retrieve(t.Context(), q, nil); err == nil {
			t.Fatal("invalid vector accepted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.Retrieve(ctx, query(), nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestSourceValidation(t *testing.T) {
	for _, tc := range []string{"unknown doc", "wrong kb", "wrong owner", "disabled", "compiled", "child", "legacy"} {
		t.Run(tc, func(t *testing.T) {
			r := graphRow("a", "r", "relation", "s")
			p := sourceRow("a", "s", "Alex visited A")
			fail := false
			switch tc {
			case "unknown doc":
				p["doc_id"] = "other"
				fail = true
			case "wrong kb":
				p["kb_id"] = []any{"kb", "bad"}
				fail = true
			case "wrong owner":
				p["doc_id"] = "b"
			case "disabled":
				p["available_int"] = 0
			case "compiled":
				p["compile_kwd"] = "graph"
			case "child":
				p["mom_id"] = "parent"
			case "legacy":
				delete(r, "source_doc_ids")
			}
			s, _ := fixture(t, []row{r}, []row{p})
			got, err := s.Retrieve(t.Context(), query(), nil)
			if (err != nil) != fail || len(got) > 0 {
				t.Fatalf("got %v, %v", got, err)
			}
		})
	}
}
