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

//go:build integration

package graphretrieval

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ragflow/internal/common"
	"ragflow/internal/engine/elasticsearch"
	enginetypes "ragflow/internal/engine/types"
	"ragflow/internal/kg"
	"ragflow/internal/server/config"
)

type countingGraphEngine struct {
	*elasticsearch.Engine
	calls int
}

func (e *countingGraphEngine) Search(ctx context.Context, req *enginetypes.SearchRequest) (*enginetypes.SearchResult, error) {
	e.calls++
	return e.Engine.Search(ctx, req)
}

func isolatedES(t *testing.T) *elasticsearch.Engine {
	t.Helper()
	if common.GetEnv(common.EnvESTest) != "1" || common.GetEnv(common.EnvESHost) == "" {
		t.Skip("requires an isolated Elasticsearch")
	}
	es, err := elasticsearch.NewEngine(t.Context(), config.ElasticsearchConfig{Hosts: common.GetEnv(common.EnvESHost), Username: common.GetEnv(common.EnvESUsername), Password: common.GetEnv(common.EnvESPassword)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { es.Close() })
	return es
}

// Exercise keyword case, template isolation and row limits with synthetic
// compiled rows. IDs put unrelated templates before the actual path.
func TestDocumentGraphTemplateAndCaseES(t *testing.T) {
	es := isolatedES(t)
	ctx := t.Context()
	req := strictWalk()
	req.TenantID = "kg_test_" + uuid.NewString()
	index := corpusIndexPrefix + req.TenantID
	if err := es.CreateChunkStore(ctx, index, req.DatasetID, 0, "", ""); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := es.DropChunkStore(ctx, index, req.DatasetID); err != nil {
			t.Error(err)
		}
	}()
	var rows []map[string]any
	for _, doc := range req.DocScope {
		person, company := "Alice", "Acme"
		if doc == "b" {
			person, company = "Bob", "ACME"
		}
		chunk := "chunk-" + doc
		rows = append(rows, map[string]any{"id": chunk, "doc_id": doc, "content_with_weight": person + " joined " + company})
		for i, name := range []string{person, company} {
			e := graphTestRow("entity", doc, chunk)
			e["id"], e["name_kwd"] = fmt.Sprintf("node-%s-%d", doc, i), strings.ToLower(name)
			e["content_with_weight"] = fmt.Sprintf(`{"entity_name":%q}`, name)
			rows = append(rows, e)
		}
		edge := graphTestRow("relation", doc, chunk)
		edge["id"], edge["from_entity_kwd"], edge["to_entity_kwd"] = "edge-"+doc, person, company
		edge["content_with_weight"] = `{"predicate":"joined"}`
		rows = append(rows, edge)
	}
	for _, row := range rows {
		if row["id"] != "edge-a" && row["id"] != "node-a-1" {
			continue
		}
		for i := range neighborLimit {
			noise := maps.Clone(row)
			noise["id"], noise["compilation_template_ids"] = fmt.Sprintf("0-%v-%d", row["id"], i), []string{"other"}
			rows = append(rows, noise)
		}
	}
	if _, err := es.InsertChunks(ctx, rows, index, req.DatasetID, ""); err != nil {
		t.Fatal(err)
	}
	r := Retriever{Engine: es, Owners: map[string]string{req.DatasetID: req.TenantID}}
	got, err := r.Retrieve(ctx, req)
	if err != nil || len(got.Relations) != 2 || len(got.Passages) != 2 || got.Relations[0].ID != "edge-a" || got.Relations[1].ID != "edge-b" || got.Relations[1].Hop != 2 || got.Relations[1].Type != "joined" || req.Budget.Used > 8 {
		t.Fatalf("unexpected path: %+v, calls=%d err=%v", got, req.Budget.Used, err)
	}
}

// TestRetrieveDocumentGraphES reads two real documents compiled with the same
// graph template. It must run against an isolated ES instance, never production.
func TestRetrieveDocumentGraphES(t *testing.T) {
	if common.GetEnv("KG_TEST_DATASET") == "" {
		t.Skip("requires the two-document KG fixture in an isolated Elasticsearch")
	}
	tenant, kb := common.GetEnv("KG_TEST_TENANT"), common.GetEnv("KG_TEST_DATASET")
	docs := strings.Split(common.GetEnv("KG_TEST_DOCUMENTS"), ",")
	if tenant == "" || len(docs) != 2 || docs[0] == "" || docs[1] == "" || docs[0] == docs[1] {
		t.Fatal("expected a tenant and two distinct document IDs")
	}
	ctx := t.Context()
	es := isolatedES(t)
	counter := &countingGraphEngine{Engine: es}
	retriever := Retriever{Engine: counter, Owners: map[string]string{kb: tenant}}
	// KG_TEST_DOCUMENTS is ordered: 张三参与星河项目。 / 李四负责星河项目。
	for _, tc := range []struct {
		name  string
		scope []string
		edges int
	}{
		{"two hops", docs, 2}, {"only first document", docs[:1], 1}, {"no seed in second document", docs[1:], 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := counter.calls
			budget := &Budget{Limit: 32}
			got, err := retriever.Retrieve(ctx, Request{
				Budget: budget, TenantID: tenant,
				DatasetID: kb, DocScope: tc.scope, Query: "张三",
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("entities=%d relations=%d passages=%d searches=%d", len(got.Entities), len(got.Relations), len(got.Passages), budget.Used)
			if len(got.Relations) != tc.edges || len(got.Passages) != tc.edges || budget.Used > 8 || budget.Used != counter.calls-before {
				t.Fatal("unexpected scoped graph or query count")
			}
			for i, r := range got.Relations {
				if r.TemplateID == "" || r.Hop != i+1 || r.Type != []string{"参与", "负责"}[i] || r.From != []string{"张三", "李四"}[i] || r.To != "星河项目" || r.DocID != docs[i] {
					t.Fatalf("unexpected edge %d", i)
				}
				if !slices.ContainsFunc(got.Passages, func(p kg.Passage) bool {
					return p.DatasetID == kb && p.DocID == r.DocID && slices.Contains(r.SourceChunkIDs, p.ChunkID) && strings.Contains(p.Content, r.From+r.Type+r.To)
				}) {
					t.Fatalf("edge %d is missing its original passage", i)
				}
			}
		})
	}
}
