package nlp

import (
	"encoding/json"
	"strings"
	"testing"

	"ragflow/internal/dao"
)

func TestOrdinaryHitsClassifiedBeforeProjection(t *testing.T) {
	newRetrievalTestDB(t, "doc-1")
	old := globalQueryBuilder
	globalQueryBuilder = NewQueryBuilder()
	defer func() { globalQueryBuilder = old }()
	eng := &retrievalCountEngine{}
	for field, value := range map[string]string{"compile_kwd": "graph", "type_kwd": "entity", "compilation_template_kind_kwd": "wiki", "knowledge_graph_kwd": "relation", "docnm_kwd": "ordinary"} {
		eng.rows = append(eng.rows, map[string]any{"id": field, "doc_id": "doc-1", "kb_id": "kb", "content_ltks": "alpha", "content_with_weight": "alpha", "_score": 0.9, field: value})
	}
	svc := NewRetrievalService(eng, &dao.DocumentDAO{})
	threshold, weight, aggs := 0.0, 1.0, false
	for _, limit := range []int{0, 64} {
		res, err := svc.Retrieval(t.Context(), &RetrievalRequest{Question: "alpha", TenantIDs: []string{"tenant-1"}, Page: 1, PageSize: 5,
			SimilarityThreshold: &threshold, VectorSimilarityWeight: &weight, Aggs: &aggs, RankedSourceLimit: limit})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Chunks) != 5 || (limit == 0 && res.OrdinaryHits != nil) || (limit > 0 && (len(res.OrdinaryHits) != 1 || res.OrdinaryHits[0]["chunk_id"] != "docnm_kwd")) {
			t.Fatalf("limit=%d: hits=%v ordinary=%v", limit, res.Chunks, res.OrdinaryHits)
		}
		for _, chunk := range res.Chunks {
			if chunk["type_kwd"] != nil || chunk["compilation_template_kind_kwd"] != nil {
				t.Fatal("private fields leaked into API")
			}
		}
	}
}

func TestRankedSourceProjectionKeepsOrderAndProvenancePrivate(t *testing.T) {
	result := &RetrievalSearchResult{IDs: []string{"a", "b", "dup", "dup", "wrong"}, Chunks: []map[string]any{
		{"id": "a"}, {"id": "b", "_index": "ragflow_owner", "source_doc_ids": []any{"doc"}, "q_2_vec": []float64{1, 2}, "content_with_weight": "private"},
		{"id": "dup"}, {"id": "dup"}, {"id": "mismatch"},
	}}
	order := []idxScore{{idx: 2}, {idx: 1}, {idx: 0}, {idx: 3}, {idx: 4}, {idx: 5}, {idx: -1}}
	rows := rankedSourceRows(result, order)
	if len(rows) != 2 || rows[0]["id"] != "b" || rows[1]["id"] != "a" || rows[0]["_index"] != "ragflow_owner" || rows[0]["q_2_vec"] != nil {
		t.Fatalf("unexpected projection: %v", rows)
	}
	if ids, ok := rows[0]["source_doc_ids"].([]any); !ok || len(ids) != 1 || ids[0] != "doc" {
		t.Fatal("lost raw ownership metadata")
	}
	data, err := json.Marshal(RetrievalResult{RankedSources: rows})
	if err != nil || strings.Contains(string(data), "private") || strings.Contains(string(data), "RankedSources") {
		t.Fatalf("candidate leak: %s, %v", data, err)
	}
	result.Chunks = result.Chunks[:4]
	if rankedSourceRows(result, order) != nil {
		t.Fatal("accepted misaligned raw hits")
	}
}
