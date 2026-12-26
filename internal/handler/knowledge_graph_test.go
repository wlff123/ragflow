package handler

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"ragflow/internal/service"
)

func TestGraphContextDoesNotChangeOrdinaryPage(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		page                 int
		hide, block, expired bool
		reason               string
		wantChunks           int
	}{
		{name: "first", page: 1, wantChunks: 2}, {name: "later", page: 2, wantChunks: 1}, {name: "hidden", page: 1, hide: true, wantChunks: 1},
		{name: "redacted", page: 1, block: true, reason: "output_blocked", wantChunks: 1}, {name: "timeout", page: 1, expired: true, reason: "timeout", wantChunks: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := service.EmptyKnowledgeGraph("")
			g.Status = "ok"
			g.Context = "summary"
			g.Deadline = time.Now().Add(time.Second)
			if tc.expired {
				g.Deadline = time.Now().Add(-time.Second)
			}
			g.Passages = []service.GraphPassage{{Content: "evidence", DocumentKeyword: "private title"}}
			resp := &service.SearchDatasetsResponse{Total: 1, KnowledgeGraph: g, Chunks: []map[string]any{{"id": "ordinary", "similarity": 0.75}}}
			opts := &service.KnowledgeGraphOptions{Enabled: true}
			if tc.hide {
				no := false
				opts.IncludeContextChunk = &no
			}
			finalizeKnowledgeGraph(t.Context(), resp, opts, tc.page, func(_ context.Context, v any) (any, error) {
				chunk := v.(map[string]any)
				if tc.block && chunk["content"] == "evidence" {
					chunk["content"] = "redacted"
				}
				return chunk, nil
			})
			if resp.Total != 1 || len(resp.Chunks) != tc.wantChunks || resp.Chunks[tc.wantChunks-1]["id"] != "ordinary" || resp.Chunks[tc.wantChunks-1]["similarity"] != 0.75 || resp.KnowledgeGraph.Reason != tc.reason {
				t.Fatalf("resp=%+v graph=%+v", resp, resp.KnowledgeGraph)
			}
			if tc.reason != "" {
				data, _ := json.Marshal(resp.KnowledgeGraph)
				if strings.Contains(string(data), "summary") || strings.Contains(string(data), "evidence") || strings.Contains(string(data), "null") || resp.KnowledgeGraph.Status != "degraded" {
					t.Fatalf("unsafe graph: %s", data)
				}
			}
		})
	}
}

func TestRelatedPassageOutputPolicy(t *testing.T) {
	for _, block := range []string{"", "private text", "private title"} {
		g := service.EmptyKnowledgeGraph("")
		g.Status = "ok"
		g.Deadline = time.Now().Add(time.Second)
		g.RelatedPassages = []service.GraphPassage{{ID: "extra", Content: "private text", DocumentKeyword: "private title"}}
		resp := &service.SearchDatasetsResponse{KnowledgeGraph: g, Total: 1, Chunks: []map[string]any{{"id": "real"}}}
		opts := &service.KnowledgeGraphOptions{Enabled: true, IncludeRelatedPassages: true}
		finalizeKnowledgeGraph(t.Context(), resp, opts, 1, func(_ context.Context, v any) (any, error) {
			m := v.(map[string]any)
			if m["content"] == "" {
				t.Fatal("empty summary sent to filter")
			}
			if m["content"] == block {
				m["content"] = "removed"
			}
			return m, nil
		})
		if len(resp.Chunks) != 1 || resp.Chunks[0]["id"] != "real" || resp.Total != 1 {
			t.Fatal("unexpected synthetic chunk")
		}
		raw, err := json.Marshal(resp.KnowledgeGraph)
		if err != nil || strings.Contains(string(raw), `"ref"`) {
			t.Fatalf("unexpected citation: %s, %v", raw, err)
		}
		if block == "" {
			if !strings.Contains(string(raw), `"related_passages"`) || resp.KnowledgeGraph.Status != "ok" {
				t.Fatalf("missing related result: %s", raw)
			}
		} else if resp.KnowledgeGraph.Reason != "output_blocked" || strings.Contains(string(raw), "private") || strings.Contains(string(raw), "related_passages") {
			t.Fatalf("unfiltered result: %s", raw)
		}
	}
}
