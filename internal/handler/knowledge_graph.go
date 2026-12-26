package handler

import (
	"context"
	"maps"
	"slices"

	"ragflow/internal/service"
)

// Use the chunk policy independently of the normal page. Reject the entire
// graph on a redaction: the same fact may also appear in a name or summary.
func finalizeKnowledgeGraph(parent context.Context, resp *service.SearchDatasetsResponse, options *service.KnowledgeGraphOptions, page int, filter func(context.Context, any) (any, error)) {
	g := resp.KnowledgeGraph
	if g.Status != "ok" {
		return
	}
	ctx, cancel := context.WithDeadline(parent, g.Deadline)
	defer cancel()
	allowed := func(chunk map[string]any) bool {
		if ctx.Err() != nil || filter == nil {
			return false
		}
		checked, err := filter(ctx, maps.Clone(chunk))
		filtered, ok := checked.(map[string]any)
		return err == nil && ok && maps.Equal(chunk, filtered)
	}
	summary := map[string]any{"id": "kg:context", "chunk_type": "knowledge_graph", "dataset_id": "", "document_id": "", "content": g.Context}
	ok := g.Context == "" || allowed(summary)
	for _, p := range slices.Concat(g.Passages, g.RelatedPassages) {
		ok = ok && allowed(map[string]any{
			"id": p.ID, "document_id": p.DocumentID, "dataset_id": p.DatasetID,
			"document_keyword": p.DocumentKeyword, "content": p.Content,
		})
		if p.DocumentKeyword != "" {
			ok = ok && allowed(map[string]any{"content": p.DocumentKeyword})
		}
	}
	for _, e := range g.Entities {
		ok = ok && allowed(map[string]any{"dataset_id": e.DatasetID, "content": e.Name + "\n" + e.Type})
	}
	for _, r := range g.Relations {
		ok = ok && allowed(map[string]any{"content": r.Type})
	}
	switch {
	case ctx.Err() != nil:
		resp.KnowledgeGraph = service.EmptyKnowledgeGraph("timeout")
	case !ok:
		resp.KnowledgeGraph = service.EmptyKnowledgeGraph("output_blocked")
	case g.Context != "" && page == 1 && options != nil && options.Enabled && (options.IncludeContextChunk == nil || *options.IncludeContextChunk):
		resp.Chunks = append([]map[string]any{summary}, resp.Chunks...)
	}
}
