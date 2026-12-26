package dataset

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"go.uber.org/zap"

	"ragflow/internal/common"
	"ragflow/internal/dao"
	"ragflow/internal/engine"
	"ragflow/internal/entity"
	"ragflow/internal/kg"
	"ragflow/internal/service"
	"ragflow/internal/service/dataset/graphretrieval"
)

const (
	graphTimeout         = 1500 * time.Millisecond
	graphMaxDatasets     = 4
	graphMaxDocuments    = 4096
	graphMaxQueries      = 32
	graphMaxRelations    = 6
	graphMaxPassages     = 6
	graphMaxRelated      = 2
	graphRankedWindow    = 64
	graphOutputReserve   = 100 * time.Millisecond
	graphMaxContextRunes = 1200
)

type graphExpansion struct {
	hits   []kg.Passage
	ranked []map[string]any
}

func (d *DatasetService) retrieveGraph(parent context.Context, kbs []*entity.Knowledgebase, ids []string, question string, expansion *graphExpansion) (result *service.KnowledgeGraphResult) {
	if !common.GetEnvBool(common.EnvKnowledgeGraphRetrievalEnabled, false) {
		return service.EmptyKnowledgeGraph("disabled")
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(parent, graphTimeout)
	defer cancel()
	budget := &graphretrieval.Budget{Limit: graphMaxQueries}
	calls := 0
	var relatedQueries, incompleteNames int
	defer func() {
		if result == nil {
			return
		}
		if ctx.Err() != nil {
			result = service.EmptyKnowledgeGraph("timeout")
		}
		result.Deadline, _ = ctx.Deadline()
		common.InfoCtx(parent, "Dataset graph retrieval",
			zap.String("status", result.Status), zap.String("reason", result.Reason),
			zap.Int("walks", calls), zap.Int("queries", budget.Used),
			zap.Int("relations", len(result.Relations)), zap.Int("passages", len(result.Passages)),
			zap.Int("related_queries", relatedQueries), zap.Int("incomplete_name_lookups", incompleteNames),
			zap.Int("related_passages", len(result.RelatedPassages)), zap.Duration("elapsed", time.Since(start)))
	}()

	// Query only the ownership/status columns, never full document payloads.
	owners := make(map[string]string, len(kbs))
	for _, kb := range kbs {
		owners[kb.ID] = kb.TenantID
	}
	scope, err := d.graphScope(ctx, owners, ids)
	if err != nil {
		return service.EmptyKnowledgeGraph(graphFailure(err))
	}
	if len(scope) == 0 {
		return service.EmptyKnowledgeGraph("")
	}
	if engine.Type(d.docEngine) != engine.EngineElasticsearch {
		return service.EmptyKnowledgeGraph("engine_error")
	}
	retriever := graphretrieval.Retriever{Engine: d.docEngine, Owners: owners}
	var candidates [][]graphCandidate
	var scopes []graphretrieval.Request
	var single graphretrieval.Result
	for _, kb := range kbs {
		docs := scope[kb.ID]
		if len(docs) == 0 {
			continue
		}
		delete(scope, kb.ID) // repeated dataset IDs must not replay a walk
		if ctx.Err() != nil {
			return service.EmptyKnowledgeGraph("timeout")
		}
		calls++
		req := graphretrieval.Request{
			TenantID: kb.TenantID, DatasetID: kb.ID, DocScope: docs, Query: question,
			Budget: budget, Language: entity.KnowledgebasesLanguage([]*entity.Knowledgebase{kb}),
		}
		walk, err := retriever.Retrieve(ctx, req)
		if err != nil {
			return service.EmptyKnowledgeGraph(graphFailure(err))
		}
		candidates = append(candidates, graphCandidates(kb.ID, docs, walk))
		if expansion != nil {
			scopes = append(scopes, req)
			single = walk
		}
	}
	g, first := assembleGraph(candidates)
	if len(scopes) > 0 {
		before := budget.Used
		incompleteNames = addRelatedPassages(ctx, retriever, scopes, expansion.hits, g)
		if deadline, _ := ctx.Deadline(); time.Until(deadline) > graphOutputReserve {
			expansion.addRankedPassage(question, scopes, first, g)
			// Do not arbitrate identities across independently scoped walks.
			if len(scopes) == 1 && g.Status == "ok" && len(g.RelatedPassages) < graphMaxRelated {
				optional, stop := context.WithDeadline(ctx, deadline.Add(-graphOutputReserve))
				defer stop()
				extra := retriever.PathPassages(optional, scopes[0], single, graphretrieval.PathInput{
					Hits: expansion.hits, Ranked: expansion.ranked, Related: graphSources(g.RelatedPassages), Limit: graphMaxRelated,
				})
				for _, p := range extra {
					g.RelatedPassages = append(g.RelatedPassages, graphPassage(p))
				}
			}
		}
		relatedQueries = budget.Used - before
	}
	return g
}

func graphFailure(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, graphretrieval.ErrInvalidScope):
		return "scope_unresolved"
	case errors.Is(err, graphretrieval.ErrBudget):
		return "budget_exceeded"
	default:
		return "engine_error"
	}
}

func (d *DatasetService) graphScope(ctx context.Context, owners map[string]string, ids []string) (map[string][]string, error) {
	unique := make([]string, 0, min(len(ids), graphMaxDatasets*graphMaxDocuments))
	seen := make(map[string]bool)
	for _, id := range ids {
		_, dataset := owners[id]
		if strings.TrimSpace(id) == "" || dataset || id == service.NoMatchDocIDSentinel || seen[id] {
			continue
		}
		seen[id] = true
		unique = append(unique, id)
		if len(unique) > graphMaxDatasets*graphMaxDocuments {
			return nil, graphretrieval.ErrBudget
		}
	}
	if len(unique) == 0 {
		return nil, nil
	}
	if dao.DB == nil || d.documentDAO == nil {
		return nil, graphretrieval.ErrInvalidScope
	}
	docs, err := d.documentDAO.GetByIDs(ctx, dao.DB.Select("id", "kb_id", "status"), unique)
	if err != nil {
		return nil, graphretrieval.ErrInvalidScope
	}
	scope := make(map[string][]string)
	for _, doc := range docs {
		if doc.Status == nil || *doc.Status != string(entity.StatusValid) {
			continue
		}
		if !seen[doc.ID] || doc.KbID == "" || strings.TrimSpace(owners[doc.KbID]) == "" {
			return nil, graphretrieval.ErrInvalidScope
		}
		scope[doc.KbID] = append(scope[doc.KbID], doc.ID)
		if len(scope) > graphMaxDatasets || len(scope[doc.KbID]) > graphMaxDocuments {
			return nil, graphretrieval.ErrBudget
		}
	}
	return scope, nil
}

func wantsRelatedPassages(options *service.KnowledgeGraphOptions, page int) bool {
	return page == 1 && options != nil && options.Enabled && options.IncludeRelatedPassages
}

func relatedSeeds(chunks []map[string]any) []kg.Passage {
	hits := make([]kg.Passage, 0, len(chunks))
	for _, c := range chunks {
		kb, _ := c["kb_id"].(string)
		doc, _ := c["doc_id"].(string)
		id, _ := c["chunk_id"].(string)
		content, _ := c["content_with_weight"].(string)
		if kb != "" && doc != "" && id != "" {
			hits = append(hits, kg.Passage{DatasetID: kb, DocID: doc, ChunkID: id, Content: content})
		}
	}
	return hits
}

// Use only first hops that survived the citation and summary limits. Preserve
// the existing cross-document results and spend at most one remaining slot.
func (x *graphExpansion) addRankedPassage(question string, scopes []graphretrieval.Request, first []graphCandidate, g *service.KnowledgeGraphResult) {
	if len(x.ranked) == 0 || len(first) == 0 || len(g.RelatedPassages) >= graphMaxRelated {
		return
	}
	var links []graphretrieval.CitedLink
	for _, edge := range first {
		// graphCandidates binds all sources of an edge to one document.
		source := edge.sources[0]
		for _, scope := range scopes {
			if scope.DatasetID == source.DatasetID && slices.Contains(scope.DocScope, source.DocumentID) {
				links = append(links, graphretrieval.CitedLink{TenantID: scope.TenantID, DatasetID: source.DatasetID, DocID: source.DocumentID,
					TemplateID: edge.from.TemplateID, From: edge.from.Name, To: edge.to.Name, Type: edge.kind})
			}
		}
	}
	seen := slices.Concat(x.hits, graphSources(g.Passages), graphSources(g.RelatedPassages))
	if p, ok := graphretrieval.RankedRelatedPassage(question, links, x.ranked, seen); ok {
		g.RelatedPassages = append(g.RelatedPassages, graphPassage(p))
	}
}

// Complete every relation walk before spending any of the remaining budget
// on optional excerpts. Leave time for the handler's output checks.
// Return the number of datasets whose name lookup could not establish uniqueness.
func addRelatedPassages(ctx context.Context, retriever graphretrieval.Retriever, scopes []graphretrieval.Request, hits []kg.Passage, g *service.KnowledgeGraphResult) int {
	incompleteNames := 0
	deadline, _ := ctx.Deadline()
	ctx, cancel := context.WithDeadline(ctx, deadline.Add(-graphOutputReserve))
	defer cancel()
	var groups [][]kg.Passage
	for _, req := range scopes {
		if ctx.Err() != nil || req.Budget.Limit-req.Budget.Used < 3 {
			break
		}
		kb := req.DatasetID
		var graph graphretrieval.Result
		for _, e := range g.Entities {
			if e.DatasetID == kb {
				graph.Entities = append(graph.Entities, kg.Entity{TemplateID: e.TemplateID, Name: e.Name, Type: e.Type})
			}
		}
		for _, p := range g.Passages {
			if p.DatasetID == kb {
				graph.Passages = append(graph.Passages, kg.Passage{DocID: p.DocumentID, ChunkID: p.ID})
			}
		}
		passages, err := retriever.RelatedPassages(ctx, req, hits, graph)
		if errors.Is(err, graphretrieval.ErrIncompleteNames) {
			incompleteNames++
			continue
		}
		if err != nil {
			common.Warn("Related graph passages skipped", zap.String("reason", graphFailure(err)))
			continue
		}
		if len(passages) > 0 {
			groups = append(groups, passages)
			// Each group contributes one result before any group gets a second.
			if len(groups) == graphMaxRelated {
				break
			}
		}
	}
	for rank := 0; rank < graphMaxRelated; rank++ {
		for _, group := range groups {
			if rank >= len(group) {
				continue
			}
			p := group[rank]
			g.RelatedPassages = append(g.RelatedPassages, graphPassage(p))
			g.Status = "ok"
			if len(g.RelatedPassages) == graphMaxRelated {
				return incompleteNames
			}
		}
	}
	return incompleteNames
}
