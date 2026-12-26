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
	"sort"
	"strings"
	"sync"

	"ragflow/internal/common"
	"ragflow/internal/engine"
	enginetypes "ragflow/internal/engine/types"
	"ragflow/internal/kg"
)

// Knowledge-graph walk backing the graph_explore tool: seed entity rows for
// the query, hop out over relation rows, and hand the subgraph plus the
// source passages behind it back to the model.
//
// The walk never calls a chat model. In this ReAct loop the model is already
// the judge of its own evidence, a tool holds no chat model, and an
// answer-only result would strip the passages the answer has to cite. The
// walk therefore always returns the subgraph and its passages.

// Error returned when no KgService was installed at boot.
var ErrKgServiceMissing = errors.New(
	"kg service not registered — call agentic_rag.SetKgService(...) at boot",
)

// Kg row scopes and walk limits, mirroring the harness constants.
const (
	kgScopeDoc = "doc"

	kgSeeds       = 2   // top-N entities matched directly to the question
	kgSeedPool    = 64  // candidate rows before choosing the starting vertices
	kgSeedSim     = 0.8 // dense seed similarity floor
	kgHops        = 2   // relation hops out from the seeds
	kgNeighbors   = 128 // cap on neighbour entity rows resolved per hop
	kgRelLimit    = 32  // relation row limit per direction
	kgMaxPassages = 6   // source passages returned per walk

	kgOutlineMaxDocs  = 3 // documents per outline call
	kgOutlineRowsEach = 1 // a document has exactly one `graph` row
	// kgOutlineMaxEntities / kgOutlineMaxRelations bound the skeleton to what
	// the model can actually use: the hubs. An outline enters the ReAct
	// transcript and is re-sent on EVERY later turn, so a 60-entity dump costs
	// more than the deep read it was meant to replace. The mention-count sort
	// already puts the useful entities first, so cutting the tail is free.
	kgOutlineMaxEntities  = 15
	kgOutlineMaxRelations = 20
)

// KgExploreRequest is one graph walk request. DatasetIDs is the conversation's
// server-bound scope; DocScope, when non-empty, pins the walk to those docs.
type KgExploreRequest struct {
	TenantID   string
	DatasetIDs []string
	DocScope   []string
	Query      string
}

// KgExploreResult is the walk output: the seeded + hopped subgraph and the
// passages behind it, in first-seen order.
type KgExploreResult struct {
	Entities  []kg.Entity
	Relations []kg.Relation
	Passages  []kg.Passage
	// GraphAbsent is true ONLY when the bound scope provably holds no compiled
	// entity rows at all - a dataset-level fact that does not change within a
	// conversation, which is what lets the tool disable itself. An empty walk
	// with GraphAbsent false is a query-level miss (the graph exists but this
	// query seeded nothing) or an infrastructure failure: neither may disable
	// the tool, because a better-phrased query may still hit.
	GraphAbsent bool
}

// KgService walks the compiled knowledge graph. The tools resolve it per call
// so the server can install the engine-backed adapter at boot.
type KgService interface {
	Explore(ctx context.Context, req KgExploreRequest) (KgExploreResult, error)
	DocOutline(ctx context.Context, req KgDocOutlineRequest) (KgExploreResult, error)
}

var (
	kgServiceMu   sync.RWMutex
	kgServiceImpl KgService = stubKgService{}
)

// SetKgService installs the graph-walk service. nil restores the stub.
func SetKgService(svc KgService) {
	kgServiceMu.Lock()
	defer kgServiceMu.Unlock()
	if svc == nil {
		kgServiceImpl = stubKgService{}
		return
	}
	kgServiceImpl = svc
}

// GetKgService returns the installed graph-walk service (a failing stub when
// none was installed).
func GetKgService() KgService {
	kgServiceMu.RLock()
	defer kgServiceMu.RUnlock()
	return kgServiceImpl
}

type stubKgService struct{}

func (stubKgService) Explore(context.Context, KgExploreRequest) (KgExploreResult, error) {
	return KgExploreResult{}, ErrKgServiceMissing
}

func (stubKgService) DocOutline(context.Context, KgDocOutlineRequest) (KgExploreResult, error) {
	return KgExploreResult{}, ErrKgServiceMissing
}

// KgAdapter walks the compiled graph rows through the document engine. It is
// stateless and safe to share across goroutines.
type KgAdapter struct {
	docEngine engine.DocEngine
	// seedEncoder embeds the query for the dense seed search. nil (or a nil
	// vector) degrades the seed search to a keyword match on the entity rows,
	// so the walk still works on a deployment without a tenant embedder.
	seedEncoder func(ctx context.Context, tenantID, text string) []float64
}

// NewKgAdapter wraps a doc engine behind the KgService interface.
func NewKgAdapter(docEngine engine.DocEngine) *KgAdapter {
	return &KgAdapter{docEngine: docEngine}
}

// SetSeedEncoder installs the query-side embedder used by the dense seed
// search. Pass nil to fall back to keyword seeding.
func (a *KgAdapter) SetSeedEncoder(fn func(ctx context.Context, tenantID, text string) []float64) {
	if a == nil {
		return
	}
	a.seedEncoder = fn
}

// Explore seeds entities for the query, hops kgHops out over their relations,
// and returns the subgraph with the passages behind it.
func (a *KgAdapter) Explore(ctx context.Context, req KgExploreRequest) (KgExploreResult, error) {
	empty := KgExploreResult{}
	if a == nil || a.docEngine == nil {
		return empty, ErrKgServiceMissing
	}
	query := strings.TrimSpace(req.Query)
	datasetIDs := nonEmptyStrings(req.DatasetIDs)
	if query == "" || len(datasetIDs) == 0 {
		return empty, nil
	}

	docs := nonEmptyStrings(req.DocScope)
	tenants := DatasetTenants(ctx, datasetIDs)
	seedVecs := make(map[string][]float64, len(tenants))
	var entities []kg.Entity
	var relations []kg.Relation
	// Unscoped walks include both compacted and document rows.
	scopeKwd := ""
	if len(docs) > 0 {
		scopeKwd = kgScopeDoc
	}
	seen := make(map[string]bool)
	for _, kbID := range datasetIDs {
		if seen[kbID] {
			continue
		}
		seen[kbID] = true
		tenantID := tenants[kbID]
		if tenantID == "" {
			tenantID = req.TenantID
		}
		if _, ok := seedVecs[tenantID]; !ok {
			seedVecs[tenantID] = a.seedVector(ctx, tenantID, query)
		}
		reader := agentGraph{adapter: a, scope: kg.Scope{
			IndexNames: IndexNamesFor(ctx, []string{kbID}),
			DatasetID:  kbID, Documents: docs, RowScope: scopeKwd,
		}}
		walk, err := kg.Walk(ctx, reader, reader.seeds(ctx, query, seedVecs[tenantID]), kgHops)
		if err != nil {
			return empty, err
		}
		entities = append(entities, walk.Entities...)
		relations = append(relations, walk.Relations...)
	}

	if len(entities) == 0 && len(relations) == 0 {
		// A doc-scoped walk (the model passed doc_scope) can only ever prove
		// that THOSE documents hold no entity row - it says nothing about the
		// dataset, so it must not report a dataset-level absence: that would
		// disable graph_explore for the whole conversation on a single scoped
		// miss. Report a plain empty result instead, which the tool treats as a
		// query miss.
		if len(docs) > 0 {
			return empty, nil
		}
		// An unscoped empty walk is still ambiguous: the dataset may hold a
		// graph that this query seeded nothing from, or no compiled graph at
		// all. Probe the entity rows to tell them apart - and propagate a probe
		// failure rather than misreading an infrastructure error as "no graph".
		// Only a probe that succeeded and found nothing is a dataset-level
		// absence.
		for _, kbID := range datasetIDs {
			has, probeErr := a.graphRowsExist(ctx, kbID)
			if probeErr != nil {
				return empty, probeErr
			}
			if has {
				return empty, nil
			}
		}
		return KgExploreResult{GraphAbsent: true}, nil
	}
	return KgExploreResult{
		Entities: entities, Relations: relations,
		Passages: a.evidencePassages(ctx, datasetIDs, entities, relations),
	}, nil
}

// seedVector encodes the query for the dense seed search. A nil result (no
// encoder, or an encoding failure) sends the caller to the keyword fallback.
func (a *KgAdapter) seedVector(ctx context.Context, tenantID, text string) []float64 {
	if a.seedEncoder == nil {
		return nil
	}
	defer func() {
		// A misconfigured embedding service must degrade to keyword seeding,
		// never take the turn down.
		_ = recover()
	}()
	vec := a.seedEncoder(ctx, tenantID, text)
	if len(vec) == 0 {
		return nil
	}
	return vec
}

// agentGraph keeps the tool's best-effort reads, mention-based seed order
// and per-hop deduplication separate from the shared traversal.
type agentGraph struct {
	adapter *KgAdapter
	scope   kg.Scope
}

func (a *KgAdapter) rows(ctx context.Context, req *enginetypes.SearchRequest) []map[string]any {
	res, err := a.docEngine.Search(ctx, req)
	if err != nil || res == nil {
		return nil
	}
	return res.Chunks
}

func agentEntities(rows []map[string]any) []kg.Entity {
	var out []kg.Entity
	for _, row := range rows {
		if e, ok := kg.ParseEntity(row); ok {
			out = append(out, e)
		}
	}
	return out
}

func (a agentGraph) seeds(ctx context.Context, text string, vec []float64) []kg.Entity {
	req := a.scope.Rows("entity", kgSeeds, nil)
	req.OrderBy = &enginetypes.OrderByExpr{}
	req.OrderBy.Desc("mention_count_int")
	if len(vec) > 0 {
		req.Limit = kgSeedPool
		req.MatchExprs = []any{&enginetypes.MatchDenseExpr{
			VectorColumnName: common.VectorColumnName(len(vec)),
			EmbeddingData:    vec, EmbeddingDataType: "float", DistanceType: "cosine",
			TopN: kgSeedPool, ExtraOptions: map[string]any{"similarity": kgSeedSim},
		}}
		return agentEntities(kgTopMentionCount(a.adapter.rows(ctx, req), kgSeeds))
	}
	req.MatchExprs = []any{&enginetypes.MatchTextExpr{
		Fields: []string{"content_ltks", "content_sm_ltks"}, MatchingText: text, TopN: kgSeedPool,
	}}
	return agentEntities(a.adapter.rows(ctx, req))
}

func (a agentGraph) Relations(ctx context.Context, frontier kg.Frontier, _ int) ([]kg.Relation, error) {
	seen := make(map[string]bool)
	var edges []kg.Relation
	for _, q := range a.scope.Incident(frontier, kgRelLimit) {
		for _, row := range a.adapter.rows(ctx, q) {
			edge, _, ok := kg.ParseRelation(row)
			if !ok {
				continue
			}
			key := edge.ID
			if key == "" {
				key = edge.From + "|" + edge.To + "|" + edge.Type
			}
			if !seen[key] {
				seen[key] = true
				edges = append(edges, edge)
			}
		}
	}
	return edges, nil
}

func (a agentGraph) Neighbors(ctx context.Context, names kg.Frontier) ([]kg.Entity, error) {
	req := a.scope.Rows("entity", min(len(names), kgNeighbors), names.Filter("name_kwd"))
	return agentEntities(a.adapter.rows(ctx, req)), nil
}

// graphRowsExist must propagate engine errors: a transient failure must not
// disable the agent tool for the rest of the conversation.
func (a *KgAdapter) graphRowsExist(ctx context.Context, kbID string) (bool, error) {
	scope := kg.Scope{IndexNames: IndexNamesFor(ctx, []string{kbID}), DatasetID: kbID}
	q := scope.Rows("entity", 1, nil)
	q.SelectFields = []string{"id"}
	res, err := a.docEngine.Search(ctx, q)
	if err != nil {
		return false, err
	}
	return res != nil && len(res.Chunks) > 0, nil
}

// evidencePassages loads the source chunks behind the subgraph, in first-seen
// doc order, capped at kgMaxPassages.
func (a *KgAdapter) evidencePassages(ctx context.Context, datasetIDs []string, entities []kg.Entity, relations []kg.Relation) []kg.Passage {
	type evidence struct {
		docID string
		ids   []string
	}
	var groups []evidence
	index := map[string]int{}
	seen := map[string]bool{}
	add := func(docID string, ids []string) {
		for _, chunkID := range ids {
			if chunkID == "" {
				continue
			}
			key := docID + "|" + chunkID
			if seen[key] {
				continue
			}
			seen[key] = true
			i, ok := index[docID]
			if !ok {
				i = len(groups)
				index[docID] = i
				groups = append(groups, evidence{docID: docID})
			}
			groups[i].ids = append(groups[i].ids, chunkID)
		}
	}
	for _, e := range entities {
		add(e.DocID, e.SourceChunkIDs)
	}
	for _, r := range relations {
		add(r.DocID, r.SourceChunkIDs)
	}

	out := make([]kg.Passage, 0, kgMaxPassages)
	for _, group := range groups {
		if len(out) >= kgMaxPassages {
			break
		}
		remaining := kgMaxPassages - len(out)
		out = append(out, a.loadPassages(ctx, datasetIDs, group.ids, remaining)...)
	}
	return out
}

// loadPassages reads the given chunk ids back from the bound datasets' indexes.
func (a *KgAdapter) loadPassages(ctx context.Context, datasetIDs, chunkIDs []string, limit int) []kg.Passage {
	chunkIDs = nonEmptyStrings(chunkIDs)
	if len(chunkIDs) == 0 || limit <= 0 {
		return nil
	}
	if len(chunkIDs) > limit {
		chunkIDs = chunkIDs[:limit]
	}
	return kg.Passages(a.rows(ctx, kg.Sources(IndexNamesFor(ctx, datasetIDs), datasetIDs, chunkIDs)))
}

// kgTopMentionCount re-ranks rows by mention_count desc and returns the top N.
func kgTopMentionCount(rows []map[string]interface{}, topN int) []map[string]interface{} {
	sort.SliceStable(rows, func(i, j int) bool {
		return kg.MentionCount(rows[i]) > kg.MentionCount(rows[j])
	})
	if len(rows) > topN {
		rows = rows[:topN]
	}
	return rows
}

// KgDocOutlineRequest asks for the per-document graph panorama. DocIDs are the
// documents whose outline the caller wants.
type KgDocOutlineRequest struct {
	TenantID   string
	DatasetIDs []string
	DocIDs     []string
}

// DocOutline returns each document's compiled graph in one shot. Every document
// the compiler processed carries a single `graph` row holding all of its
// entities and relations together, so the caller gets the whole skeleton of a
// long document for the price of one fetch instead of scanning it chunk by
// chunk. Entities are returned in descending mention order - the hubs first.
func (a *KgAdapter) DocOutline(ctx context.Context, req KgDocOutlineRequest) (KgExploreResult, error) {
	empty := KgExploreResult{}
	if a == nil || a.docEngine == nil {
		return empty, ErrKgServiceMissing
	}
	docIDs := nonEmptyStrings(req.DocIDs)
	datasetIDs := nonEmptyStrings(req.DatasetIDs)
	if len(docIDs) == 0 || len(datasetIDs) == 0 {
		return empty, nil
	}
	if len(docIDs) > kgOutlineMaxDocs {
		docIDs = docIDs[:kgOutlineMaxDocs]
	}

	var entities []kg.Entity
	var relations []kg.Relation
	seenNames := map[string]bool{}
	seenRel := map[string]bool{}
	collectEntities := func(list []kg.Entity) {
		for _, e := range list {
			key := strings.ToLower(e.Name)
			if key == "" || seenNames[key] {
				continue
			}
			seenNames[key] = true
			entities = append(entities, e)
		}
	}
	collectRelations := func(list []kg.Relation) {
		for _, r := range list {
			key := r.From + "|" + r.To + "|" + r.Type
			if seenRel[key] {
				continue
			}
			seenRel[key] = true
			relations = append(relations, r)
		}
	}
	// outlined tracks which of the requested documents actually carry a `graph`
	// panorama row: the compiler writes exactly one per processed document, but
	// a document it never processed has none at all.
	outlined := map[string]bool{}
	scope := func(kbID string, docs []string) kg.Scope {
		return kg.Scope{IndexNames: IndexNamesFor(ctx, []string{kbID}), DatasetID: kbID, Documents: docs}
	}
	absent := true
	for _, kbID := range datasetIDs {
		rows := a.rows(ctx, scope(kbID, docIDs).Rows("graph", kgOutlineMaxDocs*kgOutlineRowsEach, nil))
		if len(rows) > 0 {
			absent = false
		}
		for _, row := range rows {
			if id, _ := row["doc_id"].(string); id != "" {
				outlined[id] = true
			}
			ents, rels := kg.ParseGraphRow(row)
			collectEntities(ents)
			collectRelations(rels)
		}
	}

	// Fallback for documents with no `graph` row. Such a document still carries
	// its own entity and relation rows, and returning the caller an empty
	// outline reads to the agent as "this document has no compiled knowledge" -
	// which is wrong and sends it to the text tools for a skeleton that exists.
	var fallbackDocs []string
	for _, id := range docIDs {
		if id != "" && !outlined[id] {
			fallbackDocs = append(fallbackDocs, id)
		}
	}
	for _, kbID := range datasetIDs {
		if len(fallbackDocs) == 0 {
			break
		}
		for _, kind := range []string{"entity", "relation"} {
			limit := kgOutlineMaxEntities
			if kind == "relation" {
				limit = kgOutlineMaxRelations
			}
			q := scope(kbID, fallbackDocs).Rows(kind, limit, nil)
			q.OrderBy = &enginetypes.OrderByExpr{}
			q.OrderBy.Desc("mention_count_int")
			rows := a.rows(ctx, q)
			if len(rows) == 0 {
				continue
			}
			absent = false
			for _, row := range rows {
				if kind == "entity" {
					if e, ok := kg.ParseEntity(row); ok {
						collectEntities([]kg.Entity{e})
					}
					continue
				}
				if r, _, ok := kg.ParseRelation(row); ok {
					collectRelations([]kg.Relation{r})
				}
			}
		}
	}

	// `absent` so far only says that THESE documents yielded nothing, which is a
	// document-scoped miss - not the dataset-level fact GraphAbsent carries (see
	// the KgExploreResult contract). The distinction decides whether the tool
	// disables itself for the conversation, so a scoped miss must not claim it:
	// one unprocessed document, or a transient engine failure (rows
	// reports a failed read as no rows), would otherwise turn graph_doc_outline
	// off until the TTL expires - and the renderKgDocOutline branch that
	// explains "these documents carry no compiled graph row" could never be
	// reached. Probe the datasets exactly as Explore does: propagate a probe
	// failure instead of reading an infrastructure error as "no graph", let any
	// dataset that does carry compiled rows turn this into a scoped miss, and
	// report the absence only when every probe succeeded and found nothing.
	if absent {
		for _, kbID := range datasetIDs {
			has, probeErr := a.graphRowsExist(ctx, kbID)
			if probeErr != nil {
				return empty, probeErr
			}
			if has {
				absent = false
				break
			}
		}
	}

	// Mention count is the only centrality signal the panorama carries, and the
	// caller reads a bounded payload: sort so the hubs survive the cap.
	sort.SliceStable(entities, func(i, j int) bool {
		return entities[i].MentionCount > entities[j].MentionCount
	})
	if len(entities) > kgOutlineMaxEntities {
		entities = entities[:kgOutlineMaxEntities]
	}
	if len(relations) > kgOutlineMaxRelations {
		relations = relations[:kgOutlineMaxRelations]
	}

	passages := a.evidencePassages(ctx, datasetIDs, entities, relations)
	return KgExploreResult{
		Entities:    entities,
		Relations:   relations,
		Passages:    passages,
		GraphAbsent: absent,
	}, nil
}
