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

// Package graphretrieval selects and ranks document graph evidence for
// dataset retrieval. It has no dependency on the Agent tool registry.
package graphretrieval

import (
	"context"
	"errors"
	"slices"
	"strings"

	"ragflow/internal/engine"
	enginetypes "ragflow/internal/engine/types"
	"ragflow/internal/kg"
)

const (
	documentScope     = "doc"
	corpusIndexPrefix = "ragflow_"
	seedLimit         = 2
	seedPool          = 64
	hopLimit          = 2
	relationLimit     = 32
	neighborLimit     = 128
	passageLimit      = 6
)

// Retriever is scoped to a single retrieval request. Owners comes from the
// authorized knowledge bases, not from the caller's tenant or Agent context.
type Retriever struct {
	Engine engine.DocEngine
	Owners map[string]string
}

// Request always names exactly one dataset. Empty scope is never a wildcard.
type Request struct {
	TenantID  string
	DatasetID string
	DocScope  []string
	Query     string
	Language  string
	Budget    *Budget
}

type Result struct {
	Entities  []kg.Entity
	Relations []kg.Relation
	Passages  []kg.Passage
}

// Retrieve ranks paths before allocating citation slots. The optional
// expansion happens only after the dataset service has merged all walks.
func (r Retriever) Retrieve(ctx context.Context, req Request) (Result, error) {
	rd, err := r.reader(req)
	if err != nil {
		return Result{}, err
	}
	query := strings.TrimSpace(req.Query)
	keywords := kgKeywordQuery(query, req.Language)
	if keywords == "" {
		return Result{}, nil
	}
	q := rd.scope.Rows("entity", seedPool, nil)
	q.MatchExprs = []any{&enginetypes.MatchTextExpr{
		Fields: []string{"content_ltks", "content_sm_ltks", "name_kwd"}, MatchingText: keywords, TopN: seedPool,
	}}
	matches, err := rd.compiled(ctx, q)
	if err != nil {
		return Result{}, err
	}
	seeds := documentSeeds(query, matches.Chunks)
	walk, err := kg.Walk(ctx, rd, seeds, hopLimit)
	if err != nil {
		return Result{}, err
	}
	labelPath := rankDocumentRelations(query, walk.Seeds, walk.Relations)
	passages, err := rd.evidence(ctx, walk.Relations)
	if err != nil {
		return Result{}, err
	}
	if !labelPath && len(walk.Seeds) == 1 && len(passages) > 0 {
		promoteDocumentPath(query, walk.Seeds, walk.Relations, passages)
	}
	return Result{Entities: walk.Entities, Relations: walk.Relations, Passages: passages}, nil
}

type reader struct {
	scope   kg.Scope
	allowed map[string]bool
	engine  engine.DocEngine
	budget  *Budget
	seen    map[edgeKey]bool
}

func (r Retriever) reader(req Request) (*reader, error) {
	if r.Engine == nil {
		return nil, errors.New("graph retrieval requires a document engine")
	}
	if req.Budget == nil || strings.TrimSpace(req.DatasetID) == "" || strings.TrimSpace(req.TenantID) == "" ||
		r.Owners[req.DatasetID] != req.TenantID || len(req.DocScope) == 0 {
		return nil, ErrInvalidScope
	}
	allowed := make(map[string]bool, len(req.DocScope))
	for _, id := range req.DocScope {
		if strings.TrimSpace(id) == "" || id == req.DatasetID {
			return nil, ErrInvalidScope
		}
		allowed[id] = true
	}
	scope := kg.Scope{
		IndexNames: []string{corpusIndexPrefix + req.TenantID}, DatasetID: req.DatasetID,
		Documents: req.DocScope, RowScope: documentScope,
	}
	return &reader{scope: scope, allowed: allowed, engine: r.Engine, budget: req.Budget, seen: make(map[edgeKey]bool)}, nil
}

func (r *reader) search(ctx context.Context, q *enginetypes.SearchRequest) (*enginetypes.SearchResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r.budget.Used >= r.budget.Limit {
		return nil, ErrBudget
	}
	r.budget.Used++
	q.RequireComplete = true
	q.OmitQueryLog = true
	result, err := r.engine.Search(ctx, q)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, errInvalidRows
	}
	return result, nil
}

func (r *reader) compiled(ctx context.Context, q *enginetypes.SearchRequest) (*enginetypes.SearchResult, error) {
	kind, _ := q.Filter["knowledge_graph_kwd"].(string)
	docs, _ := q.Filter["doc_id"].([]string)
	// Related reads can narrow the scope, never broaden it or drop a filter.
	if (kind != "entity" && kind != "relation") || q.Filter["scope_kwd"] != documentScope ||
		!slices.Equal(q.IndexNames, r.scope.IndexNames) || len(q.KbIDs) != 1 || q.KbIDs[0] != r.scope.DatasetID ||
		len(docs) == 0 || slices.ContainsFunc(docs, func(id string) bool { return !r.allowed[id] }) {
		return nil, ErrInvalidScope
	}
	q.Filter["compile_kwd"] = "graph"
	q.Filter["type_kwd"] = kind
	q.TieBreakByStoredID = true
	q.SelectFields = append(q.SelectFields, "kb_id", "scope_kwd", "compile_kwd", "type_kwd", "compilation_template_ids", "source_doc_ids")
	result, err := r.search(ctx, q)
	if err != nil {
		return nil, err
	}
	result.Chunks, err = documentRows(result.Chunks, r.scope.DatasetID, docs, kind)
	return result, err
}

type edgeKey struct{ template, id, doc, from, to, kind string }

// Relations joins only endpoints from the exact template and frontier.
// Keep a single edge across hops, unlike a per-hop list of incident rows.
func (r *reader) Relations(ctx context.Context, frontier kg.Frontier, hop int) ([]kg.Relation, error) {
	limit := relationLimit
	if hop == 1 {
		limit *= len(frontier)
	}
	var edges []kg.Relation
	for _, q := range r.scope.Incident(frontier, limit) {
		rows, err := r.compiled(ctx, q)
		if err != nil {
			return nil, err
		}
		for _, row := range rows.Chunks {
			e, label, ok := kg.ParseRelation(row)
			if !ok {
				continue
			}
			e.TemplateID = templateID(row)
			if frontier[kg.Key(e.TemplateID, e.From)] == nil && frontier[kg.Key(e.TemplateID, e.To)] == nil {
				continue
			}
			e.Hop = hop
			if label != "" {
				e.Type = label
			}
			key := edgeKey{template: e.TemplateID, id: e.ID}
			if e.ID == "" {
				key.doc, key.from, key.to, key.kind = e.DocID, e.From, e.To, e.Type
			}
			if !r.seen[key] {
				r.seen[key] = true
				edges = append(edges, e)
			}
		}
	}
	return edges, nil
}

func (r *reader) Neighbors(ctx context.Context, names kg.Frontier) ([]kg.Entity, error) {
	q := r.scope.Rows("entity", neighborLimit, names.Filter("name_kwd"))
	rows, err := r.compiled(ctx, q)
	if err != nil {
		return nil, err
	}
	var entities []kg.Entity
	for _, row := range rows.Chunks {
		if e, ok := kg.ParseEntity(row); ok {
			e.TemplateID = templateID(row)
			if names[kg.Key(e.TemplateID, e.Name)] != nil {
				entities = append(entities, e)
			}
		}
	}
	return entities, nil
}

func (r *reader) evidence(ctx context.Context, relations []kg.Relation) ([]kg.Passage, error) {
	hits, err := r.sourcePassages(ctx, relationSources(relations))
	if err != nil {
		return nil, err
	}
	return hits[:min(len(hits), passageLimit)], nil
}

func (r *reader) sourcePassages(ctx context.Context, keys []sourceKey) ([]kg.Passage, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	ids := make([]string, 0, len(keys))
	var docs []string
	for _, k := range keys {
		if !slices.Contains(docs, k.doc) {
			if !r.allowed[k.doc] {
				return nil, ErrInvalidScope
			}
			docs = append(docs, k.doc)
		}
		ids = append(ids, k.chunk)
	}
	q := kg.Sources(r.scope.IndexNames, []string{r.scope.DatasetID}, ids)
	q.Filter["doc_id"] = docs
	q.Filter["available_int"] = 1
	q.SelectFields = append(q.SelectFields, "id", "available_int", "compile_kwd", "type_kwd", "compilation_template_kind_kwd", "source_doc_ids", "knowledge_graph_kwd", "scope_kwd")
	result, err := r.search(ctx, q)
	if err != nil {
		return nil, err
	}
	return kg.Passages(orderedSourceRows(result.Chunks, r.scope.DatasetID, keys)), nil
}
