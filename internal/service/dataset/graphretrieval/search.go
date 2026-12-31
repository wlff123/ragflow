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

// Package graphretrieval selects additional, attributable passages from a
// bounded neighbourhood of document-level relations on a read-only ES index.
package graphretrieval

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"os"
	"slices"
	"strings"

	"ragflow/internal/common"
	"ragflow/internal/engine/types"
)

const (
	seedLimit       = 6
	seedWindow      = 112
	neighbourWindow = 96
	perName         = 8
	entityLimit     = 256
)

type row = map[string]any

type Store interface {
	Search(context.Context, *types.SearchRequest) (*types.SearchResult, error)
	VerifyReadOnlyIndex(context.Context, string, string) error
}

// The operator supplies the concrete build and serving model binding. The
// legacy flag is only for an audited snapshot without source_doc_ids.
type manifest struct {
	Tenant    string
	Dataset   string
	IndexUUID string `json:"index_uuid"`
	ModelID   string `json:"model_id"`
	Model     string
	Dimension int
	Template  string
	Version   *int
	Legacy    bool `json:"verified_legacy_sources"`
}

type Scope struct {
	question, socket string
	store            Store
	manifest
	index   string
	docs    []string
	allowed map[string]bool
}

func Open(ctx context.Context, store Store, tenant, dataset string, docs []string, modelID, model string) (*Scope, error) {
	data, err := os.ReadFile(os.Getenv("RAGFLOW_KG_MANIFEST"))
	if err != nil {
		return nil, errors.New("graph manifest unavailable")
	}
	var m manifest
	if json.Unmarshal(data, &m) != nil || tenant == "" || dataset == "" || len(docs) == 0 ||
		modelID == "" || model == "" || m.Tenant != tenant || m.Dataset != dataset ||
		m.ModelID != modelID || m.Model != model || m.Dimension <= 0 ||
		m.Template == "" || m.Version == nil || *m.Version < 0 || m.IndexUUID == "" {
		return nil, errors.New("graph scope or model not verified")
	}
	s := &Scope{store: store, manifest: m, index: "ragflow_" + tenant, docs: docs, allowed: make(map[string]bool, len(docs))}
	for _, doc := range docs {
		if doc == "" {
			return nil, errors.New("empty document ID")
		}
		s.allowed[doc] = true
	}
	if err := store.VerifyReadOnlyIndex(ctx, s.index, m.IndexUUID); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Scope) search(ctx context.Context, filter row, fields []string, limit int, dense *types.MatchDenseExpr) (*types.SearchResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	filter["doc_id"] = s.docs
	req := &types.SearchRequest{
		IndexNames: []string{s.index}, KbIDs: []string{s.Dataset},
		Filter: filter, SelectFields: fields, Limit: limit,
		RequireComplete: true, IncludeUnavailable: filter["compile_kwd"] == "graph",
	}
	if dense != nil {
		req.MatchExprs = []any{dense}
	}
	result, err := s.store.Search(ctx, req)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, errors.New("graph search returned nil")
	}
	for _, r := range result.Chunks {
		if !only(r["kb_id"], s.Dataset) || !s.allowed[field(r, "doc_id")] || !only(r["doc_id"], field(r, "doc_id")) {
			return nil, errors.New("graph search outside document scope")
		}
	}
	return result, nil
}

var graphFields = []string{
	"id", "kb_id", "doc_id", "compile_kwd", "scope_kwd", "type_kwd",
	"compilation_template_ids", "compilation_template_version_int", "source_doc_ids", "source_chunk_ids",
	"name_kwd", "entity_type_kwd", "from_entity_kwd", "to_entity_kwd", "from_type_kwd", "to_type_kwd",
	"prop_kwd", "content_with_weight",
}

// The second result refers to the ES window, before validation discards rows.
func (s *Scope) graphRows(ctx context.Context, kind string, filter row, limit int, dense *types.MatchDenseExpr) ([]*record, bool, error) {
	filter["compile_kwd"] = "graph"
	filter["type_kwd"] = kind
	filter["scope_kwd"] = "doc"
	filter["compilation_template_ids"] = s.Template
	if *s.Version > 0 {
		filter["compilation_template_version_int"] = *s.Version
	} else {
		filter["and"] = []row{{"must_not": row{"exists": "compilation_template_version_int"}}}
	}
	result, err := s.search(ctx, filter, graphFields, limit, dense)
	if err != nil {
		return nil, false, err
	}
	if kind == "entity" && (result.Total > entityLimit || len(result.Chunks) > entityLimit || result.Total != int64(len(result.Chunks))) {
		return nil, false, errEntityOverflow
	}
	var out []*record
	for _, r := range result.Chunks {
		version, hasVersion := common.GetInt(r["compilation_template_version_int"])
		if field(r, "compile_kwd") != "graph" || field(r, "type_kwd") != kind || field(r, "scope_kwd") != "doc" ||
			!only(r["compilation_template_ids"], s.Template) || version != *s.Version || hasVersion != (*s.Version > 0) {
			continue
		}
		doc := field(r, "doc_id")
		x := &record{id: field(r, "id"), doc: doc, refs: stringsOf(r["source_chunk_ids"])}
		if !only(r["source_doc_ids"], doc) && !(s.Legacy && r["source_doc_ids"] == nil) {
			x.refs = nil
		}
		if kind == "entity" {
			// A row without valid sources can still expose a type conflict.
			x.from = norm(field(r, "name_kwd"))
			x.fromType = norm(field(r, "entity_type_kwd"))
			if x.from == "" {
				continue
			}
			if x.id == "" {
				x.refs = nil
			}
		} else if x.id == "" || len(x.refs) == 0 || !x.parseRelation(r) {
			continue
		}
		out = append(out, x)
	}
	slices.SortFunc(out, compareRecords)
	return out, len(result.Chunks) == limit, nil
}

var errEntityOverflow = errors.New("incomplete entity type lookup")

func field(r row, k string) string { return common.FirstEngineString(r[k]) }
func norm(s string) string         { return strings.ToLower(strings.TrimSpace(s)) }
func stringsOf(v any) []string {
	switch a := v.(type) {
	case string:
		return []string{a}
	case []string:
		return a
	case []any:
		out := make([]string, 0, len(a))
		for _, x := range a {
			s, ok := x.(string)
			if !ok {
				return nil
			}
			out = append(out, s)
		}
		return out
	}
	return nil
}
func only(v any, want string) bool {
	values := stringsOf(v)
	return len(values) > 0 && !slices.ContainsFunc(values, func(x string) bool { return x != want })
}

type record struct {
	id, doc                                            string
	from, to, fromType, toType, predicate, description string
	score                                              float64
	refs                                               []string
	hits                                               [2][]key
	truncated, duplicate                               bool
}

func (x *record) parseRelation(r row) bool {
	x.from = strings.TrimSpace(field(r, "from_entity_kwd"))
	x.to = strings.TrimSpace(field(r, "to_entity_kwd"))
	x.fromType = norm(field(r, "from_type_kwd"))
	x.toType = norm(field(r, "to_type_kwd"))
	if x.from == "" || x.to == "" || norm(x.from) == norm(x.to) {
		return false
	}
	score, ok := r["_score"].(float64)
	if !ok || math.IsNaN(score) || score < 0.65 || score > 1.000001 {
		return false
	}
	x.score = min(1, 2*score-1)
	var content row
	if json.Unmarshal([]byte(field(r, "content_with_weight")), &content) != nil {
		return false
	}
	x.description = strings.TrimSpace(field(content, "description"))
	x.predicate = norm(field(r, "prop_kwd"))
	for _, k := range []string{"type", "relation", "relationship", "relation_type", "rel", "predicate", "label", "relation_label"} {
		if x.predicate != "" && x.predicate != "other" && x.predicate != "-1" {
			break
		}
		x.predicate = norm(field(content, k))
	}
	return x.predicate != "" && x.predicate != "other" && x.predicate != "-1"
}
func compareRecords(a, b *record) int {
	return cmp.Or(cmp.Compare(b.score, a.score), cmp.Compare(a.doc, b.doc), cmp.Compare(a.id, b.id))
}

// Retrieve never changes the ordinary page. All intermediate state belongs to this call.
func (s *Scope) Retrieve(ctx context.Context, dense *types.MatchDenseExpr, page []row) ([]row, error) {
	if dense == nil || len(dense.EmbeddingData) != s.Dimension || dense.VectorColumnName != common.VectorColumnName(s.Dimension) || common.IsZeroVector(dense.EmbeddingData) {
		return nil, errors.New("unexpected graph query dimension")
	}
	for _, v := range dense.EmbeddingData {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, errors.New("invalid graph query vector")
		}
	}
	direct, _, err := s.graphRows(ctx, "relation", row{}, seedWindow, dense)
	if err != nil || len(direct) == 0 {
		return nil, err
	}
	texts := make(map[key]passage)
	visible, _ := ordinary(page)
	if err = s.resolve(ctx, direct, 2*seedWindow, texts, visible); err != nil {
		return nil, err
	}
	unique := distinct(direct, texts)
	seeds := unique[:min(seedLimit, len(unique))]
	if len(seeds) == 0 {
		return nil, nil
	}
	edges, names, err := s.expand(ctx, dense, seeds, direct)
	if err != nil {
		return nil, err
	}
	entities, err := s.entities(ctx, append(slices.Clone(seeds), edges...), names)
	if errors.Is(err, errEntityOverflow) {
		common.Warn("Graph retrieval: entity lookup overflow, using direct sources")
		edges = nil
	} else if err != nil {
		return nil, err
	}
	if err = s.resolve(ctx, append(slices.Clone(edges), entities...), 2*(neighbourWindow+entityLimit), texts, visible); err != nil {
		return nil, err
	}
	results, err := s.rank(ctx, seeds, distinct(edges, texts), entities, texts, page)
	for _, r := range results {
		r["kb_id"] = s.Dataset
	}
	return results, err
}

type namesByKey map[string][]string

func (s *Scope) expand(ctx context.Context, dense *types.MatchDenseExpr, seeds, direct []*record) ([]*record, namesByKey, error) {
	names := namesByKey{}
	for _, x := range seeds {
		for _, n := range []string{x.from, x.to} {
			k := norm(n)
			names[k] = append(names[k], k, n)
		}
	}
	var exclude []string
	for _, r := range direct {
		if r.duplicate || slices.Contains(seeds, r) {
			exclude = append(exclude, r.id)
		}
	}
	groups := map[string]map[string][]*record{}
	seen := map[string]bool{}
	for round := 0; round < 2; round++ {
		var clauses []row
		for _, n := range slices.Sorted(maps.Keys(names)) {
			docs := slices.Sorted(maps.Keys(groups[n]))
			if len(docs) >= perName {
				continue
			}
			terms := names[n]
			cond := row{"or": []row{{"from_entity_kwd": terms}, {"to_entity_kwd": terms}}}
			if len(docs) > 0 {
				cond["must_not"] = row{"doc_id": docs}
			}
			clauses = append(clauses, cond)
		}
		if len(clauses) == 0 {
			break
		}
		f := row{"or": clauses, "must_not": row{"id": exclude}}
		rows, full, err := s.graphRows(ctx, "relation", f, neighbourWindow, dense)
		if err != nil {
			return nil, nil, err
		}
		for _, x := range rows {
			if seen[x.id] {
				continue
			}
			seen[x.id] = true
			for _, name := range []string{norm(x.from), norm(x.to)} {
				if _, ok := names[name]; !ok {
					continue
				}
				if groups[name] == nil {
					groups[name] = map[string][]*record{}
				}
				groups[name][x.doc] = append(groups[name][x.doc], x)
			}
		}
		if !full {
			break
		}
	}
	selected := map[string]*record{}
	for _, group := range groups {
		for _, x := range diversify(group) {
			selected[x.id] = x
		}
	}
	out := slices.Collect(maps.Values(selected))
	slices.SortFunc(out, compareRecords)
	return out, names, nil
}

func diversify(group map[string][]*record) []*record {
	var out []*record
	for level := 0; len(out) < perName; level++ {
		var layer []*record
		for _, bucket := range group {
			if level < len(bucket) {
				layer = append(layer, bucket[level])
			}
		}
		if len(layer) == 0 {
			break
		}
		slices.SortFunc(layer, compareRecords)
		out = append(out, layer[:min(len(layer), perName-len(out))]...)
	}
	return out
}

func (s *Scope) entities(ctx context.Context, edges []*record, names namesByKey) ([]*record, error) {
	byDoc := map[string][]string{}
	for _, x := range edges {
		for _, n := range []string{norm(x.from), norm(x.to)} {
			if names[n] != nil {
				byDoc[x.doc] = append(byDoc[x.doc], n)
			}
		}
	}
	var clauses []row
	for _, doc := range slices.Sorted(maps.Keys(byDoc)) {
		clauses = append(clauses, row{"doc_id": doc, "name_kwd": byDoc[doc]})
	}
	rows, _, err := s.graphRows(ctx, "entity", row{"or": clauses}, entityLimit+1, nil)
	return rows, err
}
