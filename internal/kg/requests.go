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

package kg

import (
	"maps"
	"slices"

	enginetypes "ragflow/internal/engine/types"
)

// Scope binds graph lookups to one dataset. An unrestricted tool walk
// leaves Documents and RowScope empty; document retrieval binds both.
type Scope struct {
	IndexNames []string
	DatasetID  string
	Documents  []string
	RowScope   string
}

// Rows builds a fresh request for compiled rows, not ordinary chunks.
func (s Scope) Rows(kind string, limit int, fields map[string]any) *enginetypes.SearchRequest {
	filter := make(map[string]any, len(fields)+3)
	maps.Copy(filter, fields)
	filter["knowledge_graph_kwd"] = kind
	if s.RowScope != "" {
		filter["scope_kwd"] = s.RowScope
	}
	if len(s.Documents) > 0 {
		filter["doc_id"] = s.Documents
	}
	return &enginetypes.SearchRequest{
		IndexNames: s.IndexNames, KbIDs: []string{s.DatasetID}, Filter: filter, Limit: limit,
		SelectFields: []string{
			"id", "content_with_weight", "source_chunk_ids", "doc_id", "docnm_kwd",
			"name_kwd", "mention_count_int", "from_entity_kwd", "to_entity_kwd",
		},
		// Compiled rows need not have available_int=1.
		IncludeUnavailable: true,
	}
}

// Filter pairs each template with its own names before the engine applies
// its row limit. An untemplated tool lookup has no template restriction.
func (f Frontier) Filter(field string) map[string]any {
	groups := make(map[string][]string)
	for k, names := range f {
		groups[k.Template] = append(groups[k.Template], names...)
	}
	var clauses []map[string]any
	for _, template := range slices.Sorted(maps.Keys(groups)) {
		clause := map[string]any{field: EndpointTerms(groups[template])}
		if template != "" {
			clause["compilation_template_ids"] = template
		}
		clauses = append(clauses, clause)
	}
	if len(clauses) == 1 {
		return clauses[0]
	}
	return map[string]any{"or": clauses}
}

// Incident returns outgoing then incoming queries. Keep edge direction
// intact even when the walk reaches an edge from its target.
func (s Scope) Incident(frontier Frontier, limit int) [2]*enginetypes.SearchRequest {
	return [2]*enginetypes.SearchRequest{
		s.Rows("relation", limit, frontier.Filter("from_entity_kwd")),
		s.Rows("relation", limit, frontier.Filter("to_entity_kwd")),
	}
}

// Sources requests original chunks. The caller can further restrict the
// eligible documents and must verify attribution before citing a chunk.
func Sources(indexes, datasets, ids []string) *enginetypes.SearchRequest {
	return &enginetypes.SearchRequest{
		IndexNames: indexes, KbIDs: datasets, Limit: len(ids),
		Filter:       map[string]any{"id": ids},
		SelectFields: []string{"content_with_weight", "doc_id", "docnm_kwd", "kb_id"},
	}
}
