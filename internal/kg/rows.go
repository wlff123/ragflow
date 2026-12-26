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

// Package kg provides compiled graph row access and traversal primitives.
// Callers own the search scope, seed selection, ranking and error policy.
package kg

import (
	"encoding/json"
	"sort"
	"strings"

	"ragflow/internal/common"
	"ragflow/internal/kg/fields"
	"ragflow/internal/utility"
)

// Entity is one entity row of the compiled graph.
type Entity struct {
	TemplateID     string
	Name           string
	Type           string
	Description    string
	Aliases        []string
	SourceChunkIDs []string
	DocID          string
	// MentionCount is how often the corpus mentions the entity: a centrality
	// proxy that lets the caller tell a hub from a leaf.
	MentionCount int
}

// Relation is one relation (edge) row of the compiled graph.
type Relation struct {
	TemplateID     string
	Hop            int
	ID             string
	From           string
	To             string
	Type           string
	SourceChunkIDs []string
	DocID          string
}

// Passage is one source chunk behind a graph node or edge.
type Passage struct {
	Truncated bool
	ChunkID   string
	DocID     string
	DocName   string
	DatasetID string
	Content   string
}

func MentionCount(row map[string]interface{}) int {
	switch v := row["mention_count_int"].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case float32:
		return int(v)
	}
	return 0
}

// ParseEntity projects an entity row into an Entity. Rows without a usable
// name are dropped rather than rendered as an anonymous node.
func ParseEntity(row map[string]interface{}) (Entity, bool) {
	payload := map[string]interface{}{}
	if s := str(row["content_with_weight"]); s != "" {
		_ = json.Unmarshal([]byte(s), &payload)
	}
	name := fields.EntityName(payload)
	if name == "" {
		return Entity{}, false
	}
	e := Entity{
		Name:           name,
		Type:           strOr(strings.TrimSpace(fields.Scalar(payload["type"])), "other"),
		Description:    strOr(payload["description"], ""),
		SourceChunkIDs: strSlice(row["source_chunk_ids"]),
		DocID:          str(row["doc_id"]),
		MentionCount:   MentionCount(row),
	}
	if aliases, ok := payload["aliases"].([]interface{}); ok {
		for _, alias := range aliases {
			if s := strings.TrimSpace(str(alias)); s != "" {
				e.Aliases = append(e.Aliases, s)
			}
		}
	}
	return e, true
}

// ParseRelation requires two endpoints and keeps the optional compiler
// label separate from the stored relation type.
func ParseRelation(row map[string]any) (Relation, string, bool) {
	from := strings.TrimSpace(str(row["from_entity_kwd"]))
	to := strings.TrimSpace(str(row["to_entity_kwd"]))
	if from == "" || to == "" {
		return Relation{}, "", false
	}
	typ, label := "related", ""
	if payload := str(row["content_with_weight"]); payload != "" {
		var p map[string]interface{}
		if json.Unmarshal([]byte(payload), &p) == nil {
			label = strings.TrimSpace(str(p["relation_label"]))
			typ = strOr(fields.RelationType(p), "related")
		}
	}
	return Relation{
		ID:             str(row["id"]),
		From:           from,
		To:             to,
		Type:           typ,
		SourceChunkIDs: strSlice(row["source_chunk_ids"]),
		DocID:          str(row["doc_id"]),
	}, label, true
}

// EndpointTerms returns the original and lowercased forms of every name, so a
// hop query matches both compacted (lowercased) and per-document endpoint
// fields.
func EndpointTerms(names []string) []string {
	set := map[string]bool{}
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		set[name] = true
		set[strings.ToLower(name)] = true
	}
	out := make([]string, 0, len(set))
	for name := range set {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func str(v interface{}) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func strOr(v interface{}, fallback string) string {
	if s, ok := v.(string); ok && s != "" {
		return s
	}
	return fallback
}

func strSlice(v interface{}) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []interface{}:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

const PassageRunes = 1500

// Excerpt caps both the visible text and the text used for matching.
func Excerpt(text string) string {
	if cut := utility.TruncateRunes(text, PassageRunes); cut != text {
		return cut + "..."
	}
	return text
}

// Passages projects nonempty original chunks in the caller's order.
func Passages(rows []map[string]any) []Passage {
	out := make([]Passage, 0, len(rows))
	for _, row := range rows {
		text := str(row["content_with_weight"])
		if strings.TrimSpace(text) == "" {
			continue
		}
		excerpt := Excerpt(text)
		out = append(out, Passage{
			ChunkID: str(row["id"]), DocID: str(row["doc_id"]), DocName: str(row["docnm_kwd"]),
			DatasetID: str(row["kb_id"]), Content: excerpt, Truncated: excerpt != text,
		})
	}
	return out
}

// ParseGraphRow projects a document's `graph` panorama row - every entity
// and relation the compiler extracted from that document, serialised as
// entities and relations in a single JSON payload - into the shared types.
func ParseGraphRow(row map[string]interface{}) ([]Entity, []Relation) {
	raw := str(row["content_with_weight"])
	if raw == "" {
		return nil, nil
	}
	var payload struct {
		Entities []struct {
			Name           string      `json:"name"`
			Type           string      `json:"type"`
			Description    string      `json:"description"`
			MentionCount   interface{} `json:"mention_count"`
			SourceChunkIDs interface{} `json:"source_chunk_ids"`
		} `json:"entities"`
		Relations []struct {
			From string `json:"from"`
			To   string `json:"to"`
			Type string `json:"type"`
		} `json:"relations"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return nil, nil
	}
	docID := str(row["doc_id"])
	entities := make([]Entity, 0, len(payload.Entities))
	for _, e := range payload.Entities {
		name := strings.TrimSpace(e.Name)
		if name == "" {
			continue
		}
		count, _ := common.ToFloat(e.MentionCount)
		entities = append(entities, Entity{
			Name:           name,
			Type:           strOr(e.Type, "other"),
			Description:    e.Description,
			SourceChunkIDs: strSlice(e.SourceChunkIDs),
			DocID:          docID,
			MentionCount:   int(count),
		})
	}
	relations := make([]Relation, 0, len(payload.Relations))
	for _, r := range payload.Relations {
		from, to := strings.TrimSpace(r.From), strings.TrimSpace(r.To)
		if from == "" || to == "" {
			continue
		}
		relations = append(relations, Relation{
			From: from, To: to, Type: strOr(r.Type, "other"), DocID: docID,
		})
	}
	return entities, relations
}
