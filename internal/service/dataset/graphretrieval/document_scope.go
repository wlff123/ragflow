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

package graphretrieval

import (
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"ragflow/internal/common"
	enginetypes "ragflow/internal/engine/types"
	"ragflow/internal/kg"
	"ragflow/internal/tokenizer"
)

var (
	ErrInvalidScope    = errors.New("graph retrieval requires one tenant-bound dataset and a non-empty document scope")
	ErrBudget          = errors.New("graph search budget exceeded")
	ErrIncompleteNames = errors.New("incomplete graph name lookup")
	errInvalidRows     = errors.New("incompatible graph rows")
)

// Budget is shared by the sequential dataset walks of one request.
type Budget struct {
	Limit int
	Used  int
}

func str(v any) string { s, _ := v.(string); return s }

// The ES text fields contain pre-segmented tokens. Keep the original term
// for name_kwd (e.g. 张三), but don't expand a name into single Han characters
// that match unrelated people. Never pass user query_string syntax through.
func kgKeywordQuery(text, language string) string {
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(c rune) bool { return !unicode.IsLetter(c) && !unicode.IsNumber(c) })
	}
	var terms []string
	seen := make(map[string]bool)
	add := func(term string) {
		if !seen[term] {
			seen[term] = true
			terms = append(terms, `"`+term+`"`)
		}
	}
	for _, term := range split(text) {
		add(term)
	}
	if tokens, err := tokenizer.New(language).Tokenize(text); err == nil {
		for _, term := range split(tokens) {
			if utf8.RuneCountInString(term) > 1 {
				add(term)
			}
		}
	}
	return strings.Join(terms, " ")
}

// A document graph row must not combine multiple template or source IDs.
// Do not silently drop invalid members before checking cardinality.
func singleGraphID(value any) string {
	switch ids := value.(type) {
	case []string:
		if len(ids) == 1 {
			return ids[0]
		}
	case []any:
		if len(ids) == 1 {
			return str(ids[0])
		}
	}
	return ""
}

func templateID(row map[string]any) string {
	return strings.TrimSpace(singleGraphID(row["compilation_template_ids"]))
}

func sourceBelongsTo(row map[string]any, doc string) bool {
	return row["source_doc_ids"] == nil || singleGraphID(row["source_doc_ids"]) == doc
}

func documentRows(rows []map[string]any, kb string, docs []string, kind string) ([]map[string]any, error) {
	valid := make([]map[string]any, 0, len(rows))
	missing := 0
	for _, row := range rows {
		doc := str(row["doc_id"])
		if templateID(row) == "" || doc == "" || str(row["kb_id"]) == "" || str(row["content_with_weight"]) == "" ||
			str(row["scope_kwd"]) == "" || str(row["type_kwd"]) == "" || str(row["compile_kwd"]) == "" {
			missing++
			continue
		}
		if str(row["kb_id"]) != kb || !slices.Contains(docs, doc) || !sourceBelongsTo(row, doc) ||
			str(row["scope_kwd"]) != documentScope || str(row["compile_kwd"]) != "graph" || str(row["type_kwd"]) != kind {
			continue
		}
		valid = append(valid, row)
	}
	if missing > 0 && missing == len(rows) {
		return nil, errInvalidRows
	}
	return valid, nil
}

// A chunk ID alone does not identify a source in a multi-document read.
type sourceKey struct{ doc, chunk string }

// Only read relation evidence. Entity-only sources cannot
// support a citation. Include one spare candidate per output slot
// so missing or disabled chunks need not displace all other evidence.
func relationSources(relations []kg.Relation) []sourceKey {
	const limit = 2 * passageLimit
	var keys []sourceKey
	seen := make(map[sourceKey]bool)
	add := func(doc, chunk string) {
		k := sourceKey{doc, chunk}
		if strings.TrimSpace(doc) != "" && strings.TrimSpace(chunk) != "" && !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	// Give each ranked relation a first source before spending slots on extras.
	for _, r := range relations {
		if len(r.SourceChunkIDs) > 0 {
			add(r.DocID, r.SourceChunkIDs[0])
			if len(keys) == limit {
				return keys
			}
		}
	}
	for _, r := range relations {
		for _, id := range r.SourceChunkIDs {
			add(r.DocID, id)
			if len(keys) == limit {
				return keys
			}
		}
	}
	return keys
}

func validSourceRow(row map[string]any, kb, doc string) bool {
	available, ok := common.GetInt(row["available_int"])
	return ok && available == 1 && str(row["kb_id"]) == kb && str(row["doc_id"]) == doc && sourceBelongsTo(row, doc) &&
		enginetypes.IsOrdinaryChunk(row) && strings.TrimSpace(str(row["content_with_weight"])) != ""
}

// The two ES terms filters also match cross-pairs. Accept only requested
// pairs, in rank order rather than shard order, and never count duplicates.
func orderedSourceRows(rows []map[string]any, kb string, keys []sourceKey) []map[string]any {
	byKey := make(map[sourceKey]map[string]any, len(rows))
	for _, row := range rows {
		key := sourceKey{str(row["doc_id"]), str(row["id"])}
		if !validSourceRow(row, kb, key.doc) {
			continue
		}
		byKey[key] = row
	}
	out := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		if row := byKey[k]; row != nil {
			out = append(out, row)
			delete(byKey, k)
		}
	}
	return out
}
