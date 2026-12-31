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
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"

	"ragflow/internal/common"
	"ragflow/internal/engine/types"
	"ragflow/internal/entity"
)

type key struct{ doc, id string }
type passage struct{ body, title, parent string }

func body(text string) string { return strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n")) }

// Share the budget across rows, preserving source order within each row.
// No assumption that an opaque chunk ID encodes relevance or position.
func sourceKeys(rows []*record, budget int, texts map[key]passage) []key {
	ordered := slices.Clone(rows)
	slices.SortFunc(ordered, func(a, b *record) int { return cmp.Compare(a.id, b.id) })
	next := make([]int, len(ordered))
	seen := map[key]bool{}
	var keys []key
	for len(keys) < budget {
		before := len(keys)
		for i, x := range ordered {
			for next[i] < len(x.refs) {
				k := key{x.doc, x.refs[next[i]]}
				next[i]++
				if _, cached := texts[k]; k.id == "" || cached || seen[k] {
					continue
				}
				seen[k] = true
				keys = append(keys, k)
				break
			}
			if len(keys) == budget {
				break
			}
		}
		if before == len(keys) {
			break
		}
	}
	for _, x := range rows {
		for _, id := range x.refs {
			k := key{x.doc, id}
			if _, ok := texts[k]; !ok && !seen[k] {
				x.truncated = true
				break
			}
		}
	}
	return keys
}

var sourceFields = []string{
	"id", "kb_id", "doc_id", "docnm_kwd", "content_with_weight", "available_int", "chunk_order_int",
	"mom_id", "extra", "compile_kwd", "type_kwd", "compilation_template_kind_kwd", "knowledge_graph_kwd", "scope_kwd",
}

func (s *Scope) resolve(ctx context.Context, rows []*record, budget int, texts map[key]passage, visible map[key]float64) error {
	keys := sourceKeys(rows, budget, texts)
	if len(keys) > 0 {
		ids := make([]string, 0, len(keys))
		requested := map[key]bool{}
		for _, k := range keys {
			ids = append(ids, k.id)
			requested[k] = true
		}
		f := row{"id": ids, "available_int": 1, "must_not": row{"exists": "compile_kwd"}}
		res, err := s.search(ctx, f, sourceFields, len(keys), nil)
		if err != nil {
			return err
		}
		if int64(len(res.Chunks)) != res.Total {
			return errors.New("incomplete graph source batch")
		}
		for _, r := range res.Chunks {
			k := key{field(r, "doc_id"), field(r, "id")}
			if !requested[k] {
				continue
			}
			if _, ok := texts[k]; ok {
				return errors.New("ambiguous graph source")
			}
			avail, _ := common.GetInt(r["available_int"])
			order, _ := common.GetInt(r["chunk_order_int"])
			content := field(r, "content_with_weight")
			if avail != 1 || order >= common.ParentChunkOrderBase || types.IsCompilationRow(r) ||
				field(r, "knowledge_graph_kwd") != "" || field(r, "scope_kwd") != "" ||
				entity.SourceImageID(r) != "" || body(content) == "" {
				continue
			}
			parent := field(r, "mom_id")
			if parent != "" && visible[key{k.doc, parent}] == 0 {
				continue
			}
			texts[k] = passage{content, field(r, "docnm_kwd"), parent}
		}
	}
	for _, x := range rows {
		for _, id := range x.refs {
			k := key{x.doc, id}
			p, ok := texts[k]
			if !ok {
				continue
			}
			txt := norm(p.body)
			for i, n := range []string{x.from, x.to} {
				if n != "" && strings.Contains(txt, norm(n)) && !slices.Contains(x.hits[i], k) {
					x.hits[i] = append(x.hits[i], k)
				}
			}
		}
	}
	return nil
}

func distinct(rows []*record, texts map[key]passage) []*record {
	type fact struct {
		from, to, fromType, toType, predicate, description string
		sources                                            [32]byte
	}
	seen := map[fact]bool{}
	var out []*record
	for _, x := range rows {
		if len(x.hits[0])+len(x.hits[1]) == 0 {
			continue
		}
		if !x.truncated {
			var content []string
			for _, ids := range x.hits {
				for _, k := range ids {
					content = append(content, body(texts[k].body))
				}
			}
			slices.Sort(content)
			id := fact{norm(x.from), norm(x.to), x.fromType, x.toType, x.predicate, x.description, sha256.Sum256([]byte(strings.Join(slices.Compact(content), "\x00")))}
			if seen[id] {
				x.duplicate = true
				continue
			}
			seen[id] = true
		}
		out = append(out, x)
	}
	return out
}
