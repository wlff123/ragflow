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
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"ragflow/internal/kg"
)

const (
	relatedSeedLimit   = 3
	relatedSourceLimit = 64
)

type relatedKey struct {
	kg.Vertex
	kind string
}

type relatedAnchor struct {
	phrase string
	graph  bool
	seeds  map[sourceKey]bool // ordinary sources mentioning the name, or the empty key for graph-only
}

type relatedLinks map[sourceKey]map[relatedKey]*relatedAnchor

// RelatedPassages looks for new documents, not additional proof of a graph
// relation. It uses at most three batched reads from the walk's remaining budget.
func (a Retriever) RelatedPassages(ctx context.Context, req Request, hits []kg.Passage, graph Result) ([]kg.Passage, error) {
	rd, err := a.reader(req)
	if err != nil {
		return nil, err
	}
	kb := req.DatasetID
	seen := map[string]bool{}
	seeds := map[sourceKey]string{}
	var ids, seedDocs []string
	for _, p := range hits {
		if p.DatasetID != kb || strings.TrimSpace(p.ChunkID) == "" || !rd.allowed[p.DocID] {
			continue
		}
		seen[p.DocID] = true
		key := sourceKey{p.DocID, p.ChunkID}
		if len(ids) < relatedSeedLimit && seeds[key] == "" && strings.TrimSpace(p.Content) != "" {
			ids = append(ids, p.ChunkID)
			seedDocs = append(seedDocs, p.DocID)
			seeds[key] = kgPhrase(kg.Excerpt(p.Content))
		}
	}
	for _, p := range graph.Passages {
		seen[p.DocID] = true
	}
	var unseen []string
	for _, doc := range req.DocScope {
		if !seen[doc] {
			unseen = append(unseen, doc)
		}
	}
	if len(unseen) == 0 || strings.TrimSpace(req.Query) == "" {
		return nil, nil
	}
	anchors, names, err := rd.relatedAnchors(ctx, seedDocs, ids, seeds, graph.Entities)
	if err != nil || len(names) == 0 {
		return nil, err
	}
	scope := rd.scope
	scope.Documents = unseen
	result, err := rd.compiled(ctx, scope.Rows("entity", neighborLimit, names.Filter("name_kwd")))
	if err != nil {
		return nil, err
	}
	// A partial name lookup cannot establish that an anchor has only one
	// destination. Do not spend the final source read on ambiguous leads.
	if result.Total > int64(len(result.Chunks)) {
		return nil, ErrIncompleteNames
	}
	links, sources, err := relatedSources(result.Chunks, anchors)
	if err != nil || len(sources) == 0 {
		return nil, err
	}
	passages, err := rd.sourcePassages(ctx, sources)
	if err != nil {
		return nil, err
	}
	return rankRelated(ctx, kg.Excerpt(req.Query), passages, links)
}

// An endpoint corroborates an ordinary anchor. Without ordinary hits the
// independently cited endpoints can instead start the lookup on their own.
func (r *reader) relatedAnchors(ctx context.Context, docs, ids []string, seeds map[sourceKey]string, entities []kg.Entity) (map[relatedKey]*relatedAnchor, kg.Frontier, error) {
	anchors := map[relatedKey]*relatedAnchor{}
	names := kg.Frontier{}
	add := func(e kg.Entity, key sourceKey, graph bool) {
		k := relatedKey{kg.Key(e.TemplateID, e.Name), e.Type}
		if graph && len(ids) > 0 && anchors[k] == nil {
			return
		}
		phrase := kgPhrase(e.Name)
		if e.TemplateID == "" || e.Type == "" || utf8.RuneCountInString(phrase)-strings.Count(phrase, " ") < 2 ||
			(!graph && !strings.Contains(seeds[key], phrase)) {
			return
		}
		if anchors[k] == nil {
			anchors[k] = &relatedAnchor{phrase: phrase, seeds: map[sourceKey]bool{}}
			names[k.Vertex] = append(names[k.Vertex], e.Name)
		}
		anchors[k].graph = anchors[k].graph || graph
		if !graph || len(ids) == 0 {
			anchors[k].seeds[key] = true
		}
	}
	if len(ids) > 0 {
		scope := r.scope
		scope.Documents = docs
		result, err := r.compiled(ctx, scope.Rows("entity", neighborLimit, map[string]any{"source_chunk_ids": ids}))
		if err != nil {
			return nil, nil, err
		}
		for _, row := range result.Chunks {
			e, ok := kg.ParseEntity(row)
			if !ok {
				continue
			}
			e.TemplateID = templateID(row)
			for _, id := range e.SourceChunkIDs {
				key := sourceKey{e.DocID, id}
				if seeds[key] != "" {
					add(e, key, false)
				}
			}
		}
	}
	for _, e := range entities {
		add(e, sourceKey{}, true)
	}
	return anchors, names, nil
}

// Join on template, type and name. A chunk ID is meaningful only within
// the document named by the entity row, even in a batched source read.
func relatedSources(rows []map[string]any, anchors map[relatedKey]*relatedAnchor) (relatedLinks, []sourceKey, error) {
	links := relatedLinks{}
	// Give every entity a chance before taking more chunks from a long
	// source list. Break ties deterministically within the ES row window.
	type posting struct {
		key relatedKey
		doc string
		ids []string
	}
	// Only count names that point to a single new document.
	// This avoids broad fan-out, but does not establish identity.
	destination := map[relatedKey]string{}
	var postings []posting
	for _, row := range rows {
		e, ok := kg.ParseEntity(row)
		if !ok {
			return nil, nil, ErrIncompleteNames
		}
		k := relatedKey{kg.Key(templateID(row), e.Name), e.Type}
		if anchors[k] == nil {
			continue
		}
		// A document without retrievable text still makes a name ambiguous.
		if prev, seen := destination[k]; seen && prev != e.DocID {
			destination[k] = ""
		} else {
			destination[k] = e.DocID
		}
		if len(e.SourceChunkIDs) > 0 {
			postings = append(postings, posting{k, e.DocID, e.SourceChunkIDs})
		}
	}
	postings = slices.DeleteFunc(postings, func(p posting) bool { return destination[p.key] == "" })
	slices.SortFunc(postings, func(a, b posting) int {
		return cmp.Or(strings.Compare(a.doc, b.doc), slices.Compare(a.ids, b.ids))
	})
	var sources []sourceKey
	for i := 0; i < relatedSourceLimit; i++ {
		more := false
		for _, p := range postings {
			if i >= len(p.ids) {
				continue
			}
			more = true
			id := p.ids[i]
			key := sourceKey{p.doc, id}
			if strings.TrimSpace(id) == "" {
				continue
			}
			if links[key] == nil {
				if len(sources) >= relatedSourceLimit {
					continue
				}
				sources = append(sources, key)
				links[key] = map[relatedKey]*relatedAnchor{}
			}
			links[key][p.key] = anchors[p.key]
		}
		if !more {
			break
		}
	}
	return links, sources, nil
}

// Require two independent names from one ordinary source, or a graph
// endpoint plus a question term outside the name. Never combine clues
// from different sentences, seeds or templates.
func relatedScore(sentence string, terms []string, links map[relatedKey]*relatedAnchor) int {
	type group struct {
		template string
		seed     sourceKey
	}
	groups := map[group]map[string]bool{}
	for k, a := range links {
		if !strings.Contains(sentence, a.phrase) {
			continue
		}
		for seed := range a.seeds {
			g := group{k.Template, seed}
			if groups[g] == nil {
				groups[g] = map[string]bool{}
			}
			groups[g][a.phrase] = groups[g][a.phrase] || a.graph
		}
	}
	best := 0
	for g, names := range groups {
		best = max(best, scoreRelatedGroup(sentence, terms, names, g.seed.chunk != ""))
	}
	return best
}

func scoreRelatedGroup(sentence string, terms []string, names map[string]bool, ordinary bool) int {
	// A short name contained in a longer one is not a second clue.
	ordered := slices.SortedFunc(maps.Keys(names), func(a, b string) int {
		return cmp.Or(cmp.Compare(utf8.RuneCountInString(b), utf8.RuneCountInString(a)), strings.Compare(a, b))
	})
	rest := sentence
	count := 0
	graph := false
	for i, name := range ordered {
		if !strings.Contains(rest, name) || slices.ContainsFunc(ordered[:i], func(other string) bool { return strings.Contains(other, name) }) {
			continue
		}
		graph = graph || names[name]
		count++
		rest = strings.ReplaceAll(rest, name, " | ")
	}
	overlap := 0
	for _, term := range terms {
		if strings.Contains(rest, term) {
			overlap++
		}
	}
	if (graph && overlap > 0) || (ordinary && count >= 2) {
		return count + overlap
	}
	return 0
}

func rankRelated(ctx context.Context, question string, passages []kg.Passage, links relatedLinks) ([]kg.Passage, error) {
	terms := slices.Collect(maps.Keys(documentTerms(question)))
	scores := map[sourceKey]int{}
	var out []kg.Passage
	for _, p := range passages {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		id := sourceKey{p.DocID, p.ChunkID}
		if len(links[id]) == 0 || scores[id] > 0 {
			continue
		}
		for _, sentence := range strings.FieldsFunc(p.Content, isSentenceTerminator) {
			scores[id] = max(scores[id], relatedScore(kgPhrase(sentence), terms, links[id]))
		}
		if scores[id] > 0 {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b kg.Passage) int {
		return cmp.Or(cmp.Compare(scores[sourceKey{b.DocID, b.ChunkID}], scores[sourceKey{a.DocID, a.ChunkID}]),
			strings.Compare(a.DocID, b.DocID), strings.Compare(a.ChunkID, b.ChunkID))
	})
	seen := map[string]bool{}
	return slices.DeleteFunc(out, func(p kg.Passage) bool {
		dup := seen[p.DocID]
		seen[p.DocID] = true
		return dup
	}), nil
}
