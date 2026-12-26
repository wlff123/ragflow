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
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"ragflow/internal/kg"
)

func isSentenceTerminator(r rune) bool { return strings.ContainsRune(".!?;\n。！？；", r) }

// kgPhrase separates Han characters (which need no word boundaries) but
// keeps whole words and numbers intact: "AI" must not match "paid". This
// form is only for scoring, never for joining graph endpoints.
func kgPhrase(text string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(text) {
		switch {
		case unicode.Is(unicode.Han, c):
			b.WriteByte(' ')
			b.WriteRune(c)
			b.WriteByte(' ')
		case unicode.IsLetter(c) || unicode.IsNumber(c):
			b.WriteRune(c)
		default:
			b.WriteByte(' ')
		}
	}
	return " " + strings.Join(strings.Fields(b.String()), " ") + " "
}

func phraseLength(phrase string) int {
	return utf8.RuneCountInString(phrase) - strings.Count(phrase, " ")
}

// Match whole words or adjacent Han pairs, not single characters or
// substrings of longer words. Punctuation in a query breaks a pair.
func documentTerms(text string) map[string]bool {
	terms := map[string]bool{}
	var word strings.Builder
	flush := func() {
		if utf8.RuneCountInString(word.String()) > 1 {
			terms[kgPhrase(word.String())] = true
		}
		word.Reset()
	}
	var prev rune
	for _, c := range text {
		switch {
		case unicode.Is(unicode.Han, c):
			flush()
			if prev != 0 {
				terms[kgPhrase(string(prev)+string(c))] = true
			}
			prev = c
		case unicode.IsLetter(c) || unicode.IsNumber(c):
			word.WriteRune(c)
			prev = 0
		default:
			flush()
			prev = 0
		}
	}
	flush()
	return terms
}

// documentSeeds receives scoped ES hits in relevance order. Prefer specific
// names from the question to incidental mentions in a description. Only use
// description hits as a fallback when there is no named anchor at all.
func documentSeeds(question string, rows []map[string]any) []kg.Entity {
	type candidate struct {
		key    kg.Vertex
		entity kg.Entity
		length int
	}
	query := kgPhrase(question)
	types := make(map[kg.Vertex]string)
	var candidates []candidate
	for _, row := range rows {
		e, ok := kg.ParseEntity(row)
		if !ok {
			continue
		}
		e.TemplateID = templateID(row)
		key := kg.Key(e.TemplateID, e.Name)
		if prev, exists := types[key]; exists && prev != e.Type {
			types[key] = "" // A conflicting row must not disappear during deduplication.
			continue
		}
		types[key] = e.Type
		c := candidate{key: key, entity: e}
		for _, name := range append(e.Aliases, e.Name) {
			phrase := kgPhrase(name)
			n := phraseLength(phrase)
			if (n > 1 || phrase == query) && strings.Contains(query, phrase) {
				c.length = max(c.length, n)
			}
		}
		candidates = append(candidates, c)
	}
	slices.SortStableFunc(candidates, func(a, b candidate) int { return cmp.Compare(b.length, a.length) })
	// Limit distinct vertices, not their document rows or original spellings.
	chosen := make(map[kg.Vertex]bool)
	var selected []kg.Entity
	for _, c := range candidates {
		if !chosen[c.key] {
			if len(chosen) == seedLimit || types[c.key] == "" || (c.length == 0 && candidates[0].length > 0) {
				continue
			}
			chosen[c.key] = true
		}
		selected = append(selected, c.entity)
	}
	return selected
}

// Start with breadth-first order. An edge between the seeds, or two edges
// meeting at one vertex, can explain how the named entities are related.
// Repeated edges from the same seed are not a bridge. Report whether the
// labels already identified a path so a weaker text match cannot replace it.
func rankDocumentRelations(question string, seeds kg.Frontier, relations []kg.Relation) bool {
	first := make(map[kg.Vertex]kg.Vertex)
	bridge := make(map[kg.Vertex]bool)
	for _, r := range relations {
		if r.Hop != 1 {
			continue
		}
		seed, neighbor := kg.Key(r.TemplateID, r.From), kg.Key(r.TemplateID, r.To)
		if seeds[seed] == nil {
			seed, neighbor = neighbor, seed
		}
		if seeds[neighbor] != nil {
			continue // Direct edges are ranked separately; a self-loop isn't a bridge.
		}
		if prev, ok := first[neighbor]; ok && prev != seed {
			bridge[neighbor] = true
		}
		first[neighbor] = seed
	}
	query := kgPhrase(question)
	priority := func(r kg.Relation) int {
		from, to := kg.Key(r.TemplateID, r.From), kg.Key(r.TemplateID, r.To)
		if seeds[from] != nil && seeds[to] != nil && from != to {
			return 3
		}
		if bridge[from] || bridge[to] {
			return 2
		}
		if label := kgPhrase(r.Type); phraseLength(label) > 0 && strings.Contains(query, label) {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(relations, func(a, b kg.Relation) int {
		if a.Hop != b.Hop {
			return cmp.Compare(a.Hop, b.Hop)
		}
		return cmp.Compare(priority(b), priority(a))
	})

	// Preserve direct links and common neighbors. Otherwise a busy first
	// hop can exhaust both the citation window and the response before a
	// question-specific continuation is considered.
	start := 0
	for start < len(relations) && relations[start].Hop == 1 && priority(relations[start]) >= 2 {
		start++
	}
	// A path from just one of two disconnected seeds may lead to the
	// wrong counterpart even when both predicates match the question.
	if len(seeds) > 1 && start == 0 {
		return false
	}
	return promoteDocumentPath(question, seeds, relations[start:], nil)
}

// Promote one connected pair, not a second-hop edge on its own. Match
// labels before the source read. With passages, only use terms supported
// by the returned excerpts and require an unambiguous best pair.
func promoteDocumentPath(question string, seeds kg.Frontier, edges []kg.Relation, passages []kg.Passage) bool {
	if len(edges) < 2 || edges[len(edges)-1].Hop != 2 {
		return false
	}
	terms := documentTerms(kg.Excerpt(question))
	for seed := range seeds {
		for term := range documentTerms(seed.Name) {
			delete(terms, term)
		}
	}
	if len(terms) < 2 {
		return false
	}
	clauses := pathClauses(passages)
	parents := make(map[kg.Vertex][]int)
	matches := make([]map[string]bool, len(edges))
	best, parent, child := 0, -1, -1
	for i, e := range edges {
		if len(e.SourceChunkIDs) == 0 {
			continue
		}
		matches[i] = pathTerms(e, terms, clauses)
		if len(matches[i]) == 0 {
			continue
		}
		from, to := kg.Key(e.TemplateID, e.From), kg.Key(e.TemplateID, e.To)
		if from == to {
			continue
		}
		if e.Hop == 1 {
			if seeds[from] == nil {
				from, to = to, from
			}
			if seeds[from] != nil && seeds[to] == nil {
				parents[to] = append(parents[to], i)
			}
			continue
		}
		if seeds[from] != nil || seeds[to] != nil {
			continue
		}
		for _, via := range []kg.Vertex{from, to} {
			for _, j := range parents[via] {
				// Labels retain the original rank on ties. Don't guess
				// between equally plausible text-only continuations.
				if score := pathCoverage(matches[j], matches[i]); score > best {
					best, parent, child = score, j, i
				} else if passages != nil && score == best {
					child = -1
				}
			}
		}
	}
	if child < 0 {
		return false
	}
	first, second := edges[parent], edges[child]
	copy(edges[1:parent+1], edges[:parent])
	copy(edges[2:child+1], edges[1:child])
	edges[0], edges[1] = first, second
	return true
}

func pathClauses(passages []kg.Passage) map[sourceKey][]string {
	if passages == nil {
		return nil
	}
	clauses := make(map[sourceKey][]string, len(passages))
	for _, p := range passages {
		key := sourceKey{p.DocID, p.ChunkID}
		for _, part := range strings.FieldsFunc(p.Content, func(r rune) bool {
			return isSentenceTerminator(r) || r == ',' || r == '，'
		}) {
			clauses[key] = append(clauses[key], kgPhrase(part))
		}
	}
	return clauses
}

// Keep the first predicate anchored to the question. A second label such as
// "located_in" may be less specific than its source. Never pool clues across
// clauses or count a word inside either name as a predicate in the fallback.
func pathTerms(e kg.Relation, terms map[string]bool, clauses map[sourceKey][]string) map[string]bool {
	if clauses == nil || e.Hop == 1 {
		label := documentTerms(e.Type)
		for t := range label {
			if !terms[t] {
				delete(label, t)
			}
		}
		terms = label
	}
	if clauses == nil || len(terms) == 0 {
		return terms
	}
	from, to := kgPhrase(e.From), kgPhrase(e.To)
	if strings.Contains(from, to) || strings.Contains(to, from) {
		return nil
	}
	var best map[string]bool
	for _, id := range e.SourceChunkIDs {
		for _, clause := range clauses[sourceKey{e.DocID, id}] {
			if !strings.Contains(clause, from) {
				continue
			}
			rest := strings.ReplaceAll(clause, from, " | ")
			if !strings.Contains(rest, to) {
				continue
			}
			rest = strings.ReplaceAll(rest, to, " | ")
			matched := make(map[string]bool)
			longest := 0
			for term := range terms {
				if strings.Contains(rest, term) {
					matched[term] = true
					longest = max(longest, phraseLength(term))
				}
			}
			// A lone word in a long clause can describe a different
			// attribute. Without a label match, require it to cover at
			// least half the non-name characters. The bars mask names.
			if e.Hop == 2 && len(matched) == 1 && 2*longest < phraseLength(rest)-strings.Count(rest, "|") {
				continue
			}
			if len(matched) > len(best) {
				best = matched
			}
		}
	}
	return best
}

// Both predicates must add information. Overlapping terms only count once.
func pathCoverage(first, second map[string]bool) int {
	shared := 0
	for term := range second {
		if first[term] {
			shared++
		}
	}
	if shared == min(len(first), len(second)) {
		return 0
	}
	return len(first) + len(second) - shared
}
