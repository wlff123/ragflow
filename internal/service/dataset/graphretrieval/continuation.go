package graphretrieval

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"ragflow/internal/kg"
)

func mentions(phrase, name string) bool {
	term := kgPhrase(name)
	return phraseLength(term) >= 2 && strings.Contains(phrase, term)
}

func cites(kb string, e kg.Relation, p kg.Passage) bool {
	return p.DatasetID == kb && p.DocID == e.DocID && p.ChunkID != "" && slices.Contains(e.SourceChunkIDs, p.ChunkID)
}

func statement(text string, e kg.Relation, predicate bool) bool {
	for _, sentence := range strings.FieldsFunc(kg.Excerpt(text), isSentenceTerminator) {
		s := kgPhrase(sentence)
		if mentions(s, e.From) && mentions(s, e.To) && (!predicate || mentions(s, e.Type)) {
			return true
		}
	}
	return false
}

// The named endpoint must occur with the bridge in a visible sentence.
func bridgeName(query string, e kg.Relation, h kg.Passage) string {
	from := mentions(query, e.From)
	if from == mentions(query, e.To) || !statement(h.Content, e, mentions(query, e.Type)) {
		return ""
	}
	if from {
		return e.To
	}
	return e.From
}

// profilePrefix distinguishes a longer, possibly conflicting name from a
// delimited heading. Normalization alone would separate every Han character.
func profilePrefix(text, name string) (prefix, boundary bool) {
	delim := func(r rune) bool { return unicode.IsSpace(r) || unicode.IsPunct(r) }
	text, name = strings.TrimLeftFunc(text, delim), strings.TrimFunc(name, delim)
	if name == "" || len(text) < len(name) || !strings.EqualFold(text[:len(name)], name) {
		return false, false
	}
	next, _ := utf8.DecodeRuneInString(text[len(name):])
	return true, delim(next) || next == '是'
}

type claim struct {
	bridge                          kg.Vertex
	predicate, target, introduction string
	outgoing                        bool
}

func pathClaim(query string, bridge kg.Vertex, text string, first, second kg.Relation) claim {
	from, to := kg.Key(second.TemplateID, second.From), kg.Key(second.TemplateID, second.To)
	other := to
	if bridge == to {
		other = from
	}
	if from == to || (from != bridge && to != bridge) || mentions(query, other.Name) {
		return claim{}
	}
	label := kgPhrase(second.Type)
	// Repeated roles often identify siblings rather than a chain. Require
	// an explicit repeated request and a directed A -> B -> C traversal.
	if label == kgPhrase(first.Type) && (kg.Key(first.TemplateID, first.To) != bridge || from != bridge || strings.Count(query, label) < 2) {
		return claim{}
	}
	if mentions(query, second.Type) {
		if !statement(text, second, true) {
			return claim{}
		}
		return claim{bridge: bridge, predicate: label, target: other.Name, outgoing: from == bridge}
	}
	_, boundary := profilePrefix(text, bridge.Name)
	if !boundary || !mentions(query, first.Type) {
		return claim{}
	}
	head := text
	if i := strings.IndexFunc(head, isSentenceTerminator); i >= 0 {
		head = head[:i]
	}
	if !statement(head, second, false) {
		return claim{}
	}
	// Compare the defining clause, not incidental details later in the
	// sentence. A heading followed by a comma is not itself a definition.
	if i := strings.IndexAny(head, ",，"); i >= 0 && phraseLength(kgPhrase(head[:i])) > phraseLength(kgPhrase(bridge.Name)) {
		head = head[:i]
	}
	return claim{bridge: bridge, introduction: kgPhrase(head)}
}

func (r *reader) visiblePaths(req Request, walk Result, hits []kg.Passage) (map[kg.Vertex]evidencePath, map[sourceKey][]kg.Relation) {
	query := kgPhrase(req.Query)
	links := map[kg.Vertex]evidencePath{}
	bySource := map[sourceKey][]kg.Relation{}
	for _, e := range walk.Relations {
		if e.TemplateID == "" || !r.allowed[e.DocID] {
			continue
		}
		switch e.Hop {
		case 1:
			for _, h := range hits {
				if !cites(req.DatasetID, e, h) {
					continue
				}
				name := bridgeName(query, e, h)
				named := mentions(query, e.Type)
				if name == "" {
					continue
				}
				key := kg.Key(e.TemplateID, name)
				if old, ok := links[key]; !ok || (named && !mentions(query, old.first.Type)) {
					links[key] = evidencePath{first: e, source: h}
				}
				break
			}
		case 2:
			for _, id := range e.SourceChunkIDs {
				key := sourceKey{e.DocID, id}
				bySource[key] = append(bySource[key], e)
			}
		}
	}
	return links, bySource
}

// Rank breaks ties between copies of one claim, never between different
// claims. The bool also blocks weaker fallbacks on an explicit conflict.
func (r *reader) continuation(req Request, walk Result, hits []kg.Passage, ranked []map[string]any) (evidencePath, bool) {
	links, bySource := r.visiblePaths(req, walk, hits)
	query := kgPhrase(req.Query)
	if len(links) == 0 {
		return evidencePath{}, false
	}
	var best claim
	var pick evidencePath
	conflict := false
	for _, row := range ranked {
		doc := str(row["doc_id"])
		edges := bySource[sourceKey{doc, str(row["id"])}]
		if len(edges) == 0 {
			continue
		}
		p, ok := rankedSource(row, req.TenantID, req.DatasetID, doc)
		if !ok {
			continue
		}
		for _, e := range edges {
			for _, name := range []string{e.From, e.To} {
				key := kg.Key(e.TemplateID, name)
				path, ok := links[key]
				if !ok || path.first.DocID == doc {
					continue
				}
				c := pathClaim(query, key, p.Content, path.first, e)
				if c == (claim{}) {
					continue
				}
				if c.introduction != "" && (best.predicate != "" || hasIntroduction(hits, name)) {
					continue
				}
				if best == (claim{}) || (best.predicate == "" && c.predicate != "") {
					path.second, path.extra = e, p
					best, pick, conflict = c, path, false
				} else if best != c {
					conflict = true
				}
			}
		}
	}
	if conflict {
		return evidencePath{}, best.predicate != ""
	}
	if best == (claim{}) {
		pick = uniqueProfile(walk.Passages, links, bySource, hits)
	}
	return pick, best.predicate != ""
}

func hasIntroduction(hits []kg.Passage, name string) bool {
	return slices.ContainsFunc(hits, func(h kg.Passage) bool {
		prefix, _ := profilePrefix(h.Content, name)
		return prefix
	})
}

// A longer heading with the same prefix makes this identity ambiguous.
// Preserve source order, never map iteration order, across distinct bridges.
func uniqueProfile(passages []kg.Passage, links map[kg.Vertex]evidencePath, bySource map[sourceKey][]kg.Relation, hits []kg.Passage) evidencePath {
	profiles := map[kg.Vertex]evidencePath{}
	var order []kg.Vertex
	for _, p := range passages {
		for _, e := range bySource[sourceKey{p.DocID, p.ChunkID}] {
			for _, name := range []string{e.From, e.To} {
				key := kg.Key(e.TemplateID, name)
				path, ok := links[key]
				if !ok || path.source.DatasetID != p.DatasetID || strings.EqualFold(e.From, e.To) || kgPhrase(e.Type) == kgPhrase(path.first.Type) {
					continue
				}
				prefix, boundary := profilePrefix(p.Content, name)
				if !prefix || hasIntroduction(hits, name) {
					continue
				}
				old, found := profiles[key]
				if !found {
					order = append(order, key)
				}
				path.second, path.extra = e, p
				if !boundary || (found && old.extra.Content != p.Content) {
					path = evidencePath{}
				}
				profiles[key] = path
			}
		}
	}
	for _, k := range order {
		if p := profiles[k]; p.extra.ChunkID != "" && !covered(p.extra, hits) {
			return p
		}
	}
	return evidencePath{}
}
