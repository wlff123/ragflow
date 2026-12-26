package graphretrieval

import (
	"context"
	"slices"
	"strings"

	"ragflow/internal/kg"
)

// The first passage supports the first edge. A same-document extension is
// background only; it must never be presented as a second graph citation.
type evidencePath struct {
	first, second kg.Relation
	source, extra kg.Passage
}

// PathInput describes the visible answer material and the original ranked
// window. Limit includes passages already added by other graph routes.
type PathInput struct {
	Hits, Related []kg.Passage
	Ranked        []map[string]any
	Limit         int
}

// PathPassages fills one complete path, never a detached tail. Prefer an
// explicit second hop over same-document background, then an introduction.
func (r Retriever) PathPassages(ctx context.Context, req Request, walk Result, in PathInput) []kg.Passage {
	slots := in.Limit - len(in.Related)
	if slots <= 0 || ctx.Err() != nil {
		return nil
	}
	rd, err := r.reader(req)
	if err != nil {
		return nil
	}
	var hits []kg.Passage
	for _, p := range in.Hits {
		if p.DatasetID == req.DatasetID && rd.allowed[p.DocID] {
			hits = append(hits, p)
		}
	}
	seen := slices.Concat(hits, in.Related)
	path, explicit := rd.continuation(req, walk, hits, in.Ranked)
	if !explicit && len(in.Ranked) > 0 {
		if pair := rd.bridgePair(req, walk, in.Ranked, seen, slots); pair.extra.ChunkID != "" {
			path = pair
		}
	}
	if path.extra.ChunkID == "" || covered(path.extra, seen) || covered(path.extra, []kg.Passage{path.source}) || !rd.verifyPath(ctx, path, walk.Entities) {
		return nil
	}
	if covered(path.source, seen) {
		return []kg.Passage{path.extra}
	}
	return []kg.Passage{path.source, path.extra}
}

// covered compares document-local IDs and visible text, not graph references.
func covered(p kg.Passage, seen []kg.Passage) bool {
	text := strings.TrimSpace(strings.TrimSuffix(p.Content, "..."))
	return text == "" || slices.ContainsFunc(seen, func(h kg.Passage) bool {
		return (h.DatasetID == p.DatasetID && h.DocID == p.DocID && h.ChunkID == p.ChunkID) || strings.Contains(h.Content, text)
	})
}

func (r *reader) bridgePair(req Request, walk Result, ranked []map[string]any, seen []kg.Passage, slots int) evidencePath {
	query := kgPhrase(req.Query)
	paths := map[CitedLink]evidencePath{}
	var links []CitedLink
	for _, e := range walk.Relations {
		if e.Hop != 1 || !r.allowed[e.DocID] || e.TemplateID == "" || !mentions(query, e.Type) {
			continue
		}
		for _, p := range walk.Passages {
			// The relation may use a pronoun for the bridge. The cited
			// passage must still contain the named anchor; the ranked
			// passage must spell out the bridge in the same document.
			if !cites(req.DatasetID, e, p) {
				continue
			}
			text := kgPhrase(p.Content)
			anchor := e.From
			if mentions(query, e.To) {
				anchor = e.To
			}
			if !mentions(text, anchor) {
				continue
			}
			link := CitedLink{TenantID: req.TenantID, DatasetID: req.DatasetID, DocID: e.DocID, TemplateID: e.TemplateID, From: e.From, To: e.To, Type: e.Type}
			links = append(links, link)
			paths[link] = evidencePath{first: e, source: p}
			break
		}
	}
	link, term := uniqueBridge(req.Query, links)
	path := paths[link]
	if term == "" || (slots < 2 && !covered(path.source, seen)) {
		return evidencePath{}
	}
	path.extra, _ = rankedBridgeSource(link, term, ranked, slices.Concat(seen, walk.Passages))
	return path
}

// Verify the concrete document, template and source of every endpoint in
// one bounded read. An ES terms filter can also return cross-document pairs.
func (r *reader) verifyPath(ctx context.Context, p evidencePath, entities []kg.Entity) bool {
	type endpoint struct {
		doc string
		kg.Vertex
	}
	want := map[endpoint]bool{}
	names := kg.Frontier{}
	scope := r.scope
	scope.Documents = nil
	for _, e := range []kg.Relation{p.first, p.second} {
		if e.Hop == 0 {
			continue
		}
		if !slices.Contains(scope.Documents, e.DocID) {
			scope.Documents = append(scope.Documents, e.DocID)
		}
		for _, name := range []string{e.From, e.To} {
			v := kg.Key(e.TemplateID, name)
			names[v] = append(names[v], name)
			want[endpoint{e.DocID, v}] = true
		}
	}
	res, err := r.compiled(ctx, scope.Rows("entity", neighborLimit, names.Filter("name_kwd")))
	if err != nil || res.Total != int64(len(res.Chunks)) {
		return false
	}
	types := map[kg.Vertex]string{}
	seen := map[endpoint]bool{}
	for _, row := range res.Chunks {
		e, ok := kg.ParseEntity(row)
		v := kg.Key(templateID(row), e.Name)
		k := endpoint{e.DocID, v}
		if !ok || names[v] == nil || seen[k] || (types[v] != "" && types[v] != e.Type) {
			return false
		}
		// Entity definitions may be in another chunk of the same document.
		// Only the edge itself must cite the exact supporting passage.
		if !slices.ContainsFunc(e.SourceChunkIDs, func(id string) bool { return strings.TrimSpace(id) != "" }) {
			return false
		}
		types[v], seen[k] = e.Type, true
		delete(want, k)
	}
	for _, e := range entities {
		if t := types[kg.Key(e.TemplateID, e.Name)]; t != "" && t != e.Type {
			return false
		}
	}
	return len(want) == 0 && ctx.Err() == nil
}
