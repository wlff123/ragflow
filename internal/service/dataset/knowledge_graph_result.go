package dataset

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"ragflow/internal/kg"
	"ragflow/internal/service"
	"ragflow/internal/service/dataset/graphretrieval"
)

func graphPassage(p kg.Passage) service.GraphPassage {
	return service.GraphPassage{DatasetID: p.DatasetID, DocumentID: p.DocID, ID: p.ChunkID, DocumentKeyword: p.DocName, Content: p.Content, Truncated: p.Truncated}
}

func graphSources(passages []service.GraphPassage) []kg.Passage {
	sources := make([]kg.Passage, 0, len(passages))
	for _, p := range passages {
		sources = append(sources, kg.Passage{DatasetID: p.DatasetID, DocID: p.DocumentID, ChunkID: p.ID, Content: p.Content})
	}
	return sources
}

type graphCandidate struct {
	from, to service.GraphEntity
	kind     string
	hop      int
	sources  []service.GraphPassage
}

// Only the passages loaded by the document walk can support a relation. A
// source attached to another document (or only to an entity) is not proof.
func graphCandidates(kb string, docs []string, walk graphretrieval.Result) []graphCandidate {
	type source struct{ doc, chunk string }
	type endpoint struct {
		doc string
		kg.Vertex
	}
	entities := make(map[endpoint]service.GraphEntity)
	types := make(map[kg.Vertex]string)
	for _, e := range walk.Entities {
		if e.TemplateID == "" || e.Name == "" || !slices.Contains(docs, e.DocID) {
			continue
		}
		key := kg.Key(e.TemplateID, e.Name)
		if prev, ok := types[key]; ok && prev != e.Type {
			types[key] = "" // Never bridge conflicting types across documents.
		} else {
			types[key] = e.Type
		}
		entities[endpoint{e.DocID, key}] = service.GraphEntity{DatasetID: kb, DocumentID: e.DocID, TemplateID: e.TemplateID, Name: e.Name, Type: e.Type}
	}
	passages := make(map[source]service.GraphPassage)
	for _, p := range walk.Passages {
		if p.DatasetID != kb || p.ChunkID == "" || strings.TrimSpace(p.Content) == "" || !slices.Contains(docs, p.DocID) {
			continue
		}
		passages[source{p.DocID, p.ChunkID}] = graphPassage(p)
	}
	var out []graphCandidate
	for _, r := range walk.Relations {
		a, b := kg.Key(r.TemplateID, r.From), kg.Key(r.TemplateID, r.To)
		from, to := entities[endpoint{r.DocID, a}], entities[endpoint{r.DocID, b}]
		if from.Name == "" || to.Name == "" || types[a] == "" || types[b] == "" || r.Type == "" || (r.Hop != 1 && r.Hop != 2) {
			continue
		}
		c := graphCandidate{from: from, to: to, kind: r.Type, hop: r.Hop}
		for _, id := range r.SourceChunkIDs {
			if p, ok := passages[source{r.DocID, id}]; ok && !slices.Contains(c.sources, p) {
				c.sources = append(c.sources, p)
			}
		}
		if len(c.sources) > 0 {
			out = append(out, c)
		}
	}
	return out
}

// Mark both occurrences, including the first one, when a name is ambiguous.
func ambiguousGraphNames(groups [][]graphCandidate) map[string]bool {
	first := make(map[string]service.GraphEntity)
	ambiguous := make(map[string]bool)
	for _, group := range groups {
		for _, c := range group {
			for _, e := range []service.GraphEntity{c.from, c.to} {
				name := strings.ToLower(e.Name)
				if prev, ok := first[name]; ok && prev != e {
					ambiguous[name] = true
				}
				first[name] = e
			}
		}
	}
	return ambiguous
}

// A name is a traversal hint, not a cross-document identity. There are
// at most two endpoints per returned edge, so a short scan suffices.
func assignGraphEntity(entities []service.GraphEntity, e service.GraphEntity) ([]service.GraphEntity, string) {
	for _, existing := range entities {
		if existing.DatasetID == e.DatasetID && existing.DocumentID == e.DocumentID && existing.TemplateID == e.TemplateID && existing.Name == e.Name {
			return entities, existing.ID
		}
	}
	e.ID = fmt.Sprintf("e%d", len(entities)+1)
	return append(entities, e), e.ID
}

// Walks put supporting edges first. Round-robin without moving a second
// hop ahead of its first hop. Commit IDs only after the whole line fits.
func assembleGraph(groups [][]graphCandidate) (*service.KnowledgeGraphResult, []graphCandidate) {
	g := service.EmptyKnowledgeGraph("")
	var citedFirstHops []graphCandidate
	// Each group is one dataset. Only traversal, not attribution, crosses documents.
	firstHop := make([]map[kg.Vertex]bool, len(groups))
	for i := range groups {
		firstHop[i] = make(map[kg.Vertex]bool)
	}
	ambiguous := ambiguousGraphNames(groups)
	label := func(e service.GraphEntity, id string) string {
		if ambiguous[strings.ToLower(e.Name)] {
			return e.Name + " (" + id + ")"
		}
		return e.Name
	}
	for more := true; more && len(g.Relations) < graphMaxRelations; {
		more = false
		for i := range groups {
			for len(groups[i]) > 0 && len(g.Relations) < graphMaxRelations {
				c := groups[i][0]
				groups[i] = groups[i][1:]
				a, b := kg.Key(c.from.TemplateID, c.from.Name), kg.Key(c.to.TemplateID, c.to.Name)
				if c.hop == 2 && !firstHop[i][a] && !firstHop[i][b] {
					continue
				}
				passages, refs := assignGraphRefs(g.Passages, c.sources)
				if len(refs) == 0 {
					continue
				}
				entities, from := assignGraphEntity(g.Entities, c.from)
				entities, to := assignGraphEntity(entities, c.to)
				line := fmt.Sprintf("[%s] %s —%s→ %s", strings.Join(refs, ","), label(c.from, from), c.kind, label(c.to, to))
				if g.Context != "" {
					line = "\n" + line
				}
				if utf8.RuneCountInString(g.Context)+utf8.RuneCountInString(line) > graphMaxContextRunes {
					continue
				}
				g.Entities = entities
				g.Status = "ok"
				g.Context += line
				g.Passages = passages
				g.Relations = append(g.Relations, service.GraphRelation{From: from, To: to, Type: c.kind, Hop: c.hop, EvidenceRefs: refs})
				if c.hop == 1 {
					firstHop[i][a], firstHop[i][b] = true, true
					citedFirstHops = append(citedFirstHops, c)
				}
				more = true
				break
			}
		}
	}
	return g, citedFirstHops
}

func assignGraphRefs(existing, sources []service.GraphPassage) ([]service.GraphPassage, []string) {
	passages := slices.Clone(existing)
	var refs []string
	for _, p := range sources {
		i := slices.IndexFunc(passages, func(other service.GraphPassage) bool {
			return other.DatasetID == p.DatasetID && other.DocumentID == p.DocumentID && other.ID == p.ID
		})
		if i < 0 {
			if len(passages) >= graphMaxPassages {
				continue
			}
			i = len(passages)
			p.Ref = fmt.Sprintf("G%d", i+1)
			passages = append(passages, p)
		}
		refs = append(refs, passages[i].Ref)
	}
	return passages, refs
}
