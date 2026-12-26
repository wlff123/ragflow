package graphretrieval

import (
	"strings"

	"ragflow/internal/kg"
)

// CitedLink identifies a first hop and its already authorized source.
// The document is taken from the citation, not from a search candidate.
type CitedLink struct {
	TenantID, DatasetID, DocID, TemplateID string
	From, To, Type                         string
}

// Only extend a named anchor across a named predicate. Don't guess between
// competing destinations, even if one of them happens to rank higher.
func uniqueBridge(question string, links []CitedLink) (CitedLink, string) {
	query := kgPhrase(question)
	var selected CitedLink
	var bridge string
	for _, link := range links {
		if !mentions(query, link.Type) {
			continue
		}
		a, b := kgPhrase(link.From), kgPhrase(link.To)
		if phraseLength(a) < 2 || phraseLength(b) < 2 || strings.Contains(query, a) == strings.Contains(query, b) {
			continue
		}
		if bridge != "" && selected != link {
			return CitedLink{}, ""
		}
		selected, bridge = link, b
		if strings.Contains(query, b) {
			bridge = a
		}
	}
	return selected, bridge
}

// RankedRelatedPassage uses the original order without issuing another read.
// A below-threshold candidate needs the other endpoint in the visible text;
// being in the same document is not sufficient. This is not a new citation.
func RankedRelatedPassage(question string, links []CitedLink, rows []map[string]any, seen []kg.Passage) (kg.Passage, bool) {
	link, bridge := uniqueBridge(question, links)
	return rankedBridgeSource(link, bridge, rows, seen)
}

func rankedBridgeSource(link CitedLink, bridge string, rows []map[string]any, seen []kg.Passage) (kg.Passage, bool) {
	if bridge == "" || link.TenantID == "" || link.DatasetID == "" || link.TemplateID == "" || link.DocID == "" || link.DocID == link.DatasetID {
		return kg.Passage{}, false
	}
	ids, texts := map[string]bool{}, map[string]bool{}
	for _, p := range seen {
		if p.DatasetID == link.DatasetID && p.DocID == link.DocID {
			ids[p.ChunkID] = true
		}
		texts[strings.TrimSpace(kg.Excerpt(p.Content))] = true
	}
	for _, row := range rows {
		p, ok := rankedSource(row, link.TenantID, link.DatasetID, link.DocID)
		if ok && !ids[p.ChunkID] && !texts[strings.TrimSpace(p.Content)] && strings.Contains(kgPhrase(p.Content), bridge) {
			return p, true
		}
	}
	return kg.Passage{}, false
}

// Never substitute a child fragment for its promoted parent.
func rankedSource(row map[string]any, tenant, kb, doc string) (kg.Passage, bool) {
	if strings.TrimSpace(str(row["id"])) == "" || row["_index"] != corpusIndexPrefix+tenant || !validSourceRow(row, kb, doc) || (row["mom_id"] != nil && row["mom_id"] != "") {
		return kg.Passage{}, false
	}
	content := str(row["content_with_weight"])
	excerpt := kg.Excerpt(content)
	return kg.Passage{DatasetID: kb, DocID: doc, ChunkID: str(row["id"]), DocName: str(row["docnm_kwd"]), Content: excerpt, Truncated: excerpt != content}, true
}
