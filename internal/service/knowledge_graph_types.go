package service

import "time"

// KnowledgeGraphOptions is independent of ordinary compiled-chunk retrieval.
type KnowledgeGraphOptions struct {
	Enabled                bool  `json:"enabled"`
	IncludeContextChunk    *bool `json:"include_context_chunk,omitempty"`
	IncludeRelatedPassages bool  `json:"include_related_passages,omitempty"`
}

type KnowledgeGraphResult struct {
	Status          string          `json:"status"`
	Reason          string          `json:"reason,omitempty"`
	Context         string          `json:"context"`
	Entities        []GraphEntity   `json:"entities"`
	Relations       []GraphRelation `json:"relations"`
	Passages        []GraphPassage  `json:"passages"`
	RelatedPassages []GraphPassage  `json:"related_passages,omitempty"`
	// Output checks share the graph deadline, not a new timeout per page or dataset.
	Deadline time.Time `json:"-"`
}

type GraphEntity struct {
	ID         string `json:"id"`
	DatasetID  string `json:"dataset_id"`
	DocumentID string `json:"document_id"`
	TemplateID string `json:"template_id"`
	Name       string `json:"name"`
	Type       string `json:"type"`
}

type GraphRelation struct {
	From         string   `json:"from"`
	To           string   `json:"to"`
	Type         string   `json:"type"`
	Hop          int      `json:"hop"`
	EvidenceRefs []string `json:"evidence_refs"`
}

type GraphPassage struct {
	Ref             string `json:"ref,omitempty"`
	ID              string `json:"id"`
	DocumentID      string `json:"document_id"`
	DatasetID       string `json:"dataset_id"`
	DocumentKeyword string `json:"document_keyword"`
	Content         string `json:"content"`
	Truncated       bool   `json:"truncated,omitempty"`
}

// EmptyKnowledgeGraph never exposes partial evidence on a degraded request.
func EmptyKnowledgeGraph(reason string) *KnowledgeGraphResult {
	status := "empty"
	if reason != "" {
		status = "degraded"
	}
	return &KnowledgeGraphResult{Status: status, Reason: reason, Entities: []GraphEntity{}, Relations: []GraphRelation{}, Passages: []GraphPassage{}}
}
