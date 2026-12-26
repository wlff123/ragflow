package dataset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ragflow/internal/common"
	"ragflow/internal/dao"
	enginetypes "ragflow/internal/engine/types"
	"ragflow/internal/entity"
	"ragflow/internal/kg"
	"ragflow/internal/service"
	"ragflow/internal/service/dataset/graphretrieval"
)

func twoHopGraph(kb string) graphretrieval.Result {
	return graphretrieval.Result{
		Entities: []kg.Entity{
			{Name: "Alice", Type: "person", TemplateID: "t", DocID: "a"}, {Name: "Project", Type: "project", TemplateID: "t", DocID: "a"},
			{Name: "Bob", Type: "person", TemplateID: "t", DocID: "b"}, {Name: "Project", Type: "project", TemplateID: "t", DocID: "b"},
		},
		Relations: []kg.Relation{
			{From: "Alice", To: "Project", Type: "joined", TemplateID: "t", DocID: "a", Hop: 1, SourceChunkIDs: []string{"one"}},
			{From: "Bob", To: "Project", Type: "leads", TemplateID: "t", DocID: "b", Hop: 2, SourceChunkIDs: []string{"two"}},
		},
		Passages: []kg.Passage{{DatasetID: kb, DocID: "a", ChunkID: "one", Content: "Alice joined"}, {DatasetID: kb, DocID: "b", ChunkID: "two", Content: "Bob leads", Truncated: true}},
	}
}

func TestGraphRejectsDisconnectedOrAmbiguousEvidence(t *testing.T) {
	docs := []string{"a", "b"}
	for name, change := range map[string]func(*graphretrieval.Result){
		"missing":          func(g *graphretrieval.Result) { g.Passages = g.Passages[1:] },
		"other dataset":    func(g *graphretrieval.Result) { g.Passages[0].DatasetID = "foreign" },
		"other document":   func(g *graphretrieval.Result) { g.Passages[0].DocID = "b" },
		"wrong chunk":      func(g *graphretrieval.Result) { g.Relations[0].SourceChunkIDs = []string{"two"} },
		"other template":   func(g *graphretrieval.Result) { g.Entities[0].TemplateID = "foreign" },
		"foreign endpoint": func(g *graphretrieval.Result) { g.Entities[0].DocID = "b" },
		"ambiguous bridge": func(g *graphretrieval.Result) { g.Entities[3].Type = "place" },
		"name collision": func(g *graphretrieval.Result) {
			other := g.Entities[0]
			other.Type = "place"
			g.Entities = append(g.Entities, other)
		},
		"oversized first hop": func(g *graphretrieval.Result) {
			g.Relations[0].Type = strings.Repeat("测", graphMaxContextRunes)
		},
	} {
		t.Run(name, func(t *testing.T) {
			walk := twoHopGraph("kb")
			change(&walk)
			got, first := assembleGraph([][]graphCandidate{graphCandidates("kb", docs, walk)})
			if got.Status != "empty" || got.Context != "" || len(got.Entities)+len(got.Relations)+len(got.Passages)+len(first) != 0 {
				t.Fatalf("unexpected graph: %+v", got)
			}
		})
	}
}

func TestGraphRoundRobinAndCaps(t *testing.T) {
	var groups [][]graphCandidate
	for _, kb := range []string{"A", "B", "C", "D"} {
		groups = append(groups, graphCandidates(kb, []string{"a", "b"}, twoHopGraph(kb)))
	}
	got, _ := assembleGraph(groups)
	if len(got.Relations) != 6 || len(got.Passages) != 6 || len(got.Entities) != 12 || !got.Passages[4].Truncated {
		t.Fatalf("wrong graph limits: %+v", got)
	}
	for i, kb := range []string{"A", "B", "C", "D", "A", "B"} {
		if got.Passages[i].DatasetID != kb || !slices.Equal(got.Relations[i].EvidenceRefs, []string{got.Passages[i].Ref}) {
			t.Fatalf("wrong order or references: %+v", got)
		}
	}
	if got.Relations[4].To == got.Relations[0].To || got.Relations[4].To == got.Relations[1].To || !strings.HasSuffix(got.Context, "[G6] Bob (e11) —leads→ Project (e12)") {
		t.Errorf("endpoint identity or direction lost: %+v", got)
	}
}

func TestGraphNamesAreLocalToCitedDocuments(t *testing.T) {
	walk := twoHopGraph("kb")
	walk.Relations[1].Hop = 1
	walk.Relations = append(walk.Relations, walk.Relations[0])
	walk.Relations[2].Type = "funded"
	g, _ := assembleGraph([][]graphCandidate{graphCandidates("kb", []string{"a", "b"}, walk)})
	if len(g.Entities) != 4 || len(g.Relations) != 3 || g.Relations[0].To == g.Relations[1].To || g.Relations[0].To != g.Relations[2].To {
		t.Fatalf("merged names across documents or split one document: %+v", g)
	}
	if g.Entities[1].DocumentID != "a" || g.Entities[3].DocumentID != "b" || !strings.Contains(g.Context, "Project (e2)") || !strings.Contains(g.Context, "Project (e4)") {
		t.Fatalf("missing source distinctions: %+v", g)
	}
}

func TestGraphBridgeKeepsDocumentSpellingAndRequiresLocalRow(t *testing.T) {
	walk := twoHopGraph("kb")
	walk.Entities[3].Name, walk.Relations[1].To = "PROJECT", "PROJECT"
	assemble := func() *service.KnowledgeGraphResult {
		g, _ := assembleGraph([][]graphCandidate{graphCandidates("kb", []string{"a", "b"}, walk)})
		return g
	}
	if g := assemble(); len(g.Relations) != 2 || g.Entities[3].Name != "PROJECT" || g.Entities[3].DocumentID != "b" {
		t.Fatalf("lost case-insensitive path or local spelling: %+v", g)
	}
	walk.Entities = walk.Entities[:3]
	if g := assemble(); len(g.Relations) != 1 || len(g.Passages) != 1 || g.Passages[0].DocumentID != "a" {
		t.Fatalf("borrowed entity from another document: %+v", g)
	}
}

type graphTestEngine struct{ fakeChatDocEngine }

func (graphTestEngine) GetType() string { return "elasticsearch" }

// Exercise the actual retrieval strategy. Only the engine is a test double;
// the Agent service is neither installed nor consulted.
type recordingGraphEngine struct {
	graphTestEngine
	calls     []*enginetypes.SearchRequest
	deadlines []time.Time
	fail      error
}

func (e *recordingGraphEngine) Search(ctx context.Context, q *enginetypes.SearchRequest) (*enginetypes.SearchResult, error) {
	if len(q.MatchExprs) > 0 {
		e.calls = append(e.calls, q)
		deadline, _ := ctx.Deadline()
		e.deadlines = append(e.deadlines, deadline)
	}
	if q.KbIDs[0] == "k2" {
		return &enginetypes.SearchResult{}, e.fail
	}
	row := map[string]any{"doc_id": "a", "kb_id": "k1", "source_chunk_ids": []string{"one"}, "content_with_weight": `{"name":"Alice"}`, "scope_kwd": "doc", "compile_kwd": "graph", "type_kwd": q.Filter["type_kwd"], "compilation_template_ids": []string{"t"}}
	switch {
	case q.Filter["id"] != nil:
		row = map[string]any{"kb_id": "k1", "doc_id": "a", "id": "one", "content_with_weight": "Alice joined Project", "available_int": 1}
	case q.Filter["type_kwd"] == "relation":
		row["from_entity_kwd"], row["to_entity_kwd"], row["content_with_weight"] = "Alice", "Project", `{"relation_label":"joined"}`
	case q.Filter["name_kwd"] != nil:
		row["content_with_weight"] = `{"name":"Project"}`
	}
	return &enginetypes.SearchResult{Chunks: []map[string]any{row}}, nil
}

func TestRetrieveGraphPinsOwnersAndSharesBudget(t *testing.T) {
	db := setupServiceTestDB(t)
	pushServiceDB(t, db)
	invalid := "0"
	for _, doc := range []entity.Document{{ID: "a", KbID: "k1"}, {ID: "b", KbID: "k1"}, {ID: "x", KbID: "k2"}, {ID: "deleted", KbID: "k1", Status: &invalid}} {
		doc.ParserConfig = entity.JSONMap{}
		if err := db.Create(&doc).Error; err != nil {
			t.Fatal(err)
		}
	}
	explorer := &recordingGraphEngine{}
	svc := DatasetService{docEngine: explorer, documentDAO: dao.NewDocumentDAO()}
	kbs := []*entity.Knowledgebase{{ID: "k1", TenantID: "team"}, {ID: "k1", TenantID: "team"}, {ID: "k2", TenantID: "owner"}}
	ids := []string{"a", "b", "x", "deleted", "k1", "a", service.NoMatchDocIDSentinel, " "}
	t.Setenv(common.EnvKnowledgeGraphRetrievalEnabled, "false")
	if g := svc.retrieveGraph(t.Context(), kbs, ids, "Alice", nil); g.Reason != "disabled" {
		t.Fatalf("expected disabled, got %+v", g)
	}
	t.Setenv(common.EnvKnowledgeGraphRetrievalEnabled, "true")
	if g := svc.retrieveGraph(t.Context(), kbs, ids[6:], "Alice", nil); g.Status != "empty" || len(explorer.calls) != 0 {
		t.Fatalf("empty scope issued a walk: %+v", g)
	}
	if g := svc.retrieveGraph(t.Context(), kbs[:1], []string{"x"}, "Alice", nil); g.Reason != "scope_unresolved" || len(explorer.calls) != 0 {
		t.Fatalf("unknown owner: %+v", g)
	}
	for _, tc := range []struct {
		err    error
		reason string
	}{{nil, ""}, {context.DeadlineExceeded, "timeout"}, {graphretrieval.ErrBudget, "budget_exceeded"}, {errors.New("sensitive backend error"), "engine_error"}} {
		*explorer = recordingGraphEngine{fail: tc.err}
		g := svc.retrieveGraph(t.Context(), kbs, ids, "Alice", nil)
		if len(explorer.calls) != 2 {
			t.Fatalf("got %d calls, graph=%+v", len(explorer.calls), g)
		}
		first, second := explorer.calls[0], explorer.calls[1]
		firstDocs := slices.Sorted(slices.Values(first.Filter["doc_id"].([]string)))
		if !slices.Equal(first.IndexNames, []string{"ragflow_team"}) || !slices.Equal(firstDocs, []string{"a", "b"}) || !slices.Equal(second.IndexNames, []string{"ragflow_owner"}) || !slices.Equal(second.Filter["doc_id"].([]string), []string{"x"}) || explorer.deadlines[0] != explorer.deadlines[1] || g.Deadline != explorer.deadlines[0] {
			t.Fatalf("wrong walk scopes: %+v", explorer.calls)
		}
		if g.Reason != tc.reason || (tc.err == nil && g.Status != "ok") || (tc.err != nil && (g.Status != "degraded" || g.Context != "" || len(g.Passages) > 0)) {
			t.Fatalf("unexpected fallback: %+v", g)
		}
	}
}
func TestGraphOptionsAreRequestScoped(t *testing.T) {
	for _, raw := range []string{`{}`, `{"knowledge_graph":null}`, `{"use_kg":true}`, `{"knowledge_graph":{}}`, `{"knowledge_graph":{"enabled":false}}`} {
		var req service.SearchDatasetRequest
		if err := json.Unmarshal([]byte(raw), &req); err != nil {
			t.Fatal(err)
		}
		if opt := req.ToSearchDatasetsRequest("kb").KnowledgeGraph; opt != nil && opt.Enabled {
			t.Fatalf("unexpected opt in: %s", raw)
		}
	}
	var req service.SearchDatasetRequest
	if err := json.Unmarshal([]byte(`{"knowledge_graph":{"enabled":true,"include_context_chunk":false},"use_kg":false}`), &req); err != nil {
		t.Fatal(err)
	}
	opt := req.ToSearchDatasetsRequest("kb").KnowledgeGraph
	if opt == nil || !opt.Enabled || opt.IncludeContextChunk == nil || *opt.IncludeContextChunk {
		t.Fatal("single dataset dropped graph options")
	}
	raw, err := json.Marshal(service.SearchDatasetsResponse{})
	if err != nil || strings.Contains(string(raw), "knowledge_graph") {
		t.Fatalf("unexpected response: %s, %v", raw, err)
	}
}

func TestGraphScopeRejectsOverBudgetWithoutTruncation(t *testing.T) {
	ids := make([]string, graphMaxDocuments*graphMaxDatasets+1)
	for i := range ids {
		ids[i] = fmt.Sprint(i)
	}
	svc := &DatasetService{}
	if scope, err := svc.graphScope(t.Context(), map[string]string{"kb": "t"}, ids); !errors.Is(err, graphretrieval.ErrBudget) || scope != nil {
		t.Fatalf("expected no partial scope: %v", err)
	}
}

func TestRelatedSeedsRequireExplicitFirstPageOptIn(t *testing.T) {
	chunks := []map[string]any{
		{"chunk_id": "real", "content_with_weight": "text", "kb_id": "kb", "doc_id": "doc"},
		{"chunk_id": "partial", "kb_id": "kb"},
	}
	var req service.SearchDatasetRequest
	if err := json.Unmarshal([]byte(`{"knowledge_graph":{"enabled":true,"include_related_passages":true}}`), &req); err != nil {
		t.Fatal(err)
	}
	opt := req.ToSearchDatasetsRequest("kb").KnowledgeGraph
	if wantsRelatedPassages(nil, 1) || wantsRelatedPassages(opt, 2) ||
		wantsRelatedPassages(&service.KnowledgeGraphOptions{Enabled: true}, 1) ||
		wantsRelatedPassages(&service.KnowledgeGraphOptions{IncludeRelatedPassages: true}, 1) {
		t.Fatal("unexpected opt in")
	}
	if hits := relatedSeeds(chunks); len(hits) != 1 || hits[0].ChunkID != "real" || hits[0].Content != "text" {
		t.Fatalf("incorrect seeds: %+v", hits)
	}
	if !wantsRelatedPassages(opt, 1) || relatedSeeds(nil) == nil {
		t.Fatal("lost graph-only fallback")
	}
}

type relatedTestEngine struct {
	graphTestEngine
	reads []string
}

func TestRankedPassageDoesNotReplaceEvidenceOrExistingLeads(t *testing.T) {
	graph, first := assembleGraph([][]graphCandidate{graphCandidates("kb", []string{"a", "b"}, twoHopGraph("kb"))})
	if len(first) != 1 || first[0].hop != 1 {
		t.Fatal("non-first hop selected")
	}
	graph.RelatedPassages = []service.GraphPassage{{ID: "existing", Content: "Project history"}}
	before, _ := json.Marshal(graph)
	var expansion graphExpansion
	for _, pair := range [][2]string{{"one", "Project citation"}, {"other", "Project history"}, {"hit", "Project name"}, {"extra", "Project location"}, {"next", "Project plan"}} {
		expansion.ranked = append(expansion.ranked, map[string]any{"id": pair[0], "kb_id": "kb", "doc_id": "a", "_index": "ragflow_tenant", "available_int": 1, "content_with_weight": pair[1]})
	}
	expansion.hits = []kg.Passage{{DatasetID: "kb", DocID: "a", ChunkID: "hit"}}
	scopes := []graphretrieval.Request{{TenantID: "tenant", DatasetID: "kb", DocScope: []string{"b"}}}
	const query = "Where did Alice join? Alice joined in May"
	expansion.addRankedPassage(query, scopes, first, graph)
	if len(graph.RelatedPassages) != 1 {
		t.Fatal("accepted a document outside final scope")
	}
	scopes[0].DocScope = []string{"a", "b"}
	expansion.addRankedPassage(query, scopes, first, graph)
	expansion.addRankedPassage(query, scopes, first, graph)
	if got := graph.RelatedPassages; len(got) != 2 || got[1].ID != "extra" || got[1].Ref != "" {
		t.Fatalf("unexpected leads: %+v", got)
	}
	graph.RelatedPassages = graph.RelatedPassages[:1]
	after, _ := json.Marshal(graph)
	if string(before) != string(after) {
		t.Fatal("changed original graph or existing lead")
	}
}

func (e *relatedTestEngine) Search(_ context.Context, q *enginetypes.SearchRequest) (*enginetypes.SearchResult, error) {
	kb := q.KbIDs[0]
	if !slices.Equal(q.IndexNames, []string{"ragflow_owner-" + kb}) || !slices.Equal(q.Filter["doc_id"].([]string), []string{"doc-" + kb}) {
		return nil, errors.New("wrong tenant or document")
	}
	e.reads = append(e.reads, kb)
	if kb == "fail" {
		return nil, errors.New("read failed")
	}
	row := map[string]any{"kb_id": kb, "doc_id": "doc-" + kb, "id": "chunk-" + kb, "available_int": 1, "content_with_weight": "River flow"}
	if q.Filter["name_kwd"] != nil {
		row["scope_kwd"], row["type_kwd"], row["compile_kwd"] = "doc", "entity", "graph"
		row["compilation_template_ids"] = []string{"tpl"}
		row["content_with_weight"] = `{"name":"River","type":"site"}`
		row["source_chunk_ids"] = []string{"chunk-" + kb}
	}
	return &enginetypes.SearchResult{Chunks: []map[string]any{row}}, nil
}

func TestRelatedReadsShareBudgetAndPreserveCitations(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), graphTimeout)
	defer cancel()
	g, _ := assembleGraph([][]graphCandidate{graphCandidates("base", []string{"a", "b"}, twoHopGraph("base"))})
	initial := g.Context
	eng := &relatedTestEngine{}
	retriever := graphretrieval.Retriever{Engine: eng, Owners: map[string]string{}}
	budget := &graphretrieval.Budget{Limit: 32, Used: 24}
	var scopes []graphretrieval.Request
	for _, kb := range []string{"fail", "first", "second", "skip"} {
		retriever.Owners[kb] = "owner-" + kb
		scopes = append(scopes, graphretrieval.Request{
			DatasetID: kb, TenantID: "owner-" + kb,
			DocScope: []string{"doc-" + kb}, Query: "flow", Budget: budget,
		})
		g.Entities = append(g.Entities, service.GraphEntity{DatasetID: kb, TemplateID: "tpl", Name: "River", Type: "site"})
	}
	addRelatedPassages(ctx, retriever, scopes, nil, g)
	if g.Context != initial || len(g.Passages) != 2 || g.Passages[0].Ref != "G1" || len(g.Relations) != 2 || g.Status != "ok" || g.Reason != "" {
		t.Fatalf("lost evidence: %+v", g)
	}
	if budget.Used != 29 || !slices.Equal(eng.reads, []string{"fail", "first", "first", "second", "second"}) {
		t.Fatalf("unexpected reads: %v budget=%d", eng.reads, budget.Used)
	}
	if len(g.RelatedPassages) != 2 || g.RelatedPassages[0].DatasetID != "first" ||
		g.RelatedPassages[1].DatasetID != "second" || g.RelatedPassages[0].Ref != "" {
		t.Fatalf("unexpected related results: %+v", g.RelatedPassages)
	}
}
