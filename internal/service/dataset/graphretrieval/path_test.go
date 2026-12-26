package graphretrieval

import (
	"slices"
	"testing"

	enginetypes "ragflow/internal/engine/types"
	"ragflow/internal/kg"
)

func TestPathRankedBridgePair(t *testing.T) {
	req := strictWalk()
	req.Query = "北岭站运营方的地址？"
	walk := Result{Relations: []kg.Relation{{TemplateID: "tpl", DocID: "a", From: "北岭站", To: "晨光公司", Type: "运营", Hop: 1, SourceChunkIDs: []string{"link"}}}, Passages: []kg.Passage{{DatasetID: "kb", DocID: "a", ChunkID: "link", Content: "晨光公司运营北岭站"}}}
	row := map[string]any{"_index": "ragflow_owner", "kb_id": "kb", "doc_id": "a", "id": "new", "content_with_weight": "晨光公司在上海", "available_int": 1}
	for _, tc := range []string{"ok", "missing", "wrong document", "wrong template", "partial", "conflict", "budget", "child", "one slot", "first visible", "other source", "missing anchor", "pronoun", "already related"} {
		t.Run(tc, func(t *testing.T) {
			scope := req
			scope.Budget = &Budget{Limit: 1}
			w := walk
			w.Passages = slices.Clone(walk.Passages)
			slots := 2
			var hits, related []kg.Passage
			row["mom_id"] = ""
			eng := &scopedGraphEngine{total: 2}
			a, b := graphTestRow("entity", "a", "link"), graphTestRow("entity", "a", "link")
			a["content_with_weight"] = `{"name":"北岭站","type":"station"}`
			b["content_with_weight"] = `{"name":"晨光公司","type":"company"}`
			switch tc {
			case "one slot":
				slots = 1
			case "first visible":
				slots, hits = 1, w.Passages
			case "other source":
				b["source_chunk_ids"] = []string{"other"}
			case "pronoun":
				w.Passages[0].Content = "该公司负责运营北岭站。"
			case "already related":
				related = w.Passages
			case "missing anchor":
				w.Passages[0].Content = "晨光公司运营其他站点。"
			case "missing":
				b["source_chunk_ids"] = nil
			case "wrong document":
				b["doc_id"] = "b"
			case "wrong template":
				b["compilation_template_ids"] = []string{"other"}
			case "partial":
				eng.total = 3
			case "conflict":
				w.Entities = []kg.Entity{{TemplateID: "tpl", Name: "北岭站", Type: "person"}}
			case "budget":
				scope.Budget.Limit = 0
			case "child":
				row["mom_id"] = "parent"
			}
			eng.search = func(q *enginetypes.SearchRequest) ([]map[string]any, error) {
				if !slices.Equal(q.Filter["doc_id"].([]string), []string{"a"}) || q.Filter["compilation_template_ids"] != "tpl" || !q.RequireComplete {
					t.Fatal("unscoped")
				}
				return []map[string]any{a, b}, nil
			}
			got := testRetriever(eng).PathPassages(t.Context(), scope, w, PathInput{Hits: hits, Related: related, Ranked: []map[string]any{row}, Limit: slots})
			if tc == "first visible" || tc == "already related" {
				if len(got) != 1 || got[0].ChunkID != "new" {
					t.Fatalf("visible pair: %v", got)
				}
			} else if tc == "ok" || tc == "other source" || tc == "pronoun" {
				if len(got) != 2 || got[0].ChunkID != "link" || got[1].ChunkID != "new" {
					t.Fatalf("pair: %v", got)
				}
			} else if len(got) > 0 {
				t.Fatal("unexpected pair")
			}
			if eng.calls > 1 || ((tc == "child" || tc == "budget" || tc == "one slot" || tc == "missing anchor") && eng.calls > 0) {
				t.Fatal("unnecessary read")
			}
		})
	}
}

func TestPathProfileRequiresBoundary(t *testing.T) {
	for _, tc := range []struct {
		text, name string
		want       bool
	}{
		{"青川在现代文学中", "青川", false},
		{"青川市（别称）", "青川", false},
		{"青川\n青川曾称…", "青川", true},
		{"青川（旧称）", "青川", true},
		{"《青川》又名…", "青川", true},
		{"  《青川》又名…", "《青川》", true},
		{"BetaMax", "Beta", false},
		{"BETA supplies goods", "Beta", true},
		{"Beta", "", false},
		{"青川", "青川", false},
	} {
		if _, got := profilePrefix(tc.text, tc.name); got != tc.want {
			t.Errorf("HasProfileBoundary(%q, %q) = %v", tc.text, tc.name, got)
		}
	}
}

func TestPathCitedProfiles(t *testing.T) {
	key := kg.Key("tpl", "青川")
	links := map[kg.Vertex]evidencePath{key: {source: kg.Passage{DatasetID: "kb"}}}
	edges := map[sourceKey][]kg.Relation{}
	for _, id := range []string{"a", "b"} {
		edges[sourceKey{"doc", id}] = []kg.Relation{{TemplateID: "tpl", From: "青川", To: "东海", Type: "流经", Hop: 2}}
	}
	p := kg.Passage{DatasetID: "kb", DocID: "doc", ChunkID: "a", Content: "青川（旧称）"}
	for _, tc := range []struct {
		other string
		want  bool
	}{{"青川（旧称）", true}, {"青川市", false}, {"青川（新称）", false}, {"其他", true}} {
		q := p
		q.Content = tc.other
		q.ChunkID = "b"
		for _, sources := range [][]kg.Passage{{p, q}, {q, p}} {
			got := uniqueProfile(sources, links, edges, nil)
			if (got.extra.Content == p.Content) != tc.want {
				t.Fatalf("%v: %+v", sources, got)
			}
		}
	}
}
