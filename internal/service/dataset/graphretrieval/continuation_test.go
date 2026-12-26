package graphretrieval

import (
	"context"
	"testing"

	enginetypes "ragflow/internal/engine/types"
	"ragflow/internal/kg"
)

func TestPathContinuation(t *testing.T) {
	for _, tc := range []string{"ok", "profile", "type", "missing", "template", "budget", "unrelated", "wrong source", "child", "ambiguous", "cross sentence", "disabled", "wrong owner", "no predicate", "repeat predicate", "existing profile", "definition elsewhere", "self loop", "wrong dataset", "duplicate endpoint", "outside scope", "cancelled"} {
		t.Run(tc, func(t *testing.T) {
			req := strictWalk()
			req.Query = "北岭园区所在区的中心在哪里？"
			a := kg.Relation{TemplateID: "tpl", DocID: "a", From: "北岭园区", To: "青山区", Type: "所在", Hop: 1, SourceChunkIDs: []string{"x"}}
			b := kg.Relation{TemplateID: "tpl", DocID: "b", From: "新城", To: "青山区", Type: "中心", Hop: 2, SourceChunkIDs: []string{"y"}}
			hit := kg.Passage{DatasetID: "kb", DocID: "a", ChunkID: "x", Content: "北岭园区所在的区是青山区。"}
			row := map[string]any{"doc_id": "b", "_index": "ragflow_owner", "kb_id": "kb", "id": "y", "content_with_weight": "新城是青山区的中心。", "available_int": 1}
			eng := &scopedGraphEngine{total: 4}
			var rows []map[string]any
			for i, s := range []string{"北岭园区", "青山区", "青山区", "新城"} {
				x := graphTestRow("entity", []string{"a", "b"}[i/2], []string{"x", "y"}[i/2])
				x["content_with_weight"] = `{"name":"` + s + `","type":"place"}`
				rows = append(rows, x)
			}
			eng.search = func(q *enginetypes.SearchRequest) ([]map[string]any, error) {
				if !q.RequireComplete || q.Filter["compilation_template_ids"] != "tpl" || len(q.Filter["doc_id"].([]string)) != 2 {
					t.Fatal("scope")
				}
				return rows, nil
			}
			walk := Result{}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch tc {
			case "definition elsewhere":
				rows[2]["source_chunk_ids"] = []string{"z"}
			case "self loop":
				b.From = b.To
			case "wrong dataset":
				row["kb_id"] = "other"
			case "duplicate endpoint":
				rows = append(rows, rows[0])
				eng.total++
			case "outside scope":
				req.DocScope = []string{"a"}
			case "cancelled":
				cancel()
			case "profile":
				req.Query = "北岭园区所在区在哪？"
				row["content_with_weight"] = "青山区是新城下辖的区。"
			case "type":
				rows[2]["content_with_weight"] = `{"name":"青山区","type":"person"}`
			case "missing":
				rows = rows[:3]
				eng.total = 3
			case "template":
				b.TemplateID = "other"
			case "budget":
				req.Budget.Limit = 0
			case "unrelated":
				hit.Content = "青山区位于东部。"
			case "wrong source":
				hit.ChunkID = "other"
			case "child":
				row["mom_id"] = "p"
			case "ambiguous":
				c := b
				c.From = "古城"
				walk.Relations = append(walk.Relations, c)
				row["content_with_weight"] = "古城是青山区的中心。新城是青山区的中心。"
			case "cross sentence":
				row["content_with_weight"] = "新城。青山区的中心。"
			case "disabled":
				row["available_int"] = 0
			case "wrong owner":
				row["_index"] = "ragflow_else"
			case "repeat predicate":
				b.Type = "所在"
				row["content_with_weight"] = "新城所在的区是青山区。"
			case "existing profile":
				req.Query = "北岭园区所在区在哪？"
				row["content_with_weight"] = "青山区是新城下辖的区。"
				hit.Content = "青山区是北岭园区所在的区。"
			case "no predicate":
				req.Query = "北岭园区面积？"
			}
			walk.Relations = append(walk.Relations, a, b)
			p := testRetriever(eng).PathPassages(ctx, req, walk, PathInput{Hits: []kg.Passage{hit}, Ranked: []map[string]any{row}, Limit: 1})
			if (len(p) == 1 && p[0].ChunkID == "y") != (tc == "ok" || tc == "profile" || tc == "definition elsewhere") || eng.calls > 1 {
				t.Fatalf("got %+v calls %d", p, eng.calls)
			}
		})
	}
}

func TestPathEvidenceAcrossDomains(t *testing.T) {
	first := kg.Relation{From: "Atlas", To: "Beacon", Type: "requires", TemplateID: "tpl"}
	for _, tc := range []struct {
		question, from, predicate, to, text string
		want                                bool
	}{
		{"Atlas requires a library that requires what?", "Beacon", "requires", "Cargo", "Beacon requires Cargo.", true},
		{"Atlas requires a library that requires what?", "Cargo", "requires", "Beacon", "Cargo requires Beacon.", false},
		{"What does Atlas require?", "Beacon", "requires", "Cargo", "Beacon requires Cargo.", false},
		{"Which team maintains the dependency of Atlas?", "Delta", "maintains", "Beacon", "In production, Delta maintains Beacon.", true},
		{"Which team maintains the dependency of Atlas?", "Delta", "maintains", "Beacon", "Delta maintains code. Beacon runs elsewhere.", false},
		{"Which team maintains the dependency of Atlas?", "Delta", "maintains", "Beacon", "Delta supports Beacon.", false},
		{"Where is the vendor Atlas requires based?", "Beacon", "based in", "Oakland", "Beacon supplies sensors. It is based in Oakland.", false},
		{"Where is the vendor Atlas requires based?", "Beacon", "based in", "Oakland", "Beacon, a supplier in Oakland, sells sensors.", true},
	} {
		edge := kg.Relation{From: tc.from, To: tc.to, Type: tc.predicate, TemplateID: "tpl"}
		got := pathClaim(kgPhrase(tc.question), kg.Key("tpl", "Beacon"), tc.text, first, edge)
		if (got != (claim{})) != tc.want {
			t.Errorf("%s / %s: %+v", tc.question, tc.text, got)
		}
	}
}

func TestPathIntroductionIdentity(t *testing.T) {
	first := kg.Relation{From: "Atlas", To: "Beacon", Type: "uses", TemplateID: "tpl"}
	second := kg.Relation{From: "Beacon", To: "Cargo", Type: "bundles", TemplateID: "tpl"}
	intro := func(s string) claim {
		return pathClaim(kgPhrase("What is the tool Atlas uses?"), kg.Key("tpl", "Beacon"), s, first, second)
	}
	a := intro("Beacon is a library, distributed with Cargo.")
	if a == (claim{}) || a != intro("Beacon is a library, supplied with Cargo.") || a == intro("Beacon is an editor, distributed with Cargo.") {
		t.Fatal("expected a shared definition, not a shared heading or incidental wording")
	}
	if intro("Beacon, a library distributed with Cargo.") == intro("Beacon, an editor distributed with Cargo.") {
		t.Fatal("heading alone must not establish agreement")
	}
}
