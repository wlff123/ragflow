package graphretrieval

import (
	"maps"
	"strings"
	"testing"
	"unicode/utf8"

	"ragflow/internal/kg"
)

func TestRankedPassageRequiresOneExplicitBridge(t *testing.T) {
	link := CitedLink{TenantID: "owner", DatasetID: "kb", DocID: "doc", TemplateID: "template", From: "白杨园区", To: "晨光公司", Type: "运营"}
	other := link
	other.To = "深海公司"
	foreign := link
	foreign.DocID = "other"
	for _, tc := range []struct {
		query string
		links []CitedLink
		want  string
	}{
		{"白杨园区的运营单位在哪？", []CitedLink{link, link}, "晨光公司"},
		{"晨光公司运营的园区在哪？", []CitedLink{link}, "白杨园区"},
		{"白杨园区的运营单位在哪？", []CitedLink{link, other}, ""},
		{"白杨园区的运营单位在哪？", []CitedLink{link, foreign}, ""},
		{"白杨园区的地址？", []CitedLink{link}, ""},
		{"运营单位在哪？", []CitedLink{link}, ""},
		{"晨光公司运营白杨园区吗？", []CitedLink{link}, ""},
		{"Paid for work", []CitedLink{{From: "AI", To: "Beta", Type: "work"}}, ""},
	} {
		_, got := uniqueBridge(tc.query, tc.links)
		if got != "" && tc.want == "" || tc.want != "" && got != kgPhrase(tc.want) {
			t.Errorf("%s: bridge %q, want %q", tc.query, got, tc.want)
		}
	}
}

func TestRankedPassageRequiresOriginalScopedVisibleSource(t *testing.T) {
	links := []CitedLink{{TenantID: "owner", DatasetID: "kb", DocID: "doc", TemplateID: "template", From: "Alpha", To: "AI", Type: "uses"}}
	row := map[string]any{"_index": "ragflow_owner", "kb_id": "kb", "doc_id": "doc", "id": "extra", "content_with_weight": "About AI", "available_int": float64(1)}
	seen := []kg.Passage{{DatasetID: "kb", DocID: "doc", ChunkID: "used", Content: "More AI"}}
	for name, fields := range map[string]map[string]any{
		"tenant": {"_index": "ragflow_other"}, "missing index": {"_index": nil}, "dataset": {"kb_id": "other"}, "document": {"doc_id": "other"},
		"cross document": {"source_doc_ids": []any{"doc", "other"}}, "wrong source": {"source_doc_ids": []string{"other"}},
		"disabled": {"available_int": 0}, "missing state": {"available_int": nil}, "child": {"mom_id": "parent"},
		"compiled": {"compile_kwd": "graph"}, "template": {"compilation_template_kind_kwd": "wiki"}, "old": {"type_kwd": "relation"},
		"graph": {"knowledge_graph_kwd": "entity"}, "product": {"scope_kwd": "dataset"}, "missing id": {"id": ""},
		"duplicate id": {"id": "used"}, "duplicate text": {"content_with_weight": " More AI\n"}, "substring": {"content_with_weight": "Paid"},
		"outside excerpt": {"content_with_weight": strings.Repeat("字", kg.PassageRunes) + " AI"},
	} {
		t.Run(name, func(t *testing.T) {
			bad := maps.Clone(row)
			maps.Copy(bad, fields)
			if _, ok := RankedRelatedPassage("Alpha uses what?", links, []map[string]any{bad}, seen); ok {
				t.Fatal("accepted an invalid excerpt")
			}
		})
	}
	first := maps.Clone(row)
	first["id"] = "ranked"
	first["source_doc_ids"] = []any{"doc"}
	first["content_with_weight"] = "AI " + strings.Repeat("字", kg.PassageRunes)
	got, ok := RankedRelatedPassage("Alpha USES what?", links, []map[string]any{nil, first, row}, seen)
	if !ok || got.ChunkID != "ranked" || !got.Truncated || utf8.RuneCountInString(got.Content) != kg.PassageRunes+3 {
		t.Fatalf("unexpected excerpt: %+v", got)
	}
}
