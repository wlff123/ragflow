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

package kg

import "testing"

func TestKgParseEntityReadsPayloadAndRowFields(t *testing.T) {
	row := map[string]interface{}{
		"content_with_weight": `{"name":"吕布","type":"person","description":"武将","aliases":["吕奉先"]}`,
		"source_chunk_ids":    []interface{}{"c1", "c2"},
		"doc_id":              "d1",
	}
	e, ok := ParseEntity(row)
	if !ok {
		t.Fatal("entity row must parse")
	}
	if e.Name != "吕布" || e.Type != "person" || e.Description != "武将" || e.DocID != "d1" {
		t.Errorf("entity = %+v", e)
	}
	if len(e.Aliases) != 1 || e.Aliases[0] != "吕奉先" {
		t.Errorf("aliases = %v", e.Aliases)
	}
	if len(e.SourceChunkIDs) != 2 {
		t.Errorf("source chunks = %v", e.SourceChunkIDs)
	}
	if _, ok := ParseEntity(map[string]interface{}{"content_with_weight": "{}"}); ok {
		t.Error("a nameless row must be dropped")
	}
}

func TestParseCompilerPayloadAliases(t *testing.T) {
	for payload, want := range map[string]string{
		`{"entity_name":"Pump-001"}`: "Pump-001", `{"entity":"Bearing-001"}`: "Bearing-001",
		`{"name":" -1 ","text":" A ","term":"B"}`: "A", `{"name":" ","id":42}`: "42", `{"id":-1}`: "",
	} {
		e, ok := ParseEntity(map[string]any{"content_with_weight": payload})
		if ok != (want != "") || e.Name != want {
			t.Errorf("%s: got %q, ok=%v", payload, e.Name, ok)
		}
	}
	r, label, ok := ParseRelation(map[string]any{"from_entity_kwd": "A", "to_entity_kwd": "B", "content_with_weight": `{"type":"-1","predicate":" uses ","relation_label":"使用"}`})
	if !ok || r.Type != "uses" || label != "使用" {
		t.Fatalf("lost predicate or label: %+v %q", r, label)
	}
}

func TestKgParseRelationRequiresBothEndpoints(t *testing.T) {
	row := map[string]interface{}{
		"id":                  "r1",
		"from_entity_kwd":     "A",
		"to_entity_kwd":       "B",
		"content_with_weight": `{"type":"owns"}`,
		"source_chunk_ids":    []string{"c9"},
		"doc_id":              "d2",
	}
	r, _, ok := ParseRelation(row)
	if !ok || r.From != "A" || r.To != "B" || r.Type != "owns" || r.ID != "r1" || r.DocID != "d2" {
		t.Fatalf("relation = %+v ok=%v", r, ok)
	}
	if _, _, ok := ParseRelation(map[string]interface{}{"from_entity_kwd": "A"}); ok {
		t.Error("a half-open edge must be dropped")
	}
}

func TestKgEndpointTermsKeepsOriginalAndLowercase(t *testing.T) {
	got := EndpointTerms([]string{" Marie Curie ", "marie curie", ""})
	want := map[string]bool{"Marie Curie": true, "marie curie": true}
	if len(got) != len(want) {
		t.Fatalf("terms = %v, want one original + one lowercase form", got)
	}
	for _, term := range got {
		if !want[term] {
			t.Errorf("unexpected term %q", term)
		}
	}
}
