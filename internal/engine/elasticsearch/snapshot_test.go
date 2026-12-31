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

package elasticsearch

import (
	"net/http"
	"testing"

	"ragflow/internal/engine/types"
)

func TestGraphSearchRequiresCompleteResults(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		valid  bool
	}{
		{"ok", 200, `{"timed_out":false,"_shards":{"failed":0},"hits":{"total":{"value":0},"hits":[]}}`, true},
		{"timeout", 200, `{"timed_out":true,"_shards":{"failed":0}}`, false},
		{"partial", 200, `{"timed_out":false,"_shards":{"failed":1}}`, false},
		{"early", 200, `{"timed_out":false,"terminated_early":true,"_shards":{"failed":0}}`, false},
		{"missing shards", 200, `{"timed_out":false}`, false},
		{"missing timeout", 200, `{"_shards":{"failed":0}}`, false},
		{"missing index", 404, `{"error":{"type":"index_not_found_exception"},"status":404}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newSearchErrorEngine(t, func(r *http.Request) (*http.Response, error) {
				if r.URL.Query().Get("allow_partial_search_results") != "false" {
					t.Fatal("partial results enabled")
				}
				return searchErrorResponse(tc.status, tc.body), nil
			})
			_, err := e.Search(t.Context(), &types.SearchRequest{IndexNames: []string{"idx"}, Limit: 1, RequireComplete: true})
			if (err == nil) != tc.valid {
				t.Fatalf("unexpected status: %v", err)
			}
		})
	}
}

func TestVerifyReadOnlyIndex(t *testing.T) {
	for _, tc := range []struct {
		body  string
		valid bool
	}{
		{`{"idx":{"settings":{"index.uuid":"u","index.blocks.write":"true"}}}`, true},
		{`{"idx":{"settings":{"index.uuid":"other","index.blocks.write":"true"}}}`, false},
		{`{"idx":{"settings":{"index.uuid":"u","index.blocks.write":"false"}}}`, false},
		{`{"idx":{"settings":{"index.uuid":"u"}}}`, false},
	} {
		e := newSearchErrorEngine(t, func(r *http.Request) (*http.Response, error) {
			return searchErrorResponse(200, tc.body), nil
		})
		if err := e.VerifyReadOnlyIndex(t.Context(), "idx", "u"); (err == nil) != tc.valid {
			t.Fatalf("settings %s: %v", tc.body, err)
		}
	}
}
