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

package dataset

import (
	"encoding/json"
	"strings"
	"testing"

	"ragflow/internal/service"
)

func TestGraphOptIn(t *testing.T) {
	var req service.SearchDatasetsRequest
	if err := json.Unmarshal([]byte(`{"question":"q"}`), &req); err != nil || req.UseKG {
		t.Fatal("graph must default to off")
	}
	data, err := json.Marshal(emptySearchResponse(false))
	if err != nil || strings.Contains(string(data), "kg_status") {
		t.Fatal("unexpected graph fields", string(data))
	}
	if err := json.Unmarshal([]byte(`{"use_kg":true}`), &req); err != nil || !req.UseKG {
		t.Fatal("opt-in ignored")
	}
	empty := emptySearchResponse(req.UseKG)
	if empty.KGStatus != "skipped" || len(empty.Chunks) != 0 || empty.Total != 0 {
		t.Fatalf("empty grant: %+v", empty)
	}
}
