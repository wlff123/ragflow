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

package globals

import (
	"testing"

	"ragflow/internal/agent/runtime"
)

func TestWithTaskScope(t *testing.T) {
	ctx := t.Context()
	if got := TaskID(WithTaskScope(ctx, "task-1")); got != "task-1" {
		t.Fatalf("bare ctx: TaskID = %q", got)
	}

	// A caller state without a task id is not mutated.
	st := runtime.NewCanvasState("", "")
	callerCtx := runtime.WithState(ctx, st)
	scoped := WithTaskScope(callerCtx, "task-2")
	if TaskID(scoped) != "task-2" {
		t.Fatalf("scoped TaskID = %q", TaskID(scoped))
	}
	if TaskID(callerCtx) != "" {
		t.Fatalf("caller state was mutated: TaskID = %q", TaskID(callerCtx))
	}

	// An existing task id wins.
	owned := WithTaskScope(scoped, "task-3")
	if TaskID(owned) != "task-2" {
		t.Fatalf("existing scope overridden: %q", TaskID(owned))
	}
	if WithTaskScope(ctx, "") != ctx {
		t.Fatal("empty task id must return ctx unchanged")
	}
}
