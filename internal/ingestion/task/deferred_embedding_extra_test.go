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

package task

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"

	"ragflow/internal/ingestion/component"
)

// TC-SW-02..04: switch parsing.
func TestDeferredEmbeddingFromEnv(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
	}{
		{"", false}, {"   ", false},
		{"true", true}, {"1", true}, {"TRUE", true}, {"True", true}, {" true ", true},
		{"false", false}, {"0", false},
		{"yes", false}, {"on", false}, {"abc", false},
	} {
		t.Setenv(EnvDeferredEmbedding, tc.value)
		if got := deferredEmbeddingFromEnv(); got != tc.want {
			t.Errorf("%s=%q: got %v, want %v", EnvDeferredEmbedding, tc.value, got, tc.want)
		}
	}
}

// TC-WR-09: batch boundaries in deferred mode (0, 1, bulk, bulk+1 chunks).
func TestChunkIndexWriter_DeferredBatchBoundaries(t *testing.T) {
	const bulk = 3
	for _, n := range []int{0, 1, bulk, bulk + 1, 2 * bulk} {
		var calls []string
		emb := &countingBatchEmbedder{}
		var progress [][2]int
		w := newChunkIndexWriter(func(_ context.Context, b []map[string]any, _, _ string) ([]string, error) {
			calls = append(calls, fmt.Sprintf("regular:%d", len(b)))
			return nil, nil
		}, "base", "kb", bulk).withFinalInsertFunc(func(_ context.Context, b []map[string]any, _, _ string) ([]string, error) {
			calls = append(calls, fmt.Sprintf("final:%d", len(b)))
			return nil, nil
		}).withBatchEmbedder(emb, func(done, total int) { progress = append(progress, [2]int{done, total}) })

		chunks := make([]map[string]any, n)
		for i := range chunks {
			chunks[i] = map[string]any{"id": fmt.Sprintf("c%d", i), component.EmbedTextKey: "t"}
		}
		if err := w.Write(t.Context(), chunks); err != nil {
			t.Fatalf("n=%d: %v", n, err)
		}
		if n == 0 {
			// Unchanged behaviour: an empty write still issues one empty
			// insert (it creates the index), with nothing to embed.
			if fmt.Sprint(calls) != "[regular:0]" || emb.calls != 0 || len(progress) != 0 {
				t.Fatalf("n=0: inserts=%v embeds=%d progress=%v", calls, emb.calls, progress)
			}
			continue
		}
		wantBatches := (n + bulk - 1) / bulk
		if len(calls) != wantBatches || emb.calls != wantBatches || len(progress) != wantBatches {
			t.Fatalf("n=%d: inserts=%v embeds=%d progress=%v; want %d batches", n, calls, emb.calls, progress, wantBatches)
		}
		if n > 0 {
			if !strings.HasPrefix(calls[len(calls)-1], "final:") {
				t.Fatalf("n=%d: last batch must use the refreshing insert: %v", n, calls)
			}
			if last := progress[len(progress)-1]; last != [2]int{n, n} {
				t.Fatalf("n=%d: last progress = %v", n, last)
			}
		}
	}
}

type e2eHooks struct {
	insert  func(ctx context.Context, batch []map[string]any) error
	deleted [][]string
	mu      sync.Mutex
}

// runExecutorE2EHooks runs the same 10-chunk document as runExecutorE2EWith
// with a custom insert and records the compensation deletes.
func runExecutorE2EHooks(t *testing.T, ctx context.Context, emb component.Embedder, h *e2eHooks) (e2eRun, error) {
	t.Helper()
	tokComp, err := component.NewTokenizerComponentWithResolver(map[string]any{
		"search_method": []any{"embedding"},
	}, func(context.Context, string, string) (component.Embedder, string, error) {
		return emb, "embd-1", nil
	})
	if err != nil {
		t.Fatalf("tokenizer: %v", err)
	}
	var chunks []map[string]any
	for i := 0; i < 10; i++ {
		chunks = append(chunks, map[string]any{"id": fmt.Sprintf("c%02d", i), "text": fmt.Sprintf("paragraph %d body text", i)})
	}
	run := e2eRun{inserted: map[string]map[string]any{}, sink: &fractionSink{}}
	svc := mustNewPipelineExecutor(t, makeTaskCtx(), "flow-1", 3).
		WithDeferredEmbedding(true).
		WithProgressSink(run.sink).
		WithLoadDSLFunc(func(context.Context, string) (string, string, error) {
			return tokenizerTerminalDSL, "", nil
		}).
		WithRunPipelineFunc(func(ctx context.Context, dsl string) (map[string]any, string, error) {
			out, err := tokComp.Invoke(ctx, nil, map[string]any{
				"name": "manual.pdf", "tenant_id": "tenant-1", "kb_id": "kb-1",
				"output_format": "chunks", "chunks": chunks,
			})
			return out, "", err
		}).
		WithDeleteChunksFunc(func(_ context.Context, cond map[string]any, _, _ string) (int64, error) {
			ids, _ := cond["id"].([]string)
			h.mu.Lock()
			h.deleted = append(h.deleted, append([]string(nil), ids...))
			h.mu.Unlock()
			return int64(len(ids)), nil
		}).
		WithInsertFunc(func(ctx context.Context, batch []map[string]any, _, _ string) ([]string, error) {
			if h.insert != nil {
				if err := h.insert(ctx, batch); err != nil {
					return nil, err
				}
			}
			h.mu.Lock()
			defer h.mu.Unlock()
			for _, ck := range batch {
				run.inserted[ck["id"].(string)] = ck
			}
			return nil, nil
		})
	res, err := svc.Execute(ctx)
	run.result = res
	return run, err
}

// TC-FL-02: an embedding failure in batch k compensates every chunk id,
// including the batches already written.
func TestExecute_DeferredMidWriteFailureCompensates(t *testing.T) {
	t.Cleanup(setupPipelineExecutorTestDB(t))
	// Call 1 = title, call 2 = write batch 1 (3 chunks, BatchSize 4), call 3 fails.
	h := &e2eHooks{}
	run, err := runExecutorE2EHooks(t, t.Context(), &countdownEmbedder{ok: 2}, h)
	if !errors.Is(err, component.ErrDeferredEmbedding) {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(err.Error(), "embed chunk batch 3-6") {
		t.Fatalf("error lacks the batch range: %v", err)
	}
	if len(run.inserted) != 3 {
		t.Fatalf("written before the failure = %d, want 3", len(run.inserted))
	}
	if len(h.deleted) != 1 {
		t.Fatalf("compensation calls = %d", len(h.deleted))
	}
	got := map[string]bool{}
	for _, id := range h.deleted[0] {
		got[id] = true
	}
	for id := range run.inserted {
		if !got[id] {
			t.Fatalf("written chunk %s not compensated (deleted %v)", id, h.deleted[0])
		}
	}
}

// TC-FL-03: an engine insert that keeps failing is retried without
// re-embedding and is reported as an engine failure, not an embedding one.
func TestExecute_DeferredInsertFailureIsEngineFailure(t *testing.T) {
	t.Cleanup(setupPipelineExecutorTestDB(t))
	emb := &hashEmbedder{}
	h := &e2eHooks{insert: func(context.Context, []map[string]any) error { return errors.New("engine unavailable") }}
	run, err := runExecutorE2EHooks(t, t.Context(), emb, h)
	if err == nil || errors.Is(err, component.ErrDeferredEmbedding) {
		t.Fatalf("err = %v; want a non-embedding error", err)
	}
	if !strings.Contains(err.Error(), "after 3 attempts") {
		t.Fatalf("err = %v", err)
	}
	if emb.calls != 2 { // title + the first batch, once despite 3 insert attempts
		t.Fatalf("Encode calls = %d, want 2", emb.calls)
	}
	events := run.indexerEvents()
	if len(events) != 2 || strings.Contains(events[1], "embedding model") || !strings.HasPrefix(events[1], indexerProgressStage+": ") {
		t.Fatalf("Indexer lifecycle = %v", events)
	}
	if len(h.deleted) != 1 {
		t.Fatalf("compensation calls = %d", len(h.deleted))
	}
}

// TC-PG-11 / TC-FL-07: a run cancelled during the Indexer stage still
// records the Indexer failure row and compensates.
func TestExecute_DeferredCancelDuringWrite(t *testing.T) {
	t.Cleanup(setupPipelineExecutorTestDB(t))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	batches := 0
	h := &e2eHooks{insert: func(ctx context.Context, _ []map[string]any) error {
		batches++
		if batches == 2 {
			cancel()
			return ctx.Err()
		}
		return nil
	}}
	run, err := runExecutorE2EHooks(t, ctx, &hashEmbedder{}, h)
	if err == nil {
		t.Fatal("cancelled run reported success")
	}
	events := run.indexerEvents()
	if len(events) != 2 || events[0] != indexerProgressStage+" Started" || events[1] == indexerProgressStage+" Done" {
		t.Fatalf("Indexer lifecycle = %v", events)
	}
	if len(h.deleted) != 1 {
		t.Fatalf("compensation calls = %d", len(h.deleted))
	}
	ids := append([]string(nil), h.deleted[0]...)
	sort.Strings(ids)
	if len(ids) < 3 {
		t.Fatalf("compensated ids = %v", ids)
	}
}
