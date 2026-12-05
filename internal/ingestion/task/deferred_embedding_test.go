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
	"hash/fnv"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ragflow/internal/ingestion/component"
	pipelinepkg "ragflow/internal/ingestion/pipeline"
)

// ---------------------------------------------------------------------------
// shouldDeferEmbedding / terminal detection
// ---------------------------------------------------------------------------

// Every built-in ingestion template ends in a single Tokenizer, so all of
// them qualify for deferred embedding.
func TestTokenizerIsSoleTerminal_BuiltinTemplates(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "pipeline", "template", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no templates found: %v", err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		if !tokenizerIsSoleTerminal(string(raw)) {
			t.Errorf("%s: Tokenizer is not the sole terminal", filepath.Base(f))
		}
	}
}

const tokenizerThenCompilerDSL = `{"components":{
 "File":{"obj":{"component_name":"File","params":{}},"downstream":["Tokenizer:A"],"upstream":[]},
 "Tokenizer:A":{"obj":{"component_name":"Tokenizer","params":{}},"downstream":["Compiler:B"],"upstream":["File"]},
 "Compiler:B":{"obj":{"component_name":"Compiler","params":{}},"downstream":[],"upstream":["Tokenizer:A"]}
},"path":["File"]}`

const tokenizerTerminalDSL = `{"components":{
 "File":{"obj":{"component_name":"File","params":{}},"downstream":["Tokenizer:A"],"upstream":[]},
 "Tokenizer:A":{"obj":{"component_name":"Tokenizer","params":{}},"downstream":[],"upstream":["File"]}
},"path":["File"]}`

func TestShouldDeferEmbedding(t *testing.T) {
	t.Setenv(EnvDeferredEmbedding, "")
	svc := mustNewPipelineExecutor(t, makeTaskCtx(), "flow-1", 0)
	if svc.shouldDeferEmbedding(tokenizerTerminalDSL) {
		t.Fatal("deferred embedding must be off by default")
	}
	t.Setenv(EnvDeferredEmbedding, "true")
	if !svc.shouldDeferEmbedding(tokenizerTerminalDSL) {
		t.Fatal("env switch on + Tokenizer terminal must defer")
	}
	if svc.shouldDeferEmbedding(tokenizerThenCompilerDSL) {
		t.Fatal("a Tokenizer feeding an in-graph consumer must not defer")
	}
	svc.WithDeferredEmbedding(false)
	if svc.shouldDeferEmbedding(tokenizerTerminalDSL) {
		t.Fatal("override false must win over the env switch")
	}
	t.Setenv(EnvDeferredEmbedding, "not-a-bool")
	if mustNewPipelineExecutor(t, makeTaskCtx(), "flow-1", 0).shouldDeferEmbedding(tokenizerTerminalDSL) {
		t.Fatal("an invalid switch value must keep deferral off")
	}
}

func TestCompensationTimeoutScalesWithIDs(t *testing.T) {
	if got := compensationTimeout(1); got != 5*time.Second {
		t.Fatalf("1 id: %s", got)
	}
	if got := compensationTimeout(20000); got != 45*time.Second {
		t.Fatalf("20k ids: %s", got)
	}
	if got := compensationTimeout(1_000_000); got != 60*time.Second {
		t.Fatalf("1M ids: %s", got)
	}
}

// ---------------------------------------------------------------------------
// chunkIndexWriter with a batch embedder
// ---------------------------------------------------------------------------

type countingBatchEmbedder struct {
	calls int
	sizes []int
}

func (e *countingBatchEmbedder) EmbedBatch(_ context.Context, chunks []map[string]any) (int, error) {
	e.calls++
	e.sizes = append(e.sizes, len(chunks))
	for _, ck := range chunks {
		delete(ck, component.EmbedTextKey)
		ck["q_2_vec"] = []float64{1, 2}
	}
	return len(chunks), nil
}

func TestChunkIndexWriter_EmbedsOncePerBatchAndReleases(t *testing.T) {
	chunks := make([]map[string]any, 5)
	for i := range chunks {
		chunks[i] = map[string]any{"id": fmt.Sprintf("c%d", i), component.EmbedTextKey: "t"}
	}
	attempts := map[int]int{}
	var inserted [][]map[string]any
	insert := func(_ context.Context, batch []map[string]any, _, _ string) ([]string, error) {
		attempts[len(inserted)]++
		if attempts[len(inserted)] == 1 {
			return nil, errors.New("transient") // every batch fails once
		}
		snapshot := make([]map[string]any, len(batch))
		for i, ck := range batch {
			cp := map[string]any{}
			for k, v := range ck {
				cp[k] = v
			}
			snapshot[i] = cp
		}
		inserted = append(inserted, snapshot)
		return nil, nil
	}
	emb := &countingBatchEmbedder{}
	var progress [][2]int
	w := newChunkIndexWriter(insert, "base", "kb", 2).withBatchEmbedder(emb, func(done, total int) {
		progress = append(progress, [2]int{done, total})
	})
	if err := w.Write(t.Context(), chunks); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if emb.calls != 3 || fmt.Sprint(emb.sizes) != "[2 2 1]" {
		t.Fatalf("embedder calls=%d sizes=%v; want one call per batch despite insert retries", emb.calls, emb.sizes)
	}
	if w.embedTokens != 5 {
		t.Fatalf("embedTokens = %d", w.embedTokens)
	}
	for _, batch := range inserted {
		for _, ck := range batch {
			if _, ok := ck["q_2_vec"]; !ok {
				t.Fatalf("inserted chunk %v has no vector", ck["id"])
			}
			if _, ok := ck[component.EmbedTextKey]; ok {
				t.Fatalf("inserted chunk %v leaks %s", ck["id"], component.EmbedTextKey)
			}
		}
	}
	for _, ck := range chunks {
		if _, ok := ck["q_2_vec"]; ok {
			t.Fatalf("chunk %v vector not released after write", ck["id"])
		}
		if ck["id"] == "" {
			t.Fatal("release dropped the id")
		}
	}
	if fmt.Sprint(progress) != "[[2 5] [4 5] [5 5]]" {
		t.Fatalf("progress = %v", progress)
	}
}

func TestChunkIndexWriter_EmbedFailureStopsWrite(t *testing.T) {
	insertCalls := 0
	w := newChunkIndexWriter(func(context.Context, []map[string]any, string, string) ([]string, error) {
		insertCalls++
		return nil, nil
	}, "base", "kb", 2).withBatchEmbedder(failingBatchEmbedder{}, nil)
	err := w.Write(t.Context(), []map[string]any{{"id": "a"}, {"id": "b"}})
	if err == nil || insertCalls != 0 {
		t.Fatalf("err=%v insertCalls=%d; a failed embed must not insert", err, insertCalls)
	}
}

type failingBatchEmbedder struct{}

func (failingBatchEmbedder) EmbedBatch(context.Context, []map[string]any) (int, error) {
	return 0, errors.New("rate limited")
}

// The executor's shared writer must not be mutated by withBatchEmbedder.
func TestWithBatchEmbedderLeavesSharedWriterUntouched(t *testing.T) {
	base := newChunkIndexWriter(nil, "base", "kb", 2)
	_ = base.withBatchEmbedder(&countingBatchEmbedder{}, func(int, int) {})
	if base.embedder != nil || base.onBatchWritten != nil {
		t.Fatal("withBatchEmbedder modified the receiver")
	}
}

// ---------------------------------------------------------------------------
// End to end through the executor: deferred vs in-graph
// ---------------------------------------------------------------------------

type hashEmbedder struct {
	mu    sync.Mutex
	calls int
}

func (e *hashEmbedder) MaxTokens() int                 { return 8192 }
func (e *hashEmbedder) BatchSize() int                 { return 4 }
func (e *hashEmbedder) Trim(text string) (string, int) { return text, len(text) }
func (e *hashEmbedder) Encode(_ context.Context, texts []string) ([]component.EmbeddingResult, error) {
	e.mu.Lock()
	e.calls++
	e.mu.Unlock()
	out := make([]component.EmbeddingResult, len(texts))
	for i, text := range texts {
		h := fnv.New64a()
		_, _ = h.Write([]byte(text))
		seed := float64(h.Sum64() % 100000)
		vec := make([]float64, 6)
		for d := range vec {
			vec[d] = math.Cos(seed + float64(d))
		}
		out[i] = component.EmbeddingResult{Vector: vec, TokenCount: len(text)}
	}
	return out, nil
}

type fractionSink struct {
	mu     sync.Mutex
	fracs  map[string][]float64
	events []pipelinepkg.ProgressEvent
	msgs   []string
}

func (s *fractionSink) OnComponentTotal(context.Context, string, int) {}
func (s *fractionSink) OnComponentProgress(_ context.Context, ev pipelinepkg.ProgressEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
}
func (s *fractionSink) OnComponentMessage(_ context.Context, _, _, cpn, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.msgs = append(s.msgs, cpn+": "+msg)
}
func (s *fractionSink) OnComponentFraction(_ context.Context, cpn string, f float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fracs == nil {
		s.fracs = map[string][]float64{}
	}
	s.fracs[cpn] = append(s.fracs[cpn], f)
}

type e2eRun struct {
	inserted map[string]map[string]any
	result   *PipelineResult
	sink     *fractionSink
	deferred bool
}

func runExecutorE2E(t *testing.T, deferred bool) e2eRun {
	t.Helper()
	run, err := runExecutorE2EWith(t, deferred, &hashEmbedder{})
	if err != nil {
		t.Fatalf("Execute(deferred=%v): %v", deferred, err)
	}
	return run
}

func runExecutorE2EWith(t *testing.T, deferred bool, emb component.Embedder) (e2eRun, error) {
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
		ck := map[string]any{"id": fmt.Sprintf("c%02d", i), "text": fmt.Sprintf("paragraph %d body text", i)}
		if i == 3 {
			ck["mom"] = "the parent section text" // materializes one parent chunk
		}
		chunks = append(chunks, ck)
	}

	run := e2eRun{inserted: map[string]map[string]any{}, sink: &fractionSink{}}
	var mu sync.Mutex
	svc := mustNewPipelineExecutor(t, makeTaskCtx(), "flow-1", 3).
		WithDeferredEmbedding(deferred).
		WithProgressSink(run.sink).
		WithLoadDSLFunc(func(context.Context, string) (string, string, error) {
			return tokenizerTerminalDSL, "", nil
		}).
		WithRunPipelineFunc(func(ctx context.Context, dsl string) (map[string]any, string, error) {
			run.deferred = component.DeferredEmbeddingEnabled(ctx)
			out, err := tokComp.Invoke(ctx, nil, map[string]any{
				"name": "manual.pdf", "tenant_id": "tenant-1", "kb_id": "kb-1",
				"output_format": "chunks", "chunks": chunks,
			})
			return out, "", err
		}).
		WithDeleteChunksFunc(func(context.Context, map[string]any, string, string) (int64, error) {
			return 0, nil // compensation after a failed deferred write
		}).
		WithInsertFunc(func(_ context.Context, batch []map[string]any, _, _ string) ([]string, error) {
			mu.Lock()
			defer mu.Unlock()
			for _, ck := range batch {
				cp := map[string]any{}
				for k, v := range ck {
					cp[k] = v
				}
				run.inserted[ck["id"].(string)] = cp
			}
			return nil, nil
		})
	res, err := svc.Execute(t.Context())
	run.result = res
	return run, err
}

func (r e2eRun) indexerEvents() []string {
	var out []string
	for _, ev := range r.sink.events {
		if ev.Component == indexerProgressStage {
			out = append(out, ev.Message)
		}
	}
	return out
}

func TestExecute_DeferredEmbeddingMatchesInGraph(t *testing.T) {
	t.Cleanup(setupPipelineExecutorTestDB(t))
	inGraph := runExecutorE2E(t, false)
	deferred := runExecutorE2E(t, true)

	if inGraph.deferred || !deferred.deferred {
		t.Fatalf("ctx flag: in-graph=%v deferred=%v", inGraph.deferred, deferred.deferred)
	}
	if len(inGraph.inserted) != len(deferred.inserted) || len(deferred.inserted) != 11 {
		t.Fatalf("inserted rows: in-graph %d, deferred %d (want 10 chunks + 1 parent)", len(inGraph.inserted), len(deferred.inserted))
	}
	for id, want := range inGraph.inserted {
		got := deferred.inserted[id]
		if _, leak := got[component.EmbedTextKey]; leak {
			t.Fatalf("%s: %s reached the engine", id, component.EmbedTextKey)
		}
		for k, wv := range want {
			if k == "create_time" || k == "create_timestamp_flt" {
				continue // wall-clock stamps
			}
			gv, ok := got[k]
			if !ok {
				t.Fatalf("%s: deferred row lacks field %s", id, k)
			}
			if component.IsVectorColumnKey(k) {
				w, g := wv.([]float64), gv.([]float64)
				for d := range w {
					if math.Float64bits(w[d]) != math.Float64bits(g[d]) {
						t.Fatalf("%s %s[%d]: %v != %v", id, k, d, w[d], g[d])
					}
				}
				continue
			}
			if fmt.Sprint(wv) != fmt.Sprint(gv) {
				t.Fatalf("%s field %s: in-graph %v, deferred %v", id, k, wv, gv)
			}
		}
		if len(want) != len(got) {
			t.Fatalf("%s: field count in-graph %d, deferred %d", id, len(want), len(got))
		}
	}
	if inGraph.result.TokenConsumption != deferred.result.TokenConsumption || deferred.result.TokenConsumption == 0 {
		t.Fatalf("token consumption: in-graph %d, deferred %d", inGraph.result.TokenConsumption, deferred.result.TokenConsumption)
	}
	idx := deferred.sink.fracs[indexerProgressStage]
	if len(idx) == 0 || idx[len(idx)-1] != 1 {
		t.Fatalf("Indexer progress = %v; want it driven to 1", idx)
	}
	if _, ok := inGraph.sink.fracs[indexerProgressStage]; ok {
		t.Fatal("in-graph run must not report the Indexer stage")
	}
	if got := fmt.Sprint(deferred.indexerEvents()); got != "["+indexerProgressStage+" Started "+indexerProgressStage+" Done]" {
		t.Fatalf("Indexer lifecycle = %s", got)
	}
	if len(inGraph.indexerEvents()) != 0 {
		t.Fatal("in-graph run must not record Indexer lifecycle rows")
	}
	if len(deferred.sink.msgs) == 0 {
		t.Fatal("deferred run logged no Indexer detail message")
	}
}

// countdownEmbedder fails every Encode after the first ok calls.
type countdownEmbedder struct {
	hashEmbedder
	ok int
}

func (e *countdownEmbedder) Encode(ctx context.Context, texts []string) ([]component.EmbeddingResult, error) {
	e.mu.Lock()
	n := e.calls
	e.mu.Unlock()
	if n >= e.ok {
		return nil, errors.New("429 too many requests")
	}
	return e.hashEmbedder.Encode(ctx, texts)
}

// An embedding failure during the deferred write is attributed to the
// embedding model (sentinel + Indexer failure row), not to the engine.
func TestExecute_DeferredEmbeddingFailureIsAttributed(t *testing.T) {
	t.Cleanup(setupPipelineExecutorTestDB(t))
	// Call 1 is the title in the Tokenizer; the first writer batch fails.
	run, err := runExecutorE2EWith(t, true, &countdownEmbedder{ok: 1})
	if !errors.Is(err, component.ErrDeferredEmbedding) {
		t.Fatalf("err = %v; want ErrDeferredEmbedding", err)
	}
	if strings.Contains(err.Error(), "tokenizer:") {
		t.Fatalf("writer-side failure still blames the tokenizer: %v", err)
	}
	events := run.indexerEvents()
	if len(events) != 2 || !strings.Contains(events[1], "embedding model call failed") {
		t.Fatalf("Indexer lifecycle = %v", events)
	}
}

// Chunks prepared for deferred embedding must never be written without a
// plan: that would store rows with no vector and the private embed text.
func TestIndexWriterFor_RejectsPreparedChunksWithoutPlan(t *testing.T) {
	svc := mustNewPipelineExecutor(t, makeTaskCtx(), "flow-1", 2)
	chunks := []map[string]any{{"id": "a", component.EmbedTextKey: "text"}}
	if _, err := svc.indexWriterFor(t.Context(), map[string]any{"chunks": chunks}, chunks); !errors.Is(err, component.ErrDeferredEmbedding) {
		t.Fatalf("missing plan: err = %v", err)
	}
	bad := map[string]any{component.DeferredEmbedPlanKey: "not a plan"}
	if _, err := svc.indexWriterFor(t.Context(), bad, chunks); !errors.Is(err, component.ErrDeferredEmbedding) {
		t.Fatalf("malformed plan: err = %v", err)
	}
	plain := []map[string]any{{"id": "a", "text": "t"}}
	w, err := svc.indexWriterFor(t.Context(), map[string]any{}, plain)
	if err != nil || w != svc.indexWriter {
		t.Fatalf("plain run: writer=%p err=%v", w, err)
	}
}

// Whatever writer runs, the private embed text never reaches the engine.
func TestChunkIndexWriter_PlainWriterStripsEmbedText(t *testing.T) {
	var got []map[string]any
	w := newChunkIndexWriter(func(_ context.Context, batch []map[string]any, _, _ string) ([]string, error) {
		got = append(got, batch...)
		return nil, nil
	}, "base", "kb", 2)
	if err := w.Write(t.Context(), []map[string]any{{"id": "a", component.EmbedTextKey: "x"}}); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if _, leak := got[0][component.EmbedTextKey]; leak {
		t.Fatal("plain writer leaked the embed text")
	}
}

const twoTokenizersDSL = `{"components":{
 "File":{"obj":{"component_name":"File","params":{}},"downstream":["Tokenizer:A"],"upstream":[]},
 "Tokenizer:A":{"obj":{"component_name":"Tokenizer","params":{}},"downstream":["Compiler:B"],"upstream":["File"]},
 "Compiler:B":{"obj":{"component_name":"Compiler","params":{}},"downstream":["Tokenizer:C"],"upstream":["Tokenizer:A"]},
 "Tokenizer:C":{"obj":{"component_name":"Tokenizer","params":{}},"downstream":[],"upstream":["Compiler:B"]}
},"path":["File"]}`

// The deferral flag reaches every Tokenizer, so a graph with a second,
// non-terminal Tokenizer must keep the in-graph path.
func TestTokenizerIsSoleTerminal_RejectsSecondTokenizer(t *testing.T) {
	if tokenizerIsSoleTerminal(twoTokenizersDSL) {
		t.Fatal("a graph with two Tokenizers must not defer")
	}
}
