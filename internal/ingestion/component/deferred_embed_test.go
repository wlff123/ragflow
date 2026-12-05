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

package component

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math"
	"strings"
	"sync"
	"testing"

	"ragflow/internal/ingestion/chunkcache"
)

// textEmbedder returns a vector that depends only on the input text, so the
// in-graph and deferred paths can be compared even though they batch the
// texts differently. It implements EmbedderTrimmer (identity) so the test
// does not depend on the cl100k table.
type textEmbedder struct {
	mu     sync.Mutex
	dim    int
	batch  int
	calls  int
	inputs [][]string
}

func (e *textEmbedder) MaxTokens() int                 { return 8192 }
func (e *textEmbedder) BatchSize() int                 { return e.batch }
func (e *textEmbedder) Trim(text string) (string, int) { return text, len(text) }

func (e *textEmbedder) Encode(_ context.Context, texts []string) ([]EmbeddingResult, error) {
	e.mu.Lock()
	e.calls++
	e.inputs = append(e.inputs, append([]string(nil), texts...))
	e.mu.Unlock()
	out := make([]EmbeddingResult, len(texts))
	for i, text := range texts {
		h := fnv.New64a()
		_, _ = h.Write([]byte(text))
		seed := float64(h.Sum64() % 100000)
		vec := make([]float64, e.dim)
		for d := range vec {
			vec[d] = math.Sin(seed + float64(d)*0.37)
		}
		out[i] = EmbeddingResult{Vector: vec, TokenCount: len(text)}
	}
	return out, nil
}

func (e *textEmbedder) callCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.calls
}

func newTextTokenizer(t *testing.T, emb Embedder, embdID string) *TokenizerComponent {
	t.Helper()
	comp, err := NewTokenizerComponentWithResolver(map[string]any{
		// full_text needs the native analyzer; this test is about embedding.
		"search_method": []any{"embedding"},
	}, func(context.Context, string, string) (Embedder, string, error) {
		return emb, embdID, nil
	})
	if err != nil {
		t.Fatalf("NewTokenizerComponentWithResolver: %v", err)
	}
	return comp.(*TokenizerComponent)
}

func deferredTestChunks() []map[string]any {
	chunks := []map[string]any{
		{"id": "c-table", "text": "<table><tr><td></td></tr></table>"}, // empty table: no vector
		{"id": "c-cjk", "text": "第三段 中文内容，用于验证多字节文本。"},
	}
	for i := 0; i < 11; i++ {
		chunks = append(chunks, map[string]any{
			"id":   fmt.Sprintf("c-%02d", i),
			"text": fmt.Sprintf("chunk number %d %s", i, strings.Repeat("x", i)),
		})
	}
	return chunks
}

func tokenizerInputs(name string, chunks []map[string]any) map[string]any {
	return map[string]any{
		"name":          name,
		"tenant_id":     "tenant-1",
		"kb_id":         "kb-1",
		"output_format": "chunks",
		"chunks":        chunks,
	}
}

func outChunks(t *testing.T, out map[string]any) []map[string]any {
	t.Helper()
	chunks, ok := out["chunks"].([]map[string]any)
	if !ok {
		t.Fatalf("chunks output has type %T", out["chunks"])
	}
	return chunks
}

func vectorsByID(chunks []map[string]any) map[string][]float64 {
	out := map[string][]float64{}
	for _, ck := range chunks {
		for k, v := range ck {
			if IsVectorColumnKey(k) {
				out[ck["id"].(string)] = v.([]float64)
			}
		}
	}
	return out
}

func assertSameVectors(t *testing.T, want, got map[string][]float64) {
	t.Helper()
	if len(want) != len(got) {
		t.Fatalf("vector count: want %d, got %d", len(want), len(got))
	}
	for id, w := range want {
		g, ok := got[id]
		if !ok {
			t.Fatalf("chunk %s: missing vector", id)
		}
		if len(w) != len(g) {
			t.Fatalf("chunk %s: dim %d vs %d", id, len(w), len(g))
		}
		for d := range w {
			if math.Float64bits(w[d]) != math.Float64bits(g[d]) {
				t.Fatalf("chunk %s dim %d: %v != %v (not bit-identical)", id, d, w[d], g[d])
			}
		}
	}
}

// runDeferred executes the deferred path the way the executor does: Invoke
// with the flag, then embed the output chunks in writer-sized batches.
func runDeferred(t *testing.T, ctx context.Context, tok *TokenizerComponent, name string, store *memCacheStore, writeBatch int) ([]map[string]any, *DeferredEmbedPlan, int) {
	t.Helper()
	out, err := tok.Invoke(WithDeferredEmbedding(ctx), nil, tokenizerInputs(name, deferredTestChunks()))
	if err != nil {
		t.Fatalf("deferred Invoke: %v", err)
	}
	chunks := outChunks(t, out)
	plan, ok := DeferredEmbedPlanFrom(out)
	if !ok {
		t.Fatal("deferred Invoke produced no plan")
	}
	for _, ck := range chunks {
		for k := range ck {
			if IsVectorColumnKey(k) {
				t.Fatalf("deferred Tokenizer output carries vector %s on %v", k, ck["id"])
			}
		}
	}
	var cacheStore chunkcache.Store // stays a true nil interface when store is nil
	if store != nil {
		cacheStore = store
	}
	be, err := newBatchEmbedder(ctx, plan, cacheStore)
	if err != nil {
		t.Fatalf("newBatchEmbedder: %v", err)
	}
	tokens := out["embedding_token_consumption"].(int)
	for start := 0; start < len(chunks); start += writeBatch {
		end := min(start+writeBatch, len(chunks))
		n, err := be.EmbedBatch(ctx, chunks[start:end])
		if err != nil {
			t.Fatalf("EmbedBatch: %v", err)
		}
		tokens += n
	}
	for _, ck := range chunks {
		if _, ok := ck[EmbedTextKey]; ok {
			t.Fatalf("chunk %v still carries %s after EmbedBatch", ck["id"], EmbedTextKey)
		}
	}
	return chunks, plan, tokens
}

// The deferred path must store the same vectors and bill the same tokens as
// the in-graph path, with and without title weighting.
func TestDeferredEmbedding_MatchesInGraphPath(t *testing.T) {
	for _, name := range []string{"report.pdf", ""} {
		t.Run(fmt.Sprintf("name=%q", name), func(t *testing.T) {
			ctx := t.Context()
			inGraphEmb := &textEmbedder{dim: 8, batch: 5}
			out, err := newTextTokenizer(t, inGraphEmb, "embd-1").Invoke(ctx, nil, tokenizerInputs(name, deferredTestChunks()))
			if err != nil {
				t.Fatalf("in-graph Invoke: %v", err)
			}
			want := vectorsByID(outChunks(t, out))
			wantTokens := out["embedding_token_consumption"].(int)

			deferredEmb := &textEmbedder{dim: 8, batch: 5}
			chunks, plan, gotTokens := runDeferred(t, ctx, newTextTokenizer(t, deferredEmb, "embd-1"), name, nil, 4)

			assertSameVectors(t, want, vectorsByID(chunks))
			if gotTokens != wantTokens {
				t.Fatalf("token consumption: in-graph %d, deferred %d", wantTokens, gotTokens)
			}
			if _, ok := vectorsByID(chunks)["c-table"]; ok {
				t.Fatal("empty-table chunk must not get a vector")
			}
			if plan.HasTitleVec != (name != "") {
				t.Fatalf("HasTitleVec = %v for name %q", plan.HasTitleVec, name)
			}
			if plan.Chunks != len(want) {
				t.Fatalf("plan.Chunks = %d, want %d", plan.Chunks, len(want))
			}
		})
	}
}

// A second deferred run of the same document is served from the per-chunk
// cache (resume after a crash costs no re-embedding), and the keys the writer
// produced are recorded on the task manifest so PurgeTask reclaims them.
func TestDeferredEmbedding_CacheReuseAndManifest(t *testing.T) {
	ctx := t.Context()
	store := newMemCacheStore()

	first := &textEmbedder{dim: 4, batch: 16}
	tok := newTextTokenizer(t, first, "embd-1")
	out, err := tok.Invoke(WithDeferredEmbedding(ctx), nil, tokenizerInputs("doc.txt", deferredTestChunks()))
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	plan, _ := DeferredEmbedPlanFrom(out)
	plan.TaskID = "task-cache"
	be, err := newBatchEmbedder(ctx, plan, store)
	if err != nil {
		t.Fatalf("newBatchEmbedder: %v", err)
	}
	firstChunks := outChunks(t, out)
	if _, err := be.EmbedBatch(ctx, firstChunks); err != nil {
		t.Fatalf("EmbedBatch: %v", err)
	}
	if first.callCount() < 2 { // title + at least one content batch
		t.Fatalf("first run made %d Encode calls", first.callCount())
	}
	manifest := store.sets[manifestKeyForTest("task-cache")]
	if len(manifest) != plan.Chunks {
		t.Fatalf("manifest lists %d keys, want %d", len(manifest), plan.Chunks)
	}

	second := &textEmbedder{dim: 4, batch: 16}
	tok2 := newTextTokenizer(t, second, "embd-1")
	out2, err := tok2.Invoke(WithDeferredEmbedding(ctx), nil, tokenizerInputs("doc.txt", deferredTestChunks()))
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	plan2, _ := DeferredEmbedPlanFrom(out2)
	be2, err := newBatchEmbedder(ctx, plan2, store)
	if err != nil {
		t.Fatalf("newBatchEmbedder: %v", err)
	}
	secondChunks := outChunks(t, out2)
	tokens, err := be2.EmbedBatch(ctx, secondChunks)
	if err != nil {
		t.Fatalf("EmbedBatch: %v", err)
	}
	if second.callCount() != 1 { // the title only
		t.Fatalf("second run made %d Encode calls, want 1 (title only)", second.callCount())
	}
	if tokens != 0 {
		t.Fatalf("cache-served batch billed %d tokens", tokens)
	}
	assertSameVectors(t, vectorsByID(firstChunks), vectorsByID(secondChunks))
}

func manifestKeyForTest(taskID string) string { return "kc:manifest:" + taskID }

func TestBatchEmbedder_SkipsPreVectorizedAndTextlessChunks(t *testing.T) {
	emb := &textEmbedder{dim: 2, batch: 8}
	plan := &DeferredEmbedPlan{EmbdID: "embd-1", embedder: emb}
	be, err := newBatchEmbedder(t.Context(), plan, nil)
	if err != nil {
		t.Fatalf("newBatchEmbedder: %v", err)
	}
	existing := []float64{9, 9}
	chunks := []map[string]any{
		{"id": "compiled", "q_2_vec": existing, EmbedTextKey: "would re-embed"},
		{"id": "parent", "content_with_weight": "parent text"},
		{"id": "normal", EmbedTextKey: "normal text"},
	}
	tokens, err := be.EmbedBatch(t.Context(), chunks)
	if err != nil {
		t.Fatalf("EmbedBatch: %v", err)
	}
	if got := chunks[0]["q_2_vec"].([]float64); &got[0] != &existing[0] {
		t.Fatal("pre-vectorized chunk was re-embedded")
	}
	if _, ok := chunks[1]["q_2_vec"]; ok {
		t.Fatal("chunk without embed text got a vector")
	}
	if _, ok := chunks[2]["q_2_vec"]; !ok {
		t.Fatal("normal chunk has no vector")
	}
	for _, ck := range chunks {
		if _, ok := ck[EmbedTextKey]; ok {
			t.Fatalf("%v still carries %s", ck["id"], EmbedTextKey)
		}
	}
	if emb.callCount() != 1 || len(emb.inputs[0]) != 1 || tokens != len("normal text") {
		t.Fatalf("Encode calls=%d inputs=%v tokens=%d", emb.callCount(), emb.inputs, tokens)
	}

	ReleaseChunkVectors(chunks)
	if hasVectorField(chunks[0]) || hasVectorField(chunks[2]) {
		t.Fatal("ReleaseChunkVectors left a vector behind")
	}
	if chunks[2]["id"] != "normal" {
		t.Fatal("ReleaseChunkVectors dropped a non-vector field")
	}
}

// A plan that went through a JSON round trip loses its embedder instance and
// re-resolves; a different embd_id means the dataset's model changed mid-run.
func TestBatchEmbedder_ReResolvesAfterRoundTrip(t *testing.T) {
	emb := &textEmbedder{dim: 2, batch: 8}
	orig := DefaultEmbedderResolver
	t.Cleanup(func() { DefaultEmbedderResolver = orig })

	plan := &DeferredEmbedPlan{TenantID: "t", KbID: "kb", EmbdID: "embd-1", TitleWeight: 0.1}
	raw, _ := json.Marshal(plan)
	var decoded map[string]any
	_ = json.Unmarshal(raw, &decoded)
	restored, ok := DeferredEmbedPlanFrom(map[string]any{DeferredEmbedPlanKey: decoded})
	if !ok || restored.EmbdID != "embd-1" || restored.embedder != nil {
		t.Fatalf("round-trip plan = %+v ok=%v", restored, ok)
	}

	DefaultEmbedderResolver = func(context.Context, string, string) (Embedder, string, error) { return emb, "embd-1", nil }
	if _, err := newBatchEmbedder(t.Context(), restored, nil); err != nil {
		t.Fatalf("same model: %v", err)
	}
	DefaultEmbedderResolver = func(context.Context, string, string) (Embedder, string, error) { return emb, "embd-2", nil }
	if _, err := newBatchEmbedder(t.Context(), restored, nil); err == nil || !strings.Contains(err.Error(), "changed during the run") {
		t.Fatalf("model change: err = %v", err)
	}
}

// With nothing embeddable the deferred Tokenizer emits no plan and, like the
// in-graph path, does not spend a title embedding.
func TestDeferredEmbedding_NothingEmbeddable(t *testing.T) {
	emb := &textEmbedder{dim: 2, batch: 8}
	out, err := newTextTokenizer(t, emb, "embd-1").Invoke(WithDeferredEmbedding(t.Context()), nil,
		tokenizerInputs("doc.txt", []map[string]any{{"id": "t", "text": "<table></table>"}}))
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	if _, ok := DeferredEmbedPlanFrom(out); ok {
		t.Fatal("plan emitted with nothing embeddable")
	}
	if emb.callCount() != 0 {
		t.Fatalf("Encode called %d times", emb.callCount())
	}
	if out["embedding_token_consumption"].(int) != 0 {
		t.Fatalf("tokens = %v", out["embedding_token_consumption"])
	}
}

func TestParseDeferredEmbedPlan(t *testing.T) {
	if plan, err := ParseDeferredEmbedPlan(map[string]any{}); plan != nil || err != nil {
		t.Fatalf("absent plan: %v %v", plan, err)
	}
	if _, err := ParseDeferredEmbedPlan(map[string]any{DeferredEmbedPlanKey: 42}); err == nil {
		t.Fatal("unsupported type must be an error")
	}
	if _, err := ParseDeferredEmbedPlan(map[string]any{DeferredEmbedPlanKey: map[string]any{"title_vec": "x"}}); err == nil {
		t.Fatal("undecodable map must be an error")
	}
	if _, ok := DeferredEmbedPlanFrom(map[string]any{DeferredEmbedPlanKey: 42}); ok {
		t.Fatal("DeferredEmbedPlanFrom must report false for a malformed plan")
	}
}
