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
	"errors"
	"fmt"
	"strings"
	"testing"
)

// embedBatchChunks builds n chunks already stamped for deferred embedding.
func embedBatchChunks(n int) []map[string]any {
	chunks := make([]map[string]any, n)
	for i := range chunks {
		chunks[i] = map[string]any{"id": fmt.Sprintf("c%02d", i), EmbedTextKey: fmt.Sprintf("text %d", i)}
	}
	return chunks
}

// TC-WR-10: inside one write batch, Encode is split by the embedder's own
// BatchSize, exactly like the in-graph path.
func TestBatchEmbedder_EncodeFollowsEmbedderBatchSize(t *testing.T) {
	for _, tc := range []struct{ n, batch, wantCalls int }{
		{10, 4, 3},
		{10, 10, 1},
		{10, 128, 1},
		{1, 8, 1},
	} {
		emb := &textEmbedder{dim: 4, batch: tc.batch}
		be, err := newBatchEmbedder(t.Context(), &DeferredEmbedPlan{EmbdID: "e", embedder: emb}, nil)
		if err != nil {
			t.Fatal(err)
		}
		tokens, err := be.EmbedBatch(t.Context(), embedBatchChunks(tc.n))
		if err != nil {
			t.Fatalf("n=%d batch=%d: %v", tc.n, tc.batch, err)
		}
		if emb.callCount() != tc.wantCalls {
			t.Fatalf("n=%d batch=%d: Encode calls = %d, want %d", tc.n, tc.batch, emb.callCount(), tc.wantCalls)
		}
		if tokens == 0 {
			t.Fatalf("n=%d: no tokens reported", tc.n)
		}
	}
}

type shortEmbedder struct{ textEmbedder }

func (e *shortEmbedder) Encode(ctx context.Context, texts []string) ([]EmbeddingResult, error) {
	out, err := e.textEmbedder.Encode(ctx, texts)
	if err != nil || len(out) == 0 {
		return out, err
	}
	return out[:len(out)-1], nil
}

// TC-WR-11: a provider returning fewer vectors than inputs fails the batch,
// attributed to the indexer stage and the embedding sentinel.
func TestBatchEmbedder_EncodeCountMismatchFails(t *testing.T) {
	emb := &shortEmbedder{textEmbedder{dim: 4, batch: 8}}
	be, err := newBatchEmbedder(t.Context(), &DeferredEmbedPlan{EmbdID: "e", embedder: emb}, nil)
	if err != nil {
		t.Fatal(err)
	}
	chunks := embedBatchChunks(3)
	_, err = be.EmbedBatch(t.Context(), chunks)
	if !errors.Is(err, ErrDeferredEmbedding) || !strings.Contains(err.Error(), "indexer: encode returned 2 vectors for 3 chunks") {
		t.Fatalf("err = %v", err)
	}
	for _, ck := range chunks {
		if hasVectorField(ck) {
			t.Fatalf("chunk %v got a vector from a failed batch", ck["id"])
		}
	}
}

// TC-WR-12: a title vector whose dimension differs from the content vectors
// is rejected instead of producing a malformed merged vector.
func TestBatchEmbedder_TitleDimensionMismatchFails(t *testing.T) {
	emb := &textEmbedder{dim: 6, batch: 8}
	plan := &DeferredEmbedPlan{EmbdID: "e", embedder: emb, TitleVec: []float64{1, 2, 3}, HasTitleVec: true, TitleWeight: 0.1}
	be, err := newBatchEmbedder(t.Context(), plan, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := be.EmbedBatch(t.Context(), embedBatchChunks(2)); !errors.Is(err, ErrDeferredEmbedding) {
		t.Fatalf("err = %v; want ErrDeferredEmbedding", err)
	}
}

type failAfterEmbedder struct {
	textEmbedder
	okCalls int
}

func (e *failAfterEmbedder) Encode(ctx context.Context, texts []string) ([]EmbeddingResult, error) {
	if e.callCount() >= e.okCalls {
		return nil, errors.New("503 service unavailable")
	}
	return e.textEmbedder.Encode(ctx, texts)
}

// TC-TK-04 / TC-TK-05: in deferred mode the Tokenizer still fails fast when
// the embedder cannot be resolved or the title cannot be embedded.
func TestDeferredTokenizer_FailsFast(t *testing.T) {
	ctx := WithDeferredEmbedding(t.Context())
	chunks := deferredTestChunks()

	resolveErr, err := NewTokenizerComponentWithResolver(map[string]any{"search_method": []any{"embedding"}},
		func(context.Context, string, string) (Embedder, string, error) {
			return nil, "", errors.New("invalid api key")
		})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolveErr.Invoke(ctx, nil, tokenizerInputs("doc.txt", chunks)); err == nil ||
		!strings.Contains(err.Error(), "tokenizer: resolve embedder") {
		t.Fatalf("resolver failure: err = %v", err)
	}

	tok := newTextTokenizer(t, &failAfterEmbedder{textEmbedder: textEmbedder{dim: 4, batch: 8}, okCalls: 0}, "e")
	if _, err := tok.Invoke(ctx, nil, tokenizerInputs("doc.txt", deferredTestChunks())); err == nil ||
		!strings.Contains(err.Error(), "tokenizer: encode title") {
		t.Fatalf("title failure: err = %v", err)
	}
}

// TC-RG-06: with the switch off, the in-graph error text is unchanged
// ("tokenizer:" prefix) and no plan / embed text is produced.
func TestInGraphTokenizer_ErrorPrefixUnchanged(t *testing.T) {
	tok := newTextTokenizer(t, &failAfterEmbedder{textEmbedder: textEmbedder{dim: 4, batch: 4}, okCalls: 1}, "e")
	_, err := tok.Invoke(t.Context(), nil, tokenizerInputs("doc.txt", deferredTestChunks()))
	if err == nil || !strings.Contains(err.Error(), "tokenizer: encode:") || errors.Is(err, ErrDeferredEmbedding) {
		t.Fatalf("err = %v", err)
	}

	ok := newTextTokenizer(t, &textEmbedder{dim: 4, batch: 4}, "e")
	out, err := ok.Invoke(t.Context(), nil, tokenizerInputs("doc.txt", deferredTestChunks()))
	if err != nil {
		t.Fatal(err)
	}
	if _, has := out[DeferredEmbedPlanKey]; has {
		t.Fatal("in-graph run emitted a deferred plan")
	}
	for _, ck := range outChunks(t, out) {
		if _, has := ck[EmbedTextKey]; has {
			t.Fatalf("in-graph chunk %v carries %s", ck["id"], EmbedTextKey)
		}
	}
}
