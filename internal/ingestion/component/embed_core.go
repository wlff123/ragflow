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

// Shared embedding primitives.
//
// The Tokenizer embeds chunks on two paths: the in-graph path (embedChunks,
// every vector computed before the Tokenizer returns) and the deferred path
// (deferred_embed.go, vectors computed batch by batch while the index writer
// persists them). Both paths MUST produce bit-identical vectors, cache keys
// and token counts, so every step that decides what is embedded, how the
// per-chunk cache is keyed, and how the title vector is merged lives here and
// is called from both paths. Do not inline copies of these steps.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"ragflow/internal/common"
	"ragflow/internal/ingestion/chunkcache"
	"ragflow/internal/ingestion/component/schema"

	"go.uber.org/zap"
)

// embedTextResult describes what prepareEmbedText decided for one chunk.
type embedTextResult struct {
	// text is the exact input fed to the embedding model (post field
	// selection, table-tag strip and trimming). Empty when ok is false.
	text string
	// ok reports whether the chunk has embeddable content at all.
	ok bool
	// fieldsNoText is true when the configured fields produced no text at all
	// (the misconfiguration signature, as opposed to an empty-table chunk).
	fieldsNoText bool
	// emptyAfterTrim is true when the embedder's trimmer returned no text for
	// non-empty input and the untrimmed text was used instead.
	emptyAfterTrim bool
}

// prepareEmbedText selects, cleans and trims the text a chunk contributes to
// the embedding batch.
func prepareEmbedText(embedder Embedder, ck schema.ChunkDoc, fields []string) embedTextResult {
	raw := concatFields(ck, fields)
	// Python parity (tokenizer.py:86-89): strip table-structure tags
	// before the emptiness check and embed the stripped text, so an
	// empty-table chunk contributes nothing to the batch.
	txt := cleanEmbedText(raw)
	if txt == "" {
		// Two different causes reach this branch and only one is a defect:
		// no configured field produced text at all (misconfiguration),
		// versus a chunk that really is only table tags or whitespace (the
		// supported empty-table case, which must stay silent). Only a
		// literally empty concatFields result is the first — whitespace-only
		// content is still content a field produced.
		return embedTextResult{fieldsNoText: raw == ""}
	}
	trunc := trimForEmbedding(embedder, txt)
	// A provider rejects the WHOLE batch when any input carries no content
	// token — vLLM answers 400 "Input validation error: `inputs` cannot be
	// empty" — so an empty input must never reach the batch. The
	// EmbedderTrimmer seam promises nothing about the result, so a trimmer
	// that returns no text for non-empty input is handled by embedding the
	// pre-trim text: that keeps this chunk's vector requirement intact
	// (validateTokenizerOutputs decides embeddability on the pre-trim text)
	// and lets the embedder's own over-limit ladder re-cut it if the
	// untrimmed text is too long.
	if strings.TrimSpace(trunc) == "" {
		return embedTextResult{text: txt, ok: true, emptyAfterTrim: true}
	}
	return embedTextResult{text: trunc, ok: true}
}

// warnEmbedTextSkips logs the two "chunk produced no embedding input" cases.
// Each warning reports how many chunks it covers, not the batch size.
func warnEmbedTextSkips(fields []string, fieldsNoText, emptyAfterTrim, total int) {
	if fieldsNoText > 0 {
		common.Warn("Tokenizer: configured fields produced no text for some chunks; they were skipped",
			zap.Strings("fields", fields),
			zap.Int("chunks", fieldsNoText),
			zap.Int("total_chunks", total))
	}
	if emptyAfterTrim > 0 {
		common.Warn("Tokenizer: embedder returned no text after trimming; embedded the untrimmed text instead",
			zap.Int("chunks", emptyAfterTrim),
			zap.Int("total_chunks", total))
	}
}

// embedCacheKey is the per-chunk embedding cache key. The key includes the
// text that is actually embedded — after field selection and truncation — not
// just the chunk id: a tokenizer-config or model change alters the embedded
// input and must not be served a stale vector. It intentionally omits title
// weighting: the content vector is title-weight independent. Returns "" (cache
// skipped) when the chunk id or embdID is empty.
func embedCacheKey(embdID, chunkID, text string) string {
	return chunkcache.Key("emb", embdID, chunkID, text)
}

// lookupEmbedCache returns the cached content vector for key, if any.
func lookupEmbedCache(ctx context.Context, store chunkcache.Store, key string) ([]float64, bool) {
	if store == nil || key == "" {
		return nil, false
	}
	cached, hit := chunkcache.Get(ctx, store, key)
	if !hit {
		return nil, false
	}
	var vec []float64
	if err := json.Unmarshal([]byte(cached), &vec); err != nil || len(vec) == 0 {
		return nil, false
	}
	return vec, true
}

// storeEmbedCache backfills the per-chunk cache with a freshly embedded content
// vector. Best-effort: a cache outage only costs a recomputation.
func storeEmbedCache(ctx context.Context, store chunkcache.Store, key string, content []float64) {
	if store == nil || key == "" {
		return
	}
	if b, err := json.Marshal(content); err == nil {
		chunkcache.Set(ctx, store, key, string(b))
	}
}

// encodeTitle embeds the document title once per document.
//
// go_intentional (A3): when the upstream name is empty we skip title
// weighting entirely (has stays false, so the merged vector is the content
// vector alone). From the end-user perspective an empty title must not
// contribute the filename embedding weight; the Python DSL instead computes
// 0.1*emb(""), injecting an undefined bias into every chunk. Go's skip is the
// correct behavior (go_intentional). Do NOT "align" this to the DSL.
func encodeTitle(ctx context.Context, embedder Embedder, name string) (vec []float64, tokens int, has bool, err error) {
	if strings.TrimSpace(name) == "" {
		common.Warn("Tokenizer: empty name provided from upstream, embedding will skip title weighting")
		return nil, 0, false, nil
	}
	// Encode the raw name (no TrimSpace) to mirror Python tokenizer.py:95
	// which passes name verbatim to embedding. The empty-name guard above
	// still uses TrimSpace, matching Python's `.strip()==""` check at
	// tokenizer.py:200.
	results, err := embedder.Encode(ctx, []string{name})
	if err != nil {
		return nil, 0, false, fmt.Errorf("tokenizer: encode title: %w", err)
	}
	if len(results) != 1 {
		return nil, 0, false, fmt.Errorf("tokenizer: encode title returned %d vectors for 1 chunk", len(results))
	}
	return results[0].Vector, results[0].TokenCount, true, nil
}

// encodeInBatches embeds texts in embedder.BatchSize() batches, preserving
// order. stage prefixes the errors ("tokenizer" in-graph, "indexer" for the
// deferred write) so a failure names the stage that actually ran the model.
// onBatch (optional) receives the number of texts embedded so far after every
// batch. It returns the content results and the token count they used.
func encodeInBatches(ctx context.Context, stage string, embedder Embedder, texts []string, onBatch func(done int)) ([]EmbeddingResult, int, error) {
	batchSize := embedder.BatchSize()
	if batchSize <= 0 {
		return nil, 0, fmt.Errorf("%s: embedder reported non-positive batch size %d", stage, batchSize)
	}
	results := make([]EmbeddingResult, 0, len(texts))
	tokens := 0
	for start := 0; start < len(texts); start += batchSize {
		end := start + batchSize
		if end > len(texts) {
			end = len(texts)
		}
		batchResults, err := embedder.Encode(ctx, texts[start:end])
		if err != nil {
			return nil, 0, fmt.Errorf("%s: encode: %w", stage, err)
		}
		if len(batchResults) != end-start {
			return nil, 0, fmt.Errorf("%s: encode returned %d vectors for %d chunks", stage, len(batchResults), end-start)
		}
		for _, result := range batchResults {
			tokens += result.TokenCount
		}
		results = append(results, batchResults...)
		if onBatch != nil {
			onBatch(end)
		}
	}
	return results, tokens, nil
}

// finalizeEmbeddingVector produces the stored vector for one chunk: the
// content vector weighted with the title vector when one exists, else a copy
// of the content vector.
func finalizeEmbeddingVector(titleVec, content []float64, hasTitle bool, titleWeight float64) ([]float64, error) {
	if !hasTitle {
		return append([]float64(nil), content...), nil
	}
	merged, err := mergeEmbeddingVectors(titleVec, content, titleWeight)
	if err != nil {
		return nil, fmt.Errorf("tokenizer: merge vectors: %w", err)
	}
	return merged, nil
}

// vectorColumnName is the dimension-scoped vector field ("q_1024_vec").
func vectorColumnName(dim int) string {
	return fmt.Sprintf("q_%d_vec", dim)
}

// IsVectorColumnKey reports whether key is a dimension-scoped vector field
// ("q_<dim>_vec"), the same test hasEmbeddingVector applies.
func IsVectorColumnKey(key string) bool {
	return strings.HasPrefix(key, "q_") && strings.HasSuffix(key, "_vec")
}
