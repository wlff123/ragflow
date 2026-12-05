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

// Deferred embedding.
//
// By default the Tokenizer embeds every chunk of a document before it
// returns, so the whole document's vectors live in memory at once (several
// copies: the encode results, the JSON-marshalled Extra value, the decoded
// map value held by the CanvasState, and the executor's deep copy). For a
// large document that is the dominant memory cost of the run.
//
// In deferred mode the Tokenizer only PREPARES embedding: it resolves the
// embedder (so a broken model still fails the run before anything is
// written), embeds the title once, and stamps each embeddable chunk with the
// exact text to embed (EmbedTextKey). The vectors are then computed by the
// index writer one bulk batch at a time — embed, insert, release — so only one
// batch of vectors is ever alive.
//
// Both paths share embed_core.go, so the stored vectors, cache keys and token
// counts are identical.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"ragflow/internal/ingestion/chunkcache"
	"ragflow/internal/ingestion/component/globals"
	"ragflow/internal/ingestion/component/schema"
)

const (
	// DeferredEmbedPlanKey is the Tokenizer output key carrying the
	// *DeferredEmbedPlan when embedding was deferred.
	DeferredEmbedPlanKey = "deferred_embedding"
	// EmbedTextKey is the private chunk field holding the exact text to embed
	// in deferred mode. It never reaches the document engine: the batch
	// embedder consumes and deletes it, and the index writer strips any
	// leftover before inserting.
	EmbedTextKey = "_embd_text"
)

// ErrDeferredEmbedding marks a failure of the chunk embedding that deferred
// mode runs inside the index write. The run fails after every graph component
// already reported success, so callers use it to attribute the failure to the
// embedding model rather than to the document engine.
var ErrDeferredEmbedding = errors.New("deferred embedding failed")

type deferredEmbeddingKey struct{}

// WithDeferredEmbedding marks ctx so the Tokenizer defers chunk embedding to
// the index writer. Only the ingestion executor sets it, and only when the
// Tokenizer is the sole terminal of the graph (no in-graph consumer of the
// vectors) and the run persists its chunks.
func WithDeferredEmbedding(ctx context.Context) context.Context {
	return context.WithValue(ctx, deferredEmbeddingKey{}, true)
}

// DeferredEmbeddingEnabled reports whether ctx requests deferred embedding.
func DeferredEmbeddingEnabled(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(deferredEmbeddingKey{}).(bool)
	return v
}

// DeferredEmbedPlan is everything the index writer needs to embed the chunks
// the Tokenizer prepared. It is small (one title vector) and travels in the
// Tokenizer output.
type DeferredEmbedPlan struct {
	TaskID      string    `json:"task_id,omitempty"`
	TenantID    string    `json:"tenant_id,omitempty"`
	KbID        string    `json:"kb_id,omitempty"`
	EmbdID      string    `json:"embd_id,omitempty"`
	TitleVec    []float64 `json:"title_vec,omitempty"`
	HasTitleVec bool      `json:"has_title_vec,omitempty"`
	TitleWeight float64   `json:"title_weight"`
	// TitleTokens is the token cost of the title embedding; it is already
	// reported as the Tokenizer's embedding_token_consumption.
	TitleTokens int `json:"title_tokens,omitempty"`
	// Chunks is the number of chunks stamped with EmbedTextKey.
	Chunks int `json:"chunks,omitempty"`

	// embedder is the instance the Tokenizer resolved. It is reused by the
	// writer when the plan reaches it in memory; a plan that went through a
	// JSON round trip re-resolves through DefaultEmbedderResolver.
	embedder Embedder
	// resolver is the resolver the Tokenizer used (test seam).
	resolver EmbedderResolver
}

// DeferredEmbedPlanFrom extracts the plan from a pipeline payload. It accepts
// the in-memory pointer as well as a JSON-decoded map so a serialized payload
// still embeds (re-resolving the embedder). A malformed plan reports false;
// use ParseDeferredEmbedPlan to see why.
func DeferredEmbedPlanFrom(output map[string]any) (*DeferredEmbedPlan, bool) {
	plan, err := ParseDeferredEmbedPlan(output)
	return plan, err == nil && plan != nil
}

// ParseDeferredEmbedPlan extracts the plan from a pipeline payload. It returns
// (nil, nil) when the payload carries no plan, and an error when it carries
// one that cannot be decoded: silently treating a broken plan as "no plan"
// would write the deferred chunks without vectors.
func ParseDeferredEmbedPlan(output map[string]any) (*DeferredEmbedPlan, error) {
	if output == nil {
		return nil, nil
	}
	raw, present := output[DeferredEmbedPlanKey]
	if !present || raw == nil {
		return nil, nil
	}
	switch v := raw.(type) {
	case *DeferredEmbedPlan:
		return v, nil
	case DeferredEmbedPlan:
		return &v, nil
	case map[string]any:
		b, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("deferred embedding: encode plan: %w", err)
		}
		var plan DeferredEmbedPlan
		if err := json.Unmarshal(b, &plan); err != nil {
			return nil, fmt.Errorf("deferred embedding: decode plan: %w", err)
		}
		return &plan, nil
	default:
		return nil, fmt.Errorf("deferred embedding: plan has unsupported type %T", raw)
	}
}

// prepareDeferredEmbedding stamps every embeddable chunk with EmbedTextKey and
// embeds the title. It returns a nil plan when no chunk has embeddable text
// (mirroring embedChunks, which then skips the title embedding too).
func (c *TokenizerComponent) prepareDeferredEmbedding(ctx context.Context, tenantID, kbID, name string, chunks []schema.ChunkDoc) (*DeferredEmbedPlan, error) {
	if len(chunks) == 0 {
		return nil, nil
	}
	embedder, embdID, err := c.resolveEmbedder(ctx, tenantID, kbID)
	if err != nil {
		return nil, err
	}
	stamped, fieldsNoText, emptyAfterTrim := 0, 0, 0
	for i := range chunks {
		prep := prepareEmbedText(embedder, chunks[i], c.param.Fields)
		if prep.fieldsNoText {
			fieldsNoText++
		}
		if !prep.ok {
			continue
		}
		if prep.emptyAfterTrim {
			emptyAfterTrim++
		}
		if err := chunks[i].SetExtraValue(EmbedTextKey, prep.text); err != nil {
			return nil, fmt.Errorf("tokenizer: stamp embed text: %w", err)
		}
		stamped++
	}
	warnEmbedTextSkips(c.param.Fields, fieldsNoText, emptyAfterTrim, len(chunks))
	if stamped == 0 {
		return nil, nil
	}
	titleVec, titleTokens, hasTitle, err := encodeTitle(ctx, embedder, name)
	if err != nil {
		return nil, err
	}
	return &DeferredEmbedPlan{
		TaskID:      globals.TaskID(ctx),
		TenantID:    tenantID,
		KbID:        kbID,
		EmbdID:      embdID,
		TitleVec:    titleVec,
		HasTitleVec: hasTitle,
		TitleWeight: c.param.FilenameEmbdWeight,
		TitleTokens: titleTokens,
		Chunks:      stamped,
		embedder:    embedder,
		resolver:    c.resolver,
	}, nil
}

// hasDeferredEmbedText reports whether the Tokenizer stamped ck for deferred
// embedding.
func hasDeferredEmbedText(ck schema.ChunkDoc) bool {
	s, ok := ck.GetExtraString(EmbedTextKey)
	return ok && s != ""
}

// BatchEmbedder embeds the chunks of one index-write batch from a plan.
type BatchEmbedder struct {
	plan     *DeferredEmbedPlan
	embedder Embedder
	store    chunkcache.Store
}

// NewBatchEmbedder builds the writer-side embedder for plan, reusing the
// Tokenizer's embedder instance when available. A re-resolved embedder must
// report the same embd_id the Tokenizer saw; otherwise the dataset's model was
// rebound mid-run and the vectors would mix two models.
func NewBatchEmbedder(ctx context.Context, plan *DeferredEmbedPlan) (*BatchEmbedder, error) {
	return newBatchEmbedder(ctx, plan, chunkcache.Client())
}

func newBatchEmbedder(ctx context.Context, plan *DeferredEmbedPlan, store chunkcache.Store) (*BatchEmbedder, error) {
	if plan == nil {
		return nil, fmt.Errorf("deferred embedding: nil plan")
	}
	embedder := plan.embedder
	if embedder == nil {
		resolver := plan.resolver
		if resolver == nil {
			resolver = DefaultEmbedderResolver
		}
		resolved, embdID, err := resolveEmbedderWith(ctx, resolver, plan.TenantID, plan.KbID)
		if err != nil {
			return nil, err
		}
		if embdID != plan.EmbdID {
			return nil, fmt.Errorf("deferred embedding: embedding model changed during the run (%q -> %q)", plan.EmbdID, embdID)
		}
		embedder = resolved
	}
	return &BatchEmbedder{plan: plan, embedder: embedder, store: store}, nil
}

// EmbedBatch computes the vectors of one batch of index chunks in place and
// returns the tokens it consumed. For each chunk:
//   - EmbedTextKey is always removed (it must never reach the engine);
//   - a chunk that already carries a q_<dim>_vec (e.g. a compiled product) or
//     carries no embed text (parent chunks, empty-table chunks) is left alone;
//   - otherwise the content vector comes from the per-chunk cache or a fresh
//     Encode, is merged with the title vector, and is stored as
//     q_<dim>_vec ([]float64, the same value type the in-graph path yields
//     after its map conversion).
func (e *BatchEmbedder) EmbedBatch(ctx context.Context, chunks []map[string]any) (int, error) {
	if e == nil || len(chunks) == 0 {
		return 0, nil
	}
	// Record fresh cache keys on the task manifest so PurgeTask reclaims them.
	ctx = globals.WithTaskScope(ctx, e.plan.TaskID)

	type pending struct {
		idx int
		key string
	}
	contents := make([][]float64, len(chunks))
	texts := make([]string, 0, len(chunks))
	pend := make([]pending, 0, len(chunks))
	for i, ck := range chunks {
		text, _ := ck[EmbedTextKey].(string)
		delete(ck, EmbedTextKey)
		if text == "" || hasVectorField(ck) {
			continue
		}
		chunkID, _ := ck["id"].(string)
		key := embedCacheKey(e.plan.EmbdID, chunkID, text)
		if vec, hit := lookupEmbedCache(ctx, e.store, key); hit {
			contents[i] = vec
			continue
		}
		texts = append(texts, text)
		pend = append(pend, pending{idx: i, key: key})
	}

	tokens := 0
	if len(texts) > 0 {
		results, used, err := encodeInBatches(ctx, "indexer", e.embedder, texts, nil)
		if err != nil {
			return 0, fmt.Errorf("%w: %w", ErrDeferredEmbedding, err)
		}
		tokens = used
		for j, p := range pend {
			contents[p.idx] = results[j].Vector
			storeEmbedCache(ctx, e.store, p.key, results[j].Vector)
		}
	}

	for i, content := range contents {
		if content == nil {
			continue
		}
		vec, err := finalizeEmbeddingVector(e.plan.TitleVec, content, e.plan.HasTitleVec, e.plan.TitleWeight)
		if err != nil {
			return 0, fmt.Errorf("%w: %w", ErrDeferredEmbedding, err)
		}
		chunks[i][vectorColumnName(len(vec))] = vec
	}
	return tokens, nil
}

func hasVectorField(ck map[string]any) bool {
	for k, v := range ck {
		if !IsVectorColumnKey(k) {
			continue
		}
		switch vec := v.(type) {
		case []float64:
			if len(vec) > 0 {
				return true
			}
		case []float32:
			if len(vec) > 0 {
				return true
			}
		case []any:
			if len(vec) > 0 {
				return true
			}
		}
	}
	return false
}

// ReleaseChunkVectors drops the vector fields of chunks that were already
// persisted, so their memory can be reclaimed while later batches are
// embedded. ids, text and metadata stay for post-write bookkeeping.
func ReleaseChunkVectors(chunks []map[string]any) {
	for _, ck := range chunks {
		for k := range ck {
			if IsVectorColumnKey(k) {
				delete(ck, k)
			}
		}
	}
}

// HasDeferredEmbedText reports whether any chunk still carries EmbedTextKey,
// i.e. was prepared for deferred embedding.
func HasDeferredEmbedText(chunks []map[string]any) bool {
	for _, ck := range chunks {
		if _, ok := ck[EmbedTextKey]; ok {
			return true
		}
	}
	return false
}

// StripDeferredEmbedText removes any leftover EmbedTextKey so it can never
// be written to the document engine.
func StripDeferredEmbedText(chunks []map[string]any) {
	for _, ck := range chunks {
		delete(ck, EmbedTextKey)
	}
}
