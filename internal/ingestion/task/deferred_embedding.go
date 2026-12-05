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
	"strconv"
	"strings"
	"time"

	agentruntime "ragflow/internal/agent/runtime"
	"ragflow/internal/common"
	"ragflow/internal/ingestion/component"
	pipelinepkg "ragflow/internal/ingestion/pipeline"

	"go.uber.org/zap"
)

// EnvDeferredEmbedding switches deferred embedding on ("true"/"1"). Default
// off: the Tokenizer embeds every chunk in-graph, exactly as before.
//
// When on, a persisting run whose graph ends in a single Tokenizer defers the
// chunk embeddings to the index writer, which embeds, inserts and releases
// one bulk batch at a time, so a document's vectors are never all in memory.
const EnvDeferredEmbedding = "INGESTION_DEFERRED_EMBEDDING"

// indexerProgressStage is the progress stage the deferred index write reports
// under. It is reserved in the component-total denominator.
//
// It must not be "Indexer": the built-in templates already give the
// Tokenizer node that display name, so the task log would show two
// different stages under one label.
const indexerProgressStage = "IndexWriter"

// WithDeferredEmbedding overrides EnvDeferredEmbedding for this executor
// (tests, and callers that decide per run).
func (s *PipelineExecutor) WithDeferredEmbedding(enabled bool) *PipelineExecutor {
	s.deferEmbeddingOverride = &enabled
	return s
}

func deferredEmbeddingFromEnv() bool {
	v := strings.TrimSpace(common.GetEnv(EnvDeferredEmbedding))
	if v == "" {
		return false
	}
	enabled, err := strconv.ParseBool(v)
	if err != nil {
		common.Warn("invalid deferred-embedding switch; keeping it off",
			zap.String("env", EnvDeferredEmbedding), zap.String("value", v))
		return false
	}
	return enabled
}

// shouldDeferEmbedding decides whether this run defers chunk embedding to the
// index writer. All of the following must hold:
//   - the switch is on;
//   - the run persists its chunks (a debug/dry-run never reaches the writer);
//   - the graph has exactly one terminal and it is the Tokenizer, so no
//     in-graph component consumes the vectors (a custom DSL that, say, feeds
//     the Tokenizer into a Compiler keeps the in-graph path).
//
// Whether the Tokenizer embeds at all (search_method, kb) is still decided
// by the Tokenizer itself.
func (s *PipelineExecutor) shouldDeferEmbedding(dsl string) bool {
	enabled := deferredEmbeddingFromEnv()
	if s.deferEmbeddingOverride != nil {
		enabled = *s.deferEmbeddingOverride
	}
	if !enabled || s.taskCtx == nil || s.taskCtx.IsDebug() {
		return false
	}
	return tokenizerIsSoleTerminal(dsl)
}

// tokenizerIsSoleTerminal reports whether the graph has exactly one terminal,
// that terminal is a Tokenizer, and it is the graph's only Tokenizer. The
// deferral flag travels on the run context and every Tokenizer reads it, so a
// second, non-terminal Tokenizer (e.g. Tokenizer -> Compiler -> Tokenizer)
// would also skip embedding and starve its in-graph consumer.
func tokenizerIsSoleTerminal(dsl string) bool {
	ids, err := pipelinepkg.TerminalComponentIDs([]byte(dsl))
	if err != nil || len(ids) != 1 {
		return false
	}
	root, err := pipelinepkg.UnwrapCanvasDSL([]byte(dsl))
	if err != nil {
		return false
	}
	components, _ := root["components"].(map[string]any)
	tokenizers := 0
	terminalIsTokenizer := false
	for id, raw := range components {
		cpn, _ := raw.(map[string]any)
		obj, _ := cpn["obj"].(map[string]any)
		if name, _ := obj["component_name"].(string); name == component.ComponentNameTokenizer {
			tokenizers++
			if id == ids[0] {
				terminalIsTokenizer = true
			}
		}
	}
	return terminalIsTokenizer && tokenizers == 1
}

type fractionReporter interface {
	OnComponentFraction(ctx context.Context, component string, fraction float64)
}

type messageReporter interface {
	OnComponentMessage(ctx context.Context, taskID, documentID, component, message string)
}

// indexerMessageInterval throttles the Indexer stage's per-batch log lines.
const indexerMessageInterval = 30 * time.Second

func (s *PipelineExecutor) progressTaskID() string {
	if s.taskCtx.IngestionTask != nil && s.taskCtx.IngestionTask.ID != "" {
		return s.taskCtx.IngestionTask.ID
	}
	return "pipeline_" + s.taskCtx.Doc.ID
}

// sinkContext keeps progress writes alive when the run context was cancelled,
// mirroring the pipeline's own progressSinkContext.
func sinkContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx.Err() == nil {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
}

// reportIndexerProgress drives the reserved Indexer stage's fraction.
func (s *PipelineExecutor) reportIndexerProgress(ctx context.Context, fraction float64) {
	if sink, ok := s.progressSink.(fractionReporter); ok {
		sink.OnComponentFraction(ctx, indexerProgressStage, fraction)
	}
}

// reportIndexerLifecycle records an Indexer lifecycle row (Started / Done /
// failure), the same shape the graph components produce, so the task log
// shows the post-graph embedding stage and where a run failed. An exit marks
// the reserved stage done in the percent.
func (s *PipelineExecutor) reportIndexerLifecycle(ctx context.Context, phase agentruntime.ProgressPhase, err error) {
	var msg string
	switch phase {
	case agentruntime.PhaseEnter:
		msg = indexerProgressStage + " Started"
	case agentruntime.PhaseExit:
		msg = indexerProgressStage + " Done"
	default:
		msg = indexerFailureMessage(err)
	}
	common.Info("component progress",
		zap.String("message", msg),
		zap.Int("phase", int(phase)),
		zap.String("component", indexerProgressStage),
		zap.String("task_id", s.progressTaskID()),
		zap.String("document_id", s.taskCtx.Doc.ID))
	if s.progressSink == nil {
		return
	}
	sinkCtx, cancel := sinkContext(ctx)
	defer cancel()
	s.progressSink.OnComponentProgress(sinkCtx, pipelinepkg.ProgressEvent{
		TaskID:     s.progressTaskID(),
		DocumentID: s.taskCtx.Doc.ID,
		Component:  indexerProgressStage,
		Message:    msg,
		Phase:      int(phase),
	})
}

// indexerFailureMessage names the stage that failed. A deferred-embedding
// error is called out explicitly: every graph component (the Tokenizer
// included) already reported Done, so without this the log would read as an
// engine write failure.
func indexerFailureMessage(err error) string {
	if err == nil {
		return indexerProgressStage + " Error"
	}
	if errors.Is(err, component.ErrDeferredEmbedding) {
		return indexerProgressStage + ": embedding model call failed while writing chunks: " + err.Error()
	}
	return indexerProgressStage + ": " + err.Error()
}

// reportIndexerMessage records a detail line ("Embedding & write | batch=k/K")
// for the Indexer stage when the sink supports detail messages.
func (s *PipelineExecutor) reportIndexerMessage(ctx context.Context, message string) {
	common.Info("component progress detail",
		zap.String("component", indexerProgressStage),
		zap.String("task_id", s.progressTaskID()),
		zap.String("document_id", s.taskCtx.Doc.ID),
		zap.String("message", message))
	sink, ok := s.progressSink.(messageReporter)
	if !ok {
		return
	}
	sinkCtx, cancel := sinkContext(ctx)
	defer cancel()
	sink.OnComponentMessage(sinkCtx, s.progressTaskID(), s.taskCtx.Doc.ID, indexerProgressStage, message)
}

// indexWriterFor returns the writer for this run's payload: the shared writer
// when the Tokenizer embedded in-graph, or a batch-embedding copy when it
// deferred and left a plan. Chunks that were prepared for deferred embedding
// but reach the writer without a usable plan fail the run instead of being
// written without vectors.
func (s *PipelineExecutor) indexWriterFor(ctx context.Context, pipelineOutput map[string]any, chunks []map[string]any) (*chunkIndexWriter, error) {
	plan, err := component.ParseDeferredEmbedPlan(pipelineOutput)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", component.ErrDeferredEmbedding, err)
	}
	if plan == nil {
		if component.HasDeferredEmbedText(chunks) {
			return nil, fmt.Errorf("%w: chunks were prepared for deferred embedding but the pipeline payload carries no %q plan",
				component.ErrDeferredEmbedding, component.DeferredEmbedPlanKey)
		}
		return s.indexWriter, nil
	}
	embedder, err := component.NewBatchEmbedder(ctx, plan)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", component.ErrDeferredEmbedding, err)
	}
	total := len(chunks)
	batches := 0
	if bulk := s.indexWriter.bulkSize; bulk > 0 {
		batches = (total + bulk - 1) / bulk
	} else if total > 0 {
		batches = 1
	}
	common.Info("deferred embedding: embedding chunks batch by batch during index write",
		zap.String("doc_id", s.taskCtx.Doc.ID),
		zap.Int("embeddable_chunks", plan.Chunks),
		zap.Int("index_chunks", total),
		zap.Int("bulk_size", s.indexWriter.bulkSize))
	s.reportIndexerMessage(ctx, fmt.Sprintf("Embedding & write | chunks=%d batches=%d", total, batches))
	batch := 0
	lastMessage := time.Now()
	return s.indexWriter.withBatchEmbedder(embedder, func(done, all int) {
		batch++
		if all > 0 {
			s.reportIndexerProgress(ctx, float64(done)/float64(all))
		}
		if done == all || time.Since(lastMessage) >= indexerMessageInterval {
			lastMessage = time.Now()
			s.reportIndexerMessage(ctx, fmt.Sprintf("Embedding & write | batch=%d/%d chunks=%d/%d", batch, batches, done, all))
		}
	}), nil
}

// compensationTimeout bounds the partial-write cleanup. A deferred write can
// fail after many batches (an embedding error is far more likely than an
// insert error), so the budget grows with the number of ids to delete.
func compensationTimeout(ids int) time.Duration {
	const (
		base    = 5 * time.Second
		perK    = 2 * time.Second
		ceiling = 60 * time.Second
	)
	d := base + time.Duration(ids/1000)*perK
	if d > ceiling {
		return ceiling
	}
	return d
}
