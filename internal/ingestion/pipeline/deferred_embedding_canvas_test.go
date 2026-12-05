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

package pipeline

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"ragflow/internal/ingestion/component"
)

// fixedEmbedder is a minimal deterministic Embedder for the canvas test.
type fixedEmbedder struct{}

func (fixedEmbedder) MaxTokens() int                 { return 8192 }
func (fixedEmbedder) BatchSize() int                 { return 8 }
func (fixedEmbedder) Trim(text string) (string, int) { return text, len(text) }
func (fixedEmbedder) Encode(_ context.Context, texts []string) ([]component.EmbeddingResult, error) {
	out := make([]component.EmbeddingResult, len(texts))
	for i, text := range texts {
		out[i] = component.EmbeddingResult{Vector: []float64{float64(len(text)), 1, 2}, TokenCount: len(text)}
	}
	return out, nil
}

type totalSink struct {
	mu    sync.Mutex
	total int
}

func (s *totalSink) OnComponentTotal(_ context.Context, _ string, total int) {
	s.mu.Lock()
	s.total = total
	s.mu.Unlock()
}
func (s *totalSink) OnComponentProgress(context.Context, ProgressEvent) {}

const tokenizerOnlyDSL = `{"components":{
 "Tokenizer:A":{"obj":{"component_name":"Tokenizer","params":{"search_method":["embedding"]}},"downstream":[],"upstream":[]}
},"path":["Tokenizer:A"]}`

// The deferred plan must survive the real canvas run (Workflow.Invoke ->
// finalizeResult -> ExtractPayload), and the reserved Indexer stage must be
// counted in the component total. The executor tests stub the pipeline run,
// so this is the only test that crosses the canvas.
func TestDeferredEmbedding_PlanSurvivesCanvasRun(t *testing.T) {
	orig := component.DefaultEmbedderResolver
	component.DefaultEmbedderResolver = func(context.Context, string, string) (component.Embedder, string, error) {
		return fixedEmbedder{}, "embd-1", nil
	}
	t.Cleanup(func() { component.DefaultEmbedderResolver = orig })

	sink := &totalSink{}
	p, err := NewPipelineFromDSL([]byte(tokenizerOnlyDSL), "task-deferred-canvas",
		WithProgressSink(sink), WithExtraProgressStages(1))
	if err != nil {
		t.Fatalf("NewPipelineFromDSL: %v", err)
	}
	var chunks []map[string]any
	for i := 0; i < 3; i++ {
		chunks = append(chunks, map[string]any{"id": fmt.Sprintf("c%d", i), "text": fmt.Sprintf("chunk body %d", i)})
	}
	// The entry Tokenizer needs a chunk carrier in the run inputs.
	out, err := p.Run(component.WithDeferredEmbedding(t.Context()), map[string]any{
		"name": "doc.txt", "tenant_id": "tenant-1", "kb_id": "kb-1",
		"output_format": "chunks", "chunks": chunks,
	}, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	// Run echoes its inputs at the top level. Production inputs carry no
	// output_format (the File component produces it), so ExtractPayload reads
	// the terminal's own output; drop the echoed carrier to mirror that.
	delete(out, "output_format")
	delete(out, "chunks")
	payload, err := ExtractPayload(tokenizerOnlyDSL, out)
	if err != nil {
		t.Fatalf("ExtractPayload: %v", err)
	}
	plan, err := component.ParseDeferredEmbedPlan(payload)
	if err != nil || plan == nil {
		t.Fatalf("plan lost across the canvas run: plan=%v err=%v", plan, err)
	}
	if plan.EmbdID != "embd-1" || plan.Chunks != 3 || !plan.HasTitleVec {
		t.Fatalf("plan = %+v", plan)
	}
	outChunks, _ := payload["chunks"].([]map[string]any)
	if len(outChunks) != 3 {
		t.Fatalf("payload chunks = %T %d", payload["chunks"], len(outChunks))
	}
	for _, ck := range outChunks {
		if _, ok := ck[component.EmbedTextKey]; !ok {
			t.Fatalf("chunk %v not stamped with %s", ck["id"], component.EmbedTextKey)
		}
		for k := range ck {
			if component.IsVectorColumnKey(k) {
				t.Fatalf("chunk %v carries vector %s before the write", ck["id"], k)
			}
		}
	}
	if sink.total != 2 {
		t.Fatalf("component total = %d, want 1 component + 1 reserved stage", sink.total)
	}
}
