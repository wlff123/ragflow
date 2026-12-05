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
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// sampleHeapPeak polls HeapAlloc (live + not-yet-collected garbage, i.e. what
// the GC pacer lets the heap grow to) until stop is closed.
func sampleHeapPeak(stop <-chan struct{}, peak *atomic.Uint64) {
	var m runtime.MemStats
	for {
		select {
		case <-stop:
			return
		default:
		}
		runtime.ReadMemStats(&m)
		if m.HeapAlloc > peak.Load() {
			peak.Store(m.HeapAlloc)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func liveHeap() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// TestDeferredEmbedding_MemoryFootprint measures the live heap the Tokenizer
// output pins (what the CanvasState keeps until the run ends) on both paths,
// plus the per-batch vector footprint of the deferred writer. Opt-in, it
// allocates hundreds of MB:
//
//	RAGFLOW_MEM_BENCH=1 [RAGFLOW_MEM_BENCH_CHUNKS=20000] [RAGFLOW_MEM_BENCH_DIM=1024] go test -run MemoryFootprint -v
func TestDeferredEmbedding_MemoryFootprint(t *testing.T) {
	if os.Getenv("RAGFLOW_MEM_BENCH") == "" {
		t.Skip("set RAGFLOW_MEM_BENCH=1 to run the memory measurement")
	}
	n, dim := 20000, 1024
	if v, err := strconv.Atoi(os.Getenv("RAGFLOW_MEM_BENCH_CHUNKS")); err == nil && v > 0 {
		n = v
	}
	if v, err := strconv.Atoi(os.Getenv("RAGFLOW_MEM_BENCH_DIM")); err == nil && v > 0 {
		dim = v
	}
	makeChunks := func() []map[string]any {
		out := make([]map[string]any, n)
		for i := range out {
			// ~1.2KB of text per chunk, like a 512-token general chunk.
			out[i] = map[string]any{"id": fmt.Sprintf("c%06d", i), "text": fmt.Sprintf("%06d ", i) + strings.Repeat("内容文本", 100)}
		}
		return out
	}

	measure := func(deferred bool) (pinned, peak, peakBatch uint64) {
		emb := &textEmbedder{dim: dim, batch: 16}
		tok := newTextTokenizer(t, emb, "embd-1")
		inputs := tokenizerInputs("doc.txt", makeChunks())
		before := liveHeap()
		ctx := t.Context()
		if deferred {
			ctx = WithDeferredEmbedding(ctx)
		}
		var peakAbs atomic.Uint64
		stop := make(chan struct{})
		done := make(chan struct{})
		go func() { sampleHeapPeak(stop, &peakAbs); close(done) }()
		out, err := tok.Invoke(ctx, nil, inputs)
		close(stop)
		<-done
		if err != nil {
			t.Fatalf("Invoke: %v", err)
		}
		if p := peakAbs.Load(); p > before {
			peak = p - before
		}
		pinned = liveHeap() - before
		if deferred {
			plan, _ := DeferredEmbedPlanFrom(out)
			be, err := newBatchEmbedder(ctx, plan, nil)
			if err != nil {
				t.Fatalf("newBatchEmbedder: %v", err)
			}
			chunks := outChunks(t, out)
			base := liveHeap()
			for start := 0; start < len(chunks); start += 128 {
				end := min(start+128, len(chunks))
				if _, err := be.EmbedBatch(ctx, chunks[start:end]); err != nil {
					t.Fatalf("EmbedBatch: %v", err)
				}
				if start == 0 {
					peakBatch = liveHeap() - base
				}
				ReleaseChunkVectors(chunks[start:end])
			}
		}
		runtime.KeepAlive(out)
		runtime.KeepAlive(inputs)
		return pinned, peak, peakBatch
	}

	inGraph, inGraphPeak, _ := measure(false)
	deferred, deferredPeak, batch := measure(true)
	mb := func(b uint64) float64 { return float64(b) / (1 << 20) }
	t.Logf("chunks=%d dim=%d", n, dim)
	t.Logf("Tokenizer output pinned, in-graph : %8.1f MB", mb(inGraph))
	t.Logf("Tokenizer output pinned, deferred : %8.1f MB", mb(deferred))
	t.Logf("Tokenizer heap peak (live+garbage), in-graph : %8.1f MB", mb(inGraphPeak))
	t.Logf("Tokenizer heap peak (live+garbage), deferred : %8.1f MB", mb(deferredPeak))
	t.Logf("deferred writer, one 128-chunk batch of vectors: %6.2f MB", mb(batch))
	if deferred >= inGraph {
		t.Fatalf("deferred output (%d B) is not smaller than in-graph (%d B)", deferred, inGraph)
	}
}
