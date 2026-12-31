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

package dataset

import (
	"context"
	"os"
	"slices"
	"time"

	"go.uber.org/zap"
	"ragflow/internal/common"
	"ragflow/internal/entity"
	"ragflow/internal/entity/models"
	"ragflow/internal/service"
	"ragflow/internal/service/dataset/graphretrieval"
	"ragflow/internal/service/nlp"
)

func emptySearchResponse(useKG bool) *service.SearchDatasetsResponse {
	r := &service.SearchDatasetsResponse{Chunks: []map[string]any{}, DocAggs: []map[string]any{}, Labels: &map[string]float64{}}
	if useKG {
		r.KGStatus = "skipped"
	}
	return r
}

// Run after failover. Graph failures must not replay the ordinary retrieval.
func (d *DatasetService) appendGraphEvidence(parent context.Context, req *service.SearchDatasetsRequest, resp *service.SearchDatasetsResponse, kbs []*entity.Knowledgebase, docs []string, page int, model *models.EmbeddingModel) {
	resp.KGStatus = "skipped"
	if page != 1 || len(kbs) != 1 || len(docs) == 0 || slices.Contains(docs, service.NoMatchDocIDSentinel) || model == nil || d.docEngine == nil || d.docEngine.GetType() != "elasticsearch" {
		return
	}
	start := time.Now()
	socket := os.Getenv("RAGFLOW_KG_EDGE_SOCKET")
	timeout := 8 * time.Second
	if socket != "" {
		timeout += 50 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	resp.KGStatus = "unavailable"
	defer func() {
		common.InfoCtx(parent, "Dataset graph retrieval", zap.String("status", resp.KGStatus), zap.Duration("elapsed", time.Since(start)))
	}()
	store, ok := d.docEngine.(graphretrieval.Store)
	if !ok || model.ModelName == nil {
		return
	}
	scope, err := graphretrieval.Open(ctx, store, kbs[0].TenantID, kbs[0].ID, docs, model.ModelID, *model.ModelName)
	if err != nil {
		common.Warn("Graph snapshot unavailable", zap.Error(err))
		return
	}
	dense, err := nlp.NewRetrievalService(d.docEngine, d.documentDAO).GetVector(ctx, req.Question, model, 1024, 2048, 0.30)
	if err != nil {
		common.Warn("Graph query embedding failed")
		return
	}
	scope.EnableEdgeScoring(req.Question, socket)
	rows, err := scope.Retrieve(ctx, dense, resp.Chunks)
	if err != nil {
		common.Warn("Graph retrieval failed", zap.Error(err))
		return
	}
	if len(rows) == 0 {
		resp.KGStatus = "empty"
		return
	}
	if include, fields := req.DocumentMetadataSelection(); include {
		attachDocumentMetadata(ctx, d.metadataEnricher, rows, kbs, fields)
	}
	if ctx.Err() != nil {
		return
	}
	formatDatasetSearchChunks(rows, req.IncludeCompiledChunks)
	resp.Chunks = append(resp.Chunks, common.ConvertFloatsToPyFormat(rows).([]map[string]any)...)
	resp.KGStatus = "ok"
}
