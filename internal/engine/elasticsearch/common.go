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

package elasticsearch

import (
	"context"
	"fmt"
	"io"

	"ragflow/internal/common"

	"github.com/elastic/go-elasticsearch/v8/esapi"
	"go.uber.org/zap"
)

// dropIndex deletes an index
func (e *Engine) dropIndex(ctx context.Context, indexName string) error {
	if indexName == "" {
		return fmt.Errorf("index name cannot be empty")
	}

	// Check if index exists
	exists, err := e.indexExists(ctx, indexName)
	if err != nil {
		return fmt.Errorf("failed to check index existence: %w", err)
	}
	if !exists {
		// Tolerate missing index (mirrors Python's docStoreConn which
		// silently returns False on a non-existent index).
		return nil
	}

	// Delete index
	req := esapi.IndicesDeleteRequest{
		Index: []string{indexName},
	}

	res, err := req.Do(ctx, e.client)
	if err != nil {
		return fmt.Errorf("failed to delete index: %w", err)
	}
	defer res.Body.Close()

	if res.IsError() {
		bodyBytes, _ := io.ReadAll(res.Body)
		reason := extractErrorReason(bodyBytes)
		if reason != "" {
			return fmt.Errorf("elasticsearch error: %s", reason)
		}
		return fmt.Errorf("elasticsearch returned error: %s", res.Status())
	}

	return nil
}

// indexExists checks if index exists
func (e *Engine) indexExists(ctx context.Context, indexName string) (bool, error) {
	if indexName == "" {
		return false, fmt.Errorf("index name cannot be empty")
	}

	req := esapi.IndicesExistsRequest{
		Index: []string{indexName},
	}

	res, err := req.Do(ctx, e.client)
	if err != nil {
		return false, fmt.Errorf("failed to check index existence: %w", err)
	}
	defer res.Body.Close()

	if res.StatusCode == 200 {
		return true, nil
	} else if res.StatusCode == 404 {
		return false, nil
	}

	bodyBytes, _ := io.ReadAll(res.Body)
	reason := extractErrorReason(bodyBytes)
	if reason != "" {
		return false, fmt.Errorf("elasticsearch error: %s", reason)
	}
	return false, fmt.Errorf("elasticsearch returned error: %s", res.Status())
}

// refreshBeforeDelete makes every write acknowledged so far searchable, so a
// following delete_by_query sees it. It is best effort: a failed refresh is
// logged and the delete still runs, removing at least what is visible.
func (e *Engine) refreshBeforeDelete(ctx context.Context, indexName string) {
	req := esapi.IndicesRefreshRequest{Index: []string{indexName}}
	res, err := req.Do(ctx, e.client)
	if err != nil {
		common.Warn("failed to refresh index before delete",
			zap.String("index_name", indexName), zap.Error(err))
		return
	}
	defer res.Body.Close()
	if res.IsError() {
		common.Warn("failed to refresh index before delete",
			zap.String("index_name", indexName), zap.String("status", res.Status()))
	}
}

// buildMetadataIndexName returns the metadata index name for a tenant
func buildMetadataIndexName(tenantID string) string {
	return fmt.Sprintf("ragflow_doc_meta_%s", tenantID)
}
