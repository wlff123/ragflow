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
	"encoding/json"
	"fmt"
)

// VerifyReadOnlyIndex prevents a manifest for an audited snapshot from matching
// a writable index or an unrelated index restored under the same name.
func (e *Engine) VerifyReadOnlyIndex(ctx context.Context, index, uuid string) error {
	get := e.client.Indices.GetSettings
	res, err := get(get.WithContext(ctx), get.WithIndex(index), get.WithFlatSettings(true))
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.IsError() {
		return fmt.Errorf("index settings: %s", res.Status())
	}
	var body map[string]struct {
		Settings map[string]any `json:"settings"`
	}
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		return err
	}
	s := body[index].Settings
	if len(body) != 1 || uuid == "" || s["index.uuid"] != uuid || s["index.blocks.write"] != "true" {
		return fmt.Errorf("index does not match the read-only snapshot")
	}
	return nil
}
