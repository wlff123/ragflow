// Package fields defines the payload keys shared by graph compilation and retrieval.
package fields

import (
	"fmt"
	"strings"
)

// Scalar renders JSON scalar values, never collections or null.
func Scalar(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64, bool:
		return fmt.Sprint(x)
	}
	return ""
}

func first(payload map[string]any, keys ...string) string {
	for _, key := range keys {
		if s := strings.TrimSpace(Scalar(payload[key])); s != "" && s != "-1" {
			return s
		}
	}
	return ""
}

func EntityName(payload map[string]any) string {
	return first(payload, "name", "text", "term", "title", "entity", "entity_name", "id")
}

func RelationType(payload map[string]any) string {
	return first(payload, "type", "relation", "relationship", "relation_type", "rel", "predicate", "label")
}
