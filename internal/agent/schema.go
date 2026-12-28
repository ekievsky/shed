package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/ekievsky/shed/internal/safety"
	"github.com/ekievsky/shed/internal/types"
)

// AuditReportJSONSchema strictly defines the structured JSON output expected from agents.
// Uses additionalProperties: false and full required arrays for OpenAI Codex compatibility.
const AuditReportJSONSchema = `{
  "type": "object",
  "additionalProperties": false,
  "required": [
    "headline",
    "low_space_warning",
    "total_reclaimable_bytes",
    "tier1_bytes",
    "tier2_bytes",
    "tier3_bytes",
    "items",
    "snapshots_note",
    "suggested_order"
  ],
  "properties": {
    "headline": { "type": "string" },
    "low_space_warning": { "type": "string" },
    "total_reclaimable_bytes": { "type": "integer" },
    "tier1_bytes": { "type": "integer" },
    "tier2_bytes": { "type": "integer" },
    "tier3_bytes": { "type": "integer" },
    "snapshots_note": { "type": "string" },
    "suggested_order": {
      "type": "array",
      "items": { "type": "string" }
    },
    "items": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": [
          "id",
          "tier",
          "title",
          "size_bytes",
          "path",
          "reason",
          "caution",
          "action"
        ],
        "properties": {
          "id": { "type": "string" },
          "tier": { "type": "integer", "enum": [1, 2, 3] },
          "title": { "type": "string" },
          "size_bytes": { "type": "integer" },
          "path": { "type": "string" },
          "reason": { "type": "string" },
          "caution": { "type": "string" },
          "action": {
            "type": "object",
            "additionalProperties": false,
            "required": [
              "kind",
              "path",
              "paths",
              "runtime_uuid",
              "display_cmd",
              "hint"
            ],
            "properties": {
              "kind": {
                "type": "string",
                "enum": [
                  "trash_path",
                  "simctl_delete_unavailable",
                  "simctl_delete_runtime",
                  "simctl_erase_previews",
                  "brew_cleanup",
                  "docker_prune",
                  "manual_hint"
                ]
              },
              "path": { "type": "string" },
              "paths": {
                "type": "array",
                "items": { "type": "string" }
              },
              "runtime_uuid": { "type": "string" },
              "display_cmd": { "type": "string" },
              "hint": { "type": "string" }
            }
          }
        }
      }
    }
  }
}`

// ParseAuditReport unwraps CLI output envelopes / markdown fences, validates AuditReport,
// recomputes summary totals, and runs safety.SanitizeReport before returning.
func ParseAuditReport(raw []byte, homeDir string) (*types.AuditReport, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("agent returned empty output")
	}

	// Unwrap known CLI JSON envelopes (claude --output-format json, agy --output-format json).
	candidate, envErr := unwrapEnvelope(trimmed)
	if envErr != nil {
		return nil, envErr
	}
	candidate = stripMarkdownFences(candidate)

	// Extract outermost JSON object if surrounded by explanatory prose.
	jsonBytes, err := extractJSONObject(candidate)
	if err != nil {
		return nil, fmt.Errorf("could not locate AuditReport JSON in agent output: %w", err)
	}

	var report types.AuditReport
	if err := json.Unmarshal(jsonBytes, &report); err != nil {
		return nil, fmt.Errorf("parse AuditReport JSON: %w", err)
	}

	if report.Headline == "" && len(report.Items) == 0 {
		return nil, errors.New("agent returned empty AuditReport")
	}

	// Normalize items: clamp tier, ensure non-empty ID, sanitize action descriptors.
	for i := range report.Items {
		it := &report.Items[i]
		if it.ID == "" {
			it.ID = fmt.Sprintf("item-%d", i+1)
		}
		if it.Tier < 1 || it.Tier > 3 {
			it.Tier = 3
		}
	}

	safety.SanitizeReport(homeDir, &report)
	report.RecomputeTotals()
	return &report, nil
}

func unwrapEnvelope(raw []byte) (string, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return string(raw), nil
	}
	// Unwrap Antigravity stream-json final event: {"event":"result","result":{...}}.
	if ev, _ := m["event"].(string); ev == "result" {
		if nested, ok := m["result"].(map[string]any); ok {
			m = nested
		}
	}
	// Detect explicit error envelopes from Claude CLI (exits 0 with is_error: true).
	if isErr, ok := m["is_error"].(bool); ok && isErr {
		msg, _ := m["result"].(string)
		msg = strings.TrimSpace(msg)
		if msg == "" {
			msg = "agent returned an error envelope"
		}
		return "", errors.New(msg)
	}
	// Detect non-SUCCESS status from Antigravity CLI (e.g. status: "ERROR" / "FAILED").
	if st, ok := m["status"].(string); ok && st != "" && !strings.EqualFold(st, "SUCCESS") {
		msg, _ := m["error"].(string)
		if msg == "" {
			msg, _ = m["response"].(string)
		}
		msg = strings.TrimSpace(msg)
		if msg == "" {
			return "", fmt.Errorf("agent exited with status %s", st)
		}
		return "", fmt.Errorf("agent status %s: %s", st, msg)
	}
	// If it already looks like an AuditReport directly, keep it as-is.
	if _, hasItems := m["items"]; hasItems {
		return string(raw), nil
	}
	if _, hasHeadline := m["headline"]; hasHeadline {
		return string(raw), nil
	}
	// Claude / agy structured envelopes commonly store payload under "structured_output", "result", "response", or "content".
	for _, key := range []string{"structured_output", "result", "response", "text", "output"} {
		v, ok := m[key]
		if !ok || v == nil {
			continue
		}
		switch tv := v.(type) {
		case string:
			if strings.TrimSpace(tv) != "" {
				return tv, nil
			}
		case map[string]any:
			if b, err := json.Marshal(tv); err == nil {
				return string(b), nil
			}
		}
	}
	// Detect Antigravity headless permission denials when no structured output/response was produced.
	if denied, ok := m["denied_actions"].([]any); ok && len(denied) > 0 {
		var names []string
		for _, item := range denied {
			if dm, ok := item.(map[string]any); ok {
				if dn, ok := dm["display_name"].(string); ok && dn != "" {
					names = append(names, dn)
					continue
				}
				if act, ok := dm["action"].(string); ok && act != "" {
					names = append(names, act)
				}
			}
		}
		if len(names) > 0 {
			return "", fmt.Errorf("agent denied required permission(s): %s", strings.Join(names, ", "))
		}
		return "", errors.New("agent denied required tool permissions in headless mode")
	}
	return string(raw), nil
}

func stripMarkdownFences(s string) string {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "```") {
		return s
	}
	// Prefer a fenced ```json block when present.
	if idx := strings.Index(s, "```json"); idx >= 0 {
		rest := s[idx+len("```json"):]
		if end := strings.Index(rest, "```"); end >= 0 {
			return strings.TrimSpace(rest[:end])
		}
	}
	if idx := strings.Index(s, "```"); idx >= 0 {
		rest := s[idx+len("```"):]
		if end := strings.Index(rest, "```"); end >= 0 {
			return strings.TrimSpace(rest[:end])
		}
	}
	return s
}

func extractJSONObject(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if json.Valid([]byte(s)) && strings.HasPrefix(s, "{") {
		return []byte(s), nil
	}
	start := strings.IndexByte(s, '{')
	if start < 0 {
		return nil, errors.New("no '{' found")
	}
	depth := 0
	inStr := false
	escaped := false
	for i := start; i < len(s); i++ {
		ch := s[i]
		if inStr {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inStr = false
			}
			continue
		}
		switch ch {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				candidate := s[start : i+1]
				if json.Valid([]byte(candidate)) {
					return []byte(candidate), nil
				}
			}
		}
	}
	return nil, errors.New("unbalanced JSON object")
}
