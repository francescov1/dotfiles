package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

const (
	CLIClaude = "claude"
	CLICodex  = "codex"
	CLIAgy    = "agy"

	EventPreTool  = "pre-tool"
	EventPostTool = "post-tool"
	EventStop     = "stop"
)

// FileOp represents one normalized file mutation (single-file edit/write or one
// file entry inside a multi-file patch).
type FileOp struct {
	Kind         string      // "edit", "write", "delete"
	Path         string
	NewPath      string
	EditPairs    [][2]string
	WriteContent string
	Append       bool
	ReplaceAll   bool
}

// HookInput is the normalized representation of a hook payload across Claude,
// Codex, and AGY.
type HookInput struct {
	CLI                string
	Event              string
	ToolName           string
	Command            string
	CWD                string
	WorkspacePaths     []string
	MCPServer          string
	MCPTool            string
	MCPArgs            map[string]any
	RawArgs            string
	ToolError          string
	ConversationID     string
	RootConversationID string
	AgentID            string
	TerminationReason  string
	ExecutionNum       int
	TranscriptPath     string
	ModelName          string

	// File tool fields populated for read/edit/write/patch tools across CLIs.
	FilePath           string
	FileToolKind       string // "read", "edit", "write", or ""
	EditOld            string
	EditNew            string
	EditPairs          [][2]string
	WriteContent       string
	FileOps            []FileOp
	ReadStartLine      int
	ReadEndLine        int
	ReadByteOffset     int
	ReadHasStart       bool
	ReadHasEnd         bool
	ReadHasOffset      bool
	ReadRespHasLines   bool
	ReadRespStartLine  int
	ReadRespNumLines   int
	ReadRespTotalLines int
	ToolResponseText   string
}

// Decision is the result of evaluating a PreToolUse hook.
type Decision struct {
	Allow  bool
	Reason string
	Rule   string
	Repo   string
}

func allowDecision() Decision {
	return Decision{Allow: true}
}

func denyDecision(rule, reason string) Decision {
	return Decision{Allow: false, Rule: rule, Reason: reason}
}

func denyDecisionWithRepo(rule, reason, repo string) Decision {
	return Decision{Allow: false, Rule: rule, Reason: reason, Repo: repo}
}

type claudeCodexPayload struct {
	SessionID    string          `json:"session_id"`
	AgentID      string          `json:"agent_id"`
	ToolName     string          `json:"tool_name"`
	ToolInput    json.RawMessage `json:"tool_input"`
	Arguments    json.RawMessage `json:"arguments"`
	CWD          string          `json:"cwd"`
	Error        string          `json:"error"`
	ToolResponse json.RawMessage `json:"tool_response"`
}

type agyPayload struct {
	ToolCall *struct {
		ID   string          `json:"id"`
		Name string          `json:"name"`
		Args json.RawMessage `json:"args"`
	} `json:"toolCall"`
	ConversationID     string          `json:"conversationId"`
	RootConversationID string          `json:"rootConversationId"`
	AgentID            string          `json:"agentId"`
	TerminationReason  string          `json:"terminationReason"`
	ExecutionNum       int             `json:"executionNum"`
	ContinuationActive bool            `json:"continuationActive"`
	FullyIdle          bool            `json:"fullyIdle"`
	TranscriptPath     string          `json:"transcriptPath"`
	ModelName          string          `json:"modelName"`
	CWD                string          `json:"cwd"`
	WorkspacePaths     []string        `json:"workspacePaths"`
	Error              string          `json:"error"`
	Result             json.RawMessage `json:"result"`
	ToolResponse       json.RawMessage `json:"toolResponse"`
	ToolResult         json.RawMessage `json:"toolResult"`
}

// ParseHookInput decodes stdin JSON according to cli and normalizes it.
func ParseHookInput(cli, event string, data []byte) (*HookInput, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty hook payload")
	}

	switch cli {
	case CLIClaude, CLICodex:
		var p claudeCodexPayload
		if err := json.Unmarshal(trimmed, &p); err != nil {
			return nil, fmt.Errorf("invalid %s JSON: %w", cli, err)
		}
		in := &HookInput{
			CLI:            cli,
			Event:          event,
			ToolName:       p.ToolName,
			CWD:            p.CWD,
			ToolError:      p.Error,
			ConversationID: p.SessionID,
			AgentID:        p.AgentID,
		}
		populateToolResponseFields(in, p.ToolResponse)
		rawArgs := p.ToolInput
		if len(bytes.TrimSpace(rawArgs)) == 0 || bytes.Equal(bytes.TrimSpace(rawArgs), []byte("null")) {
			rawArgs = p.Arguments
		}
		argsMap := decodeJSONMap(rawArgs)
		in.MCPArgs = argsMap
		if len(rawArgs) > 0 {
			in.RawArgs = string(rawArgs)
		}
		if isShellTool(cli, p.ToolName) {
			in.Command = extractCommandFromMap(argsMap)
		}
		populateFileToolFields(in, cli, p.ToolName, argsMap)
		in.MCPServer, in.MCPTool = splitMCPToolName(p.ToolName)
		if in.MCPServer == "" && p.ToolName == "call_mcp_tool" && argsMap != nil {
			in.MCPServer = stringFromMap(argsMap, "ServerName", "server_name", "serverName")
			in.MCPTool = stringFromMap(argsMap, "ToolName", "tool_name", "toolName")
			if nested, ok := argsMap["Arguments"]; ok {
				if m := anyToMap(nested); m != nil {
					in.MCPArgs = m
				}
			}
		}
		return in, nil

	case CLIAgy:
		var p agyPayload
		if err := json.Unmarshal(trimmed, &p); err != nil {
			return nil, fmt.Errorf("invalid agy JSON: %w", err)
		}
		cwd := p.CWD
		if cwd == "" && len(p.WorkspacePaths) > 0 {
			cwd = p.WorkspacePaths[0]
		}
		in := &HookInput{
			CLI:                cli,
			Event:              event,
			CWD:                cwd,
			WorkspacePaths:     p.WorkspacePaths,
			ToolError:          p.Error,
			ConversationID:     p.ConversationID,
			RootConversationID: p.RootConversationID,
			AgentID:            p.AgentID,
			TerminationReason:  p.TerminationReason,
			ExecutionNum:       p.ExecutionNum,
			TranscriptPath:     p.TranscriptPath,
			ModelName:          p.ModelName,
		}
		if len(bytes.TrimSpace(p.ToolResponse)) > 0 {
			populateToolResponseFields(in, p.ToolResponse)
		} else if len(bytes.TrimSpace(p.ToolResult)) > 0 {
			populateToolResponseFields(in, p.ToolResult)
		} else if len(bytes.TrimSpace(p.Result)) > 0 {
			populateToolResponseFields(in, p.Result)
		}
		if p.ToolCall == nil {
			return in, nil
		}
		in.ToolName = p.ToolCall.Name
		argsMap := decodeJSONMap(p.ToolCall.Args)
		if len(p.ToolCall.Args) > 0 {
			in.RawArgs = string(p.ToolCall.Args)
		}
		if isShellTool(cli, in.ToolName) {
			in.Command = stringFromMap(argsMap, "CommandLine", "command_line", "command")
		}
		populateFileToolFields(in, cli, in.ToolName, argsMap)
		if in.ToolName == "call_mcp_tool" && argsMap != nil {
			in.MCPServer = stringFromMap(argsMap, "ServerName", "server_name", "serverName")
			in.MCPTool = stringFromMap(argsMap, "ToolName", "tool_name", "toolName")
			if nested, ok := argsMap["Arguments"]; ok {
				if m := anyToMap(nested); m != nil {
					in.MCPArgs = m
				}
				if b, err := json.Marshal(nested); err == nil {
					in.RawArgs = string(b)
				}
			} else if nested, ok := argsMap["arguments"]; ok {
				if m := anyToMap(nested); m != nil {
					in.MCPArgs = m
				}
				if b, err := json.Marshal(nested); err == nil {
					in.RawArgs = string(b)
				}
			}
		} else {
			in.MCPArgs = argsMap
			in.MCPServer, in.MCPTool = splitMCPToolName(in.ToolName)
		}
		return in, nil

	default:
		return nil, fmt.Errorf("unsupported cli %q", cli)
	}
}

func isShellTool(cli, toolName string) bool {
	if toolName == "" {
		return false
	}
	lower := strings.ToLower(toolName)
	switch cli {
	case CLIClaude:
		return lower == "bash"
	case CLICodex:
		return lower == "bash" || lower == "shell" || lower == "exec_command" || lower == "shell_command"
	case CLIAgy:
		return lower == "run_command"
	default:
		return false
	}
}

func splitMCPToolName(name string) (server, tool string) {
	if strings.HasPrefix(name, "mcp__") {
		rest := strings.TrimPrefix(name, "mcp__")
		if idx := strings.Index(rest, "__"); idx > 0 {
			return rest[:idx], rest[idx+2:]
		}
	}
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "slack_") {
		return "slack", name
	}
	return "", ""
}

func decodeJSONMap(raw json.RawMessage) map[string]any {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(trimmed, &m); err == nil {
		return m
	}
	// Some CLIs encode arguments as a JSON string containing an object.
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil && s != "" {
		if err := json.Unmarshal([]byte(s), &m); err == nil {
			return m
		}
	}
	return nil
}

func anyToMap(v any) map[string]any {
	switch x := v.(type) {
	case map[string]any:
		return x
	case string:
		var m map[string]any
		if err := json.Unmarshal([]byte(x), &m); err == nil {
			return m
		}
	}
	return nil
}

func intFromMap(m map[string]any, keys ...string) (int, bool) {
	if m == nil {
		return 0, false
	}
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case float64:
			return int(x), true
		case int:
			return x, true
		case int64:
			return int(x), true
		}
	}
	return 0, false
}

func populateToolResponseFields(in *HookInput, raw json.RawMessage) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		in.ToolResponseText = s
		return
	}
	m := decodeJSONMap(trimmed)
	if m == nil {
		return
	}
	if txt := stringFromMap(m, "stdout", "output", "content", "text", "result"); txt != "" {
		in.ToolResponseText = txt
	}
	if fileRaw, ok := m["file"]; ok {
		if fm := anyToMap(fileRaw); fm != nil {
			startLine, hasStart := intFromMap(fm, "startLine", "start_line")
			numLines, hasNum := intFromMap(fm, "numLines", "num_lines")
			totalLines, hasTotal := intFromMap(fm, "totalLines", "total_lines")
			if hasTotal && (hasStart || hasNum) {
				in.ReadRespHasLines = true
				in.ReadRespStartLine = startLine
				in.ReadRespNumLines = numLines
				in.ReadRespTotalLines = totalLines
			}
			if in.ToolResponseText == "" {
				if txt := stringFromMap(fm, "content"); txt != "" {
					in.ToolResponseText = txt
				}
			}
		}
	}
}

func boolFromMap(m map[string]any, keys ...string) bool {
	if m == nil {
		return false
	}
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if b, ok := v.(bool); ok {
				return b
			}
		}
	}
	return false
}

func populateFileToolFields(in *HookInput, cli, toolName string, argsMap map[string]any) {
	if in == nil || argsMap == nil || toolName == "" {
		return
	}
	lower := strings.ToLower(toolName)
	switch {
	case lower == "read_file" || lower == "view_file" || lower == "read":
		in.FileToolKind = "read"
		in.FilePath = stringFromMap(argsMap, "Path", "file_path", "AbsolutePath", "path")
		if v, ok := intFromMap(argsMap, "StartLine", "offset", "start_line"); ok {
			in.ReadStartLine = v
			in.ReadHasStart = true
		}
		if v, ok := intFromMap(argsMap, "EndLine", "end_line"); ok {
			in.ReadEndLine = v
			in.ReadHasEnd = true
		} else if limit, ok := intFromMap(argsMap, "limit"); ok {
			start := 1
			if in.ReadHasStart && in.ReadStartLine > 0 {
				start = in.ReadStartLine
			}
			in.ReadEndLine = start + limit - 1
			in.ReadHasEnd = true
		}
		if v, ok := intFromMap(argsMap, "ByteOffset", "byte_offset", "ContentOffset", "content_offset"); ok {
			in.ReadByteOffset = v
			in.ReadHasOffset = true
		}

	case lower == "edit_file" || lower == "edit" || lower == "multiedit" || lower == "replace_file_content" || lower == "multi_replace_file_content":
		in.FileToolKind = "edit"
		in.FilePath = stringFromMap(argsMap, "Path", "file_path", "TargetFile", "path")
		replaceAll := boolFromMap(argsMap, "AllowMultiple", "allow_multiple", "replace_all", "replaceAll")
		if lower == "edit_file" || lower == "edit" {
			// edit_file accepts either single Target/Replacement or an Edits array.
			if rawEdits, ok := argsMap["Edits"].([]any); ok && len(rawEdits) > 0 {
				for _, item := range rawEdits {
					em, ok := item.(map[string]any)
					if !ok {
						continue
					}
					oldStr := stringFromMap(em, "Target", "old_string", "oldString")
					newStr := stringFromMap(em, "Replacement", "new_string", "newString")
					if boolFromMap(em, "AllowMultiple", "allow_multiple") {
						replaceAll = true
					}
					in.EditPairs = append(in.EditPairs, [2]string{oldStr, newStr})
				}
			} else {
				in.EditOld = stringFromMap(argsMap, "Target", "old_string", "TargetContent", "oldString")
				in.EditNew = stringFromMap(argsMap, "Replacement", "new_string", "ReplacementContent", "newString")
				in.EditPairs = [][2]string{{in.EditOld, in.EditNew}}
			}
		} else if lower == "multiedit" {
			if rawEdits, ok := argsMap["edits"].([]any); ok {
				for _, item := range rawEdits {
					em, ok := item.(map[string]any)
					if !ok {
						continue
					}
					oldStr := stringFromMap(em, "old_string", "Target", "oldString")
					newStr := stringFromMap(em, "new_string", "Replacement", "newString")
					in.EditPairs = append(in.EditPairs, [2]string{oldStr, newStr})
				}
			}
		} else if lower == "multi_replace_file_content" {
			if rawChunks, ok := argsMap["ReplacementChunks"].([]any); ok {
				for _, item := range rawChunks {
					em, ok := item.(map[string]any)
					if !ok {
						continue
					}
					oldStr := stringFromMap(em, "TargetContent", "old_string", "Target")
					newStr := stringFromMap(em, "ReplacementContent", "new_string", "Replacement")
					if boolFromMap(em, "AllowMultiple", "allow_multiple") {
						replaceAll = true
					}
					in.EditPairs = append(in.EditPairs, [2]string{oldStr, newStr})
				}
			}
		} else {
			in.EditOld = stringFromMap(argsMap, "Target", "old_string", "TargetContent", "oldString")
			in.EditNew = stringFromMap(argsMap, "Replacement", "new_string", "ReplacementContent", "newString")
			in.EditPairs = [][2]string{{in.EditOld, in.EditNew}}
		}
		if in.FilePath != "" {
			in.FileOps = []FileOp{{
				Kind:       "edit",
				Path:       in.FilePath,
				EditPairs:  in.EditPairs,
				ReplaceAll: replaceAll,
			}}
		}

	case lower == "notebookedit" || lower == "notebook_edit":
		rawPath := stringFromMap(argsMap, "NotebookPath", "notebook_path", "absolutePathUri", "Path", "file_path", "path")
		rawPath = strings.TrimPrefix(rawPath, "file://")
		action := strings.ToLower(strings.TrimSpace(stringFromMap(argsMap, "Action", "action", "operation", "edit_mode", "editMode")))
		if action == "list" || action == "get" || action == "get_with_outputs" {
			// Read-only notebook inspection actions must not be gated as edits.
			return
		}
		in.FilePath = rawPath
		in.FileToolKind = "edit"
		if action == "delete" || action == "delete_cells" {
			if in.FilePath != "" {
				in.FileOps = []FileOp{{Kind: "delete", Path: in.FilePath}}
			}
			return
		}
		if newSource := stringFromMap(argsMap, "new_source", "newSource", "Content", "content", "Replacement"); newSource != "" {
			in.EditNew = newSource
			in.EditPairs = append(in.EditPairs, [2]string{"", newSource})
		}
		for _, cellKey := range []string{"Cells", "cells"} {
			if rawCells, ok := argsMap[cellKey].([]any); ok {
				for _, item := range rawCells {
					if cm, ok := item.(map[string]any); ok {
						if txt := stringFromMap(cm, "content", "Content", "source"); txt != "" {
							in.EditPairs = append(in.EditPairs, [2]string{"", txt})
						}
					}
				}
			}
		}
		if in.FilePath != "" {
			in.FileOps = []FileOp{{
				Kind:      "edit",
				Path:      in.FilePath,
				EditPairs: in.EditPairs,
			}}
		}

	case lower == "sed_file":
		in.FileToolKind = "edit"
		in.FilePath = stringFromMap(argsMap, "target_file", "Path", "file_path", "TargetFile", "path")
		oldStr := stringFromMap(argsMap, "Pattern", "pattern", "Target", "old_string")
		newStr := stringFromMap(argsMap, "Replacement", "replacement", "new_string")
		if oldStr != "" || newStr != "" {
			in.EditOld = oldStr
			in.EditNew = newStr
			in.EditPairs = append(in.EditPairs, [2]string{oldStr, newStr})
		}
		if exprs, ok := argsMap["expressions"].([]any); ok {
			for _, item := range exprs {
				if s, ok := item.(string); ok && s != "" {
					in.EditPairs = append(in.EditPairs, [2]string{"", s})
				}
			}
		}
		if fc, ok := argsMap["file_content"].(map[string]any); ok {
			for _, v := range fc {
				if s, ok := v.(string); ok && s != "" {
					in.EditPairs = append(in.EditPairs, [2]string{"", s})
				}
			}
		}
		if in.FilePath != "" {
			in.FileOps = []FileOp{{
				Kind:      "edit",
				Path:      in.FilePath,
				EditPairs: in.EditPairs,
			}}
		}

	case lower == "write_file" || lower == "write" || lower == "write_to_file":
		in.FileToolKind = "write"
		in.FilePath = stringFromMap(argsMap, "Path", "file_path", "TargetFile", "path")
		in.WriteContent = stringFromMap(argsMap, "Content", "content", "CodeContent")
		appendMode := boolFromMap(argsMap, "Append", "append")
		if in.FilePath != "" {
			in.FileOps = []FileOp{{
				Kind:         "write",
				Path:         in.FilePath,
				WriteContent: in.WriteContent,
				Append:       appendMode,
			}}
		}

	case lower == "apply_patch":
		// Codex sends the patch body under tool_input.command (or input/patch).
		patchBody := stringFromMap(argsMap, "command", "input", "patch", "Patch")
		ops := parseApplyPatchOps(patchBody)
		if len(ops) > 0 {
			in.FileToolKind = "edit"
			in.FileOps = ops
			in.FilePath = ops[0].Path
			if ops[0].Kind == "write" {
				in.WriteContent = ops[0].WriteContent
			} else {
				in.EditPairs = ops[0].EditPairs
			}
		}
	}
	_ = cli
}

// parseApplyPatchOps parses the Codex apply_patch format (*** Begin Patch ... *** End Patch)
// into per-file FileOp entries supporting Add File, Update File (with optional Move to), and Delete File.
func parseApplyPatchOps(patch string) []FileOp {
	if strings.TrimSpace(patch) == "" {
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(patch, "\r\n", "\n"), "\n")
	var ops []FileOp
	i := 0
	for i < len(lines) {
		line := lines[i]
		switch {
		case strings.HasPrefix(line, "*** Add File: "):
			p := strings.TrimSpace(strings.TrimPrefix(line, "*** Add File: "))
			i++
			var bodyLines []string
			for i < len(lines) && !isPatchDirective(lines[i]) {
				if strings.HasPrefix(lines[i], "+") {
					bodyLines = append(bodyLines, lines[i][1:])
				} else {
					bodyLines = append(bodyLines, lines[i])
				}
				i++
			}
			if p != "" {
				ops = append(ops, FileOp{
					Kind:         "write",
					Path:         p,
					WriteContent: strings.Join(bodyLines, "\n"),
				})
			}

		case strings.HasPrefix(line, "*** Delete File: "):
			p := strings.TrimSpace(strings.TrimPrefix(line, "*** Delete File: "))
			i++
			if p != "" {
				ops = append(ops, FileOp{Kind: "delete", Path: p})
			}

		case strings.HasPrefix(line, "*** Update File: "):
			p := strings.TrimSpace(strings.TrimPrefix(line, "*** Update File: "))
			i++
			newPath := ""
			if i < len(lines) && strings.HasPrefix(lines[i], "*** Move to: ") {
				newPath = strings.TrimSpace(strings.TrimPrefix(lines[i], "*** Move to: "))
				i++
			}
			var pairs [][2]string
			var oldLines, newLines []string
			flushHunk := func() {
				if len(oldLines) > 0 || len(newLines) > 0 {
					pairs = append(pairs, [2]string{
						strings.Join(oldLines, "\n"),
						strings.Join(newLines, "\n"),
					})
					oldLines = nil
					newLines = nil
				}
			}
			for i < len(lines) && !isPatchDirective(lines[i]) {
				cur := lines[i]
				i++
				if strings.HasPrefix(cur, "@@") {
					flushHunk()
					continue
				}
				if cur == "*** End of File" {
					continue
				}
				if len(cur) == 0 {
					oldLines = append(oldLines, "")
					newLines = append(newLines, "")
					continue
				}
				switch cur[0] {
				case ' ':
					oldLines = append(oldLines, cur[1:])
					newLines = append(newLines, cur[1:])
				case '-':
					oldLines = append(oldLines, cur[1:])
				case '+':
					newLines = append(newLines, cur[1:])
				}
			}
			flushHunk()
			if p != "" {
				ops = append(ops, FileOp{
					Kind:      "edit",
					Path:      p,
					NewPath:   newPath,
					EditPairs: pairs,
				})
			}

		default:
			i++
		}
	}
	return ops
}

func isPatchDirective(line string) bool {
	return strings.HasPrefix(line, "*** Add File: ") ||
		strings.HasPrefix(line, "*** Delete File: ") ||
		strings.HasPrefix(line, "*** Update File: ") ||
		strings.HasPrefix(line, "*** End Patch")
}

func stringFromMap(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok {
				return s
			}
		}
	}
	return ""
}

func extractCommandFromMap(m map[string]any) string {
	if m == nil {
		return ""
	}
	for _, key := range []string{"command", "cmd", "CommandLine"} {
		v, ok := m[key]
		if !ok {
			continue
		}
		switch x := v.(type) {
		case string:
			return x
		case []any:
			parts := make([]string, 0, len(x))
			for _, item := range x {
				if s, ok := item.(string); ok {
					parts = append(parts, s)
				}
			}
			if len(parts) >= 3 && isShellBinary(parts[0]) && (parts[1] == "-c" || parts[1] == "-lc" || parts[1] == "-cl") {
				return parts[2]
			}
			if len(parts) > 0 {
				return shellJoin(parts)
			}
		}
	}
	return ""
}

func shellJoin(parts []string) string {
	out := make([]string, len(parts))
	for i, p := range parts {
		if p == "" {
			out[i] = "''"
			continue
		}
		if strings.ContainsAny(p, " \t\n'\"\\$`|&;<>()!*?") {
			out[i] = "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
		} else {
			out[i] = p
		}
	}
	return strings.Join(out, " ")
}

type claudeDenyOutput struct {
	HookSpecificOutput claudeHookSpecificOutput `json:"hookSpecificOutput"`
}

type claudeHookSpecificOutput struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision"`
	PermissionDecisionReason string `json:"permissionDecisionReason"`
}

type agyDecisionOutput struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
}

// WriteStopHookOutput serializes a Stop hook verdict for the target CLI.
func WriteStopHookOutput(w io.Writer, cli string, dec StopDecision) error {
	if cli != CLIAgy {
		return nil
	}
	out := agyDecisionOutput{Decision: "allow"}
	if dec.Continue {
		out.Decision = "continue"
		out.Reason = dec.Reason
	}
	b, err := json.Marshal(out)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", b)
	return err
}

// WriteHookOutput serializes the hook verdict in the exact envelope expected by
// the target CLI and event.
func WriteHookOutput(w io.Writer, cli, event string, dec Decision) error {
	if event == EventPostTool {
		if cli == CLIAgy {
			_, err := io.WriteString(w, "{}\n")
			return err
		}
		return nil
	}

	switch cli {
	case CLIClaude, CLICodex:
		if dec.Allow {
			return nil
		}
		out := claudeDenyOutput{
			HookSpecificOutput: claudeHookSpecificOutput{
				HookEventName:            "PreToolUse",
				PermissionDecision:       "deny",
				PermissionDecisionReason: dec.Reason,
			},
		}
		b, err := json.Marshal(out)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(w, "%s\n", b)
		return err

	case CLIAgy:
		out := agyDecisionOutput{Decision: "allow"}
		if !dec.Allow {
			out.Decision = "deny"
			out.Reason = dec.Reason
		}
		b, err := json.Marshal(out)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(w, "%s\n", b)
		return err

	default:
		return fmt.Errorf("unsupported cli %q", cli)
	}
}
