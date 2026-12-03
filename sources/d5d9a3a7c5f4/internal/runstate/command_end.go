package runstate

import (
	"bytes"
	"context"
	"fmt"
	"strings"
)

// Only a human-facing chat subscribes. Raw process output never enters the
// snapshot or the callback. This observer does not participate in execution.
func (s *State) OnBashEnd(f func(string, string, bool)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onBashEnd = f
}

var outputDiagnostics = []struct{ pattern, label string }{
	{"syntaxerror:", "script syntax error"}, {"indentationerror:", "script indentation error"},
	{"syntax error", "shell syntax error"}, {"filenotfounderror:", "file not found"},
	{"no such file or directory", "file or directory not found"}, {"status_object_name_not_found", "object not found"},
	{"permission denied", "permission denied"}, {"status_access_denied", "access denied"},
	{"address already in use", "address already in use"}, {"connection refused", "connection refused"},
	{"unicodedecodeerror:", "text decoding error"}, {"typeerror:", "invalid value type"},
	{"valueerror:", "invalid value"}, {"indexerror:", "invalid index"}, {"attributeerror:", "invalid attribute"},
	{"timeouterror:", "operation timed out"}, {"command not found", "command not found"},
}

func firstOutputDiagnostic(output []byte) string {
	for len(output) > 0 {
		line, rest, _ := bytes.Cut(output, []byte{'\n'})
		line = bytes.ToLower(line)
		at := len(line)
		label := ""
		for _, d := range outputDiagnostics {
			if pos := bytes.Index(line, []byte(d.pattern)); pos >= 0 && pos < at {
				at, label = pos, d.label
			}
		}
		if label != "" {
			return label
		}
		output = rest
	}
	return ""
}

func RecordBashEnd(ctx context.Context, reason string, code int, output []byte) {
	s := From(ctx)
	if s == nil {
		return
	}
	s.mu.Lock()
	notify := s.onBashEnd
	s.mu.Unlock()
	if notify == nil {
		return
	}
	var end string
	switch reason {
	case "process_exit":
		end = fmt.Sprintf("process exit %d", code)
	case "process_signal":
		end = "process ended by signal"
	case "bash_timeout":
		end = "Bash time limit reached"
	case "deadline":
		end = "execution deadline reached"
	case "cancelled":
		end = "command context cancelled"
	case "session_closed":
		end = "executor session closed"
	case "output_limit":
		end = "executor output limit reached"
	case "lease_expired":
		end = "executor authorization expired"
	case "exit_status_missing":
		end = "connection ended without an exit report"
	case "start_failed":
		end = "command start was not acknowledged"
	case "result_missing":
		end = "the chat was interrupted before a command result was recorded; remote outcome unknown"
	case "operator_stopped":
		end = "the operator stopped this chat before the result arrived; remote outcome unknown"
	default:
		end = "termination reason unavailable"
	}
	failed := reason != "process_exit" || code != 0
	summary := "Bash: " + end + "."
	if failed {
		first := firstOutputDiagnostic(output)
		if first != "" {
			summary = "Bash reported " + first + ". Final state: " + end + "."
		}
	}
	s.recordBashDiagnostic(ctx, summary, failed, notify)
}

// RecordBashValidation is called only at an input rejection, before dispatch.
// Only schema labels may reach the persisted summary, never argument values.
func RecordBashValidation(ctx context.Context, err error) {
	s := From(ctx)
	if s == nil {
		return
	}
	s.mu.Lock()
	notify := s.onBashEnd
	s.mu.Unlock()
	if notify == nil {
		return
	}
	detail := "invalid arguments"
	switch msg := err.Error(); msg {
	case `input: missing required property "command"`:
		detail = "missing required field `command`"
	case "command is empty":
		detail = "field `command` is empty"
	case "input: expected object", "command: expected string", "timeout_ms: expected integer", "run_in_background: expected boolean":
		detail = msg
	default:
		if strings.HasPrefix(msg, "input is not valid JSON:") {
			detail = "invalid JSON"
		}
	}
	s.recordBashDiagnostic(ctx, "Bash input validation failed: "+detail+". The command was never sent to the executor.", true, notify)
}

func (s *State) recordBashDiagnostic(ctx context.Context, summary string, failed bool, notify func(string, string, bool)) {
	if failed {
		s.mu.Lock()
		if s.snapshot.FirstBashError == "" && s.snapshot.FinishedAt == nil {
			s.snapshot.FirstBashError = summary
			_ = s.persist()
		}
		s.mu.Unlock()
	}
	id, _ := ctx.Value(operationKey{}).(string)
	if len(id) > 128 || strings.ContainsAny(id, "\r\n") {
		id = ""
	}
	notify(id, summary, failed)
}
