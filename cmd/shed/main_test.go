package main

import (
	"strings"
	"testing"
)

func TestHelpTextContainsPrivacyDisclaimer(t *testing.T) {
	h := helpText()
	for _, want := range []string{"No data is ever sent to the tool creator", "handled locally", "selected agent CLI"} {
		if !strings.Contains(h, want) {
			t.Errorf("helpText() missing %q:\n%s", want, h)
		}
	}
}

func TestParseArgs(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		want    cliOpts
		wantErr bool
	}{
		{"default", nil, cliOpts{}, false},
		{"help", []string{"--help"}, cliOpts{showHelp: true}, false},
		{"short_help", []string{"-h"}, cliOpts{showHelp: true}, false},
		{"version", []string{"--version"}, cliOpts{showVersion: true}, false},
		{"agent_picker", []string{"--agent"}, cliOpts{agentMode: true}, false},
		{"agent_single_dash_picker", []string{"-agent"}, cliOpts{agentMode: true}, false},
		{"agent_direct", []string{"--agent", "codex"}, cliOpts{agentMode: true, agentArg: "codex"}, false},
		{"agent_eq", []string{"--agent=agy"}, cliOpts{agentMode: true, agentArg: "agy"}, false},
		{"model_flag", []string{"--model", "sonnet"}, cliOpts{model: "sonnet"}, false},
		{"model_missing", []string{"--model"}, cliOpts{}, true},
		{"unknown", []string{"--bogus"}, cliOpts{}, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseArgs(tc.args)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %v, got nil", tc.args)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %v: %v", tc.args, err)
			}
			if got != tc.want {
				t.Fatalf("parseArgs(%v) = %+v, want %+v", tc.args, got, tc.want)
			}
		})
	}
}
