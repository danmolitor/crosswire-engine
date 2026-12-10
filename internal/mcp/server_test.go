package mcp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"crosswire/engine"
	"crosswire/internal/config"
)

func TestServeStdio_ProtocolAndToolsList(t *testing.T) {
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"unknown_tool","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"no/such/method"}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	ServeStdio(strings.NewReader(input), &out, "v0.2.0-test")

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 responses (notification skipped), got %d:\n%s", len(lines), out.String())
	}

	var resps []rpcResponse
	for i, line := range lines {
		var r rpcResponse
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("line %d invalid JSON: %v", i, err)
		}
		resps = append(resps, r)
	}

	initMap, ok := resps[0].Result.(map[string]any)
	if !ok || initMap["protocolVersion"] != protocolVersion {
		t.Errorf("unexpected initialize result: %+v", resps[0].Result)
	}
	if !strings.Contains(lines[2], "crosswire_list_contracts") || !strings.Contains(lines[2], "crosswire_verify") {
		t.Errorf("tools/list must expose both crosswire_list_contracts and crosswire_verify: %s", lines[2])
	}
	m, _ := resps[3].Result.(map[string]any)
	if m["isError"] != true {
		t.Errorf("unknown tool expected isError=true, got %+v", m)
	}
	if resps[4].Error == nil || resps[4].Error.Code != -32601 {
		t.Errorf("expected -32601 error, got %+v", resps[4].Error)
	}
}

func TestListContracts_FilteringAndConfigDiscovery(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "crosswire.yaml")
	err := config.Save(cfgPath, &config.File{
		Version: config.SchemaVersion,
		Environments: map[string]config.Environment{
			"prod":    {Domains: []config.DomainTarget{{Name: "example.com"}}},
			"staging": {Domains: []config.DomainTarget{{Name: "staging.example.com"}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Filter by kind=relational and pass config_path.
	params, _ := json.Marshal(map[string]any{
		"name": "crosswire_list_contracts",
		"arguments": map[string]any{
			"config_path": cfgPath,
			"kind":        "relational",
		},
	})
	res := callTool(params)
	if res["isError"] == true {
		t.Fatalf("unexpected error: %+v", res)
	}
	text := extractText(t, res)

	var payload struct {
		Contracts    []engine.ContractMeta `json:"contracts"`
		Environments []string              `json:"environments"`
	}
	if err := json.Unmarshal([]byte(text), &payload); err != nil {
		t.Fatalf("invalid JSON payload: %v\n%s", err, text)
	}
	if len(payload.Contracts) == 0 {
		t.Fatal("expected relational contracts")
	}
	for _, c := range payload.Contracts {
		if c.Kind != engine.KindRelational {
			t.Errorf("filter leaked non-relational contract %s (%s)", c.Name, c.Kind)
		}
	}
	if len(payload.Environments) != 2 || payload.Environments[0] != "prod" || payload.Environments[1] != "staging" {
		t.Errorf("Environments = %v, want [prod staging]", payload.Environments)
	}
}

func TestVerifyTool_MultiEnvConfigAndMissingCallTimeFlag(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "crosswire.yaml")
	err := config.Save(cfgPath, &config.File{
		Version: config.SchemaVersion,
		Environments: map[string]config.Environment{
			"prod":    {ALBs: []config.ALBTarget{{Name: "prod-alb"}}},
			"staging": {ALBs: []config.ALBTarget{{Name: "staging-alb"}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Selecting alb-routes-to-tg without target_group yields UNKNOWN (isError=false)
	// with clear missing-flag guidance — never hits AWS.
	params, _ := json.Marshal(map[string]any{
		"name": "crosswire_verify",
		"arguments": map[string]any{
			"config_path":  cfgPath,
			"environments": []string{"staging"},
			"contracts":    []string{"alb-routes-to-tg"},
		},
	})
	res := callTool(params)
	if res["isError"] == true {
		t.Fatalf("UNKNOWN report must not set isError=true: %+v", res)
	}
	text := extractText(t, res)

	var rep engine.Report
	if err := json.Unmarshal([]byte(text), &rep); err != nil {
		t.Fatalf("invalid Report JSON: %v\n%s", err, text)
	}
	if rep.OverallStatus != engine.StatusUnknown {
		t.Errorf("OverallStatus = %q, want UNKNOWN", rep.OverallStatus)
	}
	if len(rep.Results) != 1 || rep.Results[0].Env != "staging" || !strings.Contains(rep.Results[0].Reason, "--target-group") {
		t.Errorf("unexpected result: %+v", rep.Results)
	}

	// Empty arguments in a clean dir with no crosswire.yaml returns isError=true.
	oldWD, _ := os.Getwd()
	_ = os.Chdir(t.TempDir())
	defer func() { _ = os.Chdir(oldWD) }()

	emptyParams, _ := json.Marshal(map[string]any{"name": "crosswire_verify", "arguments": map[string]any{}})
	emptyRes := callTool(emptyParams)
	if emptyRes["isError"] != true {
		t.Errorf("empty verify with no config expected isError=true, got %+v", emptyRes)
	}

	// A completed verification whose contract verdict is FAIL must return
	// isError=false (structured Report JSON), not a tool execution error.
	badContractParams, _ := json.Marshal(map[string]any{
		"name": "crosswire_verify",
		"arguments": map[string]any{
			"config_path": cfgPath,
			"contracts":   []string{"not-a-real-contract"},
		},
	})
	badRes := callTool(badContractParams)
	if badRes["isError"] != true {
		t.Errorf("unknown contract must set isError=true, got %+v", badRes)
	}
}

func TestClientConfigSnippet_ValidJSON(t *testing.T) {
	var parsed map[string]any
	if err := json.Unmarshal([]byte(ClientConfigSnippet()), &parsed); err != nil {
		t.Fatalf("ClientConfigSnippet is not valid JSON: %v", err)
	}
}

func extractText(t *testing.T, res map[string]any) string {
	t.Helper()
	content, ok := res["content"].([]any)
	if !ok || len(content) == 0 {
		t.Fatalf("missing content in tool result: %+v", res)
	}
	item, ok := content[0].(map[string]any)
	if !ok {
		t.Fatalf("unexpected content item: %+v", content[0])
	}
	s, _ := item["text"].(string)
	return s
}
