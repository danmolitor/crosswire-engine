package mcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestServeStdio_ProtocolAndErrors(t *testing.T) {
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"crosswire_verify","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"unknown_tool","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"no/such/method"}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	ServeStdio(strings.NewReader(input), &out, "v0.2.0-test")

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("expected 6 responses (notification skipped), got %d:\n%s", len(lines), out.String())
	}

	var resps []rpcResponse
	for i, line := range lines {
		var r rpcResponse
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("line %d invalid JSON: %v", i, err)
		}
		resps = append(resps, r)
	}

	// id 1: initialize
	initMap, ok := resps[0].Result.(map[string]any)
	if !ok || initMap["protocolVersion"] != protocolVersion {
		t.Errorf("unexpected initialize result: %+v", resps[0].Result)
	}
	// id 3: tools/list includes crosswire_verify
	if !strings.Contains(lines[2], "crosswire_verify") {
		t.Errorf("tools/list missing crosswire_verify: %s", lines[2])
	}
	// id 4 & 5: tool errors carry isError:true
	for _, idx := range []int{3, 4} {
		m, _ := resps[idx].Result.(map[string]any)
		if m["isError"] != true {
			t.Errorf("response %d expected isError=true, got %+v", idx, m)
		}
	}
	// id 6: unknown method -> -32601
	if resps[5].Error == nil || resps[5].Error.Code != -32601 {
		t.Errorf("expected -32601 error, got %+v", resps[5].Error)
	}
}

func TestClientConfigSnippet_ValidJSON(t *testing.T) {
	var parsed map[string]any
	if err := json.Unmarshal([]byte(ClientConfigSnippet()), &parsed); err != nil {
		t.Fatalf("ClientConfigSnippet is not valid JSON: %v", err)
	}
}
