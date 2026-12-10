package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"crosswire/engine"
	"crosswire/internal/config"
)

func TestRunSetupWith_MultiRegionSecretFreeAndSameRegionPairing(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "crosswire.yaml")

	const secretToken = "cf-super-secret-token-never-save"
	var verifyCalled bool
	var verifyToken string

	deps := setupDeps{
		detectAWSAccount: func(ctx context.Context, profile string) string { return "024250180404" },
		listCFZones: func(ctx context.Context, token string) ([]engine.CFZoneInfo, error) {
			return []engine.CFZoneInfo{{Name: "anomica.ai", ID: "zone-1"}}, nil
		},
		detectGit: func(dir string) config.GitInfo {
			return config.GitInfo{Repo: "anomica/crosswire", Branch: "main"}
		},
		scanRegion: func(ctx context.Context, profile, region string, showRegion bool) regionScanResult {
			switch region {
			case "us-east-1":
				return regionScanResult{
					certs: []regionalChoice{{label: "anomica.ai [us-east-1]", value: "anomica.ai", region: "us-east-1"}},
				}
			case "us-east-2":
				return regionScanResult{
					certs: []regionalChoice{{label: "staging.anomica.ai [us-east-2]", value: "staging.anomica.ai", region: "us-east-2"}},
					albs:  []regionalChoice{{label: "crosswire-alb [us-east-2]", value: "crosswire-alb", region: "us-east-2"}},
					pools: []regionalChoice{{label: "users us-east-2_abc [us-east-2]", value: "us-east-2_abc", region: "us-east-2"}},
				}
			default:
				return regionScanResult{}
			}
		},
		readCognito: func(ctx context.Context, profile, region, poolID string) (engine.CognitoState, error) {
			return engine.CognitoState{Found: true, Domain: "us-east-2abc"}, nil
		},
		readSecret: func(in *bufio.Reader, out io.Writer, label string) string {
			line, _ := in.ReadString('\n')
			return strings.TrimSpace(line)
		},
		runVerify: func(ctx context.Context, cfg *config.File, cfToken string, out io.Writer) {
			verifyCalled = true
			verifyToken = cfToken
		},
		getenv: func(k string) string { return "" },
	}

	// Simulated interactive user session:
	// 1. AWS profile: "personal"
	// 2. Cloudflare token: secretToken
	// 3. Default CF zone: "1" (anomica.ai)
	// 4. Env name: "prod"
	// 5. Regions: "us-east-1, us-east-2"
	// 6. Certs: "99" (invalid retry), then "1,2" (both certs)
	// 7. ALBs: "1" (crosswire-alb in us-east-2)
	// 8. Pair staging.anomica.ai (us-east-2) -> "1" (note: anomica.ai in us-east-1 is NOT prompted because no us-east-1 ALB exists!)
	// 9. Cognito pools: "1"
	// 10. Add another env? "n"
	// 11. Write crosswire.yaml? "y"
	// 12. Run verification now? "y"
	transcript := strings.Join([]string{
		"personal",
		secretToken,
		"1",
		"prod",
		"us-east-1, us-east-2",
		"99",
		"1,2",
		"1",
		"1",
		"1",
		"n",
		"y",
		"y",
	}, "\n") + "\n"

	var stdout bytes.Buffer
	if err := runSetupWith(context.Background(), outPath, strings.NewReader(transcript), &stdout, deps); err != nil {
		t.Fatalf("runSetupWith error: %v\noutput:\n%s", err, stdout.String())
	}

	// Verify secret token was NOT persisted on disk, but WAS passed in-memory to verify.
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read written config: %v", err)
	}
	if strings.Contains(string(raw), secretToken) {
		t.Fatalf("SECURITY VIOLATION: Cloudflare token leaked into %s:\n%s", outPath, raw)
	}
	if !verifyCalled || verifyToken != secretToken {
		t.Errorf("expected immediate verify with in-memory token; called=%v tokenMatch=%v", verifyCalled, verifyToken == secretToken)
	}

	// Verify written v2 config loads cleanly and preserves same-region pairing & regions.
	cfg, err := config.Load(outPath, true)
	if err != nil {
		t.Fatalf("config.Load written file failed: %v\n%s", err, raw)
	}
	if cfg.Defaults.AWS.Profile != "personal" || cfg.Defaults.Cloudflare.Zone != "anomica.ai" || cfg.Defaults.GitHub.Repo != "anomica/crosswire" {
		t.Errorf("unexpected defaults: %+v", cfg.Defaults)
	}
	prod := cfg.Environments["prod"]
	if len(prod.Domains) != 2 {
		t.Fatalf("expected 2 domains, got %+v", prod.Domains)
	}
	if prod.Domains[0].Name != "anomica.ai" || prod.Domains[0].ALB != "" {
		t.Errorf("us-east-1 domain must not pair with us-east-2 ALB: %+v", prod.Domains[0])
	}
	if prod.Domains[1].Name != "staging.anomica.ai" || prod.Domains[1].Region != "us-east-2" || prod.Domains[1].ALB != "crosswire-alb" {
		t.Errorf("us-east-2 domain pairing/region wrong: %+v", prod.Domains[1])
	}
	if len(prod.CognitoPools) != 1 || prod.CognitoPools[0].DomainPrefix != "us-east-2abc" {
		t.Errorf("unexpected cognito pools: %+v", prod.CognitoPools)
	}
}

func TestRunSetupWith_CognitoPromptOnlyWhenDenied(t *testing.T) {
	runCase := func(denied bool) string {
		dir := t.TempDir()
		outPath := filepath.Join(dir, "crosswire.yaml")
		deps := setupDeps{
			detectAWSAccount: func(context.Context, string) string { return "123456789012" },
			listCFZones:      func(context.Context, string) ([]engine.CFZoneInfo, error) { return nil, nil },
			detectGit:        func(string) config.GitInfo { return config.GitInfo{} },
			scanRegion: func(context.Context, string, string, bool) regionScanResult {
				return regionScanResult{cognitoDenied: denied}
			},
			readCognito: func(context.Context, string, string, string) (engine.CognitoState, error) {
				return engine.CognitoState{}, nil
			},
			readSecret: func(in *bufio.Reader, out io.Writer, label string) string {
				line, _ := in.ReadString('\n')
				return strings.TrimSpace(line)
			},
			runVerify: func(context.Context, *config.File, string, io.Writer) {},
			getenv:    func(string) string { return "" },
		}
		// Blank inputs: default profile, skip CF, prod, us-east-1, (if denied: skip pool), no second env, abort write
		transcript := "\n\n\n\n\nn\nn\n"
		var stdout bytes.Buffer
		_ = runSetupWith(context.Background(), outPath, strings.NewReader(transcript), &stdout, deps)
		return stdout.String()
	}

	if out := runCase(false); strings.Contains(out, "Cognito user pool id") {
		t.Errorf("should skip Cognito prompt quietly when 0 pools exist and ListUserPools was allowed:\n%s", out)
	}
	if out := runCase(true); !strings.Contains(out, "Cognito user pool id") {
		t.Errorf("should prompt for Cognito pool id when ListUserPools was denied:\n%s", out)
	}
}
