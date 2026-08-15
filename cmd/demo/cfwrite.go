package main

// The demo's OWN Cloudflare client. This is the only code in the repo that
// WRITES to a provider. It is deliberately not part of package engine and does
// not touch the engine's read-only credential paths — it uses a separate,
// write-scoped token (CROSSWIRE_DEMO_CF_TOKEN) that exists only to stage and
// un-stage the demo's broken state.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const cfAPIBase = "https://api.cloudflare.com/client/v4"

type cfClient struct {
	token string
}

type cfAPIError struct {
	Message string `json:"message"`
}

type cfZoneListResp struct {
	Success bool         `json:"success"`
	Errors  []cfAPIError `json:"errors"`
	Result  []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"result"`
}

type cfRecord struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
}

type cfRecordListResp struct {
	Success bool         `json:"success"`
	Errors  []cfAPIError `json:"errors"`
	Result  []cfRecord   `json:"result"`
}

type cfRecordResp struct {
	Success bool         `json:"success"`
	Errors  []cfAPIError `json:"errors"`
	Result  cfRecord     `json:"result"`
}

func (c *cfClient) zoneID(ctx context.Context, zone string) (string, error) {
	var r cfZoneListResp
	if err := c.do(ctx, http.MethodGet, "/zones?name="+zone, nil, &r); err != nil {
		return "", err
	}
	if !r.Success {
		return "", apiErr("zone lookup", r.Errors)
	}
	for _, z := range r.Result {
		if z.Name == zone {
			return z.ID, nil
		}
	}
	return "", fmt.Errorf("zone %q not found for demo token", zone)
}

func (c *cfClient) findCNAME(ctx context.Context, zoneID, name string) (*cfRecord, error) {
	var r cfRecordListResp
	url := fmt.Sprintf("/zones/%s/dns_records?type=CNAME&name=%s", zoneID, name)
	if err := c.do(ctx, http.MethodGet, url, nil, &r); err != nil {
		return nil, err
	}
	if !r.Success {
		return nil, apiErr("record lookup", r.Errors)
	}
	want := strings.TrimSuffix(name, ".")
	for i := range r.Result {
		if strings.TrimSuffix(r.Result[i].Name, ".") == want {
			return &r.Result[i], nil
		}
	}
	return nil, nil
}

// setContent overwrites an existing record's target value, leaving its proxied
// flag untouched. This is the demo's one intentional write: the break step
// points the validation CNAME at a wrong value, and --reset restores the real
// one. (Proxying the record is impossible here — Cloudflare rejects proxied:true
// on any *.acm-validations.aws target — so a value mismatch is how we break it.)
func (c *cfClient) setContent(ctx context.Context, zoneID, recordID, content string) error {
	var r cfRecordResp
	body := map[string]any{"content": content}
	url := fmt.Sprintf("/zones/%s/dns_records/%s", zoneID, recordID)
	if err := c.do(ctx, http.MethodPatch, url, body, &r); err != nil {
		return err
	}
	if !r.Success {
		return apiErr("set content", r.Errors)
	}
	return nil
}

func (c *cfClient) do(ctx context.Context, method, path string, body any, dst any) error {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, cfAPIBase+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("Cloudflare API %d: demo token rejected (needs dns:edit on this zone)", resp.StatusCode)
	}
	return json.Unmarshal(raw, dst)
}

func apiErr(what string, errs []cfAPIError) error {
	if len(errs) > 0 {
		return fmt.Errorf("Cloudflare %s: %s", what, errs[0].Message)
	}
	return fmt.Errorf("Cloudflare %s: request unsuccessful", what)
}
