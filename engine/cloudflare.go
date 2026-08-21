package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// The Cloudflare reader. All calls are GETs — read-only, needing only
// zone:read and dns:read on the token. Nothing here mutates Cloudflare.

const cfAPIBase = "https://api.cloudflare.com/client/v4"

type cfZone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type cfZonesResponse struct {
	Success bool     `json:"success"`
	Result  []cfZone `json:"result"`
	Errors  []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

type cfDNSRecord struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
	Type    string `json:"type"`
}

type cfDNSResponse struct {
	Success bool          `json:"success"`
	Result  []cfDNSRecord `json:"result"`
	Errors  []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

// ReadCloudflare is the Cloudflare reader. Given a zone name and a record name,
// it returns whether that DNS record is currently proxied (orange cloud) or
// DNS-only, and what it currently points to.
//
// A returned error means the read could not complete (bad token, API failure,
// zone the token cannot see). A record that simply does not exist is not an
// error — it comes back as CFState{Found: false}.
func ReadCloudflare(ctx context.Context, token, zone, recordName string) (CFState, error) {
	st := CFState{Zone: zone, RecordName: recordName}

	zoneID, err := cfZoneID(ctx, token, zone)
	if err != nil {
		return st, err
	}
	if zoneID == "" {
		return st, fmt.Errorf("zone %q not visible to this Cloudflare token (needs zone:read)", zone)
	}

	rec, err := cfRecord(ctx, token, zoneID, recordName)
	if err != nil {
		return st, err
	}
	if rec == nil {
		return st, nil // record not found — not an error
	}
	st.Found = true
	st.Proxied = rec.Proxied
	st.Content = strings.TrimSuffix(rec.Content, ".")
	return st, nil
}

// ResolveZone picks the Cloudflare zone that a record name lives under, by
// listing the zones the token can see and returning the longest zone name that
// is a suffix of the record. This lets Verify work without the caller naming
// the zone: a validation record like "_abc.staging.example.com" resolves to
// whichever of example.com / staging.example.com the token actually holds.
func ResolveZone(ctx context.Context, token, recordName string) (string, error) {
	recordName = strings.TrimSuffix(recordName, ".")
	var res cfZonesResponse
	if err := cfGet(ctx, token, cfAPIBase+"/zones?per_page=50", &res); err != nil {
		return "", err
	}
	if !res.Success {
		return "", cfErr(res.Errors)
	}
	best := ""
	for _, z := range res.Result {
		if z.Name == recordName || strings.HasSuffix(recordName, "."+z.Name) {
			if len(z.Name) > len(best) {
				best = z.Name
			}
		}
	}
	if best == "" {
		return "", fmt.Errorf("no Cloudflare zone visible to this token covers %q", recordName)
	}
	return best, nil
}

// CFZoneInfo is minimal identifying info for a Cloudflare zone (for setup's
// picker).
type CFZoneInfo struct {
	Name string `json:"name"`
	ID   string `json:"id"`
}

// ListCloudflareZones lists the zones the token can see. Read-only, Zone:Read —
// the same GET /zones call ResolveZone already makes, so no new permission.
func ListCloudflareZones(ctx context.Context, token string) ([]CFZoneInfo, error) {
	var res cfZonesResponse
	if err := cfGet(ctx, token, cfAPIBase+"/zones?per_page=50", &res); err != nil {
		return nil, err
	}
	if !res.Success {
		return nil, cfErr(res.Errors)
	}
	out := make([]CFZoneInfo, 0, len(res.Result))
	for _, z := range res.Result {
		out = append(out, CFZoneInfo{Name: z.Name, ID: z.ID})
	}
	return out, nil
}

func cfZoneID(ctx context.Context, token, domain string) (string, error) {
	var res cfZonesResponse
	if err := cfGet(ctx, token, cfAPIBase+"/zones?name="+domain, &res); err != nil {
		return "", err
	}
	if !res.Success {
		return "", cfErr(res.Errors)
	}
	for _, z := range res.Result {
		if z.Name == domain {
			return z.ID, nil
		}
	}
	return "", nil
}

func cfRecord(ctx context.Context, token, zoneID, name string) (*cfDNSRecord, error) {
	url := fmt.Sprintf("%s/zones/%s/dns_records?type=CNAME&name=%s", cfAPIBase, zoneID, name)
	var res cfDNSResponse
	if err := cfGet(ctx, token, url, &res); err != nil {
		return nil, err
	}
	if !res.Success {
		return nil, cfErr(res.Errors)
	}
	want := strings.TrimSuffix(name, ".")
	for i := range res.Result {
		if strings.TrimSuffix(res.Result[i].Name, ".") == want {
			return &res.Result[i], nil
		}
	}
	return nil, nil
}

func cfGet(ctx context.Context, token, url string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("Cloudflare API %d: token rejected (needs zone:read + dns:read)", resp.StatusCode)
	}
	return json.Unmarshal(body, dst)
}

func cfErr(errs []struct {
	Message string `json:"message"`
}) error {
	if len(errs) > 0 {
		return fmt.Errorf("Cloudflare API: %s", errs[0].Message)
	}
	return fmt.Errorf("Cloudflare API: request unsuccessful")
}
