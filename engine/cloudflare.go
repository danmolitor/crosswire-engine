package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// The Cloudflare reader. All calls are GETs — read-only, needing only
// zone:read and dns:read on the token. Nothing here mutates Cloudflare.

var (
	cfAPIBase    = "https://api.cloudflare.com/client/v4"
	cfHTTPClient = http.DefaultClient
)

const cfMaxZonePages = 100

type cfZone struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Status      string   `json:"status"`
	NameServers []string `json:"name_servers"`
}

type cfResultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	TotalPages int `json:"total_pages"`
}

type cfZonesResponse struct {
	Success    bool         `json:"success"`
	Result     []cfZone     `json:"result"`
	ResultInfo cfResultInfo `json:"result_info"`
	Errors     []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

type cfDNSRecord struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
	Type    string `json:"type"`
	Data    struct {
		Flags int    `json:"flags"`
		Tag   string `json:"tag"`
		Value string `json:"value"`
	} `json:"data"`
}

type cfDNSResponse struct {
	Success    bool          `json:"success"`
	Result     []cfDNSRecord `json:"result"`
	ResultInfo cfResultInfo  `json:"result_info"`
	Errors     []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

// CFRecordInfo is minimal identifying info for a Cloudflare DNS record
// (used by discovery).
type CFRecordInfo struct {
	Zone    string `json:"zone"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
}

// CFZoneState captures Cloudflare's authoritative status and assigned
// nameservers for one zone. Read-only: zone:read.
type CFZoneState struct {
	Zone        string   `json:"zone"`
	Found       bool     `json:"found"`
	ID          string   `json:"id"`
	Status      string   `json:"status"`
	NameServers []string `json:"name_servers"`
}

// EmailDNSState captures the MX, SPF (TXT at domain), and DMARC (TXT at
// _dmarc.<domain>) records observed in Cloudflare for a domain. Read-only.
type EmailDNSState struct {
	Zone         string   `json:"zone"`
	Domain       string   `json:"domain"`
	MXRecords    []string `json:"mx_records,omitempty"`
	SPFRecords   []string `json:"spf_records,omitempty"`
	DMARCRecords []string `json:"dmarc_records,omitempty"`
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

// ReadCloudflareCAA walks from domain up to the Cloudflare zone apex (per RFC
// 8659) and returns the CAA records at the closest ancestor label that defines
// any CAA record. Returns (label, nil, nil) if no CAA records exist at any
// label up to zone. Read-only: zone:read + dns:read.
func ReadCloudflareCAA(ctx context.Context, token, zone, domain string) (string, []CAARecord, error) {
	zoneID, err := cfZoneID(ctx, token, zone)
	if err != nil {
		return "", nil, err
	}
	if zoneID == "" {
		return "", nil, fmt.Errorf("zone %q not visible to this Cloudflare token (needs zone:read)", zone)
	}

	labels := caaWalkLabels(domain, zone)
	for _, label := range labels {
		recs, err := cfCAARecords(ctx, token, zoneID, label)
		if err != nil {
			return "", nil, err
		}
		if len(recs) > 0 {
			return label, recs, nil
		}
	}
	return "", nil, nil
}

// caaWalkLabels returns the ordered labels from domain up to zone inclusive
// (stripping any leading "*." wildcard label).
func caaWalkLabels(domain, zone string) []string {
	d := strings.TrimPrefix(normalizeDomain(domain), "*.")
	z := normalizeDomain(zone)
	if d == "" {
		return nil
	}
	var out []string
	cur := d
	for cur != "" {
		out = append(out, cur)
		if z != "" && cur == z {
			break
		}
		idx := strings.IndexByte(cur, '.')
		if idx < 0 {
			break
		}
		cur = cur[idx+1:]
		if z != "" && !strings.HasSuffix(cur, z) {
			break
		}
	}
	return out
}

func cfCAARecords(ctx context.Context, token, zoneID, name string) ([]CAARecord, error) {
	u := fmt.Sprintf("%s/zones/%s/dns_records?type=CAA&name=%s", cfAPIBase, url.PathEscape(zoneID), url.QueryEscape(name))
	var res cfDNSResponse
	if err := cfGet(ctx, token, u, &res); err != nil {
		return nil, err
	}
	if !res.Success {
		return nil, cfErr(res.Errors)
	}
	want := normalizeDomain(name)
	var out []CAARecord
	for _, r := range res.Result {
		if normalizeDomain(r.Name) != want {
			continue
		}
		if r.Data.Tag != "" {
			out = append(out, CAARecord{Tag: strings.ToLower(r.Data.Tag), Value: r.Data.Value})
			continue
		}
		if parsed, ok := parseCAAContent(r.Content); ok {
			out = append(out, parsed)
		}
	}
	return out, nil
}

// parseCAAContent parses fallback CAA content strings like `0 issue "amazon.com"`.
func parseCAAContent(content string) (CAARecord, bool) {
	fields := strings.Fields(content)
	if len(fields) < 3 {
		return CAARecord{}, false
	}
	tag := strings.ToLower(fields[1])
	val := strings.Trim(strings.Join(fields[2:], " "), `"`)
	return CAARecord{Tag: tag, Value: val}, true
}

// ResolveZone picks the Cloudflare zone that a record name lives under, by
// listing all zones the token can see (paginated) and returning the longest
// zone name that is a suffix of the record. This lets Verify work without the
// caller naming the zone: a validation record like "_abc.staging.example.com"
// resolves to whichever of example.com / staging.example.com the token actually
// holds.
func ResolveZone(ctx context.Context, token, recordName string) (string, error) {
	zones, err := cfListAllZones(ctx, token)
	if err != nil {
		return "", err
	}
	best := matchZone(zones, recordName)
	if best == "" {
		return "", fmt.Errorf("no Cloudflare zone visible to this token covers %q", strings.TrimSuffix(recordName, "."))
	}
	return best, nil
}

func matchZone(zones []cfZone, recordName string) string {
	recordName = normalizeDomain(recordName)
	best := ""
	for _, z := range zones {
		zn := normalizeDomain(z.Name)
		if zn == recordName || strings.HasSuffix(recordName, "."+zn) {
			if len(zn) > len(best) {
				best = z.Name
			}
		}
	}
	return best
}

// CFZoneInfo is minimal identifying info for a Cloudflare zone (for setup and
// discovery).
type CFZoneInfo struct {
	Name        string   `json:"name"`
	ID          string   `json:"id"`
	Status      string   `json:"status,omitempty"`
	NameServers []string `json:"name_servers,omitempty"`
}

// ListCloudflareZones lists all zones the token can see (paginated). Read-only,
// Zone:Read — the same GET /zones call ResolveZone already makes, so no new
// permission.
func ListCloudflareZones(ctx context.Context, token string) ([]CFZoneInfo, error) {
	zones, err := cfListAllZones(ctx, token)
	if err != nil {
		return nil, err
	}
	out := make([]CFZoneInfo, 0, len(zones))
	for _, z := range zones {
		ns := make([]string, 0, len(z.NameServers))
		for _, n := range z.NameServers {
			if hn := normalizeDomain(n); hn != "" {
				ns = append(ns, hn)
			}
		}
		out = append(out, CFZoneInfo{Name: z.Name, ID: z.ID, Status: z.Status, NameServers: ns})
	}
	return out, nil
}

// ReadCloudflareZone fetches Cloudflare's authoritative status and assigned
// nameservers for a zone. Read-only: zone:read.
func ReadCloudflareZone(ctx context.Context, token, zone string) (CFZoneState, error) {
	st := CFZoneState{Zone: normalizeDomain(zone)}
	var res cfZonesResponse
	if err := cfGet(ctx, token, cfAPIBase+"/zones?name="+url.QueryEscape(st.Zone), &res); err != nil {
		return st, err
	}
	if !res.Success {
		return st, cfErr(res.Errors)
	}
	for _, z := range res.Result {
		if normalizeDomain(z.Name) == st.Zone {
			st.Found = true
			st.ID = z.ID
			st.Status = z.Status
			for _, n := range z.NameServers {
				if hn := normalizeDomain(n); hn != "" {
					st.NameServers = append(st.NameServers, hn)
				}
			}
			return st, nil
		}
	}
	return st, nil
}

// ReadCloudflareEmailDNS reads MX and TXT records at domain plus TXT records
// at _dmarc.<domain> to extract MX, SPF (v=spf1), and DMARC (v=DMARC1) state.
// Read-only: zone:read + dns:read.
func ReadCloudflareEmailDNS(ctx context.Context, token, zone, domain string) (EmailDNSState, error) {
	d := normalizeDomain(domain)
	st := EmailDNSState{Zone: zone, Domain: d}

	zoneID, err := cfZoneID(ctx, token, zone)
	if err != nil {
		return st, err
	}
	if zoneID == "" {
		return st, fmt.Errorf("zone %q not visible to this Cloudflare token (needs zone:read)", zone)
	}

	mxRecs, err := cfRecordsByTypeAndName(ctx, token, zoneID, "MX", d)
	if err != nil {
		return st, err
	}
	for _, r := range mxRecs {
		st.MXRecords = append(st.MXRecords, strings.TrimSuffix(r.Content, "."))
	}

	txtRecs, err := cfRecordsByTypeAndName(ctx, token, zoneID, "TXT", d)
	if err != nil {
		return st, err
	}
	for _, r := range txtRecs {
		val := cleanTXTContent(r.Content)
		if isSPFRecord(val) {
			st.SPFRecords = append(st.SPFRecords, val)
		}
	}

	dmarcRecs, err := cfRecordsByTypeAndName(ctx, token, zoneID, "TXT", "_dmarc."+d)
	if err != nil {
		return st, err
	}
	for _, r := range dmarcRecs {
		val := cleanTXTContent(r.Content)
		if isDMARCRecord(val) {
			st.DMARCRecords = append(st.DMARCRecords, val)
		}
	}

	return st, nil
}

// ReadCloudflareRecords lists all DNS records in zone matching name (and
// optional recType, e.g. "TXT", "MX", "CNAME", "A"; empty matches all types).
// Read-only: zone:read + dns:read.
func ReadCloudflareRecords(ctx context.Context, token, zone, recType, name string) ([]CFRecordInfo, error) {
	zoneID, err := cfZoneID(ctx, token, zone)
	if err != nil {
		return nil, err
	}
	if zoneID == "" {
		return nil, fmt.Errorf("zone %q not visible to this Cloudflare token (needs zone:read)", zone)
	}

	u := fmt.Sprintf("%s/zones/%s/dns_records?name=%s&per_page=100",
		cfAPIBase, url.PathEscape(zoneID), url.QueryEscape(normalizeDomain(name)))
	if recType != "" {
		u += "&type=" + url.QueryEscape(strings.ToUpper(recType))
	}
	var res cfDNSResponse
	if err := cfGet(ctx, token, u, &res); err != nil {
		return nil, err
	}
	if !res.Success {
		return nil, cfErr(res.Errors)
	}
	want := normalizeDomain(name)
	var out []CFRecordInfo
	for _, r := range res.Result {
		if normalizeDomain(r.Name) != want {
			continue
		}
		out = append(out, CFRecordInfo{
			Zone:    zone,
			Type:    strings.ToUpper(r.Type),
			Name:    strings.TrimSuffix(r.Name, "."),
			Content: strings.TrimSuffix(r.Content, "."),
			Proxied: r.Proxied,
		})
	}
	return out, nil
}

func cfRecordsByTypeAndName(ctx context.Context, token, zoneID, recType, name string) ([]cfDNSRecord, error) {
	u := fmt.Sprintf("%s/zones/%s/dns_records?type=%s&name=%s&per_page=100",
		cfAPIBase, url.PathEscape(zoneID), url.QueryEscape(recType), url.QueryEscape(name))
	var res cfDNSResponse
	if err := cfGet(ctx, token, u, &res); err != nil {
		return nil, err
	}
	if !res.Success {
		return nil, cfErr(res.Errors)
	}
	want := normalizeDomain(name)
	var out []cfDNSRecord
	for _, r := range res.Result {
		if normalizeDomain(r.Name) == want {
			out = append(out, r)
		}
	}
	return out, nil
}

func cleanTXTContent(s string) string {
	s = strings.TrimSpace(s)
	// Cloudflare sometimes returns TXT content wrapped in outer double quotes
	// or split quoted chunks ("v=spf1 ..." " include:...").
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = strings.ReplaceAll(s[1:len(s)-1], `" "`, "")
	}
	return strings.TrimSpace(s)
}

func isSPFRecord(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	return low == "v=spf1" || strings.HasPrefix(low, "v=spf1 ")
}

func isDMARCRecord(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(low, "v=dmarc1;") || strings.HasPrefix(low, "v=dmarc1 ") || low == "v=dmarc1"
}

// ListCloudflareZoneRecords lists all DNS records in zoneID (paginated).
// Read-only: dns:read — one pass gives discovery A, AAAA, CNAME, MX, and TXT.
func ListCloudflareZoneRecords(ctx context.Context, token, zoneID, zoneName string) ([]CFRecordInfo, error) {
	var all []CFRecordInfo
	for page := 1; page <= cfMaxZonePages; page++ {
		var res cfDNSResponse
		u := fmt.Sprintf("%s/zones/%s/dns_records?per_page=100&page=%d", cfAPIBase, url.PathEscape(zoneID), page)
		if err := cfGet(ctx, token, u, &res); err != nil {
			return nil, err
		}
		if !res.Success {
			return nil, cfErr(res.Errors)
		}
		for _, r := range res.Result {
			all = append(all, CFRecordInfo{
				Zone:    zoneName,
				Type:    strings.ToUpper(r.Type),
				Name:    strings.TrimSuffix(r.Name, "."),
				Content: strings.TrimSuffix(r.Content, "."),
				Proxied: r.Proxied,
			})
		}
		if res.ResultInfo.TotalPages == 0 || page >= res.ResultInfo.TotalPages || len(res.Result) == 0 {
			break
		}
	}
	return all, nil
}

// ListCloudflareCNAMEs lists all CNAME records in zoneID (paginated). Read-only:
// dns:read — no new permission required.
func ListCloudflareCNAMEs(ctx context.Context, token, zoneID, zoneName string) ([]CFRecordInfo, error) {
	var all []CFRecordInfo
	for page := 1; page <= cfMaxZonePages; page++ {
		var res cfDNSResponse
		u := fmt.Sprintf("%s/zones/%s/dns_records?type=CNAME&per_page=100&page=%d", cfAPIBase, url.PathEscape(zoneID), page)
		if err := cfGet(ctx, token, u, &res); err != nil {
			return nil, err
		}
		if !res.Success {
			return nil, cfErr(res.Errors)
		}
		for _, r := range res.Result {
			all = append(all, CFRecordInfo{
				Zone:    zoneName,
				Type:    "CNAME",
				Name:    strings.TrimSuffix(r.Name, "."),
				Content: strings.TrimSuffix(r.Content, "."),
				Proxied: r.Proxied,
			})
		}
		if res.ResultInfo.TotalPages == 0 || page >= res.ResultInfo.TotalPages || len(res.Result) == 0 {
			break
		}
	}
	return all, nil
}

func cfListAllZones(ctx context.Context, token string) ([]cfZone, error) {
	var all []cfZone
	for page := 1; page <= cfMaxZonePages; page++ {
		var res cfZonesResponse
		u := fmt.Sprintf("%s/zones?per_page=50&page=%d", cfAPIBase, page)
		if err := cfGet(ctx, token, u, &res); err != nil {
			return nil, err
		}
		if !res.Success {
			return nil, cfErr(res.Errors)
		}
		all = append(all, res.Result...)
		if res.ResultInfo.TotalPages == 0 || page >= res.ResultInfo.TotalPages || len(res.Result) == 0 {
			break
		}
	}
	return all, nil
}

func cfZoneID(ctx context.Context, token, domain string) (string, error) {
	var res cfZonesResponse
	if err := cfGet(ctx, token, cfAPIBase+"/zones?name="+url.QueryEscape(domain), &res); err != nil {
		return "", err
	}
	if !res.Success {
		return "", cfErr(res.Errors)
	}
	want := normalizeDomain(domain)
	for _, z := range res.Result {
		if normalizeDomain(z.Name) == want {
			return z.ID, nil
		}
	}
	return "", nil
}

func cfRecord(ctx context.Context, token, zoneID, name string) (*cfDNSRecord, error) {
	u := fmt.Sprintf("%s/zones/%s/dns_records?type=CNAME&name=%s", cfAPIBase, url.PathEscape(zoneID), url.QueryEscape(name))
	var res cfDNSResponse
	if err := cfGet(ctx, token, u, &res); err != nil {
		return nil, err
	}
	if !res.Success {
		return nil, cfErr(res.Errors)
	}
	want := normalizeDomain(name)
	for i := range res.Result {
		if normalizeDomain(res.Result[i].Name) == want {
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

	resp, err := cfHTTPClient.Do(req)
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
