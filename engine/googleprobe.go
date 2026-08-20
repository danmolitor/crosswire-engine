package engine

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// The Google side of CALLBACK_REGISTERED. Google exposes no API to read a
// client's registered redirect URIs, but its live /oauth2/authorize endpoint
// will VALIDATE a specific redirect_uri, unauthenticated, before any login: it
// serves the sign-in page if the redirect_uri is registered, or a
// redirect_uri_mismatch error page if it isn't. This probe replays exactly the
// anonymous request Cognito's "Sign in with Google" button makes and classifies
// the response.
//
// This is a PROBE, not a documented read API — see the CALLBACK_REGISTERED
// contract docs for the fragility this implies. It is still read-only: nothing
// on Google's or Cognito's side is created, modified, or authenticated.

const (
	googleAuthorizeEndpoint = "https://accounts.google.com/o/oauth2/v2/auth"
	// A browser-like UA — Google serves different content to unknown clients.
	probeUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
)

// GoogleProbeState is the classified result of probing Google's authorize
// endpoint. Exactly one of Registered / NotRegistered / Inconclusive is true.
type GoogleProbeState struct {
	ClientID      string `json:"client_id"`
	RedirectURI   string `json:"redirect_uri"`
	Registered    bool   `json:"registered"`     // Google served the sign-in page
	NotRegistered bool   `json:"not_registered"` // Google returned redirect_uri_mismatch
	Inconclusive  bool   `json:"inconclusive"`   // neither known pattern matched
	Status        int    `json:"status"`
	FinalURL      string `json:"final_url"`
	Marker        string `json:"marker"` // what classified it
}

var titleRe = regexp.MustCompile(`(?i)<title>([^<]*)</title>`)

// ProbeGoogleRedirect sends the anonymous authorize request and classifies the
// response using markers derived empirically from real Google responses:
//
//   - not-registered: final URL is …/signin/oauth/error, or body contains
//     "redirect_uri_mismatch".
//   - registered: final URL is …/signin/identifier (the real sign-in page).
//   - otherwise inconclusive (never coerced to registered).
//
// A returned error means the request never completed (network/timeout) — the
// contract turns that into UNKNOWN.
func ProbeGoogleRedirect(ctx context.Context, clientID, redirectURI string) (GoogleProbeState, error) {
	st := GoogleProbeState{ClientID: clientID, RedirectURI: redirectURI}

	q := url.Values{}
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("response_type", "code")
	q.Set("scope", "openid email profile")
	q.Set("state", "crosswire-probe")
	reqURL := googleAuthorizeEndpoint + "?" + q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return st, err
	}
	req.Header.Set("User-Agent", probeUserAgent)

	resp, err := http.DefaultClient.Do(req) // follows redirects
	if err != nil {
		return st, fmt.Errorf("probe request to Google failed: %w", err)
	}
	defer resp.Body.Close()

	st.Status = resp.StatusCode
	if resp.Request != nil && resp.Request.URL != nil {
		st.FinalURL = resp.Request.URL.String()
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // 1MB is plenty for markers
	bodyStr := string(body)

	switch {
	case strings.Contains(st.FinalURL, "signin/oauth/error") || strings.Contains(bodyStr, "redirect_uri_mismatch"):
		st.NotRegistered = true
		st.Marker = "redirect_uri_mismatch"
	case strings.Contains(st.FinalURL, "signin/identifier"):
		st.Registered = true
		st.Marker = "signin/identifier"
	default:
		st.Inconclusive = true
		title := ""
		if m := titleRe.FindStringSubmatch(bodyStr); len(m) == 2 {
			title = strings.TrimSpace(m[1])
		}
		st.Marker = fmt.Sprintf("unrecognized (status %d, title %q)", st.Status, title)
	}
	return st, nil
}
