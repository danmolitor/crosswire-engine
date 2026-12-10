package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// TLSProbeState is the raw observation from a live, unauthenticated TLS
// handshake to host:443 with SNI = host.
//
// Inconclusive network/dial errors are returned as Go errors (yielding UNKNOWN),
// whereas a TCP-connected TLS protocol failure sets HandshakeErr (yielding FAIL).
type TLSProbeState struct {
	Host         string               `json:"host"`
	PeerCerts    []*x509.Certificate  `json:"-"`
	HandshakeErr string               `json:"handshake_err,omitempty"`
	ObservedAt   time.Time            `json:"observed_at"`
}

// ProbeTLS connects to host:443 with SNI=host and captures the server's
// presented certificate chain without trusting it yet (so the contract can
// evaluate the chain with x509.Certificate.Verify and distinguish exact failure
// modes).
//
// Returns a non-nil error ONLY for inconclusive network errors (DNS failure,
// TCP dial timeout/refused, context cancellation) so the contract maps those
// to UNKNOWN rather than false-failing when offline.
func ProbeTLS(ctx context.Context, host string) (TLSProbeState, error) {
	host = normalizeDomain(host)
	st := TLSProbeState{Host: host, ObservedAt: time.Now().UTC()}
	if host == "" {
		return st, errors.New("empty TLS host")
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	addr := net.JoinHostPort(host, "443")
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return st, fmt.Errorf("tcp dial %s failed: %w", addr, err)
	}
	defer rawConn.Close()

	// Capture peer certificates via HandshakeContext; verification against the
	// trust store + hostname happens explicitly in the pure contract function.
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // verified explicitly via x509.Certificate.Verify
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		if isInconclusiveNetErr(ctx, err) {
			return st, fmt.Errorf("tls handshake timeout/network error on %s: %w", addr, err)
		}
		st.HandshakeErr = err.Error()
		return st, nil
	}
	defer tlsConn.Close()

	state := tlsConn.ConnectionState()
	st.PeerCerts = state.PeerCertificates
	return st, nil
}

// isInconclusiveNetErr distinguishes timeouts / cancellations from definitive
// TLS protocol failures (record header error, TLS alert, unexpected EOF from
// non-TLS port).
func isInconclusiveNetErr(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	// Definitive TLS protocol errors:
	var recErr tls.RecordHeaderError
	if errors.As(err, &recErr) {
		return false
	}
	var alertErr tls.AlertError
	if errors.As(err, &alertErr) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return false
	}
	// Other errors after TCP connect (e.g. "tls: ..." protocol messages) are
	// definitive TLS handshake failures unless clearly transport-level.
	if strings.Contains(err.Error(), "tls:") || strings.Contains(err.Error(), "remote error:") {
		return false
	}
	return true
}
