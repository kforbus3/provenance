package proxmox

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// client talks to the Proxmox VE API with an API token. Read-only by design:
// every call here is a GET, and the token it is documented to use carries the
// PVEAuditor role, which cannot change anything.
type client struct {
	base  string // https://host:8006/api2/json
	auth  string // PVEAPIToken=user@realm!name=secret
	httpc *http.Client
}

// normaliseFingerprint turns "A1:B6:…" or "a1b6…" into lowercase hex.
func normaliseFingerprint(fp string) string {
	return strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(strings.TrimSpace(fp)))
}

// newClient builds a client. A Proxmox node serves a self-signed certificate by
// default, so a pinned SHA-256 fingerprint is accepted in place of a CA chain:
// the connection is then trusted only if the leaf certificate is exactly that
// one -- stricter than a CA, not looser. Without a pin the system roots apply.
func newClient(apiURL, tokenID, secret, fingerprint string, timeout time.Duration) (*client, error) {
	u, err := url.Parse(strings.TrimSpace(apiURL))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("the API URL must be https://host:8006")
	}
	if !strings.Contains(tokenID, "@") || !strings.Contains(tokenID, "!") {
		return nil, fmt.Errorf("the token ID looks like user@realm!name")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if pin := normaliseFingerprint(fingerprint); pin != "" {
		tlsCfg.InsecureSkipVerify = true //nolint:gosec // replaced by the exact-certificate pin below
		// VerifyConnection, not VerifyPeerCertificate: it runs on every
		// connection, including a resumed session, which VerifyPeerCertificate
		// does not see -- a resumed session would otherwise skip the pin.
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("the server presented no certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if got := hex.EncodeToString(sum[:]); got != pin {
				return fmt.Errorf("the server's certificate fingerprint %s does not match the pinned one", got)
			}
			return nil
		}
	}
	tr := &http.Transport{
		TLSClientConfig:     tlsCfg,
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConnsPerHost: 4,
	}
	base := strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/")
	if !strings.HasSuffix(base, "/api2/json") {
		base += "/api2/json"
	}
	return &client{base: base, auth: "PVEAPIToken=" + tokenID + "=" + secret,
		httpc: &http.Client{Transport: tr, Timeout: timeout}}, nil
}

// get fetches path and decodes the "data" member of the response into out.
func (c *client) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", c.auth)
	resp, err := c.httpc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			return fmt.Errorf("%s: the API token was refused (401)", path)
		case http.StatusForbidden:
			return fmt.Errorf("%s: the token lacks a privilege for this (403) — give it the PVEAuditor role on /", path)
		}
		return fmt.Errorf("%s: %s %s", path, resp.Status, msg)
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(env.Data, out)
}

// FetchFingerprint connects to apiURL without verifying it and returns the SHA-256
// fingerprint of the certificate it presents, so an operator can compare it with
// `pvenode cert info` on the node before pinning it. Nothing is trusted here.
func FetchFingerprint(ctx context.Context, apiURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(apiURL))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", fmt.Errorf("the API URL must be https://host:8006")
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "8006")
	}
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second},
		Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}} //nolint:gosec // read-only probe; the result is shown to a person to confirm
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", fmt.Errorf("the server presented no certificate")
	}
	sum := sha256.Sum256(certs[0].Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":"), nil
}
