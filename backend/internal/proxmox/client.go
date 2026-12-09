package proxmox

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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

// newClient builds a client. A Proxmox node's certificate is issued by its
// cluster's own CA (/etc/pve/pve-root-ca.pem), which no system trusts; given
// that CA, the connection is verified normally -- chain and host name -- and
// trusts nothing else. Without it the system roots apply (a node with a
// certificate from a public CA, or behind a proxy that has one).
func newClient(apiURL, tokenID, secret, caPEM string, timeout time.Duration) (*client, error) {
	u, err := url.Parse(strings.TrimSpace(apiURL))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("the API URL must be https://host:8006")
	}
	if !strings.Contains(tokenID, "@") || !strings.Contains(tokenID, "!") {
		return nil, fmt.Errorf("the token ID looks like user@realm!name")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(caPEM) != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(caPEM)) {
			return nil, fmt.Errorf("the CA certificate is not PEM (paste the contents of /etc/pve/pve-root-ca.pem)")
		}
		tlsCfg.RootCAs = pool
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
