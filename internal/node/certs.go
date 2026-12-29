package node

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"flame/internal/config"
)

// certManager makes sure the node has a valid TLS certificate for its domain.
// The certificate either comes from the panel (which holds the ACME account
// and serves HTTP-01 for all configured domains) or, for standalone node-only
// installs, is obtained directly through autocert.
type certManager struct {
	cfg    config.Node
	client *http.Client
	dir    string

	mu           sync.Mutex
	acme         *autocert.Manager
	acmeDomain   string
	acmeServer   *http.Server
	lastErr      string
	lastFetched  time.Time
	cachedDomain string
}

func newCertManager(cfg config.Node, client *http.Client) *certManager {
	return &certManager{cfg: cfg, client: client, dir: filepath.Join(cfg.DataDir, "certs")}
}

// CertPaths returns the paths where the node certificate is materialized.
func (m *certManager) CertPaths() (certFile, keyFile string) {
	return filepath.Join(m.dir, "cert.pem"), filepath.Join(m.dir, "key.pem")
}

// LastError returns the most recent certificate error.
func (m *certManager) LastError() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastErr
}

// Ensure returns valid certificate file paths for the node domain. ok is false
// when no valid certificate could be obtained (TLS inbounds are then skipped).
func (m *certManager) Ensure(ctx context.Context, nodeDomain, acmeEmail string) (certFile, keyFile string, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	certFile, keyFile = m.CertPaths()
	domain := m.cfg.CertDomain
	if domain == "" {
		domain = nodeDomain
	}
	if domain == "" {
		m.lastErr = "node domain is not known yet"
		return certFile, keyFile, false
	}

	existingOK, expiring := validCertFiles(certFile, keyFile, domain)
	if existingOK && !expiring {
		m.lastErr = ""
		return certFile, keyFile, true
	}

	var err error
	if m.cfg.ACME {
		err = m.ensureOwnACME(ctx, domain, acmeEmail)
	} else {
		err = m.fetchFromPanel(ctx, domain)
	}
	if err != nil {
		m.lastErr = err.Error()
		if existingOK {
			// Keep using the still-valid certificate while retrying.
			return certFile, keyFile, true
		}
		return certFile, keyFile, false
	}
	m.lastErr = ""
	return certFile, keyFile, true
}

// validCertFiles checks that the files hold a currently valid certificate for
// domain and reports whether it expires within the renewal window.
func validCertFiles(certFile, keyFile, domain string) (ok bool, expiring bool) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil || len(cert.Certificate) == 0 {
		return false, false
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return false, false
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return false, false
	}
	if err := leaf.VerifyHostname(domain); err != nil {
		return false, false
	}
	return true, leaf.NotAfter.Sub(now) < 10*24*time.Hour
}

func (m *certManager) ensureOwnACME(_ context.Context, domain, email string) error {
	if email == "" {
		email = "admin@" + domain
	}
	if m.acme == nil || m.acmeDomain != domain {
		if m.acmeServer != nil {
			_ = m.acmeServer.Close()
			m.acmeServer = nil
		}
		hostPolicy := func(_ context.Context, host string) error {
			if strings.EqualFold(host, domain) {
				return nil
			}
			return fmt.Errorf("host %q is not allowed", host)
		}
		mgr := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			Cache:      autocert.DirCache(filepath.Join(m.dir, "acme")),
			Email:      email,
			HostPolicy: hostPolicy,
		}
		m.acme = mgr
		m.acmeDomain = domain
		if m.cfg.ACMEPort != "" && m.cfg.ACMEPort != "off" {
			srv := &http.Server{
				Addr:              m.cfg.ACMEPort,
				Handler:           mgr.HTTPHandler(nil),
				ReadHeaderTimeout: 15 * time.Second,
			}
			m.acmeServer = srv
			go func() {
				if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
					log.Printf("node acme http-01 listener on %s failed: %v", srv.Addr, err)
				}
			}()
		}
	}
	cert, err := m.acme.GetCertificate(&tls.ClientHelloInfo{ServerName: domain})
	if err != nil {
		return fmt.Errorf("acme issuance for %s: %w", domain, err)
	}
	certFile, keyFile := m.CertPaths()
	return writeCertFiles(certFile, keyFile, cert)
}

func (m *certManager) fetchFromPanel(ctx context.Context, domain string) error {
	if m.cfg.PanelURL == "" {
		return fmt.Errorf("panel URL is not configured")
	}
	if m.cfg.Token == "" {
		return fmt.Errorf("node token is not configured")
	}
	endpoint := strings.TrimRight(m.cfg.PanelURL, "/") + "/api/v1/agent/cert?domain=" + url.QueryEscape(domain)
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+m.cfg.Token)
	req.Header.Set("Accept", "application/json")
	resp, err := m.client.Do(req)
	if err != nil {
		return fmt.Errorf("request certificate from panel: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &e)
		if e.Error != "" {
			return fmt.Errorf("panel certificate endpoint: %s", e.Error)
		}
		return fmt.Errorf("panel certificate endpoint: http status %d", resp.StatusCode)
	}
	var out struct {
		Domain   string `json:"domain"`
		CertPEM  string `json:"cert_pem"`
		KeyPEM   string `json:"key_pem"`
		NotAfter string `json:"not_after"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return fmt.Errorf("decode certificate response: %w", err)
	}
	if out.CertPEM == "" || out.KeyPEM == "" {
		return fmt.Errorf("panel returned an empty certificate")
	}
	if _, err := tls.X509KeyPair([]byte(out.CertPEM), []byte(out.KeyPEM)); err != nil {
		return fmt.Errorf("panel returned an invalid certificate: %w", err)
	}
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return err
	}
	certFile, keyFile := m.CertPaths()
	if err := writeFileAtomic(certFile, []byte(out.CertPEM), 0o644); err != nil {
		return err
	}
	return writeFileAtomic(keyFile, []byte(out.KeyPEM), 0o600)
}

func writeCertFiles(certFile, keyFile string, cert *tls.Certificate) error {
	certPEM, keyPEM, err := certificateToPEM(cert)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(certFile), 0o700); err != nil {
		return err
	}
	if err := writeFileAtomic(certFile, certPEM, 0o644); err != nil {
		return err
	}
	return writeFileAtomic(keyFile, keyPEM, 0o600)
}

func certificateToPEM(cert *tls.Certificate) (certPEM, keyPEM []byte, err error) {
	if cert == nil || len(cert.Certificate) == 0 {
		return nil, nil, fmt.Errorf("empty certificate")
	}
	for _, der := range cert.Certificate {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		return nil, nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}
