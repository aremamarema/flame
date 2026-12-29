package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"flame/internal/config"
	"flame/internal/store"
)

// TLSManager owns the panel's certificates: Let's Encrypt via autocert (HTTP-01)
// or a static certificate pair. It also hands out certificates to nodes for
// their own TLS-terminating inbounds.
type TLSManager struct {
	cfg     config.Panel
	store   *store.Store
	acme    *autocert.Manager
	static  *tls.Certificate
	extra   map[string]bool
	mu      sync.Mutex
	issuing map[string]bool
	lastErr map[string]string
}

// NewTLSManager builds a TLS manager from panel configuration.
func NewTLSManager(cfg config.Panel, st *store.Store) (*TLSManager, error) {
	m := &TLSManager{cfg: cfg, store: st, extra: map[string]bool{}, issuing: map[string]bool{}, lastErr: map[string]string{}}
	for _, h := range []string{cfg.DefaultDomain, cfg.DefaultSub, cfg.DefaultNode} {
		if h = store.NormalizeHostname(h); h != "" {
			m.extra[h] = true
		}
	}
	if cfg.SSLCert != "" && cfg.SSLKey != "" {
		cert, err := tls.LoadX509KeyPair(cfg.SSLCert, cfg.SSLKey)
		if err != nil {
			return nil, fmt.Errorf("load static certificate: %w", err)
		}
		m.static = &cert
	}
	if cfg.ACME {
		cacheDir := filepath.Join(cfg.DataDir, "certs")
		mgr := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			Cache:      autocert.DirCache(cacheDir),
			Email:      cfg.ACMEEmail,
			HostPolicy: m.hostPolicy,
		}
		if cfg.Staging {
			// Let's Encrypt staging directory (no public rate limits, untrusted certs).
			mgr.Client = &acme.Client{DirectoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory", UserAgent: "flame-panel"}
		}
		m.acme = mgr
	}
	return m, nil
}

// Enabled reports whether the panel serves HTTPS.
func (m *TLSManager) Enabled() bool {
	return m != nil && (m.acme != nil || m.static != nil)
}

func (m *TLSManager) hostAllowed(host string) bool {
	host = store.NormalizeHostname(host)
	if host == "" {
		return false
	}
	if m.extra[host] {
		return true
	}
	for _, h := range m.store.TLSHostnames() {
		if h == host {
			return true
		}
	}
	return false
}

func (m *TLSManager) hostPolicy(ctx context.Context, host string) error {
	if m.hostAllowed(host) {
		return nil
	}
	return fmt.Errorf("host %q is not allowed", host)
}

// CanIssue reports whether the panel is allowed to obtain a certificate for host.
func (m *TLSManager) CanIssue(host string) bool {
	if !m.Enabled() {
		return false
	}
	return m.hostAllowed(host)
}

// GetCertificate implements tls.Config.GetCertificate.
func (m *TLSManager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host := store.NormalizeHostname(hello.ServerName)
	if host == "" {
		return nil, errors.New("missing SNI")
	}
	if !m.hostAllowed(host) {
		return nil, fmt.Errorf("host %q is not configured for the panel", host)
	}
	if m.static != nil {
		return m.static, nil
	}
	if m.acme == nil {
		return nil, errors.New("TLS is not configured")
	}
	return m.acme.GetCertificate(hello)
}

// CertPEM returns the certificate chain and private key (PEM) for domain.
func (m *TLSManager) CertPEM(domain string) (certPEM, keyPEM []byte, notAfter time.Time, err error) {
	domain = store.NormalizeHostname(domain)
	if !m.CanIssue(domain) {
		return nil, nil, notAfter, fmt.Errorf("domain %q is not allowed for certificate issuance", domain)
	}
	cert, err := m.GetCertificate(&tls.ClientHelloInfo{ServerName: domain})
	if err != nil {
		return nil, nil, notAfter, err
	}
	if len(cert.Certificate) == 0 {
		return nil, nil, notAfter, errors.New("empty certificate")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, nil, notAfter, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		return nil, nil, notAfter, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	for _, extra := range cert.Certificate[1:] {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: extra})...)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, leaf.NotAfter, nil
}

// TLSConfig returns a server TLS configuration using this manager.
func (m *TLSManager) TLSConfig() *tls.Config {
	return &tls.Config{
		GetCertificate: m.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1"},
		MinVersion:     tls.VersionTLS12,
	}
}

// HTTPHandler returns the :80 handler: ACME HTTP-01 challenges plus redirects.
func (m *TLSManager) HTTPHandler(httpsPort string) http.Handler {
	redirect := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := requestHost(r)
		if host == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		target := "https://" + host
		if httpsPort != "" && httpsPort != "443" {
			target += ":" + httpsPort
		}
		target += r.URL.RequestURI()
		http.Redirect(w, r, target, http.StatusMovedPermanently)
	})
	if m != nil && m.acme != nil {
		return m.acme.HTTPHandler(redirect)
	}
	return redirect
}

// SelfSignedCert generates a self-signed certificate (used by tests and dev).
func SelfSignedCert(hosts ...string) (certPEM, keyPEM []byte, err error) {
	if len(hosts) == 0 {
		hosts = []string{"localhost"}
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: hosts[0], Organization: []string{"Flame Dev"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour * 365),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     hosts,
		IsCA:         true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}
