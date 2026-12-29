// Package node implements the Flame node agent: it polls the panel for its
// desired configuration and reconciles sing-box, WireGuard, SSTP, local speed
// shapers, certificates and traffic accounting.
package node

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"flame/internal/config"
	"flame/internal/protocol"
	"flame/internal/store"
	"flame/internal/version"
)

const (
	certRetryInterval = 25 * time.Second
	reportTimeout     = 45 * time.Second
)

// Agent is the node-side daemon.
type Agent struct {
	cfg    config.Node
	client *http.Client
	logger *log.Logger

	shapers *shaperManager
	wg      *wgManager
	sstp    *sstpManager
	certs   *certManager
	core    *coreProcess
	stats   *v2rayStats
	acc     *usageAccumulator

	mu              sync.Mutex
	state           *protocol.DesiredState
	appliedRevision string
	certRetry       bool
	certRetryRev    string
	lastCertTry     time.Time
	skipped         []string
	coreVer         string
	wgVer           string
	lastApplyErr    string
	applyErrRev     string
	logThrottle     map[string]time.Time
}

// New creates a node agent from configuration.
func New(cfg config.Node) (*Agent, error) {
	if cfg.PanelURL == "" {
		return nil, errors.New("FLAME_PANEL_URL is required")
	}
	if cfg.Token == "" {
		return nil, errors.New("FLAME_NODE_TOKEN is required")
	}
	if cfg.PollInterval < 2*time.Second {
		cfg.PollInterval = 2 * time.Second
	}
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return nil, err
	}
	logDir := filepath.Join(cfg.DataDir, "logs")
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: cfg.Insecure}, //nolint:gosec // explicit opt-in via FLAME_NODE_INSECURE
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 4,
	}
	client := &http.Client{Transport: tr, Timeout: 90 * time.Second}
	a := &Agent{
		cfg:         cfg,
		client:      client,
		logger:      log.New(os.Stderr, "[flame-node] ", log.LstdFlags),
		shapers:     newShaperManager(),
		wg:          newWGManager(nil, cfg.WgBin, cfg.IPBin, filepath.Join(cfg.DataDir, "wg")),
		sstp:        newSSTPManager(cfg.SSTPBin, cfg.PPPDPeerFile, logDir),
		certs:       newCertManager(cfg, client),
		core:        newCoreProcess(cfg.SingBoxBin, cfg.DataDir, logDir),
		acc:         newUsageAccumulator(),
		logThrottle: map[string]time.Time{},
	}
	if cfg.V2RayAddr != "" {
		a.stats = newV2RayStats(cfg.V2RayAddr)
	}
	return a, nil
}

// logEvery logs a message at most once per interval for the same key.
func (a *Agent) logEvery(key string, interval time.Duration, format string, args ...any) {
	now := time.Now()
	if t, ok := a.logThrottle[key]; ok && now.Sub(t) < interval {
		return
	}
	a.logThrottle[key] = now
	a.logger.Printf(format, args...)
}

// Run is the main agent loop; it blocks until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	a.logger.Printf("Flame node agent %s starting (panel %s, poll every %s)", version.Version, a.cfg.PanelURL, a.cfg.PollInterval)
	// Query core versions once up front so the first report already carries them.
	a.coreVer = coreVersion(ctx, a.cfg.SingBoxBin)
	a.wgVer = firstLine(runQuiet(ctx, a.cfg.WgBin, "--version"))

	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			a.shutdown()
			return nil
		case <-timer.C:
			if err := a.Step(ctx); err != nil {
				a.logEvery("step", 15*time.Second, "sync error: %v", err)
			}
			timer.Reset(a.cfg.PollInterval)
		}
	}
}

func (a *Agent) shutdown() {
	a.logger.Printf("shutting down node agent")
	a.core.Stop()
	a.shapers.stopAll()
}

// Step performs one poll: fetch desired state, apply if changed, report usage.
func (a *Agent) Step(ctx context.Context) error {
	state, err := a.fetchState(ctx)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.state = state
	prevRev := a.appliedRevision
	a.mu.Unlock()

	needApply := state.Revision != prevRev
	if !needApply {
		if !a.core.Alive() {
			needApply = true
		} else if a.certRetry && a.certRetryRev == state.Revision && time.Since(a.lastCertTry) >= certRetryInterval {
			needApply = true
		}
	}
	if needApply {
		if err := a.apply(ctx, state); err != nil {
			a.logEvery("apply", 10*time.Second, "apply revision %s failed: %v", state.Revision, err)
		} else {
			a.logger.Printf("applied revision %s (inbounds=%d clients=%d)", state.Revision, len(state.Inbounds), len(state.Clients))
		}
	}

	if err := a.report(ctx, state); err != nil {
		a.logEvery("report", 15*time.Second, "report failed: %v", err)
		return nil // config poll succeeded; do not spam the step error
	}
	return nil
}

func (a *Agent) apply(ctx context.Context, state *protocol.DesiredState) error {
	certFile, keyFile, hasCert := a.certs.Ensure(ctx, state.Node.Address, state.Settings.ACMEEmail)
	a.mu.Lock()
	a.lastCertTry = time.Now()
	a.mu.Unlock()

	profiles := protocol.ComputeShaperProfiles(*state)
	shapers, _, err := a.shapers.sync(profiles)
	if err != nil {
		a.setApplyErr(state.Revision, err)
		return fmt.Errorf("shapers: %w", err)
	}
	render, err := protocol.RenderServer(*state, protocol.ServerRenderOptions{
		ClashAddr: a.cfg.ClashAddr,
		V2RayAddr: a.cfg.V2RayAddr,
		HasCert:   hasCert,
		CertFile:  certFile,
		KeyFile:   keyFile,
		Shapers:   shapers,
	})
	if err != nil {
		a.setApplyErr(state.Revision, err)
		return fmt.Errorf("render sing-box config: %w", err)
	}
	if _, err := a.core.Apply(render.Hash, render.JSON, render.Ports); err != nil {
		// Config was written; retry is driven by the process liveness check.
		a.setApplyErr(state.Revision, err)
		a.mu.Lock()
		a.appliedRevision = state.Revision
		a.certRetryRev = state.Revision
		a.certRetry = true
		a.mu.Unlock()
		return fmt.Errorf("start sing-box: %w", err)
	}

	skipped := append([]string{}, render.Skipped...)

	// WireGuard (kernel + wg CLI).
	if !a.cfg.NoWireGuard {
		if hasProto(state, protocol.ProtoWireGuard) {
			if err := a.wg.Sync(ctx, *state); err != nil {
				a.logEvery("wg", 30*time.Second, "wireguard sync: %v", err)
			}
		}
	}
	// SSTP (external sstpd).
	if !a.cfg.NoSSTP && hasProto(state, protocol.ProtoSSTP) {
		sstpSkipped, err := a.sstp.Sync(ctx, *state, certFile, keyFile, hasCert)
		skipped = append(skipped, sstpSkipped...)
		if err != nil {
			a.logEvery("sstp", 30*time.Second, "sstp sync: %v", err)
		}
	}

	a.mu.Lock()
	a.appliedRevision = state.Revision
	a.skipped = skipped
	a.certRetry = len(skipped) > 0
	a.certRetryRev = state.Revision
	a.lastApplyErr = ""
	a.applyErrRev = ""
	a.mu.Unlock()
	return nil
}

func hasProto(state *protocol.DesiredState, proto string) bool {
	for _, in := range state.Inbounds {
		if in.Protocol == proto {
			return true
		}
	}
	return false
}

func (a *Agent) setApplyErr(rev string, err error) {
	a.mu.Lock()
	a.applyErrRev = rev
	a.lastApplyErr = err.Error()
	a.mu.Unlock()
}

// ---------- panel HTTP ----------

func (a *Agent) endpoint(path string) string {
	return strings.TrimRight(a.cfg.PanelURL, "/") + path
}

func (a *Agent) fetchState(ctx context.Context) (*protocol.DesiredState, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.endpoint("/api/v1/agent/config"), nil)
	if err != nil {
		return nil, err
	}
	a.setAgentHeaders(req)
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch config: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch config: panel returned %s", panelError(resp.StatusCode, body))
	}
	var state protocol.DesiredState
	if err := json.Unmarshal(body, &state); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	if state.Revision == "" {
		return nil, errors.New("panel returned a config without revision")
	}
	return &state, nil
}

func (a *Agent) setAgentHeaders(req *http.Request) {
	req.Header.Set("Authorization", "Bearer "+a.cfg.Token)
	req.Header.Set("X-Requested-With", "flame")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "flame-node/"+version.Version)
}

func panelError(status int, body []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && e.Error != "" {
		return fmt.Sprintf("%d: %s", status, e.Error)
	}
	return fmt.Sprintf("http status %d", status)
}

func (a *Agent) report(ctx context.Context, state *protocol.DesiredState) error {
	// Sample sing-box user counters (the query resets them atomically).
	if a.stats != nil && a.cfg.V2RayAddr != "" && a.core.Alive() {
		qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		stats, err := a.stats.queryStats(qctx)
		cancel()
		if err != nil {
			a.logEvery("stats", 30*time.Second, "v2ray stats query failed: %v", err)
		} else {
			a.acc.add(ParseUserCounters(stats))
		}
	}
	// Sample WireGuard peer counters.
	if !a.cfg.NoWireGuard && hasProto(state, protocol.ProtoWireGuard) {
		a.acc.add(a.wg.CollectUsage(ctx, *state))
	}

	a.mu.Lock()
	report := store.NodeReport{
		Version:         version.Version,
		AppliedRevision: a.appliedRevision,
		Message:         a.buildMessageLocked(state),
	}
	skipped := append([]string{}, a.skipped...)
	_ = skipped
	a.mu.Unlock()
	report.Cores = a.collectCores(state)

	deltas := a.acc.snapshot()
	report.Usage = make([]store.UsageReport, 0, len(deltas))
	for _, d := range deltas {
		report.Usage = append(report.Usage, store.UsageReport{Email: d.Email, Up: d.Up, Down: d.Down})
	}

	payload, err := json.Marshal(report)
	if err != nil {
		return err
	}
	rctx, cancel := context.WithTimeout(ctx, reportTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, a.endpoint("/api/v1/agent/report"), bytes.NewReader(payload))
	if err != nil {
		a.acc.restore(deltas)
		return err
	}
	a.setAgentHeaders(req)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		a.acc.restore(deltas)
		return fmt.Errorf("send report: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		a.acc.restore(deltas)
		return fmt.Errorf("send report: panel returned %s", panelError(resp.StatusCode, body))
	}
	return nil
}

func (a *Agent) buildMessageLocked(state *protocol.DesiredState) string {
	parts := []string{}
	if a.applyErrRev == state.Revision && a.lastApplyErr != "" {
		parts = append(parts, "last apply error: "+a.lastApplyErr)
	}
	if len(a.skipped) > 0 {
		parts = append(parts, "skipped: "+strings.Join(a.skipped, "; "))
	}
	if e := a.certs.LastError(); e != "" {
		parts = append(parts, "certificate: "+e)
	}
	msg := strings.Join(parts, " | ")
	if len(msg) > 900 {
		msg = msg[:900] + "..."
	}
	return msg
}

func (a *Agent) collectCores(state *protocol.DesiredState) []store.CoreStatus {
	cores := []store.CoreStatus{}
	sbRun, sbErr, ports, _ := a.core.Status()
	cores = append(cores, store.CoreStatus{
		Name: "sing-box", Running: sbRun, Version: a.coreVer, Error: sbErr, Ports: ports,
	})
	if !a.cfg.NoWireGuard && hasProto(state, protocol.ProtoWireGuard) {
		run, errMsg, _ := a.wg.Status()
		cores = append(cores, store.CoreStatus{Name: "wireguard", Running: run, Version: a.wgVer, Error: errMsg})
	}
	if !a.cfg.NoSSTP && hasProto(state, protocol.ProtoSSTP) {
		run, errMsg, _ := a.sstp.Status()
		cores = append(cores, store.CoreStatus{Name: "sstp", Running: run, Error: errMsg})
	}
	return cores
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}

func runQuiet(ctx context.Context, name string, args ...string) string {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, _ := execRun(cctx, "", name, args...)
	return out
}
