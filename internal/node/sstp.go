package node

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"flame/internal/protocol"
)

// sstpManager runs one `sstpd` (PyPI sstp-server) process per SSTP inbound and
// keeps /etc/ppp/chap-secrets in sync with the active clients. SSTP is not
// handled by sing-box; traffic accounting and speed limits do not apply.
type sstpManager struct {
	bin         string
	peerFile    string
	optionsFile string
	logDir      string

	mu      sync.Mutex
	procs   map[int64]*sstpProc
	lastErr string
}

type sstpProc struct {
	cmd     *exec.Cmd
	cancel  context.CancelFunc
	sig     string
	running bool
	err     string
}

func newSSTPManager(bin, peerFile, logDir string) *sstpManager {
	return &sstpManager{
		bin:         bin,
		peerFile:    peerFile,
		optionsFile: filepath.Join(filepath.Dir(peerFile), "options.sstpd"),
		logDir:      logDir,
		procs:       map[int64]*sstpProc{},
	}
}

const (
	sstpBeginMarker = "# BEGIN flame (managed automatically, do not edit this block)"
	sstpEndMarker   = "# END flame"
)

// Sync reconciles SSTP processes and PPP credentials with the desired state.
func (m *sstpManager) Sync(ctx context.Context, state protocol.DesiredState, certFile, keyFile string, hasCert bool) (skipped []string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	desired := map[int64]bool{}
	var firstErr error
	missingCert := false
	for _, in := range state.Inbounds {
		if in.Protocol != protocol.ProtoSSTP {
			continue
		}
		desired[in.ID] = true
		if !hasCert || certFile == "" || keyFile == "" {
			skipped = append(skipped, in.Tag+": certificate is not available yet")
			missingCert = true
			continue
		}
		if err := m.syncInbound(ctx, state, in, certFile, keyFile); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for id, p := range m.procs {
		if !desired[id] {
			p.stop()
			delete(m.procs, id)
		}
	}

	// Update PPP credentials only when at least one SSTP inbound is desired.
	if len(desired) > 0 && firstErr == nil {
		if err := m.writeChapSecrets(state); err != nil && !missingCert {
			firstErr = err
		}
		if err := m.ensureOptionsFile(); err != nil && !missingCert {
			firstErr = err
		}
	}
	if firstErr != nil {
		m.lastErr = firstErr.Error()
	} else {
		m.lastErr = ""
	}
	return skipped, firstErr
}

func (m *sstpManager) syncInbound(ctx context.Context, state protocol.DesiredState, in protocol.InboundSpec, certFile, keyFile string) error {
	local, pool, _ := protocol.SSTPAddresses(in.ID, 0)
	sig := fmt.Sprintf("%d|%s|%s|%s|%s", in.ListenPort, certFile, keyFile, local, pool)
	if p, ok := m.procs[in.ID]; ok && p.sig == sig && p.alive() {
		return nil
	}
	if p, ok := m.procs[in.ID]; ok {
		p.stop()
		delete(m.procs, in.ID)
	}
	p, err := m.start(in, sig, certFile, keyFile, local, pool)
	if err != nil {
		return err
	}
	m.procs[in.ID] = p
	return nil
}

func (p *sstpProc) alive() bool {
	if p.cmd == nil || p.cmd.Process == nil {
		return false
	}
	return p.running
}

func (p *sstpProc) stop() {
	if p.cancel != nil {
		p.cancel()
	}
	deadline := time.Now().Add(3 * time.Second)
	for p.running && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if p.cmd != nil && p.cmd.Process != nil && p.running {
		_ = p.cmd.Process.Kill()
	}
}

func (m *sstpManager) start(in protocol.InboundSpec, sig, certFile, keyFile, local, pool string) (*sstpProc, error) {
	if err := os.MkdirAll(m.logDir, 0o750); err != nil {
		return nil, err
	}
	logPath := filepath.Join(m.logDir, fmt.Sprintf("sstpd-%d.log", in.ID))
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(runCtx, m.bin,
		"-p", strconv.Itoa(in.ListenPort),
		"-c", certFile,
		"-k", keyFile,
		"--local", local,
		"--remote", pool,
	)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		cancel()
		_ = logFile.Close()
		return nil, fmt.Errorf("start sstpd on port %d: %w", in.ListenPort, err)
	}
	p := &sstpProc{cmd: cmd, cancel: cancel, sig: sig, running: true}
	go func() {
		err := cmd.Wait()
		_ = logFile.Close()
		p.running = false
		if err != nil && runCtx.Err() == nil {
			p.err = err.Error()
		}
	}()
	return p, nil
}

// writeChapSecrets rewrites chap-secrets preserving any lines outside the
// Flame-managed block.
func (m *sstpManager) writeChapSecrets(state protocol.DesiredState) error {
	var b strings.Builder
	if existing, err := os.ReadFile(m.peerFile); err == nil {
		managed := false
		for _, line := range strings.Split(string(existing), "\n") {
			trim := strings.TrimSpace(line)
			if trim == sstpBeginMarker {
				managed = true
				continue
			}
			if trim == sstpEndMarker {
				managed = false
				continue
			}
			if managed {
				continue
			}
			if trim != "" {
				b.WriteString(line + "\n")
			}
		}
	}
	b.WriteString(sstpBeginMarker + "\n")
	for _, c := range state.Clients {
		fmt.Fprintf(&b, "%q * %q *\n", c.Email, c.Password)
	}
	b.WriteString(sstpEndMarker + "\n")
	if err := os.MkdirAll(filepath.Dir(m.peerFile), 0o755); err != nil {
		return err
	}
	return writeFileAtomic(m.peerFile, []byte(b.String()), 0o600)
}

func (m *sstpManager) ensureOptionsFile() error {
	if _, err := os.Stat(m.optionsFile); err == nil {
		return nil
	}
	content := "# Written by Flame node agent\nrequire-mschap-v2\nms-dns 1.1.1.1\nms-dns 8.8.8.8\n"
	if err := os.MkdirAll(filepath.Dir(m.optionsFile), 0o755); err != nil {
		return err
	}
	return writeFileAtomic(m.optionsFile, []byte(content), 0o644)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".flame-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	_ = os.Chmod(tmpName, perm)
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// Status reports the SSTP core state for node reports.
func (m *sstpManager) Status() (running bool, errMsg string, count int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range m.procs {
		if p.alive() {
			running = true
			count++
		} else if p.err != "" {
			errMsg = p.err
		}
	}
	if errMsg == "" {
		errMsg = m.lastErr
	}
	return running, errMsg, count
}
