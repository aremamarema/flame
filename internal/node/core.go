package node

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

// coreProcess supervises the sing-box child process and rewrites its config
// only when the rendered configuration actually changed.
type coreProcess struct {
	bin     string
	dir     string // working directory holding config.json and cache
	logDir  string
	mu      sync.Mutex
	cmd     *exec.Cmd
	cancel  context.CancelFunc
	gen     int
	running bool
	lastErr string
	hash    string
	ports   []int
	started time.Time
	restarts int
}

func newCoreProcess(bin, dataDir, logDir string) *coreProcess {
	return &coreProcess{bin: bin, dir: filepath.Join(dataDir, "sing-box"), logDir: logDir}
}

func (c *coreProcess) ConfigPath() string { return filepath.Join(c.dir, "config.json") }

// Apply writes the configuration if needed and (re)starts sing-box when the
// hash differs from the running configuration or the process is not alive.
func (c *coreProcess) Apply(hash string, config []byte, ports []int) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ports = append([]int{}, ports...)
	if c.running && c.hash == hash {
		return false, nil
	}
	if err := os.MkdirAll(c.dir, 0o750); err != nil {
		return false, err
	}
	if err := writeFileAtomic(c.ConfigPath(), config, 0o600); err != nil {
		return false, err
	}
	if c.cmd != nil {
		c.stopLocked()
		c.restarts++
	}
	if err := c.startLocked(); err != nil {
		c.lastErr = err.Error()
		c.hash = ""
		return false, err
	}
	c.hash = hash
	c.lastErr = ""
	c.started = time.Now()
	return true, nil
}

func (c *coreProcess) startLocked() error {
	if err := os.MkdirAll(c.logDir, 0o750); err != nil {
		return err
	}
	logFile, err := os.OpenFile(filepath.Join(c.logDir, "sing-box.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, c.bin, "run", "-c", c.ConfigPath(), "-D", c.dir)
	cmd.Dir = c.dir
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		cancel()
		_ = logFile.Close()
		return fmt.Errorf("start sing-box: %w", err)
	}
	c.gen++
	gen := c.gen
	c.cmd = cmd
	c.cancel = cancel
	c.running = true
	go func() {
		err := cmd.Wait()
		_ = logFile.Close()
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.gen != gen {
			return // intentional stop or replacement
		}
		c.running = false
		if err != nil {
			c.lastErr = err.Error()
		} else {
			c.lastErr = "sing-box exited unexpectedly"
		}
	}()
	return nil
}

func (c *coreProcess) stopLocked() {
	if c.cancel != nil {
		c.cancel()
	}
	deadline := time.Now().Add(4 * time.Second)
	for c.running && time.Now().Before(deadline) {
		c.mu.Unlock()
		time.Sleep(50 * time.Millisecond)
		c.mu.Lock()
	}
	if c.running && c.cmd != nil && c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
	}
	c.running = false
	c.cmd = nil
	c.cancel = nil
	c.gen++
}

// Stop terminates sing-box.
func (c *coreProcess) Stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cmd != nil || c.running {
		c.stopLocked()
		c.hash = ""
	}
}

// Alive reports whether sing-box is currently running.
func (c *coreProcess) Alive() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.running
}

// Status returns the state for node reports.
func (c *coreProcess) Status() (running bool, lastErr string, ports []int, restarts int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.running, c.lastErr, append([]int{}, c.ports...), c.restarts
}

// coreVersion asks the binary for its version string (cached by the caller).
func coreVersion(ctx context.Context, bin string) string {
	out, err := execRun(ctx, "", bin, "version")
	if err != nil {
		return ""
	}
	var v struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal([]byte(out), &v); err == nil && v.Version != "" {
		return v.Version
	}
	return ""
}
