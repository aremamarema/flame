package api

import (
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/go-chi/chi/v5"
)

// downloadableBinaries is the allow-list of files published under /download/.
// The installer copies these into the panel's bin directory so remote nodes
// can fetch the matching flame-node binary with a single curl command.
var downloadableBinaries = map[string]bool{
	"flame-node-linux-amd64": true,
	"flame-node-linux-arm64": true,
	"flame-linux-amd64":      true,
	"flame-linux-arm64":      true,
}

func (s *Server) binDir() string {
	if s.Cfg.BinDir != "" {
		return s.Cfg.BinDir
	}
	return filepath.Join(s.Cfg.DataDir, "bin")
}

// serveInstallScript serves the embedded interactive installer.
func (s *Server) serveInstallScript(w http.ResponseWriter, r *http.Request) {
	data, err := fs.ReadFile(s.assets, "install.sh")
	if err != nil {
		http.Error(w, "installer is not bundled in this build", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

// serveDownload serves an allow-listed binary from the panel's bin directory.
func (s *Server) serveDownload(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	if !downloadableBinaries[name] {
		http.Error(w, "unknown file", http.StatusNotFound)
		return
	}
	path := filepath.Join(s.binDir(), name)
	f, err := os.Open(path)
	if err != nil {
		http.Error(w, "this binary is not published by the panel (missing "+name+" in the panel bin directory)", http.StatusNotFound)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		http.Error(w, "not available", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	http.ServeContent(w, r, name, info.ModTime().UTC().Truncate(time.Second), f)
}
