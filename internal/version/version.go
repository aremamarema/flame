package version

var (
	// Version is overridden at build time via -ldflags.
	Version = "0.1.0"
	// Commit is the build git commit, filled by the Makefile.
	Commit = "dev"
)
