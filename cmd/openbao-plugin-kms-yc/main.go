// Command openbao-plugin-kms-yc is an OpenBao external KMS plugin that stores
// the auto-unseal key in Yandex Cloud KMS.
//
// It serves the go-kms-wrapping plugin protocol (handshake cookie
// OPENBAO_KMS_PLUGIN) and is enabled with the `plugin "kms" "yc"` and
// `seal "yc"` configuration stanzas. See README.md.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/openbao/go-kms-wrapping/plugin/v2"
	wrapping "github.com/openbao/go-kms-wrapping/v2"

	"openbao-plugin-kms-yc/internal/wrapper"
)

// Set with -ldflags "-X main.version=... -X main.commit=... -X main.date=...".
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

const binaryName = "openbao-plugin-kms-yc"

func main() {
	var (
		showVersion = flag.Bool("version", false, "print version information and exit")
		healthCheck = flag.Bool("health-check", false, "run one Yandex Cloud KMS encrypt/decrypt roundtrip and exit")
		installDir  = flag.String("install", "", "copy this binary into DIR as "+binaryName+" and exit (for init containers)")
		keyID       = flag.String("key-id", "", "override YC_KMS_KEY_ID for -health-check")
		endpoint    = flag.String("endpoint", "", "override YC_KMS_ENDPOINT for -health-check")
		saKeyFile   = flag.String("credentials-file", "", "override YC_SA_KEY_FILE for -health-check")
		timeout     = flag.Duration("timeout", 15*time.Second, "overall timeout for -health-check")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("%s %s (commit %s, built %s)\n", binaryName, version, commit, date)
		return
	}

	if *installDir != "" {
		if err := installSelf(*installDir); err != nil {
			fatal("failed to install plugin binary", "error", err)
		}
		fmt.Fprintf(os.Stderr, "%s installed into %s\n", binaryName, *installDir)
		return
	}

	logger := newLogger()

	if *healthCheck {
		os.Exit(runHealthCheck(*timeout, *keyID, *endpoint, *saKeyFile, logger))
	}

	plugin.Serve(&plugin.ServeOpts{
		WrapperFactoryFunc: func() wrapping.Wrapper {
			return wrapper.New()
		},
		Logger: logger,
	})
}

// newLogger returns a JSON logger on stderr. stdout is reserved for the
// go-plugin handshake and must never be written to by the plugin.
func newLogger() hclog.Logger {
	level := hclog.Info
	if v := os.Getenv("YC_KMS_LOG_LEVEL"); v != "" {
		level = hclog.LevelFromString(v)
	}
	return hclog.New(&hclog.LoggerOptions{
		Name:       binaryName,
		Level:      level,
		Output:     os.Stderr,
		JSONFormat: true,
	})
}

func fatal(msg string, args ...any) {
	newLogger().Error(msg, args...)
	os.Exit(1)
}

// runHealthCheck validates that the plugin can reach Yandex Cloud KMS with the
// currently configured credentials. It is intended for Kubernetes exec probes
// and for manual diagnostics; it never prints secrets or payloads.
func runHealthCheck(timeout time.Duration, keyID, endpoint, saKeyFile string, logger hclog.Logger) int {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	configMap := map[string]string{}
	if keyID != "" {
		configMap["key_id"] = keyID
	}
	if endpoint != "" {
		configMap["endpoint"] = endpoint
	}
	if saKeyFile != "" {
		configMap["credentials_file"] = saKeyFile
	}

	w := wrapper.New()
	start := time.Now()
	cfg, err := w.SetConfig(ctx, wrapping.WithConfigMap(configMap), wrapping.WithLogger(logger))
	if err != nil {
		logger.Error("yc kms health check failed", "duration_ms", time.Since(start).Milliseconds(), "error", err)
		return 1
	}
	defer func() { _ = w.Finalize(ctx) }()

	logger.Info("yc kms health check ok",
		"key_id", cfg.Metadata["key_id"],
		"endpoint", cfg.Metadata["endpoint"],
		"auth", cfg.Metadata["auth"],
		"duration_ms", time.Since(start).Milliseconds())
	return 0
}

// installSelf copies the running executable into dir, which is useful when the
// plugin is shipped as an init-container image and OpenBao expects the binary
// in its plugin_directory.
func installSelf(dir string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate executable: %w", err)
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return fmt.Errorf("resolve executable: %w", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}

	src, err := os.Open(exe)
	if err != nil {
		return fmt.Errorf("open %s: %w", exe, err)
	}
	defer func() { _ = src.Close() }()

	dstPath := filepath.Join(dir, binaryName)
	tmp, err := os.CreateTemp(dir, "."+binaryName+".*")
	if err != nil {
		return fmt.Errorf("create %s: %w", dstPath, err)
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()

	if _, err := io.Copy(tmp, src); err != nil {
		return fmt.Errorf("copy to %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmpName, err)
	}
	if err := os.Chmod(tmpName, 0o755); err != nil {
		return fmt.Errorf("chmod %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, dstPath); err != nil {
		return fmt.Errorf("rename to %s: %w", dstPath, err)
	}
	return nil
}
