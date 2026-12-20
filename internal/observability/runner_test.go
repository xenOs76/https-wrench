package observability

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xenos76/https-wrench/internal/requests"
)

func TestRunner_Lifecycle(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("pong"))
	}))
	defer ts.Close()

	reqMeta := &requests.RequestsMetaConfig{
		Requests: []requests.RequestConfig{
			{
				Name: "test-probe",
				Hosts: []requests.Host{
					{
						Name: "127.0.0.1",
						URIList: []requests.URI{
							"/",
						},
					},
				},
				TransportOverrideURL: ts.URL,
			},
		},
	}

	cfg := Config{
		Enabled:  true,
		Interval: 50 * time.Millisecond,
		Timeout:  100 * time.Millisecond,
		Pull: PullConfig{
			Enabled: true,
			Address: "127.0.0.1:0",
			Path:    "/metrics",
		},
	}

	runner, err := NewRunner(cfg, reqMeta)
	require.NoError(t, err)
	require.NotNil(t, runner)

	// Test immediate execution
	ctx, cancel := context.WithCancel(context.Background())
	runner.ExecuteCycle(ctx)

	mfs, err := runner.Metrics().Registry().Gather()
	require.NoError(t, err)
	require.NotEmpty(t, mfs)

	// Run runner for a short period then cancel
	runDone := make(chan error, 1)
	go func() {
		runDone <- runner.Run(ctx)
	}()

	time.Sleep(120 * time.Millisecond)
	cancel()

	select {
	case runErr := <-runDone:
		require.NoError(t, runErr)
	case <-time.After(2 * time.Second):
		t.Fatal("runner failed to shut down within timeout")
	}
}

func newTestRunnerWithConfig(t *testing.T, reqName string, interval time.Duration) *Runner {
	t.Helper()

	meta := &requests.RequestsMetaConfig{
		Requests: []requests.RequestConfig{{Name: reqName}},
	}
	cfg := Config{
		Enabled:  true,
		Interval: interval,
		Timeout:  100 * time.Millisecond,
		Pull: PullConfig{
			Enabled: true,
			Address: "127.0.0.1:0",
			Path:    "/metrics",
		},
	}

	runner, err := NewRunner(cfg, meta)
	require.NoError(t, err)

	return runner
}

func TestRunner_Reload(t *testing.T) {
	t.Parallel()

	runner := newTestRunnerWithConfig(t, "req-v1", 100*time.Millisecond)

	// Reload before reloader is set should fail
	err := runner.Reload()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no reload function configured")

	updatedMeta := &requests.RequestsMetaConfig{
		Requests: []requests.RequestConfig{{Name: "req-v2"}},
	}
	updatedCfg := &Config{
		Enabled:  true,
		Interval: 250 * time.Millisecond,
		Timeout:  100 * time.Millisecond,
		Pull: PullConfig{
			Enabled: true,
			Address: "127.0.0.1:0",
			Path:    "/metrics",
		},
	}

	shouldFail := false

	runner.SetReloader("", func() (*Config, *requests.RequestsMetaConfig, error) {
		if shouldFail {
			return nil, nil, errors.New("simulated reload failure")
		}

		return updatedCfg, updatedMeta, nil
	})

	// Successful reload
	err = runner.Reload()
	require.NoError(t, err)

	runner.mu.RLock()
	assert.Equal(t, 250*time.Millisecond, runner.cfg.Interval)
	assert.Equal(t, "req-v2", runner.reqMeta.Requests[0].Name)
	runner.mu.RUnlock()

	// Check that interval channel received the new interval
	select {
	case newInt := <-runner.intervalCh:
		assert.Equal(t, 250*time.Millisecond, newInt)
	default:
		t.Fatal("expected new interval on intervalCh")
	}

	// Unsuccessful reload: retains previous state
	shouldFail = true
	err = runner.Reload()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "simulated reload failure")

	runner.mu.RLock()
	assert.Equal(t, "req-v2", runner.reqMeta.Requests[0].Name)
	runner.mu.RUnlock()
}

func TestRunner_Reload_RejectNonReloadablePull(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		modifyCfg func(cfg *Config)
	}{
		{
			name: "reject pull address change",
			modifyCfg: func(cfg *Config) {
				cfg.Pull.Address = "127.0.0.1:9099"
			},
		},
		{
			name: "reject pull path change",
			modifyCfg: func(cfg *Config) {
				cfg.Pull.Path = "/other-metrics"
			},
		},
		{
			name: "reject pull enabled state change",
			modifyCfg: func(cfg *Config) {
				cfg.Pull.Enabled = false
				cfg.Push.OTLP.Enabled = true
				cfg.Push.OTLP.Endpoint = "http://127.0.0.1:4318"
			},
		},
		{
			name: "reject pull reload token change",
			modifyCfg: func(cfg *Config) {
				cfg.Pull.ReloadToken = "new-token"
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			runner := newTestRunnerWithConfig(t, "req-v1", 100*time.Millisecond)

			initialCfg := runner.cfg
			targetCfg := runner.cfg
			tt.modifyCfg(&targetCfg)

			runner.SetReloader("", func() (*Config, *requests.RequestsMetaConfig, error) {
				cfgCopy := targetCfg

				return &cfgCopy, &requests.RequestsMetaConfig{
					Requests: []requests.RequestConfig{{Name: "req-rejected"}},
				}, nil
			})

			err := runner.Reload()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "pull configuration (address, path, enabled)")

			runner.mu.RLock()
			assert.Equal(t, initialCfg.Pull.Address, runner.cfg.Pull.Address)
			assert.Equal(t, initialCfg.Pull.Path, runner.cfg.Pull.Path)
			assert.Equal(t, initialCfg.Pull.Enabled, runner.cfg.Pull.Enabled)
			assert.Equal(t, "req-v1", runner.reqMeta.Requests[0].Name)
			runner.mu.RUnlock()
		})
	}
}

func TestRunner_Reload_RejectNonReloadableMetrics(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		modifyCfg func(cfg *Config)
	}{
		{
			name: "reject metrics custom labels change",
			modifyCfg: func(cfg *Config) {
				cfg.Metrics.CustomLabels = map[string]string{"env": "test"}
			},
		},
		{
			name: "reject metrics includeTls filter change",
			modifyCfg: func(cfg *Config) {
				cfg.Metrics.IncludeTLS = !cfg.Metrics.IncludeTLS
			},
		},
		{
			name: "reject metrics includeCertChain filter change",
			modifyCfg: func(cfg *Config) {
				cfg.Metrics.IncludeCertChain = !cfg.Metrics.IncludeCertChain
			},
		},
		{
			name: "reject metrics stripQuery filter change",
			modifyCfg: func(cfg *Config) {
				cfg.Metrics.StripQuery = !cfg.Metrics.StripQuery
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			runner := newTestRunnerWithConfig(t, "req-v1", 100*time.Millisecond)

			initialCfg := runner.cfg
			targetCfg := runner.cfg
			tt.modifyCfg(&targetCfg)

			runner.SetReloader("", func() (*Config, *requests.RequestsMetaConfig, error) {
				cfgCopy := targetCfg

				return &cfgCopy, &requests.RequestsMetaConfig{
					Requests: []requests.RequestConfig{{Name: "req-rejected"}},
				}, nil
			})

			err := runner.Reload()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "metrics configuration (labels, filters)")

			runner.mu.RLock()
			assert.Equal(t, initialCfg.Metrics, runner.cfg.Metrics)
			assert.Equal(t, "req-v1", runner.reqMeta.Requests[0].Name)
			runner.mu.RUnlock()
		})
	}
}

func TestRunner_FileModificationReload(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "probe-config.yaml")
	require.NoError(t, os.WriteFile(cfgFile, []byte("version: 1\n"), 0o600))

	runner := newTestRunnerWithConfig(t, "req-v1", 100*time.Millisecond)

	reloadCalls := 0
	currentReqName := "req-v1"

	runner.SetReloader(cfgFile, func() (*Config, *requests.RequestsMetaConfig, error) {
		reloadCalls++

		content, readErr := os.ReadFile(cfgFile)
		if readErr != nil {
			return nil, nil, readErr
		}

		if string(content) == "invalid-syntax" {
			return nil, nil, errors.New("yaml parse error")
		}

		cfg := &Config{
			Enabled:  true,
			Interval: 100 * time.Millisecond,
			Timeout:  50 * time.Millisecond,
			Pull: PullConfig{
				Enabled: true,
				Address: "127.0.0.1:0",
				Path:    "/metrics",
			},
		}
		meta := &requests.RequestsMetaConfig{
			Requests: []requests.RequestConfig{{Name: currentReqName}},
		}

		return cfg, meta, nil
	})

	// 1. First check: file unmodified from initial hash recorded in SetReloader
	runner.checkFileModification()
	assert.Equal(t, 0, reloadCalls)

	// 2. Modify file on disk
	currentReqName = "req-v2"

	require.NoError(t, os.WriteFile(cfgFile, []byte("version: 2\n"), 0o600))

	runner.checkFileModification()
	assert.Equal(t, 1, reloadCalls)
	runner.mu.RLock()
	assert.Equal(t, "req-v2", runner.reqMeta.Requests[0].Name)
	runner.mu.RUnlock()

	// 3. Corrupt file: reload fails, fallback keeps req-v2
	require.NoError(t, os.WriteFile(cfgFile, []byte("invalid-syntax"), 0o600))
	runner.checkFileModification()
	assert.Equal(t, 2, reloadCalls)
	runner.mu.RLock()
	assert.Equal(t, "req-v2", runner.reqMeta.Requests[0].Name)
	runner.mu.RUnlock()
}

func TestRunner_LoggingAndDynamicReload(t *testing.T) {
	t.Parallel()

	buf := new(bytes.Buffer)
	cfg := Config{
		Enabled:  true,
		Interval: 50 * time.Millisecond,
		Timeout:  25 * time.Millisecond,
		Pull: PullConfig{
			Enabled: true,
			Address: "127.0.0.1:0",
			Path:    "/metrics",
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "json",
		},
	}
	reqMeta := &requests.RequestsMetaConfig{
		Requests: []requests.RequestConfig{
			{Name: "log-test-probe"},
		},
	}

	runner, err := NewRunner(cfg, reqMeta)
	require.NoError(t, err)
	require.NotNil(t, runner)

	runner.SetOutput(buf)

	// ExecuteCycle writes cycle summary at info level formatted as JSON
	ctx := context.Background()
	runner.ExecuteCycle(ctx)

	logOutput := buf.String()
	assert.Contains(t, logOutput, `"msg":"probe cycle completed"`)
	assert.Contains(t, logOutput, `"requests":1`)

	// Now dynamic reload changing level to debug and format to text
	buf.Reset()

	newCfg := cfg
	newCfg.Logging.Level = "debug"
	newCfg.Logging.Format = "text"

	err = runner.applyNewConfig(&newCfg, reqMeta)
	require.NoError(t, err)

	runner.ExecuteCycle(ctx)

	textOutput := buf.String()
	assert.Contains(t, textOutput, `msg="probe cycle completed"`)
}

func TestRunner_SetReloaderWithHash_RecordsLoadedHash(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	cfgFile := filepath.Join(tmpDir, "config.yaml")
	contentA := []byte("version: A\n")
	contentB := []byte("version: B\n")

	require.NoError(t, os.WriteFile(cfgFile, contentA, 0o600))

	cfg := DefaultConfig()
	cfg.Enabled = true
	reqMeta, err := requests.NewRequestsMetaConfig()
	require.NoError(t, err)

	runner, err := NewRunner(cfg, reqMeta)
	require.NoError(t, err)

	// Simulate the callback loading contentB even though disk currently holds contentA.
	runner.SetReloaderWithHash(cfgFile, func() (ReloadResult, error) {
		newCfg := DefaultConfig()
		newCfg.Enabled = true

		newMeta, metaErr := requests.NewRequestsMetaConfig()
		if metaErr != nil {
			return ReloadResult{}, metaErr
		}

		return ReloadResult{
			Config:   &newCfg,
			ReqMeta:  newMeta,
			FileHash: sha256.Sum256(contentB),
		}, nil
	})

	require.NoError(t, runner.Reload())

	runner.mu.RLock()
	recorded := runner.lastConfigHash
	runner.mu.RUnlock()

	assert.Equal(t, sha256.Sum256(contentB), recorded)
}

type mockExporter struct {
	name   string
	err    error
	closed bool
}

func (m *mockExporter) Name() string { return m.name }

func (m *mockExporter) Export(_ context.Context, _ []*dto.MetricFamily) error {
	return m.err
}

func (m *mockExporter) Close() error {
	m.closed = true
	return nil
}

func TestRunner_GettersAndSetters(t *testing.T) {
	t.Parallel()

	cfg := Config{
		Enabled:  true,
		Interval: 50 * time.Millisecond,
		Timeout:  25 * time.Millisecond,
		Pull: PullConfig{
			Enabled: true,
			Address: "127.0.0.1:0",
			Path:    "/metrics",
		},
	}
	reqMeta := &requests.RequestsMetaConfig{
		Requests: []requests.RequestConfig{{Name: "probe"}},
	}

	r, err := NewRunner(cfg, reqMeta)
	require.NoError(t, err)
	require.NotNil(t, r.Server())
	require.NotNil(t, r.Server().Logger())

	// Default output is os.Stdout when out is nil
	r.out = nil
	require.Equal(t, os.Stdout, r.output())

	// SetLogger
	customLogger := slog.New(slog.NewTextHandler(io.Discard, nil))
	r.SetLogger(customLogger)
	require.Equal(t, customLogger, r.Logger())
}

func TestRunner_DispatchPushes(t *testing.T) {
	t.Parallel()

	cfg := Config{
		Enabled:  true,
		Interval: 50 * time.Millisecond,
		Timeout:  25 * time.Millisecond,
		Pull: PullConfig{
			Enabled: true,
			Address: "127.0.0.1:0",
			Path:    "/metrics",
		},
	}
	reqMeta := &requests.RequestsMetaConfig{
		Requests: []requests.RequestConfig{{Name: "probe"}},
	}

	r, err := NewRunner(cfg, reqMeta)
	require.NoError(t, err)

	expGood := &mockExporter{name: "good"}
	expBad := &mockExporter{name: "bad", err: errors.New("push failure")}

	mfs, err := r.Metrics().Registry().Gather()
	require.NoError(t, err)

	r.dispatchPushes(context.Background(), []Exporter{expGood, expBad}, mfs, time.Second)

	// Verify metrics were recorded
	updatedMfs, err := r.Metrics().Registry().Gather()
	require.NoError(t, err)
	require.NotEmpty(t, updatedMfs)
}

func TestRunner_UpdateExporters(t *testing.T) {
	t.Parallel()

	cfg := Config{
		Enabled:  true,
		Interval: 50 * time.Millisecond,
		Timeout:  25 * time.Millisecond,
		Pull: PullConfig{
			Enabled: true,
			Address: "127.0.0.1:0",
			Path:    "/metrics",
		},
	}
	reqMeta := &requests.RequestsMetaConfig{}

	r, err := NewRunner(cfg, reqMeta)
	require.NoError(t, err)

	oldExp := &mockExporter{name: "old"}
	r.exporters = []Exporter{oldExp}

	// Update with new push config
	newPush := PushConfig{
		Prometheus: PushPrometheusConfig{
			Enabled:        true,
			RemoteWriteURL: "http://127.0.0.1:9090/api/v1/write",
		},
	}
	r.updateExporters(newPush)

	require.True(t, oldExp.closed)
	require.Len(t, r.exporters, 1)
	require.Equal(t, "prometheus_remote_write", r.exporters[0].Name())
}

func TestRunner_BodySHA256_MetricsScrapeEndToEnd(t *testing.T) {
	t.Parallel()

	rawBinary := []byte{0x00, 0x99, 0x01, 0x0d, 0x04, 0xff, 0xfe, 0x80, 0xde, 0xad, 0xbe, 0xef}
	sum := sha256.Sum256(rawBinary)
	expectedHex := hex.EncodeToString(sum[:])

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(rawBinary)
	}))
	defer ts.Close()

	reqMeta := &requests.RequestsMetaConfig{
		Requests: []requests.RequestConfig{
			{
				Name:                 "gpg-match",
				TransportOverrideURL: ts.URL,
				Insecure:             true,
				ResponseBodySHA256:   expectedHex,
				Hosts:                []requests.Host{{Name: "127.0.0.1", URIList: []requests.URI{"/os76-repo.gpg"}}},
			},
			{
				Name:                 "gpg-mismatch",
				TransportOverrideURL: ts.URL,
				Insecure:             true,
				ResponseBodySHA256:   strings.Repeat("0", 64),
				Hosts:                []requests.Host{{Name: "127.0.0.1", URIList: []requests.URI{"/os76-repo.gpg"}}},
			},
		},
	}

	cfg := Config{
		Enabled:  true,
		Interval: time.Second,
		Timeout:  2 * time.Second,
		Pull:     PullConfig{Enabled: true, Address: "127.0.0.1:0", Path: "/metrics"},
	}

	runner, err := NewRunner(cfg, reqMeta)
	require.NoError(t, err)
	require.NoError(t, runner.server.Start())

	defer func() {
		_ = runner.server.Shutdown(context.Background())
	}()

	runner.ExecuteCycle(context.Background())

	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + runner.server.Addr() + "/metrics")
	require.NoError(t, err)

	defer resp.Body.Close()

	require.Equal(t, http.StatusOK, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	metricsText := string(body)
	addr := ts.Listener.Addr().String()

	for _, want := range []string{
		`https_wrench_body_sha256_match{host="127.0.0.1",request_name="gpg-match",uri="/os76-repo.gpg"} 1`,
		`https_wrench_body_sha256_match{host="127.0.0.1",request_name="gpg-mismatch",uri="/os76-repo.gpg"} 0`,
		`request_name="gpg-match",transport_address="` + addr + `",uri="/os76-repo.gpg"} 1`,
		`request_name="gpg-mismatch",transport_address="` + addr + `",uri="/os76-repo.gpg"} 0`,
	} {
		assert.Contains(t, metricsText, want)
	}
}
