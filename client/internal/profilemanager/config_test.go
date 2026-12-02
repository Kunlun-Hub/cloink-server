package profilemanager

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/client/iface"
	"github.com/netbirdio/netbird/client/internal/routemanager/dynamic"
	"github.com/netbirdio/netbird/client/mdm"
	"github.com/netbirdio/netbird/util"
)

type mockMgmProber struct {
	healthErr error
}

func (m *mockMgmProber) HealthCheck() error {
	return m.healthErr
}

func (m *mockMgmProber) Close() error { return nil }

func TestGetConfig(t *testing.T) {
	// case 1: new default config has to be generated
	config, err := UpdateOrCreateConfig(ConfigInput{
		ConfigPath: filepath.Join(t.TempDir(), "config.json"),
	})
	if err != nil {
		return
	}

	assert.Equal(t, config.ManagementURL.String(), DefaultManagementURL)

	managementURL := "https://test.management.url:33071"
	path := filepath.Join(t.TempDir(), "config.json")
	preSharedKey := "preSharedKey"

	// case 2: new config has to be generated
	config, err = UpdateOrCreateConfig(ConfigInput{
		ManagementURL: managementURL,
		ConfigPath:    path,
		PreSharedKey:  &preSharedKey,
	})
	if err != nil {
		return
	}

	assert.Equal(t, config.ManagementURL.String(), managementURL)
	assert.Equal(t, config.PreSharedKey, preSharedKey)

	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		t.Errorf("config file was expected to be created under path %s", path)
	}

	// case 3: existing config -> fetch it
	config, err = UpdateOrCreateConfig(ConfigInput{
		ManagementURL: managementURL,
		ConfigPath:    path,
		PreSharedKey:  &preSharedKey,
	})
	if err != nil {
		return
	}

	assert.Equal(t, config.ManagementURL.String(), managementURL)
	assert.Equal(t, config.PreSharedKey, preSharedKey)

	// case 4: existing config, but new managementURL has been provided -> update config
	newManagementURL := "https://test.newManagement.url:33071"
	config, err = UpdateOrCreateConfig(ConfigInput{
		ManagementURL: newManagementURL,
		ConfigPath:    path,
		PreSharedKey:  &preSharedKey,
	})
	if err != nil {
		return
	}

	assert.Equal(t, config.ManagementURL.String(), newManagementURL)
	assert.Equal(t, config.PreSharedKey, preSharedKey)

	// read once more to make sure that config file has been updated with the new management URL
	readConf, err := util.ReadJson(path, config)
	if err != nil {
		return
	}
	assert.Equal(t, readConf.(*Config).ManagementURL.String(), newManagementURL)
}

func TestExtraIFaceBlackList(t *testing.T) {
	extraIFaceBlackList := []string{"eth1"}
	path := filepath.Join(t.TempDir(), "config.json")
	config, err := UpdateOrCreateConfig(ConfigInput{
		ConfigPath:          path,
		ExtraIFaceBlackList: extraIFaceBlackList,
	})
	if err != nil {
		return
	}

	assert.Contains(t, config.IFaceBlackList, "eth1")
	readConf, err := util.ReadJson(path, config)
	if err != nil {
		return
	}

	assert.Contains(t, readConf.(*Config).IFaceBlackList, "eth1")
}

func TestHiddenPreSharedKey(t *testing.T) {
	hidden := "**********"
	samplePreSharedKey := "mysecretpresharedkey"
	tests := []struct {
		name         string
		preSharedKey *string
		want         string
	}{
		{"nil", nil, ""},
		{"hidden", &hidden, ""},
		{"filled", &samplePreSharedKey, samplePreSharedKey},
	}

	// generate default cfg
	cfgFile := filepath.Join(t.TempDir(), "config.json")
	_, _ = UpdateOrCreateConfig(ConfigInput{
		ConfigPath: cfgFile,
	})

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := UpdateOrCreateConfig(ConfigInput{
				ConfigPath:   cfgFile,
				PreSharedKey: tt.preSharedKey,
			})
			if err != nil {
				t.Fatalf("failed to get cfg: %s", err)
			}

			if cfg.PreSharedKey != tt.want {
				t.Fatalf("invalid preshared key: '%s', expected: '%s' ", cfg.PreSharedKey, tt.want)
			}
		})
	}
}

func TestNewProfileDefaults(t *testing.T) {
	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "config.json")

	config, err := UpdateOrCreateConfig(ConfigInput{
		ConfigPath: configPath,
	})
	require.NoError(t, err, "should create new config")

	assert.Equal(t, DefaultManagementURL, config.ManagementURL.String(), "ManagementURL should have default")
	assert.NotEmpty(t, config.PrivateKey, "PrivateKey should be generated")
	assert.NotEmpty(t, config.SSHKey, "SSHKey should be generated")
	assert.Equal(t, iface.WgInterfaceDefault, config.WgIface, "WgIface should have default")
	assert.Equal(t, iface.DefaultWgPort, config.WgPort, "WgPort should default to a random port")
	assert.Equal(t, uint16(iface.DefaultMTU), config.MTU, "MTU should have default")
	assert.Equal(t, dynamic.DefaultInterval, config.DNSRouteInterval, "DNSRouteInterval should have default")
	assert.NotNil(t, config.ServerSSHAllowed, "ServerSSHAllowed should be set")
	assert.NotNil(t, config.DisableNotifications, "DisableNotifications should be set")
	assert.NotEmpty(t, config.IFaceBlackList, "IFaceBlackList should have defaults")

	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		assert.NotNil(t, config.NetworkMonitor, "NetworkMonitor should be set on Windows/macOS")
		assert.True(t, *config.NetworkMonitor, "NetworkMonitor should be enabled by default on Windows/macOS")
	}
}

func TestWireguardPortZeroExplicit(t *testing.T) {
	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "config.json")

	// Create a new profile with explicit port 0 (random port)
	explicitZero := 0
	config, err := UpdateOrCreateConfig(ConfigInput{
		ConfigPath:    configPath,
		WireguardPort: &explicitZero,
	})
	require.NoError(t, err, "should create config with explicit port 0")

	assert.Equal(t, 0, config.WgPort, "WgPort should be 0 when explicitly set by user")

	// Verify it persists
	readConfig, err := GetExistingConfig(configPath)
	require.NoError(t, err)
	assert.Equal(t, 0, readConfig.WgPort, "WgPort should remain 0 after reading from file")
}

func TestWireguardPortDefaultVsExplicit(t *testing.T) {
	tests := []struct {
		name          string
		wireguardPort *int
		expectedPort  int
		description   string
	}{
		{
			name:          "no port specified uses default",
			wireguardPort: nil,
			expectedPort:  iface.DefaultWgPort,
			description:   "When user doesn't specify port, default to a random port",
		},
		{
			name:          "explicit zero for random port",
			wireguardPort: func() *int { v := 0; return &v }(),
			expectedPort:  0,
			description:   "When user explicitly sets 0, use 0 for random port",
		},
		{
			name:          "explicit custom port",
			wireguardPort: func() *int { v := 52000; return &v }(),
			expectedPort:  52000,
			description:   "When user sets custom port, use that port",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tempDir := t.TempDir()
			configPath := filepath.Join(tempDir, "config.json")

			config, err := UpdateOrCreateConfig(ConfigInput{
				ConfigPath:    configPath,
				WireguardPort: tt.wireguardPort,
			})
			require.NoError(t, err, tt.description)
			assert.Equal(t, tt.expectedPort, config.WgPort, tt.description)
		})
	}
}

func TestUpdateConfigServerSSHAllowedNotSet(t *testing.T) {
	// Configs written before ServerSSHAllowed was introduced lack the field and
	// unmarshal to nil. Supplying the SSH server flag on top of such a config must
	// apply the value instead of panicking on a nil pointer dereference.
	tests := []struct {
		name  string
		input *bool
		want  bool
	}{
		{"enable", util.True(), true},
		{"disable", util.False(), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "config.json")
			require.NoError(t, os.WriteFile(configPath, []byte("{}"), 0600))

			config, err := UpdateConfig(ConfigInput{
				ConfigPath:       configPath,
				ServerSSHAllowed: tt.input,
			})
			require.NoError(t, err)
			require.NotNil(t, config.ServerSSHAllowed, "ServerSSHAllowed should be set from input")
			assert.Equal(t, tt.want, *config.ServerSSHAllowed)
		})
	}
}

// A config that predates ServerSSHAllowed keeps the SSH server on, but only when it is
// the config of an enrolled peer. A file with no identity, such as another component's
// JSON file that was loaded as a profile, never ran a server and resolves to off,
// including on the write paths that mint the identity.
func TestServerSSHAllowedLegacyDefault(t *testing.T) {
	enrolled := `{"PrivateKey":"` + generateKey() + `"}`

	tests := []struct {
		name  string
		body  string
		input ConfigInput
		want  bool
	}{
		{"enrolled legacy config keeps SSH on", enrolled, ConfigInput{}, runtime.GOOS != "android"},
		{"empty file", `{}`, ConfigInput{}, false},
		{"foreign json", `{"Success":false,"Error":"x","ExecutedAt":"2026-01-01T00:00:00Z"}`, ConfigInput{}, false},
		{"foreign json with management url", `{"name":"default","username":""}`, ConfigInput{ManagementURL: "https://example.com:443"}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			write := func() string {
				path := filepath.Join(t.TempDir(), "config.json")
				require.NoError(t, os.WriteFile(path, []byte(tt.body), 0600))
				return path
			}

			path := write()
			read, err := GetExistingConfig(path)
			require.NoError(t, err)
			require.NotNil(t, read.ServerSSHAllowed)
			assert.Equal(t, tt.want, *read.ServerSSHAllowed, "read path")

			input := tt.input
			input.ConfigPath = write()
			updated, err := UpdateConfig(input)
			require.NoError(t, err)
			require.NotNil(t, updated.ServerSSHAllowed)
			assert.Equal(t, tt.want, *updated.ServerSSHAllowed, "UpdateConfig")

			input.ConfigPath = write()
			direct, err := DirectUpdateOrCreateConfig(input)
			require.NoError(t, err)
			require.NotNil(t, direct.ServerSSHAllowed)
			assert.Equal(t, tt.want, *direct.ServerSSHAllowed, "DirectUpdateOrCreateConfig")
		})
	}
}

func TestUpdateConfigRemoteJobsAllowed(t *testing.T) {
	// Cloink defaults remote jobs to allowed: a pre-existing config with no
	// value materializes to on so the engine-side default gets persisted.
	// Only an explicit false keeps remote jobs off.
	t.Run("legacy config defaults on", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "config.json")
		require.NoError(t, os.WriteFile(configPath, []byte("{}"), 0600))

		config, err := UpdateConfig(ConfigInput{ConfigPath: configPath})
		require.NoError(t, err)
		require.NotNil(t, config.RemoteJobsAllowed, "RemoteJobsAllowed should be materialized")
		assert.True(t, *config.RemoteJobsAllowed, "remote jobs must default on")
	})

	for _, tt := range []struct {
		name  string
		input *bool
		want  bool
	}{
		{"enable", util.True(), true},
		{"disable", util.False(), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "config.json")
			require.NoError(t, os.WriteFile(configPath, []byte("{}"), 0600))

			config, err := UpdateConfig(ConfigInput{ConfigPath: configPath, RemoteJobsAllowed: tt.input})
			require.NoError(t, err)
			require.NotNil(t, config.RemoteJobsAllowed)
			assert.Equal(t, tt.want, *config.RemoteJobsAllowed)
		})
	}
}

func TestUpdateConfigRemoteJobsMigration(t *testing.T) {
	// Configs written before the remote jobs UI existed could only carry the
	// old buggy default (explicit false) or no value at all. The one-time
	// migration flips both to allowed, then leaves later explicit opt-outs
	// untouched.
	t.Run("legacy explicit false migrates to allowed", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "config.json")
		require.NoError(t, os.WriteFile(configPath, []byte(`{"RemoteJobsAllowed": false}`), 0600))

		config, err := UpdateConfig(ConfigInput{ConfigPath: configPath})
		require.NoError(t, err)
		require.NotNil(t, config.RemoteJobsAllowed)
		assert.True(t, *config.RemoteJobsAllowed, "legacy default false must migrate to allowed")
		assert.True(t, config.RemoteJobsDefaultMigrated, "migration must be marked")
	})

	t.Run("explicit opt-out after migration is preserved", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "config.json")
		require.NoError(t, os.WriteFile(configPath, []byte(`{"RemoteJobsAllowed": false, "RemoteJobsDefaultMigrated": true}`), 0600))

		config, err := UpdateConfig(ConfigInput{ConfigPath: configPath})
		require.NoError(t, err)
		require.NotNil(t, config.RemoteJobsAllowed)
		assert.False(t, *config.RemoteJobsAllowed, "an explicit post-migration opt-out must stay off")
	})

	t.Run("explicit input wins over migration in the same update", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "config.json")
		require.NoError(t, os.WriteFile(configPath, []byte(`{"RemoteJobsAllowed": false}`), 0600))

		config, err := UpdateConfig(ConfigInput{ConfigPath: configPath, RemoteJobsAllowed: util.False()})
		require.NoError(t, err)
		require.NotNil(t, config.RemoteJobsAllowed)
		assert.False(t, *config.RemoteJobsAllowed, "explicit input must win over the migration default")
		assert.True(t, config.RemoteJobsDefaultMigrated, "migration must still be marked")
	})
}

func TestApplyMDMPolicyRemoteJobs(t *testing.T) {
	t.Run("enables remote jobs and sets the upload URL override", func(t *testing.T) {
		cfg := &Config{}
		cfg.applyMDMPolicy(mdm.NewPolicy(map[string]any{
			mdm.KeyRemoteJobsAllowed: true,
			mdm.KeyBundleUploadURL:   "https://upload.example.com",
		}))
		require.NotNil(t, cfg.RemoteJobsAllowed)
		assert.True(t, *cfg.RemoteJobsAllowed, "MDM allowRemoteJobs must enable the flag")
		assert.Equal(t, "https://upload.example.com", cfg.DebugBundleUploadURL, "MDM upload URL override must be applied")
	})

	t.Run("a non-https upload URL is rejected", func(t *testing.T) {
		cfg := &Config{}
		cfg.applyMDMPolicy(mdm.NewPolicy(map[string]any{
			mdm.KeyBundleUploadURL: "http://insecure.example.com",
		}))
		assert.Empty(t, cfg.DebugBundleUploadURL, "a non-https upload URL must be skipped")
	})

	t.Run("dropping the key clears a previously-applied override", func(t *testing.T) {
		cfg := &Config{DebugBundleUploadURL: "https://old.example.com"}
		// A replacement policy that no longer carries the key must not leave
		// the old upload target directing bundles.
		cfg.applyMDMPolicy(mdm.NewPolicy(map[string]any{mdm.KeyRemoteJobsAllowed: true}))
		assert.Empty(t, cfg.DebugBundleUploadURL, "the stale upload URL override must be cleared")
	})

	t.Run("an empty replacement policy clears a previously-applied override", func(t *testing.T) {
		cfg := &Config{DebugBundleUploadURL: "https://old.example.com"}
		// A policy that becomes empty entirely hits the IsEmpty early return;
		// the override must still be cleared rather than surviving on the
		// reused Config instance.
		cfg.applyMDMPolicy(mdm.NewPolicy(map[string]any{}))
		assert.Empty(t, cfg.DebugBundleUploadURL, "the stale upload URL override must be cleared when the policy empties")
	})

	t.Run("an invalid upload URL clears a previously-applied override (fail closed)", func(t *testing.T) {
		cfg := &Config{DebugBundleUploadURL: "https://old.example.com"}
		cfg.applyMDMPolicy(mdm.NewPolicy(map[string]any{mdm.KeyBundleUploadURL: "not-a-url"}))
		assert.Empty(t, cfg.DebugBundleUploadURL, "an invalid override must fail closed, not keep the stale target")
	})
}

func TestUpdateOldManagementURL(t *testing.T) {
	origProber := newMgmProber
	newMgmProber = func(_ context.Context, _ string, _ wgtypes.Key, _ bool) (mgmProber, error) {
		return &mockMgmProber{}, nil
	}
	t.Cleanup(func() { newMgmProber = origProber })

	tests := []struct {
		name                  string
		previousManagementURL string
		expectedManagementURL string
		fileShouldNotChange   bool
	}{
		{
			name:                  "Update old management URL with legacy port",
			previousManagementURL: "https://api.wiretrustee.com:33073",
			expectedManagementURL: DefaultManagementURL,
		},
		{
			name:                  "Update old management URL",
			previousManagementURL: oldDefaultManagementURL,
			expectedManagementURL: DefaultManagementURL,
		},
		{
			name:                  "No update needed when management URL is up to date",
			previousManagementURL: DefaultManagementURL,
			expectedManagementURL: DefaultManagementURL,
			fileShouldNotChange:   true,
		},
		{
			name:                  "No update needed when not using cloud management",
			previousManagementURL: "https://netbird.example.com:33073",
			expectedManagementURL: "https://netbird.example.com:33073",
			fileShouldNotChange:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tempDir := t.TempDir()
			configPath := filepath.Join(tempDir, "config.json")
			config, err := UpdateOrCreateConfig(ConfigInput{
				ManagementURL: tt.previousManagementURL,
				ConfigPath:    configPath,
			})
			require.NoError(t, err, "failed to create testing config")
			previousContent, err := os.ReadFile(configPath)
			require.NoError(t, err, "failed to read initial config")
			resultConfig, err := UpdateOldManagementURL(context.TODO(), config, configPath)
			require.NoError(t, err, "got error when updating old management url")
			require.Equal(t, tt.expectedManagementURL, resultConfig.ManagementURL.String())
			newContent, err := os.ReadFile(configPath)
			require.NoError(t, err, "failed to read updated config")
			if tt.fileShouldNotChange {
				require.Equal(t, string(previousContent), string(newContent), "file should not change")
			} else {
				require.NotEqual(t, string(previousContent), string(newContent), "file should have changed")
			}
		})
	}
}

func TestUpdateOldManagementURL_ConfiguredDomainMigration(t *testing.T) {
	origDefault := DefaultManagementURL
	origMigrate := MigrateFromManagementURLs
	origProber := newMgmProber
	t.Cleanup(func() {
		DefaultManagementURL = origDefault
		MigrateFromManagementURLs = origMigrate
		newMgmProber = origProber
	})

	t.Run("migrates configured old domain and preserves identity and settings", func(t *testing.T) {
		DefaultManagementURL = "https://vpn.ztoky.cn"
		MigrateFromManagementURLs = "https://cloink.4w.ink"

		var probedAddr string
		var probedTLS bool
		probeCalls := 0
		newMgmProber = func(_ context.Context, addr string, _ wgtypes.Key, tlsEnabled bool) (mgmProber, error) {
			probeCalls++
			probedAddr = addr
			probedTLS = tlsEnabled
			return &mockMgmProber{}, nil
		}

		configPath := filepath.Join(t.TempDir(), "default.json")
		psk := "keep-this-psk"
		origCfg, err := UpdateOrCreateConfig(ConfigInput{
			ManagementURL: "https://cloink.4w.ink:443",
			ConfigPath:    configPath,
			PreSharedKey:  &psk,
			Name:          "work-profile",
		})
		require.NoError(t, err)
		require.True(t, NeedsManagementURLMigration(origCfg))

		migrated, err := UpdateOldManagementURL(context.Background(), origCfg, configPath)
		require.NoError(t, err)
		require.Equal(t, 1, probeCalls)
		require.Equal(t, "vpn.ztoky.cn:443", probedAddr)
		require.True(t, probedTLS)
		require.Equal(t, "https://vpn.ztoky.cn:443", migrated.ManagementURL.String())
		require.Equal(t, origCfg.PrivateKey, migrated.PrivateKey, "WireGuard private key must be preserved")
		require.Equal(t, origCfg.AuthKey, migrated.AuthKey, "AuthKey must be preserved")
		require.Equal(t, psk, migrated.PreSharedKey, "PreSharedKey must be preserved")
		require.Equal(t, "work-profile", migrated.Name, "profile name must be preserved")

		// Verify persisted on disk and second call is a zero-probe no-op.
		reloaded, err := GetExistingConfig(configPath)
		require.NoError(t, err)
		require.Equal(t, "https://vpn.ztoky.cn:443", reloaded.ManagementURL.String())
		require.Equal(t, origCfg.PrivateKey, reloaded.PrivateKey)
		require.False(t, NeedsManagementURLMigration(reloaded))

		again, err := UpdateOldManagementURL(context.Background(), reloaded, configPath)
		require.NoError(t, err)
		require.Equal(t, 1, probeCalls, "already-migrated config must not trigger another probe")
		require.Equal(t, "https://vpn.ztoky.cn:443", again.ManagementURL.String())
	})

	t.Run("supports comma-separated list, bare hostnames, and host:port entries", func(t *testing.T) {
		DefaultManagementURL = "https://vpn.ztoky.cn"
		MigrateFromManagementURLs = " old1.example.com , https://cloink.4w.ink , legacy.local:8443 "

		cases := []struct {
			name        string
			storedURL   string
			shouldMatch bool
		}{
			{"bare hostname case-insensitive", "https://OLD1.EXAMPLE.COM:443", true},
			{"full URL default port", "https://cloink.4w.ink:443", true},
			{"explicit host:port match", "https://legacy.local:8443", true},
			{"explicit host:port mismatch", "https://legacy.local:9443", false},
			{"unrelated custom server", "https://custom.corp.internal:443", false},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				probeCalls := 0
				newMgmProber = func(_ context.Context, _ string, _ wgtypes.Key, _ bool) (mgmProber, error) {
					probeCalls++
					return &mockMgmProber{}, nil
				}

				configPath := filepath.Join(t.TempDir(), "default.json")
				cfg, err := UpdateOrCreateConfig(ConfigInput{
					ManagementURL: tc.storedURL,
					ConfigPath:    configPath,
				})
				require.NoError(t, err)
				require.Equal(t, tc.shouldMatch, NeedsManagementURLMigration(cfg))

				res, err := UpdateOldManagementURL(context.Background(), cfg, configPath)
				require.NoError(t, err)
				if tc.shouldMatch {
					require.Equal(t, 1, probeCalls)
					require.Equal(t, "https://vpn.ztoky.cn:443", res.ManagementURL.String())
				} else {
					require.Equal(t, 0, probeCalls)
					require.Equal(t, tc.storedURL, res.ManagementURL.String())
				}
			})
		}
	})

	t.Run("falls back to original config without touching disk when health check fails", func(t *testing.T) {
		DefaultManagementURL = "https://vpn.ztoky.cn"
		MigrateFromManagementURLs = "https://cloink.4w.ink"
		newMgmProber = func(_ context.Context, _ string, _ wgtypes.Key, _ bool) (mgmProber, error) {
			return &mockMgmProber{healthErr: errors.New("connection refused")}, nil
		}

		configPath := filepath.Join(t.TempDir(), "default.json")
		origCfg, err := UpdateOrCreateConfig(ConfigInput{
			ManagementURL: "https://cloink.4w.ink:443",
			ConfigPath:    configPath,
		})
		require.NoError(t, err)
		beforeBytes, err := os.ReadFile(configPath)
		require.NoError(t, err)

		res, err := UpdateOldManagementURL(context.Background(), origCfg, configPath)
		require.Error(t, err)
		require.NotNil(t, res, "fallback must return original non-nil config")
		require.Equal(t, "https://cloink.4w.ink:443", res.ManagementURL.String())

		afterBytes, err := os.ReadFile(configPath)
		require.NoError(t, err)
		require.Equal(t, string(beforeBytes), string(afterBytes), "failed probe must not modify config on disk")
	})

	t.Run("skips migration when MDM enforces ManagementURL and preserves non-URL MDM policy", func(t *testing.T) {
		DefaultManagementURL = "https://vpn.ztoky.cn"
		MigrateFromManagementURLs = "https://cloink.4w.ink"

		probeCalls := 0
		newMgmProber = func(_ context.Context, _ string, _ wgtypes.Key, _ bool) (mgmProber, error) {
			probeCalls++
			return &mockMgmProber{}, nil
		}

		// Case 1: MDM enforces ManagementURL -> must not probe or overwrite
		configPath1 := filepath.Join(t.TempDir(), "mdm-url.json")
		cfg1, err := UpdateOrCreateConfig(ConfigInput{
			ManagementURL: "https://cloink.4w.ink:443",
			ConfigPath:    configPath1,
		})
		require.NoError(t, err)
		cfg1.ApplyMDMPolicy(mdm.NewPolicy(map[string]any{
			mdm.KeyManagementURL: "https://cloink.4w.ink:443",
		}))
		require.False(t, NeedsManagementURLMigration(cfg1))
		res1, err := UpdateOldManagementURL(context.Background(), cfg1, configPath1)
		require.NoError(t, err)
		require.Equal(t, 0, probeCalls)
		require.Equal(t, "https://cloink.4w.ink:443", res1.ManagementURL.String())

		// Case 2: MDM enforces another key (not ManagementURL) -> migrates and preserves policy
		configPath2 := filepath.Join(t.TempDir(), "mdm-other.json")
		cfg2, err := UpdateOrCreateConfig(ConfigInput{
			ManagementURL: "https://cloink.4w.ink:443",
			ConfigPath:    configPath2,
		})
		require.NoError(t, err)
		cfg2.ApplyMDMPolicy(mdm.NewPolicy(map[string]any{
			mdm.KeyDisableProfiles: true,
		}))
		res2, err := UpdateOldManagementURL(context.Background(), cfg2, configPath2)
		require.NoError(t, err)
		require.Equal(t, 1, probeCalls)
		require.Equal(t, "https://vpn.ztoky.cn:443", res2.ManagementURL.String())
		disabled, ok := res2.Policy().GetBool(mdm.KeyDisableProfiles)
		require.True(t, ok && disabled, "non-URL MDM policy must survive migration")
	})

	t.Run("does not migrate when MigrateFromManagementURLs is empty", func(t *testing.T) {
		DefaultManagementURL = "https://vpn.ztoky.cn"
		MigrateFromManagementURLs = ""

		probeCalls := 0
		newMgmProber = func(_ context.Context, _ string, _ wgtypes.Key, _ bool) (mgmProber, error) {
			probeCalls++
			return &mockMgmProber{}, nil
		}

		configPath := filepath.Join(t.TempDir(), "default.json")
		cfg, err := UpdateOrCreateConfig(ConfigInput{
			ManagementURL: "https://cloink.4w.ink:443",
			ConfigPath:    configPath,
		})
		require.NoError(t, err)
		require.False(t, NeedsManagementURLMigration(cfg))

		res, err := UpdateOldManagementURL(context.Background(), cfg, configPath)
		require.NoError(t, err)
		require.Equal(t, 0, probeCalls)
		require.Equal(t, "https://cloink.4w.ink:443", res.ManagementURL.String())
	})
}
