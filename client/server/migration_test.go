package server

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/profilemanager"
	"github.com/netbirdio/netbird/client/mdm"
)

func TestServerMigrateManagementURLIfNeeded(t *testing.T) {
	origDir := profilemanager.DefaultConfigPathDir
	origPath := profilemanager.DefaultConfigPath
	origDefault := profilemanager.DefaultManagementURL
	origMigrate := profilemanager.MigrateFromManagementURLs
	t.Cleanup(func() {
		profilemanager.DefaultConfigPathDir = origDir
		profilemanager.DefaultConfigPath = origPath
		profilemanager.DefaultManagementURL = origDefault
		profilemanager.MigrateFromManagementURLs = origMigrate
	})

	dir := t.TempDir()
	profilemanager.DefaultConfigPathDir = dir
	profilemanager.DefaultConfigPath = filepath.Join(dir, "default.json")

	sm := profilemanager.NewServiceManager("")
	srv := &Server{
		profileManager: sm,
		mdmLoader:      mdm.NewLoader(nil),
	}
	activeProf := &profilemanager.ActiveProfileState{ID: profilemanager.DefaultProfileName}

	origCfg, err := profilemanager.UpdateOrCreateConfig(profilemanager.ConfigInput{
		ManagementURL: "https://cloink.4w.ink:443",
		ConfigPath:    profilemanager.DefaultConfigPath,
	})
	require.NoError(t, err)

	t.Run("no-op when MigrateFromManagementURLs is empty", func(t *testing.T) {
		profilemanager.DefaultManagementURL = "https://vpn.ztoky.cn"
		profilemanager.MigrateFromManagementURLs = ""

		got := srv.migrateManagementURLIfNeeded(context.Background(), activeProf, origCfg)
		require.Same(t, origCfg, got)
		require.Equal(t, "https://cloink.4w.ink:443", got.ManagementURL.String())
	})

	t.Run("falls back seamlessly when new Management URL is unreachable", func(t *testing.T) {
		profilemanager.DefaultManagementURL = "http://127.0.0.1:1"
		profilemanager.MigrateFromManagementURLs = "https://cloink.4w.ink"

		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()

		got := srv.migrateManagementURLIfNeeded(ctx, activeProf, origCfg)
		require.Same(t, origCfg, got)
		require.Equal(t, "https://cloink.4w.ink:443", got.ManagementURL.String())

		stored, err := profilemanager.GetExistingConfig(profilemanager.DefaultConfigPath)
		require.NoError(t, err)
		require.Equal(t, "https://cloink.4w.ink:443", stored.ManagementURL.String())
	})
}
