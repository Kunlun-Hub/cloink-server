package dex

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/netbirdio/dex/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCreateConnector_AddsConnectorToNonEmptyClientWhitelists(t *testing.T) {
	ctx := context.Background()
	p, cleanup := newTestProvider(t)
	defer cleanup()

	require.NoError(t, p.storage.CreateClient(ctx, storage.Client{
		ID:                "netbird-dashboard",
		AllowedConnectors: []string{"local", "wechatwork-d81hkf8evt4s738g176g", "pocketid-d7uvuuoevt4s73c62urg"},
	}))
	require.NoError(t, p.storage.CreateClient(ctx, storage.Client{
		ID:                "netbird-cli",
		AllowedConnectors: []string{"pocketid-d7uvuuoevt4s73c62urg"},
	}))

	_, err := p.CreateConnector(ctx, &ConnectorConfig{
		ID:           "dckhb5gevt4s73d6aa2g",
		Name:         "WSSO",
		Type:         "oidc",
		Issuer:       "https://wsso.4w.ink",
		ClientID:     "client-id",
		ClientSecret: "client-secret",
	})
	require.NoError(t, err)

	dashboard, err := p.storage.GetClient(ctx, "netbird-dashboard")
	require.NoError(t, err)
	assert.Equal(t, []string{
		"local",
		"wechatwork-d81hkf8evt4s738g176g",
		"pocketid-d7uvuuoevt4s73c62urg",
		"dckhb5gevt4s73d6aa2g",
	}, dashboard.AllowedConnectors, "new connector must be appended to non-empty allowlists")

	cli, err := p.storage.GetClient(ctx, "netbird-cli")
	require.NoError(t, err)
	assert.Equal(t, []string{
		"pocketid-d7uvuuoevt4s73c62urg",
		"dckhb5gevt4s73d6aa2g",
	}, cli.AllowedConnectors)
}

func TestCreateConnector_KeepsEmptyClientWhitelistEmpty(t *testing.T) {
	ctx := context.Background()
	p, cleanup := newTestProvider(t)
	defer cleanup()

	require.NoError(t, p.storage.CreateClient(ctx, storage.Client{
		ID:                "netbird-dashboard",
		AllowedConnectors: nil,
	}))

	_, err := p.CreateConnector(ctx, &ConnectorConfig{
		ID:           "dckhb5gevt4s73d6aa2g",
		Name:         "WSSO",
		Type:         "oidc",
		Issuer:       "https://wsso.4w.ink",
		ClientID:     "client-id",
		ClientSecret: "client-secret",
	})
	require.NoError(t, err)

	client, err := p.storage.GetClient(ctx, "netbird-dashboard")
	require.NoError(t, err)
	assert.Empty(t, client.AllowedConnectors, "empty allowlist means all connectors allowed and must stay empty")
}

func TestDeleteConnector_RemovesConnectorFromClientWhitelists(t *testing.T) {
	ctx := context.Background()
	p, cleanup := newTestProvider(t)
	defer cleanup()

	_, err := p.CreateConnector(ctx, &ConnectorConfig{
		ID:           "dckhb5gevt4s73d6aa2g",
		Name:         "WSSO",
		Type:         "oidc",
		Issuer:       "https://wsso.4w.ink",
		ClientID:     "client-id",
		ClientSecret: "client-secret",
	})
	require.NoError(t, err)

	require.NoError(t, p.storage.CreateClient(ctx, storage.Client{
		ID:                "netbird-dashboard",
		AllowedConnectors: []string{"local", "dckhb5gevt4s73d6aa2g", "pocketid-d7uvuuoevt4s73c62urg"},
	}))
	require.NoError(t, p.storage.CreateClient(ctx, storage.Client{
		ID:                "netbird-cli",
		AllowedConnectors: []string{"local"},
	}))
	require.NoError(t, p.storage.CreateClient(ctx, storage.Client{
		ID:                "netbird-empty",
		AllowedConnectors: nil,
	}))
	require.NoError(t, p.storage.CreateClient(ctx, storage.Client{
		ID:                "netbird-only-target",
		AllowedConnectors: []string{"dckhb5gevt4s73d6aa2g"},
	}))

	require.NoError(t, p.DeleteConnector(ctx, "dckhb5gevt4s73d6aa2g"))

	dashboard, err := p.storage.GetClient(ctx, "netbird-dashboard")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"local", "pocketid-d7uvuuoevt4s73c62urg"}, dashboard.AllowedConnectors)

	cli, err := p.storage.GetClient(ctx, "netbird-cli")
	require.NoError(t, err)
	assert.Equal(t, []string{"local"}, cli.AllowedConnectors, "unrelated allowlist must be untouched")

	empty, err := p.storage.GetClient(ctx, "netbird-empty")
	require.NoError(t, err)
	assert.Empty(t, empty.AllowedConnectors, "empty allowlist must remain empty")

	onlyTarget, err := p.storage.GetClient(ctx, "netbird-only-target")
	require.NoError(t, err)
	assert.Empty(t, onlyTarget.AllowedConnectors)
}

func TestStartup_SyncsStaleClientWhitelists(t *testing.T) {
	ctx := context.Background()
	tmpDir, err := os.MkdirTemp("", "dex-stale-whitelist-*")
	require.NoError(t, err)
	defer os.RemoveAll(tmpDir)

	dbFile := filepath.Join(tmpDir, "dex.db")
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	stor := openTestStorage(t, tmpDir)

	staleWhitelist := []string{
		"local",
		"wechatwork-d81hkf8evt4s738g176g",
		"pocketid-d7uvuuoevt4s73c62urg",
	}
	for _, id := range append(staleWhitelist, "dckhb5gevt4s73d6aa2g") {
		require.NoError(t, stor.CreateConnector(ctx, storage.Connector{
			ID:   id,
			Type: "oidc",
			Name: id,
		}))
	}
	require.NoError(t, stor.CreateClient(ctx, storage.Client{
		ID:                "netbird-dashboard",
		AllowedConnectors: staleWhitelist,
	}))
	require.NoError(t, stor.CreateClient(ctx, storage.Client{
		ID:                "netbird-cli",
		AllowedConnectors: staleWhitelist,
	}))
	require.NoError(t, stor.CreateClient(ctx, storage.Client{
		ID:                "netbird-empty",
		AllowedConnectors: nil,
	}))
	require.NoError(t, stor.Close())

	yamlConfig := &YAMLConfig{
		Issuer: "http://localhost:5556/dex",
		Storage: Storage{
			Type: "sqlite3",
			Config: map[string]interface{}{
				"file": dbFile,
			},
		},
		EnablePasswordDB: true,
	}

	stor2, err := yamlConfig.Storage.OpenStorage(logger)
	require.NoError(t, err)
	defer stor2.Close()

	require.NoError(t, initializeStorage(ctx, stor2, yamlConfig))

	expected := []string{
		"local",
		"wechatwork-d81hkf8evt4s738g176g",
		"pocketid-d7uvuuoevt4s73c62urg",
		"dckhb5gevt4s73d6aa2g",
	}
	for _, clientID := range []string{"netbird-dashboard", "netbird-cli"} {
		client, err := stor2.GetClient(ctx, clientID)
		require.NoError(t, err)
		assert.ElementsMatch(t, expected, client.AllowedConnectors, "%s should include existing connectors missing from its stale allowlist", clientID)
	}

	empty, err := stor2.GetClient(ctx, "netbird-empty")
	require.NoError(t, err)
	assert.Empty(t, empty.AllowedConnectors, "empty allowlist should remain empty")

	// A second startup must be a no-op and must not duplicate entries.
	require.NoError(t, initializeStorage(ctx, stor2, yamlConfig))
	dashboard, err := stor2.GetClient(ctx, "netbird-dashboard")
	require.NoError(t, err)
	assert.ElementsMatch(t, expected, dashboard.AllowedConnectors)
}

func TestCreateConnector_ClientSyncFailureDoesNotFailCreation(t *testing.T) {
	ctx := context.Background()
	p, cleanup := newTestProvider(t)
	defer cleanup()

	require.NoError(t, p.storage.CreateClient(ctx, storage.Client{
		ID:                "netbird-dashboard",
		AllowedConnectors: []string{"local"},
	}))
	require.NoError(t, p.storage.CreateClient(ctx, storage.Client{
		ID:                "netbird-cli",
		AllowedConnectors: []string{"local"},
	}))
	p.storage = &updateFailingStorage{Storage: p.storage, failClientID: "netbird-dashboard"}

	_, err := p.CreateConnector(ctx, &ConnectorConfig{
		ID:           "dckhb5gevt4s73d6aa2g",
		Name:         "WSSO",
		Type:         "oidc",
		Issuer:       "https://wsso.4w.ink",
		ClientID:     "client-id",
		ClientSecret: "client-secret",
	})
	require.NoError(t, err, "a client allowlist update failure must not block connector creation")

	_, err = p.storage.GetConnector(ctx, "dckhb5gevt4s73d6aa2g")
	require.NoError(t, err)

	dashboard, err := p.storage.GetClient(ctx, "netbird-dashboard")
	require.NoError(t, err)
	assert.Equal(t, []string{"local"}, dashboard.AllowedConnectors)

	cli, err := p.storage.GetClient(ctx, "netbird-cli")
	require.NoError(t, err)
	assert.Equal(t, []string{"local", "dckhb5gevt4s73d6aa2g"}, cli.AllowedConnectors, "other clients must still be updated")
}

func TestDeleteConnector_ClientSyncFailureDoesNotFailDeletion(t *testing.T) {
	ctx := context.Background()
	p, cleanup := newTestProvider(t)
	defer cleanup()

	_, err := p.CreateConnector(ctx, &ConnectorConfig{
		ID:           "dckhb5gevt4s73d6aa2g",
		Name:         "WSSO",
		Type:         "oidc",
		Issuer:       "https://wsso.4w.ink",
		ClientID:     "client-id",
		ClientSecret: "client-secret",
	})
	require.NoError(t, err)
	require.NoError(t, p.storage.CreateClient(ctx, storage.Client{
		ID:                "netbird-dashboard",
		AllowedConnectors: []string{"local", "dckhb5gevt4s73d6aa2g"},
	}))
	p.storage = &updateFailingStorage{Storage: p.storage, failClientID: "netbird-dashboard"}

	require.NoError(t, p.DeleteConnector(ctx, "dckhb5gevt4s73d6aa2g"),
		"a client allowlist update failure must not block connector deletion")

	_, err = p.storage.GetConnector(ctx, "dckhb5gevt4s73d6aa2g")
	assert.ErrorIs(t, err, storage.ErrNotFound)
}

func TestStartup_ClientSyncFailureDoesNotBlockInitialization(t *testing.T) {
	ctx := context.Background()
	p, cleanup := newTestProvider(t)
	defer cleanup()

	stor := &updateFailingStorage{Storage: p.storage, failClientID: "netbird-dashboard"}
	require.NoError(t, stor.Storage.CreateConnector(ctx, storage.Connector{
		ID:   "dckhb5gevt4s73d6aa2g",
		Type: "oidc",
		Name: "WSSO",
	}))
	require.NoError(t, stor.Storage.CreateClient(ctx, storage.Client{
		ID:                "netbird-dashboard",
		AllowedConnectors: []string{"local"},
	}))

	require.NoError(t, initializeStorage(ctx, stor, &YAMLConfig{EnablePasswordDB: true}),
		"a client allowlist sync failure must not block startup initialization")
}

func TestDisableLocalAuth_RemovesLocalFromClientWhitelists(t *testing.T) {
	ctx := context.Background()
	p, cleanup := newTestProvider(t)
	defer cleanup()

	require.NoError(t, ensureLocalConnector(ctx, p.storage))
	_, err := p.CreateConnector(ctx, &ConnectorConfig{
		ID:           "dckhb5gevt4s73d6aa2g",
		Name:         "WSSO",
		Type:         "oidc",
		Issuer:       "https://wsso.4w.ink",
		ClientID:     "client-id",
		ClientSecret: "client-secret",
	})
	require.NoError(t, err)
	require.NoError(t, p.storage.CreateClient(ctx, storage.Client{
		ID:                "netbird-dashboard",
		AllowedConnectors: []string{"local", "dckhb5gevt4s73d6aa2g"},
	}))

	require.NoError(t, p.DisableLocalAuth(ctx))

	client, err := p.storage.GetClient(ctx, "netbird-dashboard")
	require.NoError(t, err)
	assert.Equal(t, []string{"dckhb5gevt4s73d6aa2g"}, client.AllowedConnectors)
}
