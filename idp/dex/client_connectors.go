package dex

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/netbirdio/dex/storage"
)

// addConnectorToClientWhitelists appends connectorID to every OAuth client that
// has a non-empty AllowedConnectors list. Clients with an empty list allow all
// connectors and are left untouched.
func addConnectorToClientWhitelists(ctx context.Context, stor storage.Storage, connectorID string) error {
	if connectorID == "" {
		return nil
	}

	clients, err := stor.ListClients(ctx)
	if err != nil {
		return fmt.Errorf("list clients: %w", err)
	}

	var errs []error
	for _, client := range clients {
		if len(client.AllowedConnectors) == 0 || slices.Contains(client.AllowedConnectors, connectorID) {
			continue
		}
		if err := stor.UpdateClient(ctx, client.ID, func(old storage.Client) (storage.Client, error) {
			if len(old.AllowedConnectors) == 0 || slices.Contains(old.AllowedConnectors, connectorID) {
				return old, nil
			}
			old.AllowedConnectors = append(slices.Clone(old.AllowedConnectors), connectorID)
			return old, nil
		}); err != nil {
			errs = append(errs, fmt.Errorf("update client %s: %w", client.ID, err))
		}
	}
	return errors.Join(errs...)
}

// removeConnectorFromClientWhitelists removes connectorID from every OAuth
// client's AllowedConnectors list. Clients with an empty list are unaffected.
func removeConnectorFromClientWhitelists(ctx context.Context, stor storage.Storage, connectorID string) error {
	if connectorID == "" {
		return nil
	}

	clients, err := stor.ListClients(ctx)
	if err != nil {
		return fmt.Errorf("list clients: %w", err)
	}

	var errs []error
	for _, client := range clients {
		if !slices.Contains(client.AllowedConnectors, connectorID) {
			continue
		}
		if err := stor.UpdateClient(ctx, client.ID, func(old storage.Client) (storage.Client, error) {
			if !slices.Contains(old.AllowedConnectors, connectorID) {
				return old, nil
			}
			filtered := make([]string, 0, len(old.AllowedConnectors)-1)
			for _, id := range old.AllowedConnectors {
				if id != connectorID {
					filtered = append(filtered, id)
				}
			}
			if len(filtered) == 0 {
				filtered = nil
			}
			old.AllowedConnectors = filtered
			return old, nil
		}); err != nil {
			errs = append(errs, fmt.Errorf("update client %s: %w", client.ID, err))
		}
	}
	return errors.Join(errs...)
}

// syncClientAllowedConnectors adds every connector currently in storage to each
// client's non-empty AllowedConnectors list. This heals stale allowlists that
// omit connectors, while clients with an empty list keep allowing everything.
func syncClientAllowedConnectors(ctx context.Context, stor storage.Storage) error {
	connectors, err := stor.ListConnectors(ctx)
	if err != nil {
		return fmt.Errorf("list connectors: %w", err)
	}
	connectorIDs := make([]string, 0, len(connectors))
	for _, conn := range connectors {
		if conn.ID != "" {
			connectorIDs = append(connectorIDs, conn.ID)
		}
	}

	clients, err := stor.ListClients(ctx)
	if err != nil {
		return fmt.Errorf("list clients: %w", err)
	}

	var errs []error
	for _, client := range clients {
		if len(client.AllowedConnectors) == 0 || !hasMissingConnector(client.AllowedConnectors, connectorIDs) {
			continue
		}
		if err := stor.UpdateClient(ctx, client.ID, func(old storage.Client) (storage.Client, error) {
			if len(old.AllowedConnectors) == 0 {
				return old, nil
			}
			allowed := slices.Clone(old.AllowedConnectors)
			for _, id := range connectorIDs {
				if !slices.Contains(allowed, id) {
					allowed = append(allowed, id)
				}
			}
			old.AllowedConnectors = allowed
			return old, nil
		}); err != nil {
			errs = append(errs, fmt.Errorf("update client %s: %w", client.ID, err))
		}
	}
	return errors.Join(errs...)
}

func hasMissingConnector(allowed, connectorIDs []string) bool {
	for _, id := range connectorIDs {
		if !slices.Contains(allowed, id) {
			return true
		}
	}
	return false
}
