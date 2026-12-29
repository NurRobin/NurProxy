package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/shared/crypto"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// SameProviderZone reports whether the zone row zoneID certainly stands for
// the provider zone of the zone row otherZoneID, or of its snapshot
// (otherProviderID, otherExternalID) when that row is gone. Two rows are one
// zone when they have the same external id and the same provider: the same
// row, or rows whose type and configuration differ in secrets at most, as
// after a key was replaced. The external id alone proves nothing, since name
// servers of different providers may both serve a zone of that name. Where the
// secret is the whole configuration (Hetzner, deSEC), another one may belong to
// another account, so it has to be equal too. Whatever cannot be told, because
// a row is gone, is not the same zone.
func (d *DB) SameProviderZone(zoneID, otherZoneID, otherProviderID, otherExternalID string) (bool, error) {
	return d.sameProviderZone(d.read, zoneID, otherZoneID, otherProviderID, otherExternalID)
}

func (d *DB) sameProviderZone(q queryRower, zoneID, otherZoneID, otherProviderID, otherExternalID string) (bool, error) {
	if zoneID == "" {
		return false, nil
	}
	if zoneID == otherZoneID {
		return true, nil
	}
	providerID, externalID, err := zoneSnapshot(q, zoneID)
	if err != nil {
		return false, err
	}
	if otherProviderID == "" {
		if otherProviderID, otherExternalID, err = zoneSnapshot(q, otherZoneID); err != nil {
			return false, err
		}
	}
	if providerID == "" || otherProviderID == "" || externalID == "" || externalID != otherExternalID {
		return false, nil
	}
	if providerID == otherProviderID {
		return true, nil
	}
	return d.sameEndpoint(q, providerID, otherProviderID)
}

func (d *DB) sameEndpoint(q queryRower, providerID, otherProviderID string) (bool, error) {
	mine, ok, err := d.providerEndpoint(q, providerID)
	if err != nil || !ok {
		return false, err
	}
	other, ok, err := d.providerEndpoint(q, otherProviderID)
	if err != nil || !ok {
		return false, err
	}
	return reflect.DeepEqual(mine, other), nil
}

// SameZoneSource reports whether an external zone id means the same zone at
// both provider rows: the same row, two rows of one type whose zone ids are
// unique (provider.ProviderInfo.UniqueZoneIDs), or two rows for the same
// server or account (see SameProviderZone).
func (d *DB) SameZoneSource(a, b *models.Provider) (bool, error) {
	if a.ID == b.ID {
		return true, nil
	}
	if a.Type != b.Type {
		return false, nil
	}
	if p, err := provider.Get(a.Type); err == nil && p.Info().UniqueZoneIDs {
		return true, nil
	}
	return d.sameEndpoint(d.read, a.ID, b.ID)
}

// zoneSnapshot returns the provider and external id of a zone row, both ""
// when the row is gone.
func zoneSnapshot(q queryRower, zoneID string) (providerID, externalID string, err error) {
	err = q.QueryRow(`SELECT provider_id, external_id FROM zones WHERE id = ?`, zoneID).Scan(&providerID, &externalID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", "", fmt.Errorf("reading zone %s: %w", zoneID, err)
	}
	return providerID, externalID, nil
}

// endpoint is what a provider row talks to: its type and its configuration
// without empty values, and without secrets unless there is nothing else.
type endpoint struct {
	providerType string
	config       map[string]any
}

// providerEndpoint returns the endpoint of a provider row; ok is false when
// the row is gone or its configuration is not readable as an object.
func (d *DB) providerEndpoint(q queryRower, id string) (e endpoint, ok bool, err error) {
	var enc string
	err = q.QueryRow(`SELECT type, config FROM providers WHERE id = ?`, id).Scan(&e.providerType, &enc)
	if errors.Is(err, sql.ErrNoRows) {
		return e, false, nil
	}
	if err != nil {
		return e, false, fmt.Errorf("reading provider %s: %w", id, err)
	}
	config, err := crypto.DecryptString(d.cryptoKey, enc)
	if err != nil {
		return e, false, fmt.Errorf("decrypting provider config: %w", err)
	}
	if json.Unmarshal([]byte(config), &e.config) != nil {
		return e, false, nil
	}
	maps.DeleteFunc(e.config, func(_ string, v any) bool { return v == nil || v == "" })
	// An unregistered type has no known secrets, so everything is compared.
	if p, pErr := provider.Get(e.providerType); pErr == nil {
		public := maps.Clone(e.config)
		for _, f := range p.Info().ConfigFields {
			if f.Secret {
				delete(public, f.Key)
			}
		}
		if len(public) > 0 {
			e.config = public
		}
	}
	return e, true, nil
}
