// Package rrset gives DNS providers that store record sets (one name and type,
// several values) instead of single records an ID for one value of a set.
//
// The ID has the form v1|<TYPE>|<fqdn>|<base64url(content)>. It carries
// everything needed to find the value again, so such a provider keeps no
// mapping of its own. Creating and deleting through these IDs must add or
// remove that one value and leave the rest of the set alone: a DNS-01 order
// for a wildcard plus its apex puts two TXT values on the same
// _acme-challenge name, and removing one must not remove the other.
package rrset

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const version = "v1"

// ErrInvalidID is returned by Parse for a string that is not an rrset ID.
var ErrInvalidID = errors.New("rrset: not a record set ID")

// ID identifies one value in a record set.
type ID struct {
	Type    string
	Name    string
	Content string
}

// String encodes the ID. Type is upper-cased and Name lower-cased without a
// trailing dot, so the same value always gets the same ID.
func (id ID) String() string {
	return strings.Join([]string{
		version,
		strings.ToUpper(id.Type),
		CanonicalName(id.Name),
		base64.RawURLEncoding.EncodeToString([]byte(id.Content)),
	}, "|")
}

// Parse decodes an ID made by String.
func Parse(s string) (ID, error) {
	parts := strings.Split(s, "|")
	if len(parts) != 4 || parts[0] != version || parts[1] == "" || parts[2] == "" {
		return ID{}, fmt.Errorf("%w: %q", ErrInvalidID, s)
	}
	content, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return ID{}, fmt.Errorf("%w: %q: %v", ErrInvalidID, s, err)
	}
	return ID{Type: parts[1], Name: parts[2], Content: string(content)}, nil
}

// CanonicalName lower-cases a DNS name and strips one trailing dot.
func CanonicalName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}
