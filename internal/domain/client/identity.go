// Package client models the request inputs supplied by nginx for one request.
package client

import "net/netip"

// Identity is the Client identity: source IP, URI path (no query), and
// User-Agent supplied by nginx.
type Identity struct {
	IP        netip.Addr
	URI       string
	UserAgent string
}
