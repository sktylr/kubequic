package gateway

import (
	"crypto/tls"
	"errors"
	"fmt"

	"github.com/sktylr/kubequic/pkg/proxy/internal/trie"
)

var ErrUnrecognisedHost = errors.New("gateway: unrecognised host")

// Gateway stores information about how traffic can access the data plane,
// including which certificates to present to the client depending on the SNI
// in their ClientHello message. We also support a fallback that is used in any
// situation where a more specific hostname match could not be performed.
type Gateway struct {
	certs *certificates
}

type certificates struct {
	// The certificates that are stored under a hostname pattern.
	Certs trie.ReverseTrie[tls.Certificate]
	// Fallback is used when a more specific match cannot be determined using
	// [certificates.Certs]. It is not mandatory and is only used if no match
	// can be found and it is non-nil.
	Fallback *tls.Certificate
}

// NewGateway instantiates a new [Gateway] object.
func NewGateway() *Gateway {
	gw := &Gateway{}
	gw.certs = &certificates{Certs: trie.NewReverseTrieBuilder[tls.Certificate]().Build()}
	return gw
}

// CertificateForHost finds the [tls.Certificate] that matches the host most
// accurately. Hosts can be matched exactly or by their suffix - exact matches
// carry higher priority and more specific suffixes also carry more weight.
func (g *Gateway) CertificateForHost(host string) (*tls.Certificate, error) {
	cert, ok := g.certs.Certs.Find(host)
	if !ok {
		if g.certs.Fallback != nil {
			return g.certs.Fallback, nil
		}
		return nil, fmt.Errorf("%w: hostname=%s", ErrUnrecognisedHost, host)
	}
	return cert, nil
}
