package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httputil"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/sktylr/kubequic/internal/config"
	"github.com/sktylr/kubequic/pkg/proxy/internal/events"
	"github.com/sktylr/kubequic/pkg/proxy/internal/gateway"
	"github.com/sktylr/kubequic/pkg/proxy/internal/transport"
)

type Proxy struct {
	receiver *events.EventReceiver
	tr       transport.CloseableTransport
	gwTLS    *tls.Config
}

func NewProxy() *Proxy {
	cert, err := generateCertificate()
	if err != nil {
		// This is temporary since we are using pre-signed certs as part of a
		// POC. Later on, we will rely on certs stored in K8s, so we won't have
		// this error here at all
		panic(err)
	}

	baseTLS := &tls.Config{
		NextProtos:   []string{http3.NextProtoH3},
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}
	tr := transport.NewTransport(baseTLS)
	gw := gateway.NewGateway()
	receiver := events.NewEventReceiver(tr, gw)

	gwTLS := baseTLS.Clone()
	gwTLS.GetCertificate = func(ch *tls.ClientHelloInfo) (*tls.Certificate, error) {
		return gw.CertificateForHost(ch.ServerName)
	}

	return &Proxy{receiver: receiver, tr: tr, gwTLS: gwTLS}
}

func (p *Proxy) Serve() error {
	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			fmt.Printf("Received request: %s %s\n", req.Method, req.URL)
			req.URL.Scheme = "https"
			req.URL.Host = "backend-service.default:8443"
		},
		Transport: p.tr,
	}

	server := &http3.Server{
		Addr:      fmt.Sprintf(":%d", config.ProxyPort),
		TLSConfig: p.gwTLS,
		Handler:   proxy,
	}

	return server.ListenAndServe()
}

// Close cleans up the proxy. Once closed, the proxy can no longer forward
// requests to backends.
func (p *Proxy) Close() error {
	return p.tr.Close()
}

// Receiver returns the [events.EventReceiver] used by the proxy to handle
// events pushed by the control plane.
func (p *Proxy) Receiver() *events.EventReceiver {
	return p.receiver
}

func generateCertificate() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "localhost",
			Organization: []string{"Example Co"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	return tls.X509KeyPair(certPEM, keyPEM)
}
