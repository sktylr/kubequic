package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/quic-go/quic-go/http3"
)

const (
	certFile = "/etc/tls/leaf/tls.crt"
	keyFile  = "/etc/tls/leaf/tls.key"
	caFile   = "/etc/tls/ca/ca.crt"
)

type tlsSnapshot struct {
	cert      *tls.Certificate
	clientCAs *x509.CertPool
}

var currentTLS atomic.Value

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.Println("starting HTTP/3 server")

	if err := reloadTLSState(); err != nil {
		log.Fatal("initial TLS load failed:", err)
	}

	go watchPath(certFile)
	go watchPath(caFile)

	srv := &http3.Server{
		Addr: ":8443",
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			NextProtos: []string{http3.NextProtoH3},
			GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				v := currentTLS.Load()
				if v == nil {
					return nil, errors.New("TLS not initialised")
				}
				snap := v.(*tlsSnapshot)

				cfg := &tls.Config{
					MinVersion:   tls.VersionTLS13,
					NextProtos:   []string{http3.NextProtoH3},
					Certificates: []tls.Certificate{*snap.cert},
				}

				if snap.clientCAs != nil {
					cfg.ClientAuth = tls.RequireAndVerifyClientCert
					cfg.ClientCAs = snap.clientCAs
				} else {
					cfg.ClientAuth = tls.NoClientCert
				}

				return cfg, nil
			},
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mtls := r.TLS != nil && len(r.TLS.PeerCertificates) > 0
			log.Printf("%s HTTP/%d %s (mtls=%v)", r.Method, r.ProtoMajor, r.URL.Path, mtls)
			res := fmt.Sprintf("Hello, QUIC World!\nUsing mTLS? = %t\n", mtls)
			w.Write([]byte(res))
		}),
	}

	log.Println("listening on :8443")
	log.Fatal(srv.ListenAndServe())
}

// reloadTLSState reloads leaf cert + CA bundle and swaps atomically.
func reloadTLSState() error {
	start := time.Now()

	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}

	clientCAs, err := loadClientCA(caFile)
	if err != nil {
		return err
	}

	currentTLS.Store(&tlsSnapshot{
		cert:      &cert,
		clientCAs: clientCAs,
	})
	log.Printf(
		"TLS state updated: mtls=%v (took=%s)",
		clientCAs != nil,
		time.Since(start),
	)
	return nil
}

// loadClientCA loads PEM files from a directory.
// Returns nil if the directory does not exist or contains no certs.
func loadClientCA(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, nil
	}
	return pool, nil
}

// watchPath watches a directory and triggers TLS reloads.
func watchPath(path string) {
	dir := filepath.Dir(path)
	log.Printf("watching TLS path: %s", dir)

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		log.Println("fsnotify init failed:", err)
		return
	}
	defer watcher.Close()

	if err := watcher.Add(dir); err != nil {
		log.Println("fsnotify add failed:", err)
		return
	}

	var lastReload time.Time

	for {
		select {
		case event, ok := <-watcher.Events:
			if !ok {
				return
			}

			if event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Remove|fsnotify.Rename) == 0 {
				continue
			}
			if time.Since(lastReload) < time.Second {
				continue
			}
			lastReload = time.Now()

			log.Printf("fsnotify event: %s (%s)", event.Name, event.Op)

			if err := reloadTLSState(); err != nil {
				log.Println("TLS reload failed:", err)
			}

		case err, ok := <-watcher.Errors:
			if !ok {
				log.Println("fsnotify errors channel closed")
				return
			}
			log.Println("fsnotify error:", err)
		}
	}
}
