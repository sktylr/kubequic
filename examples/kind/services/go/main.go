package main

import (
	"crypto/tls"
	"errors"
	"log"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/quic-go/quic-go/http3"
)

const (
	certFile = "/etc/tls/tls.crt"
	keyFile  = "/etc/tls/tls.key"
)

var currentCert atomic.Value

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.Println("starting HTTP/3 server")

	if err := loadCertificate(); err != nil {
		log.Fatal("initial TLS cert load failed:", err)
	}

	go watchCertificates(certFile)

	srv := &http3.Server{
		Addr: ":8443",
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			NextProtos: []string{http3.NextProtoH3},
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				c := currentCert.Load()
				if c == nil {
					return nil, errors.New("TLS certificate not available")
				}
				return c.(*tls.Certificate), nil
			},
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			log.Printf("%s HTTP/%d %s", r.Method, r.ProtoMajor, r.URL.Path)
			w.Write([]byte("Hello, QUIC World!\n"))
		}),
	}

	log.Println("listening on :8443")
	log.Fatal(srv.ListenAndServe())
}

// loadCertificate loads the TLS cert/key from disk and swaps it atomically.
func loadCertificate() error {
	start := time.Now()

	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}

	currentCert.Store(&cert)
	if cert.Leaf != nil {
		log.Printf(
			"TLS cert loaded: CN=%q NotBefore=%s NotAfter=%s (took=%s)",
			cert.Leaf.Subject.CommonName,
			cert.Leaf.NotBefore.Format(time.RFC3339),
			cert.Leaf.NotAfter.Format(time.RFC3339),
			time.Since(start),
		)
	} else {
		log.Printf("TLS cert loaded (took=%s)", time.Since(start))
	}

	return nil
}

func watchCertificates(certPath string) {
	dir := filepath.Dir(certPath)

	log.Printf("watching TLS directory: %s", dir)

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
				log.Println("fsnotify events channel closed")
				return
			}

			log.Printf("fsnotify event: %s (%s)", event.Name, event.Op)

			if event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) == 0 {
				continue
			}
			if time.Since(lastReload) < time.Second {
				continue
			}
			lastReload = time.Now()

			if err := loadCertificate(); err != nil {
				log.Println("TLS cert reload failed:", err)
			} else {
				log.Println("TLS cert reloaded successfully")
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
