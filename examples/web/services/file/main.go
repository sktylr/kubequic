package main

import (
	crand "crypto/rand"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	mrand "math/rand/v2"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

const (
	ClearAddr  = ":8080"
	SecureAddr = ":8443"

	CertFile = "/etc/tls/leaf/tls.crt"
	KeyFile  = "/etc/tls/leaf/tls.key"
)

var (
	CurrentTLS atomic.Value

	MaxBytes int64
	MinBytes int64
)

type TLSSnapshot struct {
	Cert *tls.Certificate
}

type StreamReader struct{}

func (r *StreamReader) Read(p []byte) (int, error) {
	_, _ = crand.Read(p)
	return len(p), nil
}

func Handler(w http.ResponseWriter, r *http.Request) {
	size := mrand.Int64N(MaxBytes-MinBytes+1) + MinBytes

	log.Printf("Generating file with %dB size\n", size)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Stream-Size", fmt.Sprintf("%d", size))

	reader := &StreamReader{}
	start := time.Now()
	written, err := io.CopyN(w, reader, size)
	duration := time.Since(start)

	if err != nil {
		log.Printf("interrupted transfer: %v", err)
		return
	}
	log.Printf(
		"sent %d bytes in %s (%.2f MB/s)",
		written,
		duration,
		float64(written)/(1024*1024)/duration.Seconds(),
	)
}

func ServeClear(handler http.Handler) error {
	h2s := &http2.Server{}
	server := &http.Server{
		Addr:    ClearAddr,
		Handler: h2c.NewHandler(handler, h2s),
	}
	log.Printf("plaintext listening on %s (HTTP/1.1 + h2c)", ClearAddr)
	return server.ListenAndServe()
}

func ServeSecure(conf *tls.Config, handler http.Handler) error {
	conf = conf.Clone()
	conf.NextProtos = []string{"h2", "http/1.1"}
	server := &http.Server{
		Addr:      SecureAddr,
		Handler:   handler,
		TLSConfig: conf,
	}

	if err := http2.ConfigureServer(server, &http2.Server{}); err != nil {
		return err
	}

	log.Printf("TLS listening on %s (HTTP/1.1 + HTTP/2)", SecureAddr)
	return server.ListenAndServeTLS("", "")
}

func ServeH3(conf *tls.Config, handler http.Handler) error {
	conf = conf.Clone()
	conf.NextProtos = []string{http3.NextProtoH3}
	srv := &http3.Server{
		Addr:      SecureAddr,
		TLSConfig: conf,
		Handler:   handler,
	}

	log.Printf("TLS listening on %s (HTTP/3)", SecureAddr)
	return srv.ListenAndServe()
}

func main() {
	maxSize := flag.String("max", "10GB", "The maximum size of file to generate (default: 10GB)")
	minSize := flag.String("min", "1GB", "The minimum size of file to generate (default: 1GB)")
	flag.Parse()

	var err error
	MaxBytes, err = parseSize(*maxSize)
	if err != nil {
		log.Fatalf("invalid --max value: %v", err)
	}
	MinBytes, err = parseSize(*minSize)
	if err != nil {
		log.Fatalf("invalid --min value: %v", err)
	}
	if MinBytes > MaxBytes {
		log.Fatalf("--min cannot be larger than --max")
	}

	log.Printf("Generating files between %dB (%s) and %dB (%s)\n", MinBytes, *minSize, MaxBytes, *maxSize)

	mux := http.NewServeMux()
	mux.HandleFunc("/stream", Handler)

	if err := reloadTLSState(); err != nil {
		log.Fatal("Initial TLS setup failed:", err)
	}

	go watchPath(CertFile)

	go func() {
		if err := ServeClear(mux); err != nil {
			log.Fatal(err)
		}
	}()

	tlsConf := &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			v := CurrentTLS.Load()
			if v == nil {
				return nil, errors.New("tls not initialised")
			}
			return v.(*TLSSnapshot).Cert, nil
		},
	}

	go func() {
		if err := ServeSecure(tlsConf, mux); err != nil {
			log.Fatal(err)
		}
	}()

	if err := ServeH3(tlsConf, mux); err != nil {
		log.Fatal(err)
	}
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

// reloadTLSState reloads leaf cert and swaps atomically.
func reloadTLSState() error {
	start := time.Now()

	cert, err := tls.LoadX509KeyPair(CertFile, KeyFile)
	if err != nil {
		return err
	}

	CurrentTLS.Store(&TLSSnapshot{
		Cert: &cert,
	})
	log.Printf("TLS state updated: (took=%s)", time.Since(start))
	return nil
}

// parseSize parses a byte size from a human-readable string (e.g. 1.5GB, 10MB)
func parseSize(s string) (int64, error) {
	s = strings.TrimSpace(strings.ToUpper(s))
	factor := int64(1)

	switch {
	case strings.HasSuffix(s, "GB"):
		factor = 1024 * 1024 * 1024
		s = strings.TrimSuffix(s, "GB")
	case strings.HasSuffix(s, "MB"):
		factor = 1024 * 1024
		s = strings.TrimSuffix(s, "MB")
	case strings.HasSuffix(s, "KB"):
		factor = 1024
		s = strings.TrimSuffix(s, "KB")
	case strings.HasSuffix(s, "B"):
		s = strings.TrimSuffix(s, "B")
	}

	val, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		return 0, err
	}

	return int64(val * float64(factor)), nil
}
