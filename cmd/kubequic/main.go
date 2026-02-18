package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/sktylr/kubequic/internal/client"
	"github.com/sktylr/kubequic/internal/config"
	"github.com/sktylr/kubequic/pkg/controller"
	"github.com/sktylr/kubequic/pkg/proxy"
)

var (
	tr           = flag.String("transport", "", "Transport protocol: http3|http2|http2c|http1|http1c")
	kl           = flag.String("insecure-key-log", "", "Path to the keylog file, see SSLKEYLOGFILE environment variable")
	disableCache = flag.Bool("disable-transport-cache", false, "Disable caching of transport connections")
)

func main() {
	flag.Parse()
	setTransport()
	validateKeyLog()

	klw, err := os.OpenFile(*kl, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		log.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Add(2)

	proxy := proxy.NewProxy(proxy.ProxyConfig{
		KeyLogWriter:          klw,
		DisableTransportCache: *disableCache,
	})
	client := client.NewInMemoryClient(proxy.Receiver())
	defer func() {
		if err := proxy.Close(); err != nil {
			log.Fatalf("failed to close proxy: %+v", err)
		}
	}()

	go func() {
		defer wg.Done()
		if err := proxy.Serve(); err != nil {
			log.Fatal(err)
		}
	}()

	go func() {
		defer wg.Done()
		c := controller.NewController(client)
		if err := c.Configure(); err != nil {
			log.Fatal(err)
		}
		log.Fatal(c.Start())
	}()

	wg.Wait()
}

// setTransport parses the command-line arguments and configures the in-cluster
// transport to be used.
func setTransport() {
	if *tr == "" {
		return
	}

	switch strings.ToLower(*tr) {
	case "http3":
		config.TransportOption = config.TransportHTTP3
	case "http2":
		config.TransportOption = config.TransportHTTP2
	case "http2c":
		config.TransportOption = config.TransportHTTP2Clear
	case "http1":
		config.TransportOption = config.TransportHTTP1
	case "http1c":
		config.TransportOption = config.TransportHTTP1Clear
	default:
		fmt.Fprintf(os.Stderr, "invalid --transport value: %s\n", *tr)
		flag.Usage()
		os.Exit(2)
	}
}

func validateKeyLog() {
	if *kl == "" {
		return
	}

	_, err := os.Stat(filepath.Dir(*kl))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --insecure-key-log value: %s\n", *tr)
		fmt.Fprintln(os.Stderr, err)
		flag.Usage()
		os.Exit(2)
	}
}
