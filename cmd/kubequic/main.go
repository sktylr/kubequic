package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"

	"github.com/sktylr/kubequic/internal/client"
	"github.com/sktylr/kubequic/internal/config"
	"github.com/sktylr/kubequic/pkg/controller"
	"github.com/sktylr/kubequic/pkg/proxy"
)

func main() {
	setTransport()
	var wg sync.WaitGroup
	wg.Add(2)

	proxy := proxy.NewProxy()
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
	t := flag.String("transport", "", "Transport protocol: http3|http2|http2c|http1|http1c")
	flag.Parse()

	if *t == "" {
		return
	}

	switch strings.ToLower(*t) {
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
		fmt.Fprintf(os.Stderr, "invalid --transport value: %s\n", *t)
		flag.Usage()
		os.Exit(2)
	}
}
