package main

import (
	"log"
	"sync"

	"github.com/sktylr/kubequic/internal/client"
	"github.com/sktylr/kubequic/pkg/controller"
	"github.com/sktylr/kubequic/pkg/proxy"
)

func main() {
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
