package main

import (
	"log"
	"sync"

	"github.com/sktylr/kubequic/pkg/controller"
	"github.com/sktylr/kubequic/pkg/proxy"
)

func main() {
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		p := &proxy.Proxy{}
		log.Fatal(p.Serve())
	}()

	go func() {
		defer wg.Done()
		c := &controller.Controller{}
		log.Fatal(c.Start())
	}()

	wg.Wait()
}
