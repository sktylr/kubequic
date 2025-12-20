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
		p := proxy.NewProxy()
		log.Fatal(p.Serve())
	}()

	go func() {
		defer wg.Done()
		c := controller.NewController()
		if err := c.Configure(); err != nil {
			log.Fatal(err)
		}
		log.Fatal(c.Start())
	}()

	wg.Wait()
}
