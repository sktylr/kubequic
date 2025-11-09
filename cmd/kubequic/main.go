package main

import (
	"log"

	"github.com/sktylr/kubequic/pkg/proxy"
)

func main() {
	p := &proxy.Proxy{}
	log.Fatal(p.Serve())
}
