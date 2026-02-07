package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	nethttp "net/http"

	"github.com/sktylr/kubequic/evaluation/analysis"
	"github.com/sktylr/kubequic/evaluation/distribution"
	"github.com/sktylr/kubequic/evaluation/http"
	"github.com/sktylr/kubequic/evaluation/scenario"
)

type Config struct {
	Connections  int
	CACert       string
	Arrival      string
	RPS          int
	ParetoAlpha  float64
	Duration     time.Duration
	Workers      int
	Requests     Requests
	RunTag       string
	DNSOverrides DNSOverrides
}

type Request struct {
	Method string
	URL    string
}

type Requests struct {
	r []Request
}

type DNSOverrides struct {
	s []string
}

func main() {
	conf, err := parseFlags()
	if err != nil {
		log.Panic(err)
	}

	fmt.Println("Executing evaluation script with:")
	fmt.Println(conf.String())

	tlsConf := &tls.Config{MinVersion: tls.VersionTLS13}
	if conf.CACert != "" {
		d, err := os.ReadFile(conf.CACert)
		if err != nil {
			log.Panicf("Failed to open CA cert file: %+v", err)
		}
		tlsConf.RootCAs = x509.NewCertPool()
		tlsConf.RootCAs.AppendCertsFromPEM(d)
	} else {
		cp, err := x509.SystemCertPool()
		if err != nil {
			log.Panicf("Failed to load system certificates: %+v", err)
		}
		tlsConf.RootCAs = cp
	}

	sc := &scenario.Scenario{
		Requests:          make([]scenario.ScenarioRequest, conf.Requests.Len()),
		Pool:              http.NewConnPool(tlsConf, conf.Connections, conf.DNSOverrides.s),
		Duration:          conf.Duration,
		ConcurrentWorkers: conf.Workers,
		RunTag:            conf.RunTag,
	}

	switch conf.Arrival {
	case "poisson":
		sc.Arrival = distribution.NewPoissonArrival(float64(conf.RPS))
	case "deterministic":
		sc.Arrival = distribution.NewDeterministicArrival(conf.RPS)
	case "pareto":
		sc.Arrival = distribution.NewParetoArrival(conf.ParetoAlpha, conf.RPS)
	}

	for i, req := range conf.Requests.r {
		sc.Requests[i] = scenario.ScenarioRequest{
			Method: req.Method,
			URL:    req.URL,
		}
	}

	a := analysis.NewAnalyser(sc)
	a.Do()
}

// parseFlags parses the command-line arguments provided to the program,
// returning the generated config and an error.
func parseFlags() (*Config, error) {
	conf := &Config{}

	flag.IntVar(&conf.Connections, "connections", 10, "number of concurrent connections (>0)")
	flag.IntVar(&conf.Connections, "c", 10, "shorthand for --connections")
	flag.StringVar(&conf.CACert, "cacert", "", "path to CA cert (default: system certificates)")
	flag.StringVar(&conf.Arrival, "arrival", "", `arrival distribution: pareto|poisson|deterministic`)
	flag.IntVar(&conf.RPS, "rps", 0, "requests per second (>0)")
	flag.Float64Var(&conf.ParetoAlpha, "pareto-alpha", 0, "pareto alpha (>0 if set)")
	flag.DurationVar(&conf.Duration, "duration", time.Minute, "test duration (default: 1 minute)")
	flag.IntVar(&conf.Workers, "workers", 10, "worker count (>0)")
	flag.Var(&conf.Requests, "request", "Request definition: [METHOD:]URL (repeatable)")
	flag.StringVar(&conf.RunTag, "tag", "", "Run tag (default: sample)")
	flag.Var(&conf.DNSOverrides, "resolve", "DNS override: <host>:<port>:<override>:<port> (repeatable)")
	flag.Parse()

	if conf.Connections <= 0 {
		return nil, errors.New("--connections must be > 0")
	}
	if conf.Workers <= 0 {
		return nil, errors.New("--workers must be > 0")
	}
	if conf.RPS <= 0 {
		return nil, errors.New("--rps must be > 0")
	}
	if conf.Duration <= 0 {
		return nil, errors.New("--duration must be > 0")
	}
	if conf.Requests.Len() == 0 {
		return nil, errors.New("--request must be set at least once")
	}
	if conf.RunTag == "" {
		conf.RunTag = "sample"
	}

	switch arrival := strings.ToLower(conf.Arrival); arrival {
	case "poisson", "deterministic":
		conf.Arrival = arrival
	case "pareto":
		conf.Arrival = arrival
		if conf.ParetoAlpha <= 0 {
			return nil, errors.New("--pareto-alpha must be > 0")
		}
	}

	return conf, nil
}

func (c *Config) String() string {
	var sb strings.Builder

	fmt.Fprintf(&sb, "- Requests:\n%s", &c.Requests)
	fmt.Fprintf(&sb, "- Connections: %d\n", c.Connections)
	fmt.Fprintf(&sb, "- CA certificate file: %s\n", c.CACert)
	fmt.Fprintf(&sb, "- Duration: %s\n", c.Duration.String())
	fmt.Fprintf(&sb, "- Workers: %d\n", c.Workers)
	fmt.Fprintf(&sb, "- Run tag: %s\n", c.RunTag)
	if len(c.DNSOverrides.s) > 0 {
		fmt.Fprintf(&sb, "- DNS overrides:\n%s", &c.DNSOverrides)
	}

	switch c.Arrival {
	case "poisson", "deterministic":
		fmt.Fprintf(&sb, "- Arrival process: %s (rps=%d)\n", c.Arrival, c.RPS)
	case "pareto":
		fmt.Fprintf(&sb, "- Arrival process: %s (rps=%d, alpha=%.3f)\n", c.Arrival, c.RPS, c.ParetoAlpha)
	}

	return sb.String()
}

func (r *Requests) String() string {
	var sb strings.Builder
	for _, req := range r.r {
		fmt.Fprintf(&sb, "\t- %s %s\n", req.Method, req.URL)
	}
	return sb.String()
}

func (r *Requests) Set(s string) error {
	parts := strings.SplitN(s, ":", 2)
	req := Request{Method: nethttp.MethodGet, URL: s}

	if len(parts) == 2 {
		switch candidate := strings.ToUpper(parts[0]); candidate {
		case nethttp.MethodGet,
			nethttp.MethodHead,
			nethttp.MethodPost,
			nethttp.MethodDelete,
			nethttp.MethodPut,
			nethttp.MethodPatch:
			req.Method = candidate
			req.URL = parts[1]
		}
	}

	if req.URL == "" {
		return errors.New("empty URL in --request")
	}

	r.r = append(r.r, req)
	return nil
}

func (r *Requests) Len() int {
	return len(r.r)
}

func (o *DNSOverrides) String() string {
	var sb strings.Builder
	for _, dns := range o.s {
		fmt.Fprintf(&sb, "\t- %s\n", dns)
	}
	return sb.String()
}

func (o *DNSOverrides) Set(s string) error {
	o.s = append(o.s, s)
	return nil
}
