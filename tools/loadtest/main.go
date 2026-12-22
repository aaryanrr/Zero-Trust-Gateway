// Command loadtest measures throughput and latency of a URL with a fixed number of concurrent
// clients, so the cost of the WAF can be compared with hitting the backend directly:
//
//	go run ./tools/loadtest -url http://127.0.0.1:28480/api/v1/supplements?name=zinc -c 32 -d 20s
//	go run ./tools/loadtest -url http://127.0.0.1:28490/api/v1/supplements?name=zinc -c 32 -d 20s
//
// Use -body and -method for POST requests and -mix to rotate through a file of request lines
// ("METHOD URL [BODY]"). Each request sends a distinct X-Forwarded-For when -spread is set, so
// per-IP rate limits do not dominate the result (the peer must be in WAF_TRUSTED_PROXIES).
package main

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type request struct {
	method, url, body string
}

func main() {
	url := flag.String("url", "", "target URL")
	method := flag.String("method", "GET", "HTTP method")
	body := flag.String("body", "", "request body (sent as application/json)")
	mix := flag.String("mix", "", "file with one request per line: METHOD URL [BODY]")
	concurrency := flag.Int("c", 32, "concurrent clients")
	duration := flag.Duration("d", 20*time.Second, "test duration")
	warmup := flag.Duration("warmup", 5*time.Second, "warm-up before measuring (JIT, connection pools)")
	spread := flag.Bool("spread", false, "send a distinct X-Forwarded-For per client")
	host := flag.String("host", "", "Host header to send (as nginx would), e.g. api.example.com")
	flag.Parse()

	var requests []request
	if *mix != "" {
		f, err := os.Open(*mix)
		if err != nil {
			fail(err)
		}
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			parts := strings.SplitN(line, " ", 3)
			r := request{method: parts[0], url: parts[1]}
			if len(parts) == 3 {
				r.body = parts[2]
			}
			requests = append(requests, r)
		}
		f.Close()
	} else if *url != "" {
		requests = []request{{method: *method, url: *url, body: *body}}
	}
	if len(requests) == 0 {
		fail(fmt.Errorf("give -url or -mix"))
	}

	transport := &http.Transport{MaxIdleConnsPerHost: *concurrency * 2, MaxConnsPerHost: *concurrency * 2, Proxy: nil}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}

	run := func(d time.Duration, record bool) ([]time.Duration, map[int]int64, int64) {
		var mu sync.Mutex
		var latencies []time.Duration
		statuses := map[int]int64{}
		var errors int64
		deadline := time.Now().Add(d)
		var wg sync.WaitGroup
		for w := 0; w < *concurrency; w++ {
			wg.Add(1)
			go func(worker int) {
				defer wg.Done()
				local := make([]time.Duration, 0, 4096)
				localStatus := map[int]int64{}
				for i := worker; time.Now().Before(deadline); i++ {
					r := requests[i%len(requests)]
					var reader io.Reader
					if r.body != "" {
						reader = bytes.NewBufferString(r.body)
					}
					req, _ := http.NewRequest(r.method, r.url, reader)
					req.Header.Set("User-Agent", "zero-trust-gateway-loadtest/1.0")
					if *host != "" {
						req.Host = *host
					}
					if r.body != "" {
						req.Header.Set("Content-Type", "application/json")
					}
					if *spread {
						req.Header.Set("X-Forwarded-For", fmt.Sprintf("100.%d.%d.%d", 64+worker%64, (i/250)%250, 1+i%250))
					}
					start := time.Now()
					resp, err := client.Do(req)
					if err != nil {
						atomic.AddInt64(&errors, 1)
						continue
					}
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					if record {
						local = append(local, time.Since(start))
						localStatus[resp.StatusCode]++
					}
				}
				mu.Lock()
				latencies = append(latencies, local...)
				for k, v := range localStatus {
					statuses[k] += v
				}
				mu.Unlock()
			}(w)
		}
		wg.Wait()
		return latencies, statuses, errors
	}

	if *warmup > 0 {
		run(*warmup, false)
	}
	latencies, statuses, errors := run(*duration, true)
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	n := len(latencies)
	if n == 0 {
		fail(fmt.Errorf("no successful requests (%d errors)", errors))
	}
	pct := func(p float64) time.Duration { return latencies[min(n-1, int(float64(n)*p))] }
	var total time.Duration
	for _, l := range latencies {
		total += l
	}
	fmt.Printf("requests   %d in %s (%.0f req/s), %d connection errors\n", n, *duration, float64(n)/duration.Seconds(), errors)
	fmt.Printf("statuses   %v\n", statuses)
	fmt.Printf("latency    mean %s  p50 %s  p90 %s  p99 %s  max %s\n",
		round(total/time.Duration(n)), round(pct(0.50)), round(pct(0.90)), round(pct(0.99)), round(latencies[n-1]))
}

func round(d time.Duration) time.Duration { return d.Round(10 * time.Microsecond) }

func fail(err error) {
	fmt.Fprintln(os.Stderr, "loadtest:", err)
	os.Exit(1)
}
