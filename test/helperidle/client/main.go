//go:build integration

// Command client probes the socket-activated root helper inside the systemd
// container started by test/helperidle/run.sh. It never passes the helper's
// peer checks: every connection is answered with an error frame, which the
// helper only sends after a full start (executable check, config, journal
// recovery, Accept, peer credentials). That makes the round trip a fair
// measure of cold and warm latency without an enrolled agent.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"time"
)

type sample struct {
	Offset  string  `json:"offset,omitempty"`
	Gap     string  `json:"gap"`
	Latency float64 `json:"latency_ms"`
	Error   string  `json:"error,omitempty"`
}

func roundTrip(path string) (time.Duration, error) {
	started := time.Now()
	conn, err := net.DialTimeout("unixpacket", path, 30*time.Second)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	buf := make([]byte, 64<<10)
	n, err := conn.Read(buf)
	if err != nil {
		return 0, err
	}
	if !strings.Contains(string(buf[:n]), "error_response") {
		return 0, fmt.Errorf("unexpected reply %q", buf[:n])
	}
	return time.Since(started), nil
}

func main() {
	socket := flag.String("socket", "/run/nurproxy-agent-helper/helper.sock", "helper socket")
	mode := flag.String("mode", "boundary", "boundary | latency")
	idle := flag.Duration("idle", 10*time.Second, "helper idle_exit_seconds")
	count := flag.Int("count", 30, "requests")
	flag.Parse()

	var samples []sample
	failures := 0
	record := func(offset, gap time.Duration) {
		time.Sleep(gap)
		latency, err := roundTrip(*socket)
		s := sample{Gap: gap.String(), Latency: float64(latency.Microseconds()) / 1000}
		if offset != 0 || *mode == "boundary" {
			s.Offset = offset.String()
		}
		if err != nil {
			s.Error = err.Error()
			failures++
		}
		samples = append(samples, s)
	}
	switch *mode {
	case "boundary":
		// Requests right before, at and right after the moment the helper
		// decides to exit. A lost request shows up as an error.
		offsets := []time.Duration{-50, -20, -5, 0, 5, 20, 50}
		for i := range *count {
			offset := offsets[i%len(offsets)] * time.Millisecond
			record(offset, *idle+offset)
		}
	case "latency":
		// Alternating cold (helper exited) and warm (helper running) calls.
		for range *count {
			record(0, *idle+2*time.Second)
			record(0, 100*time.Millisecond)
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown mode")
		os.Exit(2)
	}
	cold, warm := []float64{}, []float64{}
	for _, s := range samples {
		if s.Error != "" {
			continue
		}
		if s.Gap == (100 * time.Millisecond).String() {
			warm = append(warm, s.Latency)
		} else {
			cold = append(cold, s.Latency)
		}
	}
	summary := map[string]any{
		"mode": *mode, "requests": len(samples), "failures": failures,
		"cold_ms": stats(cold), "warm_ms": stats(warm), "samples": samples,
	}
	_ = json.NewEncoder(os.Stdout).Encode(summary)
	if failures > 0 {
		os.Exit(1)
	}
}

func stats(values []float64) map[string]float64 {
	if len(values) == 0 {
		return nil
	}
	sort.Float64s(values)
	sum := 0.0
	for _, v := range values {
		sum += v
	}
	return map[string]float64{
		"min": values[0], "median": values[len(values)/2],
		"p90": values[len(values)*9/10], "max": values[len(values)-1], "mean": sum / float64(len(values)),
	}
}
