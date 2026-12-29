// Command probe is the client and the echo upstream of the client IP
// integration test. It runs inside the proxy's container, so its requests
// come from loopback.
//
//	probe serve ADDR                         echo X-Real-IP and X-Forwarded-For
//	probe get URL HOST CF-CONNECTING-IP SRC  print "STATUS BODY"
package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

func main() {
	if len(os.Args) < 3 {
		fail("usage: probe serve ADDR | probe get URL HOST CF-CONNECTING-IP SRC")
	}
	switch os.Args[1] {
	case "serve":
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprintf(w, "xri=%s xff=%s", r.Header.Get("X-Real-IP"), r.Header.Get("X-Forwarded-For"))
		})
		srv := &http.Server{Addr: os.Args[2], Handler: h, ReadHeaderTimeout: 5 * time.Second}
		fail(srv.ListenAndServe().Error())
	case "get":
		if len(os.Args) != 6 {
			fail("get needs URL HOST CF-CONNECTING-IP SRC")
		}
		dialer := &net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(os.Args[5])}}
		client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: dialer.DialContext}}
		req, err := http.NewRequest(http.MethodGet, os.Args[2], nil)
		if err != nil {
			fail(err.Error())
		}
		req.Host = os.Args[3]
		if os.Args[4] != "" {
			req.Header.Set("CF-Connecting-IP", os.Args[4])
		}
		resp, err := client.Do(req)
		if err != nil {
			fail(err.Error())
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		fmt.Printf("%d %s", resp.StatusCode, body)
	default:
		fail("unknown mode " + os.Args[1])
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(2)
}
