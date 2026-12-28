// Minimal eCapture-compatible launcher for uTap on kernels below 5.5.
// It intentionally does not synthesize capture events: uTap's own
// libapkprobes native eBPF helper provides the real TLS plaintext.
package main

import (
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

func flagValue(args []string, name string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == name {
			return args[i+1]
		}
		if strings.HasPrefix(args[i], name+"=") {
			return strings.TrimPrefix(args[i], name+"=")
		}
	}
	return ""
}

func main() {
	listenURL := flagValue(os.Args[1:], "--ecaptureq")
	if listenURL == "" {
		fmt.Fprintln(os.Stderr, "utap compatibility engine: --ecaptureq is required")
		os.Exit(2)
	}
	u, err := url.Parse(listenURL)
	if err != nil || u.Host == "" {
		fmt.Fprintln(os.Stderr, "utap compatibility engine: bad --ecaptureq URL:", listenURL)
		os.Exit(2)
	}
	ln, err := net.Listen("tcp", u.Host)
	if err != nil {
		fmt.Fprintln(os.Stderr, "utap compatibility engine: listen:", err)
		os.Exit(1)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("Sec-WebSocket-Key")
		if key == "" || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "websocket upgrade required", http.StatusUpgradeRequired)
			return
		}
		sum := sha1.Sum([]byte(key + wsGUID))
		accept := base64.StdEncoding.EncodeToString(sum[:])
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijacking unavailable", http.StatusInternalServerError)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		// The real plaintext events arrive through uTap's libapkprobes
		// stdout channel. This socket only keeps uTap's eCaptureQ subscriber
		// in the ready state, so it must stay open and must not emit fake logs.
		rw.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
		rw.WriteString("Upgrade: websocket\r\n")
		rw.WriteString("Connection: Upgrade\r\n")
		rw.WriteString("Sec-WebSocket-Accept: " + accept + "\r\n\r\n")
		_ = rw.Flush()
		_ = conn
	})
	server := &http.Server{Handler: mux}
	go func() {
		_ = server.Serve(ln)
	}()
	fmt.Fprintln(os.Stderr, "INF utap compatibility engine: probe started successfully")
	fmt.Fprintln(os.Stderr, "INF utap compatibility engine: eCaptureQ ready on", u.Host)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
}
