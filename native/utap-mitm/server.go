package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const bodyRewriteLimit = 8 * 1024 * 1024

type ProxyServer struct {
	port    int
	ca      *CA
	rules   *RuleStore
	roots   *x509.CertPool
	status  *StatusWriter
	ln4     net.Listener
	ln6     net.Listener
	closing atomic.Bool
	wg      sync.WaitGroup
}

func NewProxyServer(port int, ca *CA, rules *RuleStore, roots *x509.CertPool, status *StatusWriter) *ProxyServer {
	return &ProxyServer{port: port, ca: ca, rules: rules, roots: roots, status: status}
}

func (s *ProxyServer) Start() error {
	ln4, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", s.port))
	if err != nil {
		return fmt.Errorf("listen IPv4: %w", err)
	}
	s.ln4 = ln4
	if ln6, err := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", s.port)); err == nil {
		s.ln6 = ln6
	} else {
		log.Printf("IPv6 listener disabled: %v", err)
	}
	s.wg.Add(1)
	go s.acceptLoop(ln4, false)
	if s.ln6 != nil {
		s.wg.Add(1)
		go s.acceptLoop(s.ln6, true)
	}
	return nil
}

func (s *ProxyServer) acceptLoop(ln net.Listener, v6 bool) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if s.closing.Load() {
				return
			}
			log.Printf("accept warning: %v", err)
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleConn(conn, v6)
		}()
	}
}

func (s *ProxyServer) Close() {
	s.closing.Store(true)
	if s.ln4 != nil {
		_ = s.ln4.Close()
	}
	if s.ln6 != nil {
		_ = s.ln6.Close()
	}
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

func (s *ProxyServer) handleConn(conn net.Conn, v6 bool) {
	defer conn.Close()
	orig := originalDestination(conn, v6)
	_ = conn.SetReadDeadline(time.Now().Add(12 * time.Second))
	sni, prefix, err := readClientHello(conn)
	if err != nil {
		log.Printf("client hello: %v", err)
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	host := normalizeHost(sni)
	if host == "" || !s.rules.intercepts(host) {
		s.relayRaw(conn, orig, host, prefix)
		return
	}
	leaf, err := s.ca.leaf(host)
	if err != nil {
		log.Printf("leaf for %s: %v", host, err)
		s.relayRaw(conn, orig, host, prefix)
		return
	}
	tlsConn := tls.Server(&prefixConn{Conn: conn, prefix: prefix}, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	})
	_ = tlsConn.SetDeadline(time.Now().Add(12 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		log.Printf("MITM handshake for %s failed: %v", host, err)
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})
	s.serveHTTP(tlsConn, host, orig)
}

func (s *ProxyServer) relayRaw(client net.Conn, orig, host string, prefix []byte) {
	target := orig
	if target == "" && host != "" {
		target = net.JoinHostPort(host, "443")
	}
	if target == "" {
		return
	}
	upstream, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		log.Printf("relay dial %s: %v", target, err)
		return
	}
	defer upstream.Close()
	if _, err := upstream.Write(prefix); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})
	go func() {
		_, _ = io.Copy(upstream, client)
		if tcp, ok := upstream.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
	}()
	_, _ = io.Copy(client, upstream)
	if tcp, ok := client.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
}

func (s *ProxyServer) serveHTTP(client net.Conn, host, orig string) {
	upstreamAddr := orig
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			target := upstreamAddr
			if target == "" {
				target = addr
			}
			return (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, "tcp", target)
		},
		TLSClientConfig: &tls.Config{
			RootCAs:    s.roots,
			ServerName: host,
			NextProtos: []string{"http/1.1"},
			MinVersion: tls.VersionTLS12,
		},
		ForceAttemptHTTP2:     false,
		DisableCompression:    false,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	defer transport.CloseIdleConnections()

	br := bufio.NewReader(client)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	defer req.Body.Close()
	s.status.Update(func(st *statusState) {
		st.Requests++
		st.InterceptHosts = s.rules.interceptHosts()
	})

	method := req.Method
	req.RequestURI = ""
	req.URL.Scheme = "https"
	req.URL.Host = host
	if req.Host == "" {
		req.Host = host
	}
	removeHopHeaders(req.Header)
	req.Header.Del("Accept-Encoding")

	if s.rules.hasDirection(host, "request") && req.ContentLength >= 0 && req.ContentLength <= bodyRewriteLimit && req.ContentLength > 0 {
		body, err := io.ReadAll(io.LimitReader(req.Body, bodyRewriteLimit+1))
		if err == nil && len(body) <= bodyRewriteLimit {
			rewritten, count := s.rules.rewrite(host, "request", body, bodyRewriteLimit)
			if count > 0 {
				req.Body = io.NopCloser(bytes.NewReader(rewritten))
				req.ContentLength = int64(len(rewritten))
				req.Header.Set("Content-Length", strconv.Itoa(len(rewritten)))
				req.TransferEncoding = nil
				s.status.Update(func(st *statusState) { st.Rewrites += int64(count) })
			} else {
				req.Body = io.NopCloser(bytes.NewReader(body))
				req.ContentLength = int64(len(body))
			}
		}
	}

	resp, err := transport.RoundTrip(req)
	if err != nil {
		s.status.Update(func(st *statusState) { st.LastError = err.Error() })
		s.writeSimple(client, http.StatusBadGateway, "upstream request failed: "+err.Error())
		return
	}
	defer resp.Body.Close()

	noBody := method == http.MethodHead || (resp.StatusCode >= 100 && resp.StatusCode < 200) || resp.StatusCode == 204 || resp.StatusCode == 304
	var body []byte
	if !noBody {
		body, err = io.ReadAll(io.LimitReader(resp.Body, bodyRewriteLimit+1))
		if err != nil {
			s.status.Update(func(st *statusState) { st.LastError = err.Error() })
			s.writeSimple(client, http.StatusBadGateway, "upstream body read failed")
			return
		}
		if len(body) > bodyRewriteLimit {
			s.writeSimple(client, http.StatusBadGateway, "response exceeds rewrite limit")
			return
		}
		if rewr, count := s.rules.rewrite(host, "response", body, bodyRewriteLimit); count > 0 {
			body = rewr
			s.status.Update(func(st *statusState) { st.Rewrites += int64(count) })
		}
	}

	headers := resp.Header.Clone()
	removeHopHeaders(headers)
	origCL := headers.Get("Content-Length")
	headers.Del("Content-Length")
	headers.Del("Transfer-Encoding")
	if resp.Uncompressed {
		headers.Del("Content-Encoding")
	}
	headers.Set("Connection", "close")
	if noBody {
		if origCL != "" {
			headers.Set("Content-Length", origCL)
		}
	} else {
		headers.Set("Content-Length", strconv.Itoa(len(body)))
	}

	var out bytes.Buffer
	fmt.Fprintf(&out, "HTTP/1.1 %s\r\n", resp.Status)
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range headers[k] {
			fmt.Fprintf(&out, "%s: %s\r\n", k, v)
		}
	}
	out.WriteString("\r\n")
	if !noBody {
		out.Write(body)
	}
	_, _ = client.Write(out.Bytes())
}

func (s *ProxyServer) writeSimple(client net.Conn, code int, message string) {
	body := []byte(message + "\n")
	resp := fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
		code, http.StatusText(code), len(body))
	_, _ = client.Write(append([]byte(resp), body...))
}

func removeHopHeaders(header http.Header) {
	for _, key := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"} {
		header.Del(key)
	}
}

type prefixConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

func readClientHello(conn net.Conn) (string, []byte, error) {
	var prefix []byte
	var handshake []byte
	for len(prefix) < 65536 {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return "", prefix, err
		}
		if hdr[0] != 22 {
			return "", prefix, errors.New("not a TLS handshake record")
		}
		length := int(binary.BigEndian.Uint16(hdr[3:5]))
		if length <= 0 || length > 18432 {
			return "", prefix, errors.New("invalid TLS record length")
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return "", prefix, err
		}
		prefix = append(prefix, hdr...)
		prefix = append(prefix, payload...)
		handshake = append(handshake, payload...)
		if len(handshake) >= 4 {
			if handshake[0] != 1 {
				return "", prefix, errors.New("first handshake message is not ClientHello")
			}
			hl := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
			if hl > 0 && hl <= 65535 && len(handshake) >= 4+hl {
				sni, err := parseSNI(handshake[4 : 4+hl])
				return sni, prefix, err
			}
		}
	}
	return "", prefix, errors.New("ClientHello exceeds limit")
}

func parseSNI(body []byte) (string, error) {
	if len(body) < 2+32+1 {
		return "", errors.New("short ClientHello")
	}
	pos := 34
	sidLen := int(body[pos])
	pos += 1 + sidLen
	if pos+2 > len(body) {
		return "", errors.New("short ClientHello cipher suites")
	}
	csLen := int(binary.BigEndian.Uint16(body[pos:]))
	pos += 2 + csLen
	if pos >= len(body) {
		return "", nil
	}
	compLen := int(body[pos])
	pos += 1 + compLen
	if pos+2 > len(body) {
		return "", nil
	}
	extLen := int(binary.BigEndian.Uint16(body[pos:]))
	pos += 2
	end := pos + extLen
	if end > len(body) {
		end = len(body)
	}
	for pos+4 <= end {
		typ := binary.BigEndian.Uint16(body[pos:])
		l := int(binary.BigEndian.Uint16(body[pos+2:]))
		pos += 4
		if pos+l > end {
			break
		}
		if typ == 0 {
			data := body[pos : pos+l]
			if len(data) < 2 {
				return "", nil
			}
			listLen := int(binary.BigEndian.Uint16(data))
			off := 2
			limit := 2 + listLen
			if limit > len(data) {
				limit = len(data)
			}
			for off+3 <= limit {
				nameType := data[off]
				nameLen := int(binary.BigEndian.Uint16(data[off+1:]))
				off += 3
				if off+nameLen > limit {
					break
				}
				if nameType == 0 {
					return string(data[off : off+nameLen]), nil
				}
				off += nameLen
			}
			return "", nil
		}
		pos += l
	}
	return "", nil
}

func originalDestination(conn net.Conn, v6 bool) string {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return ""
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return ""
	}
	var sa [28]byte
	var salen uint32 = 28
	var errno syscall.Errno
	err = raw.Control(func(fd uintptr) {
		level := uintptr(unix.SOL_IP)
		if v6 {
			level = uintptr(unix.SOL_IPV6)
		}
		_, _, errno = unix.Syscall6(unix.SYS_GETSOCKOPT, fd, level, uintptr(80), uintptr(unsafe.Pointer(&sa[0])), uintptr(unsafe.Pointer(&salen)), 0)
	})
	if err != nil || errno != 0 || salen < 8 {
		return ""
	}
	port := int(binary.BigEndian.Uint16(sa[2:4]))
	if port == 0 {
		return ""
	}
	var ip net.IP
	if v6 {
		if salen < 24 {
			return ""
		}
		ip = net.IP(sa[8:24])
	} else {
		ip = net.IP(sa[4:8])
	}
	if ip.IsUnspecified() {
		return ""
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port))
}

func (s *RuleStore) hasDirection(host, direction string) bool {
	for _, rule := range s.snapshot() {
		if validRule(rule) && rule.Direction == direction && hostMatches(rule.Host, host) {
			return true
		}
	}
	return false
}
