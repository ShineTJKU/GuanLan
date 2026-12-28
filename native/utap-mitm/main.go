package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type statusState struct {
	Running        bool     `json:"running"`
	PID            int      `json:"pid"`
	StartedAt      int64    `json:"startedAt"`
	Port           int      `json:"port"`
	UIDs           []int    `json:"uids"`
	Requests       int64    `json:"requests"`
	Rewrites       int64    `json:"rewrites"`
	InterceptHosts []string `json:"interceptHosts"`
	LastError      string   `json:"lastError"`
}

type StatusWriter struct {
	path  string
	mu    sync.Mutex
	state statusState
}

func NewStatusWriter(path string, port int, uids []int) *StatusWriter {
	return &StatusWriter{
		path: path,
		state: statusState{
			PID:   os.Getpid(),
			Port:  port,
			UIDs:  uids,
		},
	}
}

func (w *StatusWriter) Update(fn func(*statusState)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	fn(&w.state)
	w.writeLocked()
}

func (w *StatusWriter) writeLocked() {
	if w.path == "" {
		return
	}
	data, err := json.MarshalIndent(w.state, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(w.path), 0755); err != nil {
		return
	}
	tmp := w.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return
	}
	_ = os.Chmod(tmp, 0644)
	_ = os.Rename(tmp, w.path)
}

func parseUIDs(value string) ([]int, error) {
	seen := map[int]bool{}
	var out []int
	for _, part := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		uid, err := strconv.Atoi(part)
		if err != nil || uid <= 0 {
			return nil, fmt.Errorf("invalid uid %q", part)
		}
		if !seen[uid] {
			seen[uid] = true
			out = append(out, uid)
		}
	}
	return out, nil
}

func writePIDFile(path string) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())), 0644)
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	uidList := flag.String("uid", "", "comma-separated target UIDs")
	port := flag.Int("port", 15001, "local transparent proxy port")
	rulesPath := flag.String("rules", "", "rewrite rules JSON file")
	certDir := flag.String("cert-dir", "", "CA and runtime directory")
	pidFile := flag.String("pid-file", "", "runtime pid file")
	statusFile := flag.String("status-file", "", "runtime status JSON file")
	parent := flag.Int("parent", 0, "exit when this parent PID disappears")
	installCA := flag.Bool("install-ca", false, "install CA into zygote mount namespaces")
	removeCA := flag.Bool("remove-ca", false, "remove CA from zygote mount namespaces")
	cleanupOnly := flag.Bool("cleanup-only", false, "remove firewall rules and exit")
	version := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *version {
		fmt.Println("utap-mitm 0.1.0 (HTTP/1.1, kernel-independent, procfs independent)")
		return
	}
	if *cleanupOnly {
		cleanupFirewall()
		return
	}
	if *certDir == "" {
		log.Fatal("--cert-dir is required")
	}
	if *installCA {
		if err := installSystemCA(*certDir); err != nil {
			log.Fatalf("install CA: %v", err)
		}
		log.Printf("system CA installed in zygote mount namespaces")
		return
	}
	if *removeCA {
		if err := removeSystemCA(*certDir); err != nil {
			log.Fatalf("remove CA: %v", err)
		}
		log.Printf("system CA removed from zygote mount namespaces")
		return
	}
	if *rulesPath == "" {
		log.Fatal("--rules is required")
	}
	uids, err := parseUIDs(*uidList)
	if err != nil || len(uids) == 0 {
		log.Fatalf("--uid is required: %v", err)
	}
	if *port <= 0 || *port > 65535 {
		log.Fatal("invalid --port")
	}

	ca, err := loadOrCreateCA(*certDir)
	if err != nil {
		log.Fatalf("load CA: %v", err)
	}
	rules := NewRuleStore(*rulesPath)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rules.Watch(ctx)

	status := NewStatusWriter(*statusFile, *port, uids)
	server := NewProxyServer(*port, ca, rules, ca.systemRoots(), status)
	if err := server.Start(); err != nil {
		status.Update(func(st *statusState) { st.LastError = err.Error() })
		log.Fatalf("start listeners: %v", err)
	}
	if err := setupFirewall(uids, *port); err != nil {
		server.Close()
		status.Update(func(st *statusState) { st.LastError = err.Error() })
		log.Fatalf("setup firewall: %v", err)
	}
	if err := writePIDFile(*pidFile); err != nil {
		server.Close()
		cleanupFirewall()
		log.Fatalf("write pid file: %v", err)
	}
	if *pidFile != "" {
		defer os.Remove(*pidFile)
	}
	status.Update(func(st *statusState) {
		st.Running = true
		st.PID = os.Getpid()
		st.StartedAt = time.Now().UnixMilli()
		st.InterceptHosts = rules.interceptHosts()
		st.LastError = ""
	})
	log.Printf("uTap rewrite proxy listening on 127.0.0.1:%d for UIDs %v", *port, uids)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	parentGone := make(chan struct{})
	if *parent > 0 {
		go func() {
			ticker := time.NewTicker(2 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if _, err := os.Stat(fmt.Sprintf("/proc/%d", *parent)); err != nil {
						close(parentGone)
						return
					}
				}
			}
		}()
	}
	select {
	case <-sigCh:
		log.Printf("stopping on signal")
	case <-parentGone:
		log.Printf("parent process exited, stopping")
	}
	cancel()
	server.Close()
	cleanupFirewall()
	status.Update(func(st *statusState) {
		st.Running = false
		st.PID = 0
	})
}
