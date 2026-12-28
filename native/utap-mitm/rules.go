package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"time"
)

type Rule struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Enabled   bool   `json:"enabled"`
	Host      string `json:"host"`
	Direction string `json:"direction"`
	Find      string `json:"find"`
	Replace   string `json:"replace"`
}

type ruleFile struct {
	Rules []Rule `json:"rules"`
}

type RuleStore struct {
	mu      sync.RWMutex
	path    string
	rules   []Rule
	modTime time.Time
	size    int64
}

func NewRuleStore(path string) *RuleStore {
	store := &RuleStore{path: path}
	store.reload(true)
	return store
}

func (s *RuleStore) reload(force bool) {
	info, err := os.Stat(s.path)
	if err != nil {
		if force {
			s.mu.Lock()
			s.rules = nil
			s.mu.Unlock()
		}
		return
	}
	s.mu.RLock()
	unchanged := !force && info.ModTime().Equal(s.modTime) && info.Size() == s.size
	s.mu.RUnlock()
	if unchanged {
		return
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	var parsed ruleFile
	if err := json.Unmarshal(data, &parsed); err != nil {
		return
	}
	s.mu.Lock()
	s.rules = parsed.Rules
	s.modTime = info.ModTime()
	s.size = info.Size()
	s.mu.Unlock()
}

func (s *RuleStore) Watch(ctx context.Context) {
	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.reload(false)
		}
	}
}

func (s *RuleStore) snapshot() []Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Rule, len(s.rules))
	copy(out, s.rules)
	return out
}

func normalizeHost(value string) string {
	host := strings.ToLower(strings.TrimSpace(value))
	if host == "" {
		return ""
	}
	if strings.HasPrefix(host, "[") {
		if end := strings.Index(host, "]"); end > 0 {
			host = host[1:end]
		}
	} else if idx := strings.LastIndex(host, ":"); idx > 0 {
		port := host[idx+1:]
		digits := port != ""
		for _, r := range port {
			if r < '0' || r > '9' {
				digits = false
				break
			}
		}
		if digits {
			host = host[:idx]
		}
	}
	return strings.TrimSuffix(host, ".")
}

func hostMatches(pattern, host string) bool {
	p := normalizeHost(pattern)
	h := normalizeHost(host)
	if p == "" || p == "*" {
		return true
	}
	if strings.HasPrefix(p, "*.") {
		suffix := p[1:]
		return h == p[2:] || (len(h) > len(suffix) && strings.HasSuffix(h, suffix))
	}
	return p == h
}

func validRule(rule Rule) bool {
	return rule.Enabled && rule.Find != "" && (rule.Direction == "request" || rule.Direction == "response")
}

func (s *RuleStore) intercepts(host string) bool {
	for _, rule := range s.snapshot() {
		if validRule(rule) && hostMatches(rule.Host, host) {
			return true
		}
	}
	return false
}

func (s *RuleStore) interceptHosts() []string {
	seen := map[string]bool{}
	var hosts []string
	for _, rule := range s.snapshot() {
		if !validRule(rule) {
			continue
		}
		host := strings.TrimSpace(rule.Host)
		if host == "" {
			host = "*"
		}
		if !seen[host] {
			seen[host] = true
			hosts = append(hosts, host)
		}
	}
	return hosts
}

func (s *RuleStore) rewrite(host, direction string, data []byte, limit int) ([]byte, int) {
	if len(data) == 0 || len(data) > limit {
		return data, 0
	}
	out := data
	changed := 0
	for _, rule := range s.snapshot() {
		if !validRule(rule) || rule.Direction != direction || !hostMatches(rule.Host, host) {
			continue
		}
		if !bytes.Contains(out, []byte(rule.Find)) {
			continue
		}
		next := bytes.ReplaceAll(out, []byte(rule.Find), []byte(rule.Replace))
		if !bytes.Equal(next, out) {
			out = next
			changed++
		}
	}
	return out, changed
}
