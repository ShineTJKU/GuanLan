package main

import (
	"log"
	"os/exec"
	"strconv"
	"strings"
)

const (
	natChain  = "UTAP_MITM"
	quicChain = "UTAP_MITM_QUIC"
)

func iptablesBin(v6 bool) string {
	if v6 {
		return "ip6tables"
	}
	return "iptables"
}

func runTable(v6 bool, table string, args ...string) (string, error) {
	full := append([]string{"-t", table}, args...)
	out, err := exec.Command(iptablesBin(v6), full...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func chainExists(v6 bool, table, chain string) bool {
	_, err := runTable(v6, table, "-S", chain)
	return err == nil
}

func removeOutputJumps(v6 bool, table, chain string) {
	bin := iptablesBin(v6)
	for round := 0; round < 32; round++ {
		out, err := exec.Command(bin, "-t", table, "-S", "OUTPUT").Output()
		if err != nil {
			return
		}
		deleted := false
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "-A OUTPUT") || !strings.Contains(line, "-j "+chain) {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			fields[0] = "-D"
			args := append([]string{"-t", table}, fields...)
			if output, err := exec.Command(bin, args...).CombinedOutput(); err != nil {
				log.Printf("iptables delete jump failed: %v: %s", err, strings.TrimSpace(string(output)))
			} else {
				deleted = true
			}
		}
		if !deleted {
			return
		}
	}
}

func ensureChain(v6 bool, table, chain string) error {
	if !chainExists(v6, table, chain) {
		if out, err := runTable(v6, table, "-N", chain); err != nil {
			return &iptablesError{cmd: iptablesBin(v6), out: out, err: err}
		}
	}
	if out, err := runTable(v6, table, "-F", chain); err != nil {
		return &iptablesError{cmd: iptablesBin(v6), out: out, err: err}
	}
	return nil
}

type iptablesError struct {
	cmd string
	out string
	err error
}

func (e *iptablesError) Error() string {
	if e.out != "" {
		return e.cmd + ": " + e.out + ": " + e.err.Error()
	}
	return e.cmd + ": " + e.err.Error()
}

func setupFamily(v6 bool, uids []int, port int) error {
	removeOutputJumps(v6, "nat", natChain)
	if err := ensureChain(v6, "nat", natChain); err != nil {
		return err
	}
	loopback := "127.0.0.0/8"
	if v6 {
		loopback = "::1/128"
	}
	if out, err := runTable(v6, "nat", "-A", natChain, "-d", loopback, "-j", "RETURN"); err != nil {
		return &iptablesError{iptablesBin(v6), out, err}
	}
	if out, err := runTable(v6, "nat", "-A", natChain, "-p", "tcp", "--dport", "443", "-j", "REDIRECT", "--to-ports", strconv.Itoa(port)); err != nil {
		return &iptablesError{iptablesBin(v6), out, err}
	}
	for _, uid := range uids {
		args := []string{"-I", "OUTPUT", "1", "-p", "tcp", "--dport", "443", "-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", natChain}
		if out, err := runTable(v6, "nat", args...); err != nil {
			return &iptablesError{iptablesBin(v6), out, err}
		}
	}
	return nil
}

func setupQUIC(v6 bool, uids []int) error {
	removeOutputJumps(v6, "filter", quicChain)
	if err := ensureChain(v6, "filter", quicChain); err != nil {
		return err
	}
	reject := "icmp-port-unreachable"
	if v6 {
		reject = "icmp6-port-unreachable"
	}
	if out, err := runTable(v6, "filter", "-A", quicChain, "-p", "udp", "--dport", "443", "-j", "REJECT", "--reject-with", reject); err != nil {
		return &iptablesError{iptablesBin(v6), out, err}
	}
	for _, uid := range uids {
		args := []string{"-I", "OUTPUT", "1", "-p", "udp", "--dport", "443", "-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", quicChain}
		if out, err := runTable(v6, "filter", args...); err != nil {
			return &iptablesError{iptablesBin(v6), out, err}
		}
	}
	return nil
}

func cleanupFamily(v6 bool) {
	removeOutputJumps(v6, "nat", natChain)
	removeOutputJumps(v6, "filter", quicChain)
	for _, item := range []struct{ table, chain string }{{"nat", natChain}, {"filter", quicChain}} {
		if chainExists(v6, item.table, item.chain) {
			_, _ = runTable(v6, item.table, "-F", item.chain)
			_, _ = runTable(v6, item.table, "-X", item.chain)
		}
	}
}

func cleanupFirewall() {
	cleanupFamily(false)
	cleanupFamily(true)
}

func setupFirewall(uids []int, port int) error {
	cleanupFirewall()
	if err := setupFamily(false, uids, port); err != nil {
		cleanupFamily(false)
		return err
	}
	if err := setupQUIC(false, uids); err != nil {
		log.Printf("IPv4 QUIC block warning: %v", err)
		removeOutputJumps(false, "filter", quicChain)
	}
	if err := setupFamily(true, uids, port); err != nil {
		log.Printf("IPv6 redirect warning: %v", err)
		cleanupFamily(true)
	} else if err := setupQUIC(true, uids); err != nil {
		log.Printf("IPv6 QUIC block warning: %v", err)
		removeOutputJumps(true, "filter", quicChain)
	}
	return nil
}
