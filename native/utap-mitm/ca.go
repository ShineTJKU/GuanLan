package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	caCommonName = "uTap Local Rewrite CA"
	mitmWorkDir  = "/data/local/tmp/utap-mitm-work"
)

type CA struct {
	cert    *x509.Certificate
	certPEM []byte
	key     *ecdsa.PrivateKey
	mu      sync.Mutex
	leaves  map[string]*tls.Certificate
}

type caMarker struct {
	BootID      string `json:"bootId"`
	CAHash      string `json:"caHash"`
	InstalledAt int64  `json:"installedAt"`
	Zygotes     []int  `json:"zygotes"`
}

func loadOrCreateCA(dir string) (*CA, error) {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	certPath := filepath.Join(dir, "ca.pem")
	keyPath := filepath.Join(dir, "ca.key")
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)
	if certErr == nil && keyErr == nil {
		return readCA(certPath, keyPath)
	}
	if certErr == nil || keyErr == nil {
		return nil, errors.New("incomplete CA files; remove both ca.pem and ca.key to regenerate")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: caCommonName, Organization: []string{"uTap Local"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return nil, err
	}
	_ = os.Chmod(certPath, 0644)
	_ = os.Chmod(keyPath, 0600)
	return &CA{cert: cert, certPEM: certPEM, key: key, leaves: map[string]*tls.Certificate{}}, nil
}

func readCA(certPath, keyPath string) (*CA, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("invalid ca.pem")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, errors.New("invalid ca.key")
	}
	var key *ecdsa.PrivateKey
	if parsed, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes); err == nil {
		var ok bool
		key, ok = parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("ca.key is not ECDSA")
		}
	} else if parsed, err := x509.ParseECPrivateKey(keyBlock.Bytes); err == nil {
		key = parsed
	} else {
		return nil, err
	}
	return &CA{cert: cert, certPEM: certPEM, key: key, leaves: map[string]*tls.Certificate{}}, nil
}

func (c *CA) leaf(host string) (*tls.Certificate, error) {
	host = normalizeHost(host)
	if host == "" {
		return nil, errors.New("empty host")
	}
	now := time.Now()
	c.mu.Lock()
	if cached := c.leaves[host]; cached != nil {
		if cached.Leaf != nil && cached.Leaf.NotAfter.After(now.Add(24*time.Hour)) {
			c.mu.Unlock()
			return cached, nil
		}
	}
	c.mu.Unlock()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(7 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	tlsCert := &tls.Certificate{Certificate: [][]byte{der, c.cert.Raw}, PrivateKey: key, Leaf: leaf}
	c.mu.Lock()
	c.leaves[host] = tlsCert
	c.mu.Unlock()
	return tlsCert, nil
}

func (c *CA) subjectHashOld() string {
	sum := md5.Sum(c.cert.RawSubject)
	value := binary.LittleEndian.Uint32(sum[:4])
	return fmt.Sprintf("%08x", value)
}

func (c *CA) systemRoots() *x509.CertPool {
	pool := x509.NewCertPool()
	added := 0
	for _, dir := range []string{"/system/etc/security/cacerts", "/apex/com.android.conscrypt/cacerts"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			if err != nil {
				continue
			}
			for len(data) > 0 {
				block, rest := pem.Decode(data)
				if block == nil {
					break
				}
				data = rest
				if block.Type != "CERTIFICATE" {
					continue
				}
				cert, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					continue
				}
				if cert.Subject.CommonName == caCommonName || bytes.Equal(cert.Raw, c.cert.Raw) {
					continue
				}
				pool.AddCert(cert)
				added++
			}
		}
	}
	if added == 0 {
		if system, err := x509.SystemCertPool(); err == nil && system != nil {
			return system
		}
	}
	return pool
}

func readBootID() string {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func findZygotes() []int {
	var pids []int
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return pids
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		data, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
		if err != nil {
			continue
		}
		fields := strings.Fields(strings.ReplaceAll(string(data), "\x00", " "))
		if len(fields) == 0 {
			continue
		}
		name := filepath.Base(fields[0])
		if name == "zygote64" || name == "zygote" || name == "webview_zygote" {
			pids = append(pids, pid)
		}
	}
	return pids
}

func nsenter(pid int, args ...string) error {
	base := []string{"-t", strconv.Itoa(pid), "-m", "--"}
	base = append(base, args...)
	return exec.Command("nsenter", base...).Run()
}

func unmountSystemCAFromZygotes() {
	for _, pid := range findZygotes() {
		_ = nsenter(pid, "umount", "/system/etc/security/cacerts")
	}
}

func installSystemCA(certDir string) error {
	ca, err := loadOrCreateCA(certDir)
	if err != nil {
		return err
	}
	sourceDir := "/system/etc/security/cacerts"
	merged := filepath.Join(mitmWorkDir, "cacerts")
	unmountSystemCAFromZygotes()
	if err := os.MkdirAll(mitmWorkDir, 0755); err != nil {
		return err
	}
	_ = os.Chmod(mitmWorkDir, 0755)
	if err := os.RemoveAll(merged); err != nil {
		return err
	}
	if err := os.MkdirAll(merged, 0755); err != nil {
		return err
	}
	_ = os.Chmod(merged, 0755)
	entries, err := os.ReadDir(sourceDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(sourceDir, entry.Name()))
		if err != nil {
			continue
		}
		_ = os.WriteFile(filepath.Join(merged, entry.Name()), data, 0644)
	}
	caName := ca.subjectHashOld() + ".0"
	if err := os.WriteFile(filepath.Join(merged, caName), ca.certPEM, 0644); err != nil {
		return err
	}
	_ = os.Chmod(filepath.Join(merged, caName), 0644)
	zygotes := findZygotes()
	var mounted []int
	var lastErr error
	for _, pid := range zygotes {
		if err := nsenter(pid, "mount", "--bind", merged, sourceDir); err != nil {
			lastErr = err
			continue
		}
		mounted = append(mounted, pid)
	}
	if len(mounted) == 0 {
		if lastErr == nil {
			lastErr = errors.New("no zygote process found")
		}
		return fmt.Errorf("system CA mount failed: %w", lastErr)
	}
	marker := caMarker{
		BootID:      readBootID(),
		CAHash:      caName,
		InstalledAt: time.Now().UnixMilli(),
		Zygotes:     mounted,
	}
	data, _ := json.MarshalIndent(marker, "", "  ")
	markerPath := filepath.Join(certDir, "ca-installed.json")
	if err := os.WriteFile(markerPath, data, 0644); err != nil {
		return err
	}
	_ = os.Chmod(markerPath, 0644)
	return nil
}

func removeSystemCA(certDir string) error {
	unmountSystemCAFromZygotes()
	_ = os.RemoveAll(filepath.Join(mitmWorkDir, "cacerts"))
	_ = os.Remove(filepath.Join(certDir, "ca-installed.json"))
	return nil
}
