package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	defaultLeafTTL    = 7 * 24 * time.Hour
	defaultMaxCached  = 512
	defaultCAValidity = 10 * 365 * 24 * time.Hour
)

// CA represents a Certificate Authority capable of minting leaf server certs
// and optional mTLS device client certs.
type CA struct {
	Cert    *x509.Certificate
	Key     crypto.Signer
	CertPEM []byte
	KeyPEM  []byte
}

// GenerateCA creates a fresh ECDSA P-256 Root CA with proper X.509v3 constraints.
func GenerateCA(commonName, org string) (*CA, error) {
	if commonName == "" {
		commonName = "ChatGPT Relay Root CA"
	}
	if org == "" {
		org = "ChatGPT Relay"
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("pki: generate ca key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	ski, err := subjectKeyID(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{org},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(defaultCAValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
		SubjectKeyId:          ski,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("pki: create ca cert: %w", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("pki: parse ca cert: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("pki: marshal ca key: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return &CA{
		Cert:    parsed,
		Key:     priv,
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
	}, nil
}

// LoadOrGenerateCA loads a CA pair from dir/{ca.pem, ca.key} or generates and writes it.
func LoadOrGenerateCA(dir, commonName, org string) (*CA, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("pki: mkdir ca dir: %w", err)
	}
	certPath := filepath.Join(dir, "ca.pem")
	keyPath := filepath.Join(dir, "ca.key")

	certPEM, err1 := os.ReadFile(certPath)
	keyPEM, err2 := os.ReadFile(keyPath)
	if err1 == nil && err2 == nil {
		return ParseCA(certPEM, keyPEM)
	}
	if !errors.Is(err1, os.ErrNotExist) && err1 != nil {
		return nil, err1
	}
	if !errors.Is(err2, os.ErrNotExist) && err2 != nil {
		return nil, err2
	}

	ca, err := GenerateCA(commonName, org)
	if err != nil {
		return nil, err
	}
	if err := atomicWriteFile(keyPath, ca.KeyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("pki: write ca key: %w", err)
	}
	if err := atomicWriteFile(certPath, ca.CertPEM, 0o644); err != nil {
		return nil, fmt.Errorf("pki: write ca cert: %w", err)
	}
	return ca, nil
}

// ParseCA parses PEM-encoded CA certificate and private key bytes.
func ParseCA(certPEM, keyPEM []byte) (*CA, error) {
	cBlock, _ := pem.Decode(certPEM)
	if cBlock == nil {
		return nil, errors.New("pki: invalid ca cert pem")
	}
	cert, err := x509.ParseCertificate(cBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pki: parse ca cert: %w", err)
	}
	kBlock, _ := pem.Decode(keyPEM)
	if kBlock == nil {
		return nil, errors.New("pki: invalid ca key pem")
	}
	var signer crypto.Signer
	if k, err := x509.ParsePKCS8PrivateKey(kBlock.Bytes); err == nil {
		s, ok := k.(crypto.Signer)
		if !ok {
			return nil, errors.New("pki: pkcs8 key is not a signer")
		}
		signer = s
	} else if ec, err := x509.ParseECPrivateKey(kBlock.Bytes); err == nil {
		signer = ec
	} else if rsaKey, err := x509.ParsePKCS1PrivateKey(kBlock.Bytes); err == nil {
		signer = rsaKey
	} else {
		return nil, errors.New("pki: unsupported ca private key format")
	}
	return &CA{
		Cert:    cert,
		Key:     signer,
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
	}, nil
}

// FingerprintSHA256 returns the lowercase hex SHA-256 fingerprint of the CA cert.
func (ca *CA) FingerprintSHA256() string {
	return CertFingerprintSHA256(ca.Cert)
}

// CertFingerprintSHA256 returns the lowercase hex SHA-256 fingerprint of cert.
func CertFingerprintSHA256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// CertPool returns an x509.CertPool containing this CA certificate.
func (ca *CA) CertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	return pool
}

// MintServerCert creates a server TLS certificate for the given DNS names and/or IP SANs.
func (ca *CA) MintServerCert(hosts []string, ttl time.Duration) (*tls.Certificate, []byte, []byte, error) {
	return ca.MintServerCertWithCRL(hosts, ttl, nil)
}

// MintServerCertWithCRL creates a server TLS certificate for the given DNS names and/or IP SANs,
// optionally embedding HTTP CRLDistributionPoints so strict revocation-checking TLS stacks
// (such as Windows Schannel / FoundationNetworking used by native Skydive.exe) can verify
// certificate revocation status locally without failing CRYPT_E_NO_REVOCATION_CHECK.
func (ca *CA) MintServerCertWithCRL(hosts []string, ttl time.Duration, crlURLs []string) (*tls.Certificate, []byte, []byte, error) {
	if ttl <= 0 {
		ttl = defaultLeafTTL
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("pki: generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	ski, err := subjectKeyID(&priv.PublicKey)
	if err != nil {
		return nil, nil, nil, err
	}

	var dnsNames []string
	var ips []net.IP
	seenDNS := make(map[string]struct{})
	seenIP := make(map[string]struct{})
	cn := ""
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if cn == "" {
			cn = h
		}
		if ip := net.ParseIP(h); ip != nil {
			key := ip.String()
			if _, ok := seenIP[key]; !ok {
				seenIP[key] = struct{}{}
				ips = append(ips, ip)
			}
		} else {
			norm := strings.ToLower(strings.TrimSuffix(h, "."))
			if _, ok := seenDNS[norm]; !ok {
				seenDNS[norm] = struct{}{}
				dnsNames = append(dnsNames, norm)
			}
		}
	}
	if cn == "" {
		cn = "localhost"
	}
	if len(dnsNames) == 0 && len(ips) == 0 {
		dnsNames = []string{"localhost"}
		ips = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	}

	var cleanedCRLs []string
	seenCRL := make(map[string]struct{}, len(crlURLs))
	for _, u := range crlURLs {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		if _, dup := seenCRL[u]; dup {
			continue
		}
		seenCRL[u] = struct{}{}
		cleanedCRLs = append(cleanedCRLs, u)
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: ca.Cert.Subject.Organization,
		},
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		SubjectKeyId:          ski,
		AuthorityKeyId:        ca.Cert.SubjectKeyId,
		CRLDistributionPoints: cleanedCRLs,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &priv.PublicKey, ca.Key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("pki: sign leaf cert: %w", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("pki: parse leaf cert: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, ca.Cert.Raw},
		PrivateKey:  priv,
		Leaf:        parsed,
	}
	return tlsCert, certPEM, keyPEM, nil
}

// GenerateCRL mints a signed, empty RFC 5280 X.509v2 DER CRL valid for ttl (default 24h).
func (ca *CA) GenerateCRL(ttl time.Duration) ([]byte, time.Time, error) {
	if ca == nil || ca.Cert == nil || ca.Key == nil {
		return nil, time.Time{}, errors.New("pki: ca certificate and key are required to generate CRL")
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	now := time.Now().UTC()
	nextUpdate := now.Add(ttl)
	tmpl := &x509.RevocationList{
		Number:     big.NewInt(now.UnixNano()),
		ThisUpdate: now.Add(-1 * time.Hour),
		NextUpdate: nextUpdate,
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, ca.Cert, ca.Key)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("pki: create revocation list: %w", err)
	}
	return der, nextUpdate, nil
}

// MintClientCert mints an mTLS client certificate bound to deviceID and employeeID.
func (ca *CA) MintClientCert(deviceID, employeeID string, ttl time.Duration) (certPEM, keyPEM []byte, serialHex string, err error) {
	if ttl <= 0 {
		ttl = 365 * 24 * time.Hour
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, "", err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, "", err
	}
	ski, err := subjectKeyID(&priv.PublicKey)
	if err != nil {
		return nil, nil, "", err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:         deviceID,
			OrganizationalUnit: []string{employeeID},
			Organization:       ca.Cert.Subject.Organization,
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		SubjectKeyId:          ski,
		AuthorityKeyId:        ca.Cert.SubjectKeyId,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &priv.PublicKey, ca.Key)
	if err != nil {
		return nil, nil, "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, "", err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		hex.EncodeToString(serial.Bytes()),
		nil
}

type cachedLeaf struct {
	cert    *tls.Certificate
	expires time.Time
}

// LeafCache dynamically mints and caches server leaf certificates signed by a CA.
type LeafCache struct {
	ca         *CA
	ttl        time.Duration
	maxEntries int
	mu         sync.Mutex
	crlURLs    []string
	entries    map[string]cachedLeaf
}

// NewLeafCache creates a bounded leaf certificate cache backed by ca.
func NewLeafCache(ca *CA, ttl time.Duration, maxEntries int) *LeafCache {
	if ttl <= 0 {
		ttl = defaultLeafTTL
	}
	if maxEntries <= 0 {
		maxEntries = defaultMaxCached
	}
	return &LeafCache{
		ca:         ca,
		ttl:        ttl,
		maxEntries: maxEntries,
		entries:    make(map[string]cachedLeaf),
	}
}

// SetCRLDistributionPoints configures the CRL Distribution Point URLs embedded in
// newly minted leaf certificates and flushes cached leaves if the list changed.
func (lc *LeafCache) SetCRLDistributionPoints(urls []string) {
	cleaned := make([]string, 0, len(urls))
	seen := make(map[string]struct{}, len(urls))
	for _, u := range urls {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		if _, dup := seen[u]; dup {
			continue
		}
		seen[u] = struct{}{}
		cleaned = append(cleaned, u)
	}

	lc.mu.Lock()
	defer lc.mu.Unlock()
	if len(cleaned) == len(lc.crlURLs) {
		same := true
		for i := range cleaned {
			if cleaned[i] != lc.crlURLs[i] {
				same = false
				break
			}
		}
		if same {
			return
		}
	}
	lc.crlURLs = cleaned
	lc.entries = make(map[string]cachedLeaf)
}

// GetCertificate returns a cached or freshly minted leaf cert for host (hostname or IP).
func (lc *LeafCache) GetCertificate(host string) (*tls.Certificate, error) {
	key := strings.TrimSpace(host)
	if strings.Contains(key, ":") {
		if h, _, err := net.SplitHostPort(key); err == nil {
			key = h
		}
	}
	key = strings.Trim(key, "[]")
	key = strings.ToLower(strings.TrimSuffix(key, "."))
	if key == "" {
		key = "localhost"
	}
	hosts := []string{key}
	if key == "localhost" || key == "127.0.0.1" || key == "::1" {
		hosts = []string{"localhost", "127.0.0.1", "::1"}
	}
	return lc.GetCertificateForHosts(key, hosts)
}

// GetCertificateForHosts returns a cached or freshly minted leaf cert covering all specified DNS/IP SANs.
func (lc *LeafCache) GetCertificateForHosts(cacheKey string, hosts []string) (*tls.Certificate, error) {
	key := strings.ToLower(strings.TrimSpace(cacheKey))
	if key == "" {
		key = "default"
	}

	lc.mu.Lock()
	defer lc.mu.Unlock()

	now := time.Now().UTC()
	if c, ok := lc.entries[key]; ok && now.Add(15*time.Minute).Before(c.expires) {
		return c.cert, nil
	}

	cert, _, _, err := lc.ca.MintServerCertWithCRL(hosts, lc.ttl, lc.crlURLs)
	if err != nil {
		return nil, err
	}

	if len(lc.entries) >= lc.maxEntries {
		for k, v := range lc.entries {
			if now.After(v.expires) {
				delete(lc.entries, k)
			}
		}
		if len(lc.entries) >= lc.maxEntries {
			drop := lc.maxEntries / 4
			for k := range lc.entries {
				delete(lc.entries, k)
				drop--
				if drop <= 0 {
					break
				}
			}
		}
	}
	lc.entries[key] = cachedLeaf{
		cert:    cert,
		expires: cert.Leaf.NotAfter,
	}
	return cert, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("pki: serial: %w", err)
	}
	if n.Sign() <= 0 {
		n.SetInt64(1)
	}
	return n, nil
}

func subjectKeyID(pub any) ([]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(spki)
	return sum[:20], nil
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
