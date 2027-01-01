package catrust

import (
	"bytes"
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"chatgpt-relay/internal/pki"
)

// TrustStatus reports whether a CA certificate is trusted in user and machine stores.
type TrustStatus struct {
	Path              string `json:"path"`
	Exists            bool   `json:"exists"`
	Subject           string `json:"subject,omitempty"`
	FingerprintSHA256 string `json:"fingerprint_sha256,omitempty"`
	ThumbprintSHA1    string `json:"thumbprint_sha1,omitempty"`
	UserTrusted       bool   `json:"user_trusted"`
	MachineTrusted    bool   `json:"machine_trusted"`
	Error             string `json:"error,omitempty"`
}

// FirefoxTrustStatus reports whether Mozilla Firefox is installed and configured
// with ImportEnterpriseRoots so it trusts OS Root CAs (including LocalMachine\Root).
type FirefoxTrustStatus struct {
	Installed             bool   `json:"installed"`
	InstallPath           string `json:"install_path,omitempty"`
	ImportEnterpriseRoots bool   `json:"import_enterprise_roots"`
	Source                string `json:"source,omitempty"` // "registry", "policies.json", or ""
	PolicyPath            string `json:"policy_path,omitempty"`
}

// ParseCertPEM parses the first X.509 CERTIFICATE block from pemBytes.
func ParseCertPEM(pemBytes []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("catrust: invalid PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// VerifyCertFingerprint checks that pemBytes parses as a valid cert and matches expectedSHA256.
func VerifyCertFingerprint(pemBytes []byte, expectedSHA256 string) (*x509.Certificate, error) {
	cert, err := ParseCertPEM(pemBytes)
	if err != nil {
		return nil, err
	}
	want := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(expectedSHA256), ":", ""))
	if want == "" {
		return cert, nil
	}
	got := pki.CertFingerprintSHA256(cert)
	if got != want {
		return nil, fmt.Errorf("catrust: CA fingerprint mismatch: got %s, expected %s", got, want)
	}
	return cert, nil
}

// ThumbprintSHA1 returns the lowercase SHA-1 thumbprint used by Windows certutil.
func ThumbprintSHA1(cert *x509.Certificate) string {
	sum := sha1.Sum(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// CheckTrustStatus inspects certPath and queries both CurrentUser and LocalMachine/System Root stores.
func CheckTrustStatus(certPath string) TrustStatus {
	st := TrustStatus{Path: certPath}
	raw, err := os.ReadFile(certPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			st.Error = err.Error()
		}
		return st
	}
	st.Exists = true
	cert, err := ParseCertPEM(raw)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	st.Subject = cert.Subject.CommonName
	st.FingerprintSHA256 = pki.CertFingerprintSHA256(cert)
	st.ThumbprintSHA1 = ThumbprintSHA1(cert)

	if ok, uerr := IsInstalled(certPath, false); uerr == nil {
		st.UserTrusted = ok
	}
	if ok, merr := IsInstalled(certPath, true); merr == nil {
		st.MachineTrusted = ok
	}
	return st
}

// InstallMachineCertPEM validates that certPEM is a valid CA certificate and installs
// it into the machine-wide Root store (LocalMachine\Root on Windows, System.keychain
// on macOS, /usr/local/share/ca-certificates on Linux).
func InstallMachineCertPEM(certPEM []byte) error {
	if len(certPEM) == 0 || len(certPEM) > 64*1024 {
		return errors.New("catrust: invalid CA PEM size")
	}
	cert, err := ParseCertPEM(certPEM)
	if err != nil {
		return err
	}
	if !cert.IsCA {
		return errors.New("catrust: certificate is not a CA (BasicConstraints IsCA=false)")
	}
	tmp, err := os.CreateTemp("", "chatgpt-relay-ca-*.crt")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(certPEM); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return InstallCert(tmpPath, true)
}

// BundlePaths holds the generated PEM bundle files for runtimes (Node/Electron/Python/Rust/OpenSSL).
type BundlePaths struct {
	ExtraCAPath      string // Only custom CAs (for NODE_EXTRA_CA_CERTS)
	MergedBundlePath string // System roots + custom CAs (for SSL_CERT_FILE / REQUESTS_CA_BUNDLE / CURL_CA_BUNDLE / CODEX_CA_CERTIFICATE)
}

// WriteCABundles writes both ca-extra.pem (custom CAs only) and ca-bundle.pem (system roots + custom CAs).
func WriteCABundles(caDir string, customCertPEMs ...[]byte) (BundlePaths, error) {
	if err := os.MkdirAll(caDir, 0o700); err != nil {
		return BundlePaths{}, err
	}
	var extraBuf bytes.Buffer
	seen := make(map[string]struct{})
	appendUnique := func(dst *bytes.Buffer, pemData []byte) {
		rest := pemData
		for len(rest) > 0 {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				continue
			}
			fp := pki.CertFingerprintSHA256(cert)
			if _, ok := seen[fp]; ok {
				continue
			}
			seen[fp] = struct{}{}
			_ = pem.Encode(dst, block)
		}
	}

	for _, p := range customCertPEMs {
		appendUnique(&extraBuf, p)
	}
	if extraBuf.Len() == 0 {
		return BundlePaths{}, errors.New("catrust: no valid custom CA certificates provided")
	}

	extraPath := filepath.Join(caDir, "ca-extra.pem")
	if err := os.WriteFile(extraPath, extraBuf.Bytes(), 0o644); err != nil {
		return BundlePaths{}, err
	}

	var mergedBuf bytes.Buffer
	mergedBuf.Write(extraBuf.Bytes())
	if sysPEM := ExportSystemRootsPEM(); len(sysPEM) > 0 {
		appendUnique(&mergedBuf, sysPEM)
	}

	mergedPath := filepath.Join(caDir, "ca-bundle.pem")
	if err := os.WriteFile(mergedPath, mergedBuf.Bytes(), 0o644); err != nil {
		return BundlePaths{}, err
	}

	return BundlePaths{
		ExtraCAPath:      extraPath,
		MergedBundlePath: mergedPath,
	}, nil
}
