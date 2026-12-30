package sbctlagent

import (
	"crypto/x509"
	"encoding/pem"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// collectACMEStatus inspects sing-box inbounds with tls.acme configured and scans
// their data_directory for issued X.509 certificates to report real issuance/renewal status.
func collectACMEStatus(cfg M) []M {
	if cfg == nil {
		return nil
	}
	var out []M
	now := time.Now().UTC()
	for _, raw := range sliceVal(cfg["inbounds"]) {
		in := mapVal(raw)
		tlsObj := mapVal(in["tls"])
		if !boolVal(tlsObj["enabled"]) {
			continue
		}
		acme := mapVal(tlsObj["acme"])
		if len(acme) == 0 {
			continue
		}
		domains := stringListVal(acme["domain"])
		if len(domains) == 0 {
			if sn := strings.TrimSpace(strVal(tlsObj["server_name"])); sn != "" {
				domains = []string{sn}
			}
		}
		dataDir := strings.TrimSpace(strVal(acme["data_directory"]))
		if dataDir == "" {
			dataDir = "/etc/sing-box/acme"
		}
		entry := M{
			"inbound_tag":    strVal(in["tag"]),
			"protocol":       strVal(in["type"]),
			"domains":        domains,
			"email":          strings.TrimSpace(strVal(acme["email"])),
			"data_directory": dataDir,
			"status":         "pending",
		}
		cert, scanErr := findBestACMECert(dataDir, domains)
		if scanErr != nil {
			entry["status"] = "pending"
			entry["error"] = scanErr.Error()
		} else if cert != nil {
			daysLeft := int(math.Floor(cert.NotAfter.Sub(now).Hours() / 24))
			status := "valid"
			if now.After(cert.NotAfter) {
				status = "expired"
			} else if daysLeft <= 14 {
				status = "expiring"
			}
			entry["status"] = status
			entry["issuer"] = cert.Issuer.CommonName
			if entry["issuer"] == "" && len(cert.Issuer.Organization) > 0 {
				entry["issuer"] = cert.Issuer.Organization[0]
			}
			entry["subject"] = cert.Subject.CommonName
			entry["not_before"] = cert.NotBefore.UTC().Format(time.RFC3339)
			entry["not_after"] = cert.NotAfter.UTC().Format(time.RFC3339)
			entry["days_left"] = daysLeft
		}
		out = append(out, entry)
	}
	return out
}

func stringListVal(v any) []string {
	switch x := v.(type) {
	case string:
		if s := strings.TrimSpace(x); s != "" {
			return []string{s}
		}
	case []string:
		var res []string
		for _, s := range x {
			if s = strings.TrimSpace(s); s != "" {
				res = append(res, s)
			}
		}
		return res
	case []any:
		var res []string
		for _, item := range x {
			if s := strings.TrimSpace(strVal(item)); s != "" {
				res = append(res, s)
			}
		}
		return res
	}
	return nil
}

func findBestACMECert(dir string, domains []string) (*x509.Certificate, error) {
	info, err := os.Stat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if !info.IsDir() {
		return nil, nil
	}
	domainSet := map[string]bool{}
	for _, d := range domains {
		domainSet[strings.ToLower(strings.TrimSpace(d))] = true
	}
	var best *x509.Certificate
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".crt" && ext != ".pem" && ext != ".cer" {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil || len(raw) > 256*1024 {
			return nil
		}
		for len(raw) > 0 {
			var block *pem.Block
			block, raw = pem.Decode(raw)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil || cert.IsCA {
				continue
			}
			if len(domainSet) > 0 && !certMatchesAnyDomain(cert, domainSet) {
				continue
			}
			if best == nil || cert.NotAfter.After(best.NotAfter) {
				best = cert
			}
		}
		return nil
	})
	return best, nil
}

func certMatchesAnyDomain(cert *x509.Certificate, want map[string]bool) bool {
	if want[strings.ToLower(cert.Subject.CommonName)] {
		return true
	}
	for _, san := range cert.DNSNames {
		s := strings.ToLower(san)
		if want[s] {
			return true
		}
		if strings.HasPrefix(s, "*.") {
			suffix := s[1:]
			for d := range want {
				if strings.HasSuffix(d, suffix) && strings.Count(d, ".") >= strings.Count(suffix, ".") {
					return true
				}
			}
		}
	}
	return false
}
