package sbctlagent

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/curve25519"
)

var (
	identityRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{2,79}$`)
	hashRE     = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

type RPCFault struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *RPCFault) Error() string { return e.Code + ": " + e.Message }

func rpcFail(code, msg string) error { return &RPCFault{Code: code, Message: msg} }

type Endpoint struct {
	Protocol             string   `json:"protocol"`
	Tag                  string   `json:"tag"`
	Server               string   `json:"server"`
	Port                 int      `json:"port"`
	SNI                  string   `json:"sni"`
	ALPN                 []string `json:"alpn"`
	InboundID            string   `json:"inbound_id,omitempty"`
	TLS                  *bool    `json:"tls,omitempty"`
	Flow                 string   `json:"flow,omitempty"`
	Method               string   `json:"method,omitempty"`
	ServerPassword       string   `json:"server_password,omitempty"`
	RealityPublicKey     string   `json:"reality_public_key,omitempty"`
	RealityShortID       string   `json:"reality_short_id,omitempty"`
	ObfsType             string   `json:"obfs_type,omitempty"`
	ObfsPassword         string   `json:"obfs_password,omitempty"`
	UpMbps               int      `json:"up_mbps,omitempty"`
	DownMbps             int      `json:"down_mbps,omitempty"`
	TransportType        string   `json:"transport_type,omitempty"`
	TransportPath        string   `json:"transport_path,omitempty"`
	TransportHost        string   `json:"transport_host,omitempty"`
	TransportServiceName string   `json:"transport_service_name,omitempty"`
}

func isManagedProtocol(p string) bool {
	switch p {
	case "anytls", "tuic", "vless", "vmess", "trojan", "hysteria2", "hysteria", "shadowsocks", "naive", "shadowtls", "socks", "http", "mixed":
		return true
	}
	return false
}

// isAutoAdoptProtocol restricts automatic adoption / discovery to the 7 core
// subscription protocols validated by the sbctl controller so local socks/http/
// mixed relays or unsupported shadowtls/naive/hysteria inbounds never break node adoption.
func isAutoAdoptProtocol(p string) bool {
	switch p {
	case "anytls", "tuic", "vless", "vmess", "trojan", "hysteria2", "shadowsocks":
		return true
	}
	return false
}

func isValidSNIDomain(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.HasPrefix(s, "-") || strings.HasSuffix(s, "-") || strings.Contains(s, "..") {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-') {
			return false
		}
	}
	return true
}

func inlinePEMBytes(v any) []byte {
	switch raw := v.(type) {
	case string:
		if s := strings.TrimSpace(raw); s != "" {
			return []byte(s)
		}
	case []string:
		if len(raw) > 0 {
			return []byte(strings.Join(raw, "\n"))
		}
	case []any:
		lines := make([]string, 0, len(raw))
		for _, item := range raw {
			if s, ok := item.(string); ok {
				lines = append(lines, s)
			}
		}
		if len(lines) > 0 {
			return []byte(strings.Join(lines, "\n"))
		}
	}
	return nil
}

func extractCertDNSName(tlsObj M) string {
	var rawPEM []byte
	if certPath := strings.TrimSpace(strVal(tlsObj["certificate_path"])); certPath != "" {
		if b, err := os.ReadFile(certPath); err == nil {
			rawPEM = b
		}
	}
	if len(rawPEM) == 0 {
		rawPEM = inlinePEMBytes(tlsObj["certificate"])
	}
	for len(rawPEM) > 0 {
		block, rest := pem.Decode(rawPEM)
		if block == nil {
			break
		}
		rawPEM = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || cert.IsCA {
			continue
		}
		// Inspect only the first non-CA leaf certificate so intermediate CAs (e.g. R10/E5)
		// in a fullchain.pem can never leak into SNI when the leaf is a wildcard cert.
		for _, dns := range cert.DNSNames {
			dns = strings.TrimSpace(dns)
			if strings.HasPrefix(dns, "*.") {
				continue
			}
			if isValidSNIDomain(dns) {
				return dns
			}
		}
		if cn := strings.TrimSpace(cert.Subject.CommonName); !strings.HasPrefix(cn, "*.") && isValidSNIDomain(cn) {
			return cn
		}
		break
	}
	return ""
}

func extractTLSFallbackHost(tlsObj M) string {
	if len(tlsObj) == 0 || boolVal(mapVal(tlsObj["reality"])["enabled"]) {
		return ""
	}
	if s := strings.TrimSpace(strVal(tlsObj["server_name"])); isValidSNIDomain(s) {
		return s
	}
	if acmeObj := mapVal(tlsObj["acme"]); len(acmeObj) > 0 {
		if s := firstStringValue(acmeObj["domain"]); isValidSNIDomain(s) {
			return s
		}
	}
	return extractCertDNSName(tlsObj)
}

func isGrantableInbound(in M) bool {
	p := strVal(in["type"])
	if !isManagedProtocol(p) {
		return false
	}
	switch p {
	case "anytls", "tuic", "hysteria2", "hysteria", "naive":
		return boolVal(mapVal(in["tls"])["enabled"])
	case "shadowsocks":
		method := strVal(in["method"])
		if strings.HasPrefix(method, "2022-") {
			return strVal(in["password"]) != "" || len(sliceVal(in["users"])) > 0
		}
		return boolVal(in["managed"]) || len(sliceVal(in["users"])) > 0
	case "shadowtls":
		return intVal(in["version"]) == 3 || len(sliceVal(in["users"])) > 0
	default:
		return true
	}
}

func deriveRealityPublicKey(privateKey string) string {
	privateKey = strings.TrimSpace(privateKey)
	if privateKey == "" {
		return ""
	}
	var priv []byte
	var err error
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if b, e := enc.DecodeString(privateKey); e == nil && len(b) == 32 {
			priv = b
			break
		}
	}
	if len(priv) != 32 {
		return ""
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(pub)
}

func firstStringValue(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case []any:
		for _, item := range x {
			if s := strings.TrimSpace(strVal(item)); s != "" {
				return s
			}
		}
	case []string:
		for _, item := range x {
			if s := strings.TrimSpace(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func populateEndpointFromInbound(ep *Endpoint, in M, preferCurrentSNI bool) {
	p := strVal(in["type"])
	ep.Protocol = p
	ep.Port = int(intVal(in["listen_port"]))
	tlsObj := mapVal(in["tls"])
	tlsEnabled := boolVal(tlsObj["enabled"])
	if p == "anytls" || p == "tuic" {
		ep.TLS = nil
	} else {
		ep.TLS = &tlsEnabled
	}
	inSNI := strings.TrimSpace(strVal(tlsObj["server_name"]))
	if !isValidSNIDomain(inSNI) {
		inSNI = ""
	}
	if inSNI == "" {
		if s := strings.TrimSpace(strVal(mapVal(mapVal(tlsObj["reality"])["handshake"])["server"])); isValidSNIDomain(s) {
			inSNI = s
		}
	}
	if inSNI == "" {
		inSNI = extractTLSFallbackHost(tlsObj)
	}
	if !isValidSNIDomain(ep.SNI) {
		ep.SNI = ""
	}
	if !preferCurrentSNI && inSNI != "" {
		ep.SNI = inSNI
	}
	if ep.SNI == "" && inSNI != "" {
		ep.SNI = inSNI
	}
	if ep.SNI == "" && tlsEnabled && isValidSNIDomain(ep.Server) {
		ep.SNI = ep.Server
	}
	if !tlsEnabled && p != "anytls" && p != "tuic" {
		ep.SNI = ""
	}
	if tlsObj["alpn"] != nil {
		var alpn []string
		if s, ok := tlsObj["alpn"].(string); ok && s != "" {
			alpn = []string{s}
		} else {
			for _, it := range sliceVal(tlsObj["alpn"]) {
				if s := strVal(it); s != "" {
					alpn = append(alpn, s)
				}
			}
		}
		ep.ALPN = alpn
	} else if p != "anytls" && p != "tuic" {
		ep.ALPN = nil
	}

	ep.RealityPublicKey = ""
	ep.RealityShortID = ""
	if reality := mapVal(tlsObj["reality"]); boolVal(reality["enabled"]) {
		ep.RealityPublicKey = deriveRealityPublicKey(strVal(reality["private_key"]))
		ep.RealityShortID = firstStringValue(reality["short_id"])
	}

	ep.Flow = ""
	if p == "vless" {
		for _, ru := range sliceVal(in["users"]) {
			if flow := strVal(mapVal(ru)["flow"]); flow != "" {
				ep.Flow = flow
				break
			}
		}
	}

	ep.Method = ""
	ep.ServerPassword = ""
	if p == "shadowsocks" {
		ep.Method = strVal(in["method"])
		if strings.HasPrefix(ep.Method, "2022-") {
			ep.ServerPassword = strVal(in["password"])
		}
	}

	ep.ObfsType = ""
	ep.ObfsPassword = ""
	ep.UpMbps = 0
	ep.DownMbps = 0
	if p == "hysteria2" {
		obfs := mapVal(in["obfs"])
		ep.ObfsType = strVal(obfs["type"])
		ep.ObfsPassword = strVal(obfs["password"])
		ep.UpMbps = int(intVal(in["up_mbps"]))
		ep.DownMbps = int(intVal(in["down_mbps"]))
	}

	ep.TransportType = ""
	ep.TransportPath = ""
	ep.TransportHost = ""
	ep.TransportServiceName = ""
	if p == "vless" || p == "vmess" || p == "trojan" {
		if tr := mapVal(in["transport"]); strVal(tr["type"]) != "" {
			ep.TransportType = strVal(tr["type"])
			ep.TransportPath = strVal(tr["path"])
			ep.TransportServiceName = strVal(tr["service_name"])
			ep.TransportHost = firstStringValue(tr["host"])
			if ep.TransportHost == "" {
				headers := mapVal(tr["headers"])
				ep.TransportHost = firstStringValue(headers["Host"])
				if ep.TransportHost == "" {
					ep.TransportHost = firstStringValue(headers["host"])
				}
			}
		}
	}
}

type Credential struct {
	UserID       string  `json:"user_id"`
	Protocol     string  `json:"protocol"`
	CredentialID string  `json:"credential_id"`
	Generation   int64   `json:"generation"`
	Password     string  `json:"password"`
	UUID         *string `json:"uuid"`
	ExternalSeq  int64   `json:"external_sync_seq,omitempty"`
	InboundID    string  `json:"inbound_id,omitempty"`
}

func (c Credential) authFingerprint() string {
	s := c.Password
	if (c.Protocol == "tuic" || c.Protocol == "vless" || c.Protocol == "vmess") && c.UUID != nil {
		s = *c.UUID
	}
	return sha256Hex([]byte(c.Protocol + ":" + s))
}

func (c Credential) Fingerprint() string {
	fp := c.authFingerprint()
	if c.ExternalSeq > 0 {
		return digestValue(M{"authentication": fp, "credential_id": c.CredentialID, "generation": c.Generation, "external_sync_seq": c.ExternalSeq})
	}
	return fp
}

type NodeRequest struct {
	SchemaVersion int          `json:"schema_version"`
	NodeID        string       `json:"node_id"`
	RequestID     string       `json:"request_id"`
	NodeRevision  int64        `json:"node_revision"`
	TemplateHash  string       `json:"template_hash"`
	EngineBuildID string       `json:"engine_build_id"`
	Users         []Credential `json:"users"`
	Revoked       []string     `json:"revoked_credentials"`
	PayloadHash   string       `json:"payload_hash"`
	Retirement    string       `json:"retiring_inbound_id,omitempty"`
	RetirementJob string       `json:"retirement_job_id,omitempty"`
}

func (r NodeRequest) VerifyHash() error {
	m, err := decodeObject(canonicalBytes(r))
	if err != nil {
		return rpcFail("REQUEST_INVALID", "请求解码失败")
	}
	delete(m, "payload_hash")
	if r.PayloadHash != digestValue(m) {
		return rpcFail("HASH_MISMATCH", "请求摘要不匹配")
	}
	return nil
}

type RequestRecord struct {
	ID           string      `json:"id"`
	Revision     int64       `json:"revision"`
	PayloadHash  string      `json:"payload_hash"`
	State        string      `json:"state"`
	AcceptedAt   string      `json:"accepted_at"`
	AppliedAt    string      `json:"applied_at,omitempty"`
	VerifiedAt   string      `json:"verified_at,omitempty"`
	ConfigHash   string      `json:"config_hash,omitempty"`
	ErrorCode    *string     `json:"error_code"`
	AppliedEpoch string      `json:"applied_epoch,omitempty"`
	Document     NodeRequest `json:"document"`
}

func (r RequestRecord) Receipt() M {
	out := M{
		"id":            r.ID,
		"revision":      r.Revision,
		"payload_hash":  r.PayloadHash,
		"state":         r.State,
		"accepted_at":   r.AcceptedAt,
		"applied_at":    nilIfEmpty(r.AppliedAt),
		"verified_at":   nilIfEmpty(r.VerifiedAt),
		"config_hash":   nilIfEmpty(r.ConfigHash),
		"error_code":    r.ErrorCode,
		"applied_epoch": nilIfEmpty(r.AppliedEpoch),
	}
	return out
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

type MaintenanceReceipt struct {
	InputHash string `json:"input_hash"`
	Result    M      `json:"result"`
}

type nodeStateDisk struct {
	NodeID               string                        `json:"node_id"`
	TemplateHash         string                        `json:"template_hash"`
	Endpoints            []Endpoint                    `json:"endpoints"`
	Revoked              map[string]bool               `json:"revoked"`
	RetiringInbounds     map[string]string             `json:"retiring_inbounds"`
	LatestRequest        *RequestRecord                `json:"latest_request,omitempty"`
	DisabledInbounds     []M                           `json:"disabled_inbounds,omitempty"`
	DisabledInboundIDs   map[string]string             `json:"disabled_inbound_ids,omitempty"`
	DisabledSubEndpoints map[string]Endpoint           `json:"disabled_sub_endpoints,omitempty"`
	MaintenanceReceipts  map[string]MaintenanceReceipt `json:"maintenance_receipts,omitempty"`
	ConfigEventSeq       int64                         `json:"config_event_seq"`
	SemanticHash         string                        `json:"semantic_hash"`
	AdoptedHash          string                        `json:"adopted_hash"`
	PendingSync          bool                          `json:"pending_sync"`
}

func strVal(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func intVal(v any) int64 {
	switch x := v.(type) {
	case int:
		return int64(x)
	case int64:
		return x
	case float64:
		return int64(x)
	case json.Number:
		n, _ := x.Int64()
		return n
	case string:
		n, _ := strconv.ParseInt(x, 10, 64)
		return n
	}
	return 0
}

func boolVal(v any) bool { b, _ := v.(bool); return b }

func mapVal(v any) M {
	if m, ok := v.(map[string]any); ok && m != nil {
		return m
	}
	return M{}
}

func sliceVal(v any) []any {
	if s, ok := v.([]any); ok && s != nil {
		return s
	}
	return []any{}
}

func validStatTag(s string) bool {
	if s == "" || len(s) > 256 || strings.Contains(s, ">>>") {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func normalizeEndpoints(eps []Endpoint) []Endpoint {
	out := make([]Endpoint, len(eps))
	copy(out, eps)
	for i := range out {
		if out[i].InboundID == "" && out[i].Tag != "" {
			out[i].InboundID = legacyInboundID(out[i].Protocol, out[i].Tag)
		}
		if !isValidSNIDomain(out[i].SNI) {
			out[i].SNI = ""
		}
		if len(out[i].ALPN) == 0 && out[i].Protocol == "tuic" {
			out[i].ALPN = []string{"h3"}
		}
	}
	return out
}

// computeInboundTags returns deterministic non-empty tags for each inbound in
// the exact same way configureStatisticsConfig assigns missing tags on disk.
func computeInboundTags(inbounds []any) []string {
	used := map[string]bool{}
	tags := make([]string, len(inbounds))
	for i, raw := range inbounds {
		tag := strVal(mapVal(raw)["tag"])
		if tag != "" {
			used[tag] = true
			tags[i] = tag
		}
	}
	for idx, raw := range inbounds {
		if tags[idx] != "" {
			continue
		}
		in := mapVal(raw)
		tag := fmt.Sprintf("sbctl-in-%s-%d", strVal(in["type"]), intVal(in["listen_port"]))
		if used[tag] {
			tag += fmt.Sprintf("-%d", idx+1)
		}
		tags[idx] = tag
		used[tag] = true
	}
	return tags
}

func configureStatisticsConfig(cfg M) error {
	used := map[string]bool{}
	inbounds := sliceVal(cfg["inbounds"])
	for _, raw := range inbounds {
		tag := strVal(mapVal(raw)["tag"])
		if tag != "" {
			if !validStatTag(tag) || used[tag] {
				return rpcFail("STATS_TAG", "入口标签无效或重复")
			}
			used[tag] = true
		}
	}
	for idx, raw := range inbounds {
		in := mapVal(raw)
		if strVal(in["tag"]) == "" {
			tag := fmt.Sprintf("sbctl-in-%s-%d", strVal(in["type"]), intVal(in["listen_port"]))
			if used[tag] {
				tag += fmt.Sprintf("-%d", idx+1)
			}
			in["tag"] = tag
			used[tag] = true
		}
		t := strVal(in["type"])
		if isManagedProtocol(t) {
			userField := "name"
			if t == "naive" || t == "socks" || t == "http" || t == "mixed" {
				userField = "username"
			}
			for n, ru := range sliceVal(in["users"]) {
				u := mapVal(ru)
				if strVal(u[userField]) == "" {
					u[userField] = fmt.Sprintf("sbctl-local-%s-%d", strVal(in["tag"]), n+1)
				}
			}
		}
	}
	return nil
}

func buildManifest(cfg M, state nodeStateDisk) ManifestSpec {
	userSeenManaged := map[string]bool{}
	var managedUsers []string
	if state.LatestRequest != nil {
		for _, u := range state.LatestRequest.Document.Users {
			if u.UserID != "" && !userSeenManaged[u.UserID] {
				userSeenManaged[u.UserID] = true
				managedUsers = append(managedUsers, u.UserID)
			}
		}
	}
	for _, raw := range sliceVal(cfg["inbounds"]) {
		for _, ru := range sliceVal(mapVal(raw)["users"]) {
			name := strVal(mapVal(ru)["name"])
			if strings.HasPrefix(name, "usr_") && !userSeenManaged[name] {
				userSeenManaged[name] = true
				managedUsers = append(managedUsers, name)
			}
		}
	}
	sort.Strings(managedUsers)
	excluded := map[string]bool{"sys_probe": true}
	for _, u := range managedUsers {
		excluded[u] = true
	}
	epID := map[string]string{}
	for _, ep := range state.Endpoints {
		epID[ep.Tag] = ep.InboundID
	}
	for tag, id := range state.DisabledInboundIDs {
		if epID[tag] == "" {
			epID[tag] = id
		}
	}
	inboundsRaw := sliceVal(cfg["inbounds"])
	spec := ManifestSpec{TotalInbounds: len(inboundsRaw), ManagedUsers: managedUsers}
	outSeen := map[string]bool{}
	for _, raw := range sliceVal(cfg["outbounds"]) {
		tag := strVal(mapVal(raw)["tag"])
		if tag != "" && !outSeen[tag] {
			outSeen[tag] = true
			spec.Outbounds = append(spec.Outbounds, tag)
		}
	}
	sort.Strings(spec.Outbounds)
	userSeen := map[string]bool{}
	for _, raw := range inboundsRaw {
		in := mapVal(raw)
		tag := strVal(in["tag"])
		proto := strVal(in["type"])
		if tag != "" {
			id := epID[tag]
			if id == "" {
				id = legacyInboundID(proto, tag)
			}
			spec.Inbounds = append(spec.Inbounds, InboundSpec{
				Tag: tag, Protocol: proto, Port: int(intVal(in["listen_port"])), InboundID: id,
			})
		}
		for _, ru := range sliceVal(in["users"]) {
			name := strVal(mapVal(ru)["name"])
			if name != "" && !excluded[name] && !strings.HasPrefix(name, "usr_") && !userSeen[name] {
				userSeen[name] = true
				spec.LocalUsers = append(spec.LocalUsers, name)
			}
		}
	}
	sort.Strings(spec.LocalUsers)
	sort.Slice(spec.Inbounds, func(i, j int) bool { return spec.Inbounds[i].Tag < spec.Inbounds[j].Tag })
	return spec
}

func findCredentialEndpoint(eps []Endpoint, c Credential) (Endpoint, bool) {
	var found Endpoint
	for _, ep := range eps {
		legacy := c.InboundID == "" && strings.HasPrefix(ep.InboundID, "inb_legacy_")
		if c.Protocol != ep.Protocol || (!legacy && c.InboundID != ep.InboundID) {
			continue
		}
		if found.InboundID != "" {
			return Endpoint{}, false
		}
		found = ep
	}
	return found, found.InboundID != ""
}

func parseALPN(v any) []string {
	if s, ok := v.(string); ok && s != "" {
		return []string{s}
	}
	var out []string
	for _, it := range sliceVal(v) {
		if s := strVal(it); s != "" {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return []string{"h3"}
	}
	return out
}

func (s *Supervisor) HandleRPC(v M) (M, error) {
	s.rpcMu.Lock()
	defer s.rpcMu.Unlock()

	if err := s.finishPending(); err != nil {
		return nil, err
	}
	if s.stateWritePending {
		if err := s.saveStateLocked(); err != nil {
			return nil, err
		}
	}
	result, err := s.dispatchRPC(v)
	if s.pendingChange != nil {
		s.pendingChange.committing = err == nil
		if finishErr := s.finishPending(); finishErr != nil {
			return nil, finishErr
		}
	}
	return result, err
}

func (s *Supervisor) dispatchRPC(v M) (M, error) {
	action := strVal(v["action"])
	switch action {
	case "inspect":
		return s.rpcInspect(strVal(v["public_host"]), strVal(v["server_name"]))
	case "configure":
		if strVal(v["desired_image"]) != "" || strVal(v["desired_container"]) != "" {
			return nil, rpcFail("COMPOSE_CHANGE_REQUIRED", "请通过 VPS 的 Compose 更新镜像或容器名称，再重新检查节点")
		}
		return s.rpcConfigure(strVal(v["node_id"]), strVal(v["request_id"]), mapVal(v["inspection"]))
	case "diagnose":
		return s.rpcDiagnose()
	case "verify_inbounds":
		return s.rpcVerifyInbounds()
	case "status":
		return s.rpcStatus(), nil
	case "submit":
		return s.rpcSubmit(v["request"])
	case "protocols":
		result, err := s.rpcProtocols(mapVal(v["discovery"]))
		if err == nil && boolVal(v["include_features"]) {
			result["supports_presets"] = true
		}
		return result, err
	case "protocol_change":
		return s.rpcProtocolChange(strVal(v["request_id"]), mapVal(v["change"]))
	case "config":
		return s.rpcConfigView()
	case "config_change":
		return s.rpcConfigChange(strVal(v["request_id"]), mapVal(v["change"]))
	case "outbound_change":
		return s.rpcOutboundChange(strVal(v["request_id"]), mapVal(v["change"]))
	case "restart":
		return s.rpcRestart(strVal(v["request_id"]))
	case "maintenance_receipt":
		return s.rpcMaintenanceReceipt(strVal(v["request_id"]), strVal(v["input_hash"]))
	case "config_snapshot":
		return s.rpcConfigSnapshot()
	case "adopt_config":
		return s.rpcAdoptConfig(mapVal(v["adoption"]))
	case "host_metrics":
		return s.rpcHostMetrics()
	case "logs":
		return s.rpcLogs(int(intVal(v["limit"])), strVal(v["level"]), strVal(v["q"]))
	default:
		return nil, rpcFail("ACTION_REJECTED", "不支持的节点动作: "+action)
	}
}

func (s *Supervisor) rpcInspect(host, serverName string) (M, error) {
	raw, cfg, err := s.readDiskConfig()
	if err != nil {
		return nil, err
	}
	bound := s.state.NodeID != "" && s.state.TemplateHash != ""
	primary := map[string]Endpoint{}
	for _, ep := range s.state.Endpoints {
		if ep.Tag == "" || !validStatTag(ep.Tag) || !isAutoAdoptProtocol(ep.Protocol) {
			continue
		}
		primary[ep.Tag] = ep
	}
	// Self-heal polluted state from older releases where empty tags or unsupported
	// protocols left no valid managed bindings: rescan the current config cleanly.
	if bound && len(primary) == 0 {
		bound = false
	}
	inbounds := sliceVal(cfg["inbounds"])
	resolvedTags := computeInboundTags(inbounds)
	var eps []Endpoint
	managed, unmanaged := 0, 0
	for idx, rv := range inbounds {
		in := mapVal(rv)
		p := strVal(in["type"])
		tag := resolvedTags[idx]
		if tag == "" || !validStatTag(tag) {
			continue
		}
		if bound {
			if _, ok := primary[tag]; !ok {
				continue
			}
		} else if !isAutoAdoptProtocol(p) {
			continue
		}
		if !isGrantableInbound(in) {
			continue
		}
		epHost := host
		if epHost == "" {
			epHost = extractTLSFallbackHost(mapVal(in["tls"]))
		}
		if !bound && epHost == "" {
			for _, ru := range sliceVal(in["users"]) {
				if strings.HasPrefix(strVal(mapVal(ru)["name"]), "usr_") {
					managed++
				}
			}
			continue
		}
		ep := Endpoint{
			Protocol: p, Tag: tag, Server: epHost,
			Port: int(intVal(in["listen_port"])),
		}
		if old, ok := primary[tag]; ok {
			ep.InboundID = old.InboundID
			if ep.Server == "" {
				ep.Server = old.Server
			}
			if isValidSNIDomain(old.SNI) {
				ep.SNI = old.SNI
			}
		}
		if ep.InboundID == "" {
			ep.InboundID = legacyInboundID(ep.Protocol, ep.Tag)
		}
		if isValidSNIDomain(serverName) {
			ep.SNI = serverName
		}
		populateEndpointFromInbound(&ep, in, isValidSNIDomain(serverName))
		eps = append(eps, ep)
		for _, ru := range sliceVal(in["users"]) {
			name := strVal(mapVal(ru)["name"])
			if strings.HasPrefix(name, "sys_") {
				continue
			}
			if strings.HasPrefix(name, "usr_") {
				managed++
			} else {
				unmanaged++
			}
		}
	}
	eps = normalizeEndpoints(eps)
	out := M{
		"container":           s.containerLabel(),
		"config_dir":          filepath.Dir(s.configPath),
		"image":               "sing-box:" + s.version,
		"engine_build_id":     s.buildID,
		"config_hash":         sha256Hex(raw),
		"compose_hash":        sha256Hex([]byte("embedded-agent")),
		"container_id":        s.containerLabel(),
		"running":             s.isRunning(),
		"endpoints":           eps,
		"uid":                 max(1, os.Getuid()),
		"gid":                 max(1, os.Getgid()),
		"existing_node_id":    s.state.NodeID,
		"managed_credentials": managed,
		"preserved_users":     unmanaged,
		"guard_current":       true,
		"can_adopt":           s.isRunning(),
		"version":             "sing-box version " + s.version,
		"checked_at":          nowUTC(),
		"native_stats_socket": true,
		"server_name":         serverName,
		"public_host":         host,
		"impact":              "启用单容器内置控制与统计账本。AnyTLS 用户列表可热更新，TUIC 凭据变更会受控重载并可能中断已有连接。",
	}
	clone, _ := decodeObject(canonicalBytes(out))
	delete(clone, "checked_at")
	out["observation_hash"] = digestValue(clone)
	return out, nil
}

func (s *Supervisor) rpcConfigure(id, requestID string, inspection M) (M, error) {
	if !identityRE.MatchString(id) || !identityRE.MatchString(requestID) {
		return nil, rpcFail("INVALID_REQUEST", "节点或请求标识无效")
	}
	inputHash := digestValue(M{"inspection": inspection, "node_id": id})
	if saved, ok := s.state.MaintenanceReceipts[requestID]; ok {
		if saved.InputHash != inputHash {
			return nil, rpcFail("REQUEST_CONFLICT", "接管请求内容冲突")
		}
		return saved.Result, nil
	}
	var eps []Endpoint
	_ = json.Unmarshal(canonicalBytes(inspection["endpoints"]), &eps)
	// Re-inspect using the exact same public_host as the original inspection so
	// per-inbound TLS server_name / ACME domain fallbacks produce an identical observation_hash.
	host := strVal(inspection["public_host"])
	actual, err := s.rpcInspect(host, strVal(inspection["server_name"]))
	if err != nil {
		return nil, err
	}
	if !boolVal(actual["can_adopt"]) {
		return nil, rpcFail("NODE_NOT_READY", "节点当前没有运行实例")
	}
	if strVal(actual["observation_hash"]) != strVal(inspection["observation_hash"]) {
		return nil, rpcFail("INSPECTION_CHANGED", "节点运行状态或配置已变化，请重新检查")
	}
	if s.nodeID() != id {
		return nil, rpcFail("NODE_IDENTITY", "该实例已绑定其他节点 ID")
	}
	eps = normalizeEndpoints(eps)

	known := map[string]bool{}
	var rev int64
	if s.state.LatestRequest != nil {
		rev = s.state.LatestRequest.Revision
		for _, c := range s.state.LatestRequest.Document.Users {
			known[c.UserID] = true
		}
	}

	rawBefore, cfg, err := s.readDiskConfig()
	if err != nil {
		return nil, err
	}
	if err := configureStatisticsConfig(cfg); err != nil {
		return nil, err
	}
	// Resolve any missing endpoint tags against the deterministic tags written
	// by configureStatisticsConfig and drop unsupported protocols so state.json
	// never stores empty tags or non-controller protocols.
	cleanEps := make([]Endpoint, 0, len(eps))
	usedEpTags := map[string]bool{}
	for _, ep := range eps {
		if !isAutoAdoptProtocol(ep.Protocol) {
			continue
		}
		if ep.Tag == "" {
			for _, rv := range sliceVal(cfg["inbounds"]) {
				in := mapVal(rv)
				cand := strVal(in["tag"])
				if strVal(in["type"]) == ep.Protocol && int(intVal(in["listen_port"])) == ep.Port && cand != "" && !usedEpTags[cand] {
					ep.Tag = cand
					ep.InboundID = legacyInboundID(ep.Protocol, ep.Tag)
					break
				}
			}
		}
		if ep.Tag == "" || !validStatTag(ep.Tag) || usedEpTags[ep.Tag] {
			continue
		}
		usedEpTags[ep.Tag] = true
		cleanEps = append(cleanEps, ep)
	}
	eps = normalizeEndpoints(cleanEps)
	boundTag := map[string]bool{}
	for _, ep := range eps {
		boundTag[ep.Tag] = true
	}
	if s.state.TemplateHash == "" {
		for _, rv := range sliceVal(cfg["inbounds"]) {
			in := mapVal(rv)
			if !boundTag[strVal(in["tag"])] {
				continue
			}
			if !isManagedProtocol(strVal(in["type"])) {
				continue
			}
			var preserved []any
			for _, ru := range sliceVal(in["users"]) {
				name := strVal(mapVal(ru)["name"])
				if !strings.HasPrefix(name, "usr_") && name != "sys_probe" {
					preserved = append(preserved, ru)
				}
			}
			in["users"] = preserved
		}
	}
	afterBytes := prettyJSONBytes(cfg)
	tplObj, _ := decodeObject(afterBytes)
	for _, rv := range sliceVal(tplObj["inbounds"]) {
		in := mapVal(rv)
		if !boundTag[strVal(in["tag"])] {
			continue
		}
		if !isManagedProtocol(strVal(in["type"])) {
			continue
		}
		var fixed []any
		for _, ru := range sliceVal(in["users"]) {
			name := strVal(mapVal(ru)["name"])
			if !known[name] && name != "sys_probe" {
				fixed = append(fixed, ru)
			}
		}
		in["users"] = fixed
	}
	tplBytes := append(canonicalBytes(tplObj), '\n')
	tplHash := sha256Hex(tplBytes)

	if err := s.beginChange(afterBytes, tplBytes); err != nil {
		return nil, err
	}
	if sha256Hex(rawBefore) != sha256Hex(afterBytes) {
		if err := s.applyNewConfigBytes(afterBytes); err != nil {
			return nil, err
		}
	}
	if err := atomicWriteFile(s.templatePath(), tplBytes, 0600); err != nil {
		return nil, rpcFail("IO_ERROR", err.Error())
	}
	s.state.NodeID = id
	s.state.TemplateHash = tplHash
	s.state.Endpoints = eps
	// configureStatisticsConfig may add tags and user metadata before the
	// candidate is written. Record the exact committed configuration so a
	// restart does not report a permanent external drift.
	committedCfg, decodeErr := decodeObject(afterBytes)
	if decodeErr != nil {
		return nil, rpcFail("CONFIG_WRITE_FAILED", decodeErr.Error())
	}
	s.recordControlledLocked(committedCfg)
	if s.state.MaintenanceReceipts == nil {
		s.state.MaintenanceReceipts = map[string]MaintenanceReceipt{}
	}
	if err := s.ledger.BindNodeID(id); err != nil {
		return nil, rpcFail("LEDGER_WRITE_FAILED", err.Error())
	}

	rt := s.runtimeInfoLocked(rev)
	res := M{
		"node_id":            id,
		"container":          s.containerLabel(),
		"image":              "sing-box:" + s.version,
		"engine_build_id":    s.buildID,
		"config_dir":         filepath.Dir(s.configPath),
		"template_hash":      tplHash,
		"endpoints":          eps,
		"runtime":            rt,
		"checked_at":         nowUTC(),
		"ready":              true,
		"version":            "sing-box version " + s.version,
		"probe_verification": M{"status": "not_run", "message": "代理拨测为独立诊断操作"},
	}
	s.state.MaintenanceReceipts[requestID] = MaintenanceReceipt{InputHash: inputHash, Result: res}
	s.pruneMaintenanceReceiptsLocked()
	if err := s.saveStateLocked(); err != nil {
		return nil, err
	}
	return res, nil
}

func (s *Supervisor) rpcDiagnose() (M, error) {
	raw, _, err := s.readDiskConfig()
	if err != nil {
		return nil, err
	}
	diskHash := sha256Hex(raw)
	activeHash := s.activeConfigHash()
	running := s.isRunning()
	ok := running && diskHash == activeHash
	var rev int64
	if s.state.LatestRequest != nil {
		rev = s.state.LatestRequest.Revision
	}
	checks := []M{
		{"name": "管理通道", "status": "passed", "ok": true, "message": "单容器内置控制通道在线"},
		{"name": "运行绑定", "status": map[bool]string{true: "passed", false: "failed"}[ok], "ok": ok, "message": map[bool]string{true: "内核实例与活动配置一致", false: "内核实例未运行或存在未重载修改"}[ok]},
	}
	return M{
		"node_id":         s.nodeID(),
		"container":       s.containerLabel(),
		"image":           "sing-box:" + s.version,
		"engine_build_id": s.buildID,
		"config_dir":      filepath.Dir(s.configPath),
		"checked_at":      nowUTC(),
		"ready":           ok,
		"runtime":         s.runtimeInfoLocked(rev),
		"checks":          checks,
	}, nil
}

func (s *Supervisor) rpcVerifyInbounds() (M, error) {
	raw, active, err := s.readDiskConfig()
	if err != nil {
		return nil, err
	}
	cfgHash := sha256Hex(raw)
	if !s.isRunning() || s.activeConfigHash() != cfgHash {
		return nil, rpcFail("RUNTIME_BINDING", "运行配置与磁盘配置不一致")
	}
	eps := normalizeEndpoints(s.state.Endpoints)
	if len(eps) == 0 {
		return M{
			"node_id":         s.nodeID(),
			"template_hash":   s.state.TemplateHash,
			"endpoints":       eps,
			"protocol_status": "not_applicable",
			"probe_verification": M{
				"status":         "not_applicable",
				"template_hash":  s.state.TemplateHash,
				"endpoints_hash": digestValue(eps),
				"runtime_epoch":  s.activeEpoch(),
				"config_hash":    cfgHash,
				"checked_at":     nowUTC(),
			},
		}, nil
	}
	checks := make([]M, 0, len(eps))
	for _, ep := range eps {
		in := findInboundByTag(active, ep.Tag)
		if in == nil || strVal(in["type"]) != ep.Protocol || int(intVal(in["listen_port"])) != ep.Port {
			return nil, rpcFail("PROBE_FAILED", fmt.Sprintf("活动配置缺少入口 %s 或端口不一致", ep.Tag))
		}
		item := M{"inbound_id": ep.InboundID, "tag": ep.Tag, "protocol": ep.Protocol, "port": ep.Port, "ok": true}
		hasTLS := ep.Protocol == "anytls" || (ep.TLS != nil && *ep.TLS && ep.Protocol != "tuic" && ep.Protocol != "hysteria2" && ep.RealityPublicKey == "")
		if hasTLS {
			target := net.JoinHostPort("127.0.0.1", strconv.Itoa(ep.Port))
			conn, dialErr := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", target, &tls.Config{
				ServerName:         ep.SNI,
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: ep.SNI == "",
			})
			if dialErr != nil {
				return nil, rpcFail("PROBE_FAILED", fmt.Sprintf("入口 %s TLS 握手失败: %v", ep.Tag, dialErr))
			}
			certs := conn.ConnectionState().PeerCertificates
			_ = conn.Close()
			if len(certs) > 0 {
				item["cert_not_after"] = certs[0].NotAfter.UTC().Format(time.RFC3339)
			}
		}
		checks = append(checks, item)
	}
	proof := M{
		"status":         "passed",
		"template_hash":  s.state.TemplateHash,
		"endpoints_hash": digestValue(eps),
		"runtime_epoch":  s.activeEpoch(),
		"config_hash":    cfgHash,
		"checked_at":     nowUTC(),
		"endpoints":      checks,
	}
	return M{
		"node_id":            s.nodeID(),
		"template_hash":      s.state.TemplateHash,
		"endpoints":          eps,
		"protocol_status":    "passed",
		"probe_verification": proof,
	}, nil
}

func (s *Supervisor) rpcStatus() M {
	var latest any
	if s.state.LatestRequest != nil {
		latest = s.state.LatestRequest.Receipt()
	}
	return M{"node_id": s.nodeID(), "latest": latest}
}

func (s *Supervisor) rpcSubmit(rawReq any) (M, error) {
	var r NodeRequest
	if err := json.Unmarshal(canonicalBytes(rawReq), &r); err != nil {
		return nil, rpcFail("REQUEST_INVALID", "授权请求格式无效")
	}
	if err := r.VerifyHash(); err != nil {
		return nil, err
	}
	// Rolling image upgrades change the embedded binary hash (s.buildID).
	// Authenticate authorization requests by node identity + template hash so
	// upgrading the container image never stalls user grant reconciliation.
	if r.NodeID != s.nodeID() || r.TemplateHash != s.state.TemplateHash {
		return nil, rpcFail("NODE_BINDING", "节点身份或配置模板不匹配")
	}
	if s.observedExternalChangeLocked() {
		return nil, rpcFail("CONFIG_SYNC_PENDING", "节点配置已被外部修改，等待主控同步后再执行授权")
	}
	if s.state.LatestRequest != nil {
		old := s.state.LatestRequest
		if old.ID == r.RequestID || old.Revision == r.NodeRevision {
			if old.ID != r.RequestID || old.PayloadHash != r.PayloadHash {
				return nil, rpcFail("REQUEST_CONFLICT", "请求标识或版本内容冲突")
			}
			return M{"node_id": s.nodeID(), "latest": old.Receipt()}, nil
		}
		if r.NodeRevision < old.Revision {
			return nil, rpcFail("STALE_REVISION", "请求早于已接受安全版本")
		}
	}
	if s.state.Revoked == nil {
		s.state.Revoked = map[string]bool{}
	}
	if s.state.RetiringInbounds == nil {
		s.state.RetiringInbounds = map[string]string{}
	}
	if r.Retirement != "" {
		found := false
		for _, ep := range s.state.Endpoints {
			found = found || ep.InboundID == r.Retirement
		}
		if !found {
			return nil, rpcFail("CREDENTIAL_BINDING", "退役请求指向未登记入口")
		}
		if job, exists := s.state.RetiringInbounds[r.Retirement]; exists && job != r.RetirementJob {
			return nil, rpcFail("RETIREMENT_PENDING", "入口已由另一个退役请求锁定")
		}
	}
	eps := normalizeEndpoints(s.state.Endpoints)
	for _, c := range r.Users {
		if !strings.HasPrefix(c.UserID, "usr_") {
			return nil, rpcFail("USER_IDENTITY", "受管用户必须使用中心永久身份")
		}
		ep, ok := findCredentialEndpoint(eps, c)
		if !ok || ep.InboundID == r.Retirement {
			return nil, rpcFail("CREDENTIAL_BINDING", "凭据未绑定到有效入口")
		}
		if _, retiring := s.state.RetiringInbounds[ep.InboundID]; retiring {
			return nil, rpcFail("RETIREMENT_PENDING", "入口正在退役，拒绝恢复用户凭据")
		}
	}
	reqRevoked := map[string]bool{}
	for _, fp := range r.Revoked {
		reqRevoked[fp] = true
	}
	for fp := range s.state.Revoked {
		if !reqRevoked[fp] {
			return nil, rpcFail("REVOKED_CREDENTIAL", "请求遗漏撤销记录")
		}
	}
	for _, c := range r.Users {
		if reqRevoked[c.Fingerprint()] {
			return nil, rpcFail("REVOKED_CREDENTIAL", "请求包含已撤销凭据")
		}
	}

	rendered, err := s.renderRequestLocked(r)
	if err != nil {
		return nil, err
	}
	if err := s.beginChange(rendered, nil); err != nil {
		return nil, err
	}
	if err := s.applyAuthorizationConfigLocked(eps, rendered); err != nil {
		return nil, err
	}

	cfgHash := sha256Hex(rendered)
	now := nowUTC()
	for _, fp := range r.Revoked {
		s.state.Revoked[fp] = true
	}
	if r.Retirement != "" {
		s.state.RetiringInbounds[r.Retirement] = r.RetirementJob
	}
	rec := &RequestRecord{
		ID:           r.RequestID,
		Revision:     r.NodeRevision,
		PayloadHash:  r.PayloadHash,
		State:        "verified",
		AcceptedAt:   now,
		AppliedAt:    now,
		VerifiedAt:   now,
		ConfigHash:   cfgHash,
		AppliedEpoch: s.activeEpoch(),
		Document:     r,
	}
	s.state.LatestRequest = rec
	cfgObj, _ := decodeObject(rendered)
	s.recordControlledLocked(cfgObj)
	if err := s.saveStateLocked(); err != nil {
		return nil, err
	}
	return M{"node_id": s.nodeID(), "latest": rec.Receipt()}, nil
}

func (s *Supervisor) renderRequestLocked(r NodeRequest) ([]byte, error) {
	tplBytes, err := os.ReadFile(s.templatePath())
	if err != nil {
		return nil, rpcFail("TEMPLATE_MISMATCH", "读取节点配置模板失败")
	}
	if sha256Hex(tplBytes) != s.state.TemplateHash {
		return nil, rpcFail("TEMPLATE_MISMATCH", "本机模板摘要不匹配")
	}
	t, err := decodeObject(tplBytes)
	if err != nil {
		return nil, rpcFail("TEMPLATE_INVALID", "模板 JSON 无效")
	}
	eps := normalizeEndpoints(s.state.Endpoints)
	tags := map[string]Endpoint{}
	for _, ep := range eps {
		tags[ep.Tag] = ep
	}
	usersByTag := map[string][]Credential{}
	for _, c := range r.Users {
		ep, ok := findCredentialEndpoint(eps, c)
		if !ok {
			return nil, rpcFail("CREDENTIAL_BINDING", "凭据未绑定到有效入口")
		}
		usersByTag[ep.Tag] = append(usersByTag[ep.Tag], c)
	}
	found := map[string]bool{}
	for _, rv := range sliceVal(t["inbounds"]) {
		in := mapVal(rv)
		tag := strVal(in["tag"])
		ep, ok := tags[tag]
		if !ok {
			continue
		}
		if strVal(in["type"]) != ep.Protocol || found[tag] {
			return nil, rpcFail("TEMPLATE_INVALID", "受管入口类型或标签不匹配")
		}
		found[tag] = true
		var users []M
		for _, rf := range sliceVal(in["users"]) {
			m := mapVal(rf)
			if strVal(m["name"]) == "sys_probe" || strVal(m["username"]) == "sys_probe" {
				continue
			}
			users = append(users, m)
		}
		for _, c := range usersByTag[tag] {
			for _, fixed := range users {
				uuidConflict := (c.Protocol == "tuic" || c.Protocol == "vless" || c.Protocol == "vmess") && c.UUID != nil && strings.EqualFold(strVal(fixed["uuid"]), *c.UUID)
				pwConflict := (c.Protocol == "anytls" || c.Protocol == "tuic" || c.Protocol == "trojan" || c.Protocol == "hysteria2" || c.Protocol == "hysteria" || c.Protocol == "shadowsocks" || c.Protocol == "naive" || c.Protocol == "shadowtls" || c.Protocol == "socks" || c.Protocol == "http" || c.Protocol == "mixed") && c.Password != "" && (strVal(fixed["password"]) == c.Password || strVal(fixed["auth_str"]) == c.Password)
				if uuidConflict || pwConflict {
					return nil, rpcFail("CREDENTIAL_CONFLICT", "凭据与节点保留用户冲突")
				}
			}
			u := M{}
			switch c.Protocol {
			case "tuic":
				u["name"] = c.UserID
				u["password"] = c.Password
				if c.UUID != nil {
					u["uuid"] = *c.UUID
				}
			case "vless":
				u["name"] = c.UserID
				if c.UUID != nil {
					u["uuid"] = *c.UUID
				}
				if ep.Flow != "" {
					u["flow"] = ep.Flow
				}
			case "vmess":
				u["name"] = c.UserID
				if c.UUID != nil {
					u["uuid"] = *c.UUID
				}
				u["alterId"] = 0
			case "naive", "socks", "http", "mixed":
				u["username"] = c.UserID
				u["password"] = c.Password
			case "hysteria":
				u["name"] = c.UserID
				u["auth_str"] = c.Password
			default:
				u["name"] = c.UserID
				u["password"] = c.Password
			}
			users = append(users, u)
		}
		if len(users) == 0 && ep.Protocol == "shadowsocks" && !strings.HasPrefix(strVal(in["method"]), "2022-") && strVal(in["password"]) == "" {
			in["managed"] = true
		}
		in["users"] = users
	}
	if len(found) != len(tags) {
		return nil, rpcFail("TEMPLATE_INVALID", "模板缺少已登记入口")
	}
	if err := configureStatisticsConfig(t); err != nil {
		return nil, err
	}
	return prettyJSONBytes(t), nil
}

func findInboundByTag(cfg M, tag string) M {
	for _, rv := range sliceVal(cfg["inbounds"]) {
		m := mapVal(rv)
		if strVal(m["tag"]) == tag {
			return m
		}
	}
	return nil
}

func referencedInboundTag(value any, tag string) bool {
	switch v := value.(type) {
	case map[string]any:
		for k, x := range v {
			if k == "inbound" {
				switch sel := x.(type) {
				case string:
					if sel == tag {
						return true
					}
				case []any:
					for _, s := range sel {
						if strVal(s) == tag {
							return true
						}
					}
				}
			}
			if referencedInboundTag(x, tag) {
				return true
			}
		}
	case []any:
		for _, x := range v {
			if referencedInboundTag(x, tag) {
				return true
			}
		}
	}
	return false
}

func (s *Supervisor) buildCatalogLocked(cfg M) M {
	eps := normalizeEndpoints(s.state.Endpoints)
	managed := map[string]string{}
	for _, ep := range eps {
		managed[ep.Tag] = ep.InboundID
	}
	disabledObj := M{
		"inbounds":               s.state.DisabledInbounds,
		"inbound_ids":            s.state.DisabledInboundIDs,
		"subscription_endpoints": s.state.DisabledSubEndpoints,
	}
	cfgWithoutInbounds, _ := decodeObject(canonicalBytes(cfg))
	delete(cfgWithoutInbounds, "inbounds")

	var items []M
	appendList := func(list []any, enabled bool) {
		for _, rv := range list {
			in := mapVal(rv)
			tag := strVal(in["tag"])
			if tag == "" {
				continue
			}
			inboundID := managed[tag]
			if inboundID == "" && s.state.DisabledInboundIDs != nil {
				inboundID = s.state.DisabledInboundIDs[tag]
			}
			if inboundID == "" {
				inboundID = legacyInboundID(strVal(in["type"]), tag)
			}
			items = append(items, M{
				"inbound_id":  inboundID,
				"referenced":  referencedInboundTag(cfgWithoutInbounds, tag),
				"tag":         tag,
				"protocol":    strVal(in["type"]),
				"listen":      strVal(in["listen"]),
				"port":        int(intVal(in["listen_port"])),
				"enabled":     enabled,
				"managed":     managed[tag] != "",
				"user_count":  len(sliceVal(in["users"])),
				"tls":         boolVal(mapVal(in["tls"])["enabled"]),
				"method":      strVal(in["method"]),
				"target_host": strVal(in["override_address"]),
				"target_port": int(intVal(in["override_port"])),
			})
		}
	}
	appendList(sliceVal(cfg["inbounds"]), true)
	var disSlice []any
	for _, d := range s.state.DisabledInbounds {
		disSlice = append(disSlice, d)
	}
	appendList(disSlice, false)
	sort.Slice(items, func(i, j int) bool { return strVal(items[i]["tag"]) < strVal(items[j]["tag"]) })
	if items == nil {
		items = []M{}
	}
	catHash := digestValue(M{
		"config":        cfg,
		"disabled":      disabledObj,
		"template_hash": s.state.TemplateHash,
		"endpoints":     eps,
	})
	return M{
		"node_id":    s.nodeID(),
		"hash":       catHash,
		"checked_at": nowUTC(),
		"items":      items,
	}
}

func (s *Supervisor) rpcProtocols(discovery M) (M, error) {
	raw, cfg, err := s.readDiskConfig()
	if err != nil {
		return nil, err
	}
	if len(discovery) > 0 {
		if err := s.discoverEndpoints(raw, cfg, discovery); err != nil {
			return nil, err
		}
	}
	return s.buildCatalogLocked(cfg), nil
}

func (s *Supervisor) rpcProtocolChange(requestID string, change M) (M, error) {
	inputHash := digestValue(change)
	if saved, ok := s.state.MaintenanceReceipts[requestID]; ok {
		if saved.InputHash != inputHash {
			return nil, rpcFail("REQUEST_CONFLICT", "协议维护请求内容冲突")
		}
		return saved.Result, nil
	}
	_, cfg, err := s.readDiskConfig()
	if err != nil {
		return nil, err
	}
	tplBytes, err := os.ReadFile(s.templatePath())
	if err != nil {
		return nil, rpcFail("TEMPLATE_MISMATCH", "读取节点模板失败")
	}
	tpl, err := decodeObject(tplBytes)
	if err != nil {
		return nil, rpcFail("TEMPLATE_INVALID", "节点模板无效")
	}
	retireID := strVal(change["retire_id"])
	if retireID == "" && strVal(s.buildCatalogLocked(cfg)["hash"]) != strVal(change["base_hash"]) {
		return nil, rpcFail("PROTOCOL_CHANGED", "协议配置已变化，请重新读取后操作")
	}

	action := strVal(change["action"])
	tag := strVal(change["tag"])
	newTag := strVal(change["new_tag"])
	if newTag == "" {
		newTag = tag
	}
	eps := append([]Endpoint(nil), normalizeEndpoints(s.state.Endpoints)...)
	disInbounds := append([]M(nil), s.state.DisabledInbounds...)
	disIDs := map[string]string{}
	for k, v := range s.state.DisabledInboundIDs {
		disIDs[k] = v
	}
	disSubs := map[string]Endpoint{}
	for k, v := range s.state.DisabledSubEndpoints {
		disSubs[k] = v
	}

	var retirementEvidence M
	switch action {
	case "create_raw":
		rawIn := mapVal(change["raw_inbound"])
		if len(rawIn) == 0 {
			return nil, rpcFail("INVALID_REQUEST", "缺少 raw_inbound 协议配置对象")
		}
		if findInboundByTag(cfg, tag) != nil {
			return nil, rpcFail("TAG_CONFLICT", "入口标签已存在")
		}
		for _, item := range disInbounds {
			if strVal(item["tag"]) == tag {
				return nil, rpcFail("TAG_CONFLICT", "入口标签已用于停用的协议")
			}
		}
		cloned, err := decodeObject(canonicalBytes(rawIn))
		if err != nil {
			return nil, rpcFail("INVALID_REQUEST", "raw_inbound 配置对象无效")
		}
		cloned["tag"] = tag
		port := int(intVal(cloned["listen_port"]))
		if port < 1 || port > 65535 {
			return nil, rpcFail("INVALID_REQUEST", "入站监听端口无效")
		}
		for _, raw := range sliceVal(cfg["inbounds"]) {
			if int(intVal(mapVal(raw)["listen_port"])) == port {
				return nil, rpcFail("PORT_CONFLICT", "入口端口已经使用")
			}
		}
		if strVal(cloned["listen"]) == "" {
			cloned["listen"] = "::"
		}
		if sn := strVal(change["server_name"]); sn != "" && cloned["tls"] != nil {
			mapVal(cloned["tls"])["server_name"] = sn
		}
		inboundID := randomID("inb")
		disIDs[tag] = inboundID
		p := strVal(cloned["type"])
		if pub := strVal(change["subscription_host"]); pub != "" && isGrantableInbound(cloned) {
			sn := strVal(change["server_name"])
			ep := Endpoint{Protocol: p, Tag: tag, Server: pub, Port: port, SNI: sn, InboundID: inboundID}
			populateEndpointFromInbound(&ep, cloned, sn != "")
			eps = append(eps, ep)
		}
		cfg["inbounds"] = append(sliceVal(cfg["inbounds"]), cloned)
		tplClone, _ := decodeObject(canonicalBytes(cloned))
		tpl["inbounds"] = append(sliceVal(tpl["inbounds"]), tplClone)

	case "create":
		src, err := protocolSource(cfg, disInbounds, change)
		if err != nil {
			return nil, err
		}
		if findInboundByTag(cfg, tag) != nil {
			return nil, rpcFail("TAG_CONFLICT", "入口标签已存在")
		}
		cloned, _ := decodeObject(canonicalBytes(src))
		cloned["tag"] = tag
		cloned["listen"] = strVal(change["listen"])
		cloned["listen_port"] = int(intVal(change["port"]))
		if th := strVal(change["target_host"]); th != "" {
			cloned["override_address"] = th
			cloned["override_port"] = int(intVal(change["target_port"]))
		}
		p := strVal(cloned["type"])
		if p == "shadowsocks" {
			method := strVal(cloned["method"])
			if strings.HasPrefix(method, "2022-") || boolVal(cloned["managed"]) || len(sliceVal(cloned["users"])) > 0 {
				cloned["users"] = []M{{"name": strVal(change["username"]), "password": strVal(change["password"])}}
			} else {
				cloned["password"] = strVal(change["password"])
				delete(cloned, "users")
			}
		} else if p != "direct" {
			user := M{"name": strVal(change["username"])}
			switch p {
			case "vless":
				user["uuid"] = strVal(change["uuid"])
				for _, su := range sliceVal(src["users"]) {
					if flow := strVal(mapVal(su)["flow"]); flow != "" {
						user["flow"] = flow
						break
					}
				}
			case "vmess":
				user["uuid"] = strVal(change["uuid"])
				user["alterId"] = 0
			case "tuic":
				user["uuid"] = strVal(change["uuid"])
				user["password"] = strVal(change["password"])
			default:
				user["password"] = strVal(change["password"])
			}
			cloned["users"] = []M{user}
		}
		if sn := strVal(change["server_name"]); sn != "" && cloned["tls"] != nil {
			mapVal(cloned["tls"])["server_name"] = sn
		}
		inboundID := randomID("inb")
		disIDs[tag] = inboundID
		if pub := strVal(change["subscription_host"]); pub != "" && isGrantableInbound(cloned) {
			sn := strVal(change["server_name"])
			ep := Endpoint{Protocol: p, Tag: tag, Server: pub, Port: int(intVal(change["port"])), SNI: sn, InboundID: inboundID}
			populateEndpointFromInbound(&ep, cloned, sn != "")
			eps = append(eps, ep)
		}
		cfg["inbounds"] = append(sliceVal(cfg["inbounds"]), cloned)
		tplClone, _ := decodeObject(canonicalBytes(cloned))
		tpl["inbounds"] = append(sliceVal(tpl["inbounds"]), tplClone)

	case "edit":
		var editedCfgInbound M
		for idx, doc := range []M{cfg, tpl} {
			in := findInboundByTag(doc, tag)
			if in == nil {
				return nil, rpcFail("NOT_FOUND", "入口不存在")
			}
			in["tag"] = newTag
			in["listen"] = strVal(change["listen"])
			in["listen_port"] = int(intVal(change["port"]))
			if th := strVal(change["target_host"]); th != "" {
				in["override_address"] = th
				in["override_port"] = int(intVal(change["target_port"]))
			}
			if sn := strVal(change["server_name"]); sn != "" && in["tls"] != nil {
				mapVal(in["tls"])["server_name"] = sn
			}
			if idx == 0 {
				editedCfgInbound = in
			}
		}
		if id, ok := disIDs[tag]; ok && newTag != tag {
			delete(disIDs, tag)
			disIDs[newTag] = id
		}
		managedIdx := -1
		for i := range eps {
			if eps[i].Tag == tag {
				managedIdx = i
				break
			}
		}
		if managedIdx < 0 && strVal(change["subscription_host"]) != "" && editedCfgInbound != nil && isGrantableInbound(editedCfgInbound) {
			inboundID := disIDs[newTag]
			if inboundID == "" {
				inboundID = legacyInboundID(strVal(editedCfgInbound["type"]), newTag)
			}
			pub := strVal(change["subscription_host"])
			sn := strVal(change["server_name"])
			ep := Endpoint{Protocol: strVal(editedCfgInbound["type"]), Tag: newTag, Server: pub, Port: int(intVal(change["port"])), SNI: sn, InboundID: inboundID}
			populateEndpointFromInbound(&ep, editedCfgInbound, sn != "")
			eps = append(eps, ep)
		} else if managedIdx >= 0 && editedCfgInbound != nil {
			ep := &eps[managedIdx]
			ep.Tag = newTag
			ep.Port = int(intVal(change["port"]))
			if pub := strVal(change["subscription_host"]); pub != "" {
				ep.Server = pub
			}
			sn := strVal(change["server_name"])
			if sn != "" {
				ep.SNI = sn
			}
			populateEndpointFromInbound(ep, editedCfgInbound, sn != "")
		}

	case "disable", "delete":
		in := findInboundByTag(cfg, tag)
		if in == nil && action == "delete" {
			var kept []M
			for _, d := range disInbounds {
				if strVal(d["tag"]) != tag {
					kept = append(kept, d)
				}
			}
			disInbounds = kept
			delete(disIDs, tag)
			delete(disSubs, tag)
		} else if in != nil {
			cfgCopy, _ := decodeObject(canonicalBytes(cfg))
			delete(cfgCopy, "inbounds")
			if referencedInboundTag(cfgCopy, tag) {
				return nil, rpcFail("INBOUND_REFERENCED", "该入口仍被路由规则引用，无法停用或删除")
			}
			for _, ep := range eps {
				if ep.Tag == tag && retireID != ep.InboundID {
					return nil, rpcFail("PROTOCOL_REQUIRED", "受管授权入口需通过退役流程停用或删除")
				}
			}
			if action == "disable" {
				savedIn, _ := decodeObject(canonicalBytes(in))
				var cleanUsers []any
				for _, ru := range sliceVal(savedIn["users"]) {
					if !strings.HasPrefix(strVal(mapVal(ru)["name"]), "usr_") {
						cleanUsers = append(cleanUsers, ru)
					}
				}
				savedIn["users"] = cleanUsers
				disInbounds = append(disInbounds, savedIn)
			} else {
				delete(disIDs, tag)
				delete(disSubs, tag)
			}
			for _, doc := range []M{cfg, tpl} {
				var out []any
				for _, rv := range sliceVal(doc["inbounds"]) {
					if strVal(mapVal(rv)["tag"]) != tag {
						out = append(out, rv)
					}
				}
				doc["inbounds"] = out
			}
			var nextEps []Endpoint
			for _, ep := range eps {
				if ep.Tag == tag {
					if action == "disable" {
						disSubs[tag] = ep
						disIDs[tag] = ep.InboundID
					}
					continue
				}
				nextEps = append(nextEps, ep)
			}
			eps = nextEps
		}
		if retireID != "" {
			var rev int64
			if s.state.LatestRequest != nil {
				rev = s.state.LatestRequest.Revision
			}
			retirementEvidence = M{
				"inbound_id":    retireID,
				"tag":           tag,
				"action":        action,
				"request_id":    requestID,
				"node_revision": rev,
			}
		}

	case "enable":
		var target M
		var kept []M
		for _, d := range disInbounds {
			if strVal(d["tag"]) == tag {
				target = d
			} else {
				kept = append(kept, d)
			}
		}
		if target == nil {
			return nil, rpcFail("NOT_FOUND", "未找到已停用入口")
		}
		disInbounds = kept
		cfg["inbounds"] = append(sliceVal(cfg["inbounds"]), target)
		tplCopy, _ := decodeObject(canonicalBytes(target))
		tpl["inbounds"] = append(sliceVal(tpl["inbounds"]), tplCopy)
		if subEp, ok := disSubs[tag]; ok {
			delete(disSubs, tag)
			eps = append(eps, subEp)
		}
	default:
		return nil, rpcFail("INVALID_REQUEST", "未知协议变更动作")
	}

	if err := configureStatisticsConfig(cfg); err != nil {
		return nil, err
	}
	if err := configureStatisticsConfig(tpl); err != nil {
		return nil, err
	}
	newCfgBytes := prettyJSONBytes(cfg)
	newTplBytes := append(canonicalBytes(tpl), '\n')
	if err := s.beginChange(newCfgBytes, newTplBytes); err != nil {
		return nil, err
	}
	if err := s.applyNewConfigBytes(newCfgBytes); err != nil {
		return nil, err
	}
	if err := atomicWriteFile(s.templatePath(), newTplBytes, 0600); err != nil {
		return nil, rpcFail("IO_ERROR", err.Error())
	}
	s.state.Endpoints = normalizeEndpoints(eps)
	s.state.TemplateHash = sha256Hex(newTplBytes)
	s.state.DisabledInbounds = disInbounds
	s.state.DisabledInboundIDs = disIDs
	s.state.DisabledSubEndpoints = disSubs
	if retireID != "" {
		delete(s.state.RetiringInbounds, retireID)
	}
	s.recordControlledLocked(cfg)

	cfgHash := sha256Hex(newCfgBytes)
	if retirementEvidence != nil {
		retirementEvidence["config_hash"] = cfgHash
		retirementEvidence["runtime_epoch"] = s.activeEpoch()
	}
	res := s.maintenanceResultLocked(cfg, cfgHash)
	if retirementEvidence != nil {
		res["retirement"] = retirementEvidence
	}
	if s.state.MaintenanceReceipts == nil {
		s.state.MaintenanceReceipts = map[string]MaintenanceReceipt{}
	}
	s.state.MaintenanceReceipts[requestID] = MaintenanceReceipt{InputHash: inputHash, Result: res}
	s.pruneMaintenanceReceiptsLocked()
	if err := s.saveStateLocked(); err != nil {
		return nil, err
	}
	return res, nil
}

var replaceableSections = []string{"log", "dns", "ntp", "route", "endpoints", "certificate"}

func buildConfigView(nodeID string, cfg M) M {
	sections := M{}
	for _, name := range replaceableSections {
		if name == "endpoints" {
			if arr := sliceVal(cfg[name]); len(arr) > 0 {
				sections[name] = M{"items": arr}
			} else {
				sections[name] = mapVal(cfg[name])
			}
			continue
		}
		sections[name] = mapVal(cfg[name])
	}
	var outbounds []M
	for _, raw := range sliceVal(cfg["outbounds"]) {
		o := mapVal(raw)
		outbounds = append(outbounds, M{"tag": strVal(o["tag"]), "type": strVal(o["type"]), "server": strVal(o["server"]), "server_port": intVal(o["server_port"])})
	}
	if outbounds == nil {
		outbounds = []M{}
	}
	var inboundTags []string
	for _, raw := range sliceVal(cfg["inbounds"]) {
		if tag := strVal(mapVal(raw)["tag"]); tag != "" {
			inboundTags = append(inboundTags, tag)
		}
	}
	if inboundTags == nil {
		inboundTags = []string{}
	}
	return M{
		"node_id":      nodeID,
		"hash":         digestValue(sections),
		"checked_at":   nowUTC(),
		"sections":     sections,
		"outbounds":    outbounds,
		"inbound_tags": inboundTags,
	}
}

func (s *Supervisor) rpcConfigView() (M, error) {
	_, cfg, err := s.readDiskConfig()
	if err != nil {
		return nil, err
	}
	return buildConfigView(s.nodeID(), cfg), nil
}

func (s *Supervisor) rpcConfigChange(requestID string, change M) (M, error) {
	inputHash := digestValue(change)
	if saved, ok := s.state.MaintenanceReceipts[requestID]; ok {
		if saved.InputHash != inputHash {
			return nil, rpcFail("REQUEST_CONFLICT", "配置修改回执冲突")
		}
		return saved.Result, nil
	}
	section := strVal(change["section"])
	validSec := false
	for _, sec := range replaceableSections {
		validSec = validSec || sec == section
	}
	if !validSec {
		return nil, rpcFail("INVALID_REQUEST", "不支持编辑该配置片段")
	}
	_, cfg, err := s.readDiskConfig()
	if err != nil {
		return nil, err
	}
	if strVal(buildConfigView(s.nodeID(), cfg)["hash"]) != strVal(change["base_hash"]) {
		return nil, rpcFail("CONFIG_CHANGED", "配置已变化，请重新读取后操作")
	}
	tplBytes, err := os.ReadFile(s.templatePath())
	if err != nil {
		return nil, rpcFail("TEMPLATE_MISMATCH", "读取节点模板失败")
	}
	tpl, err := decodeObject(tplBytes)
	if err != nil {
		return nil, rpcFail("TEMPLATE_INVALID", "节点模板无效")
	}
	content := mapVal(change["content"])
	for _, doc := range []M{cfg, tpl} {
		if len(content) == 0 {
			delete(doc, section)
		} else if section == "endpoints" {
			cloned, _ := decodeObject(canonicalBytes(content))
			if items := sliceVal(cloned["items"]); len(items) > 0 {
				doc[section] = items
			} else if strVal(cloned["type"]) != "" {
				doc[section] = []any{cloned}
			} else {
				delete(doc, section)
			}
		} else {
			cloned, _ := decodeObject(canonicalBytes(content))
			doc[section] = cloned
		}
	}
	newCfgBytes := prettyJSONBytes(cfg)
	newTplBytes := append(canonicalBytes(tpl), '\n')
	if err := s.beginChange(newCfgBytes, newTplBytes); err != nil {
		return nil, err
	}
	if err := s.applyNewConfigBytes(newCfgBytes); err != nil {
		return nil, err
	}
	if err := atomicWriteFile(s.templatePath(), newTplBytes, 0600); err != nil {
		return nil, rpcFail("IO_ERROR", err.Error())
	}
	s.state.TemplateHash = sha256Hex(newTplBytes)
	s.recordControlledLocked(cfg)
	res := s.maintenanceResultLocked(cfg, sha256Hex(newCfgBytes))
	if s.state.MaintenanceReceipts == nil {
		s.state.MaintenanceReceipts = map[string]MaintenanceReceipt{}
	}
	s.state.MaintenanceReceipts[requestID] = MaintenanceReceipt{InputHash: inputHash, Result: res}
	s.pruneMaintenanceReceiptsLocked()
	if err := s.saveStateLocked(); err != nil {
		return nil, err
	}
	return res, nil
}

func (s *Supervisor) rpcOutboundChange(requestID string, change M) (M, error) {
	inputHash := digestValue(change)
	if saved, ok := s.state.MaintenanceReceipts[requestID]; ok {
		if saved.InputHash != inputHash {
			return nil, rpcFail("REQUEST_CONFLICT", "出站修改回执冲突")
		}
		return saved.Result, nil
	}
	action := strVal(change["action"])
	tag := strVal(change["tag"])
	if (action != "upsert" && action != "delete") || tag == "" {
		return nil, rpcFail("INVALID_REQUEST", "出站操作或标签无效")
	}
	if action == "delete" && (tag == "direct" || tag == "block") {
		return nil, rpcFail("INVALID_REQUEST", "系统内置出站 direct / block 不可删除")
	}
	_, cfg, err := s.readDiskConfig()
	if err != nil {
		return nil, err
	}
	if strVal(buildConfigView(s.nodeID(), cfg)["hash"]) != strVal(change["base_hash"]) {
		return nil, rpcFail("CONFIG_CHANGED", "配置已变化，请重新读取后操作")
	}
	tplBytes, err := os.ReadFile(s.templatePath())
	if err != nil {
		return nil, rpcFail("TEMPLATE_MISMATCH", "读取节点模板失败")
	}
	tpl, err := decodeObject(tplBytes)
	if err != nil {
		return nil, rpcFail("TEMPLATE_INVALID", "节点模板无效")
	}
	switch action {
	case "delete":
		removed := false
		for _, doc := range []M{cfg, tpl} {
			var kept []any
			for _, raw := range sliceVal(doc["outbounds"]) {
				if strVal(mapVal(raw)["tag"]) == tag {
					removed = true
					continue
				}
				kept = append(kept, raw)
			}
			doc["outbounds"] = kept
		}
		if !removed {
			return nil, rpcFail("NOT_FOUND", "出站不存在: "+tag)
		}
	case "upsert":
		rawOb := mapVal(change["outbound"])
		if len(rawOb) == 0 || strVal(rawOb["type"]) == "" {
			return nil, rpcFail("INVALID_REQUEST", "出站配置对象缺少 type")
		}
		for _, doc := range []M{cfg, tpl} {
			cloned, _ := decodeObject(canonicalBytes(rawOb))
			cloned["tag"] = tag
			items := sliceVal(doc["outbounds"])
			replaced := false
			for i, raw := range items {
				if strVal(mapVal(raw)["tag"]) == tag {
					items[i] = cloned
					replaced = true
					break
				}
			}
			if !replaced {
				items = append(items, cloned)
			}
			doc["outbounds"] = items
		}
	}
	newCfgBytes := prettyJSONBytes(cfg)
	newTplBytes := append(canonicalBytes(tpl), '\n')
	if err := s.beginChange(newCfgBytes, newTplBytes); err != nil {
		return nil, err
	}
	if err := s.applyNewConfigBytes(newCfgBytes); err != nil {
		return nil, err
	}
	if err := atomicWriteFile(s.templatePath(), newTplBytes, 0600); err != nil {
		return nil, rpcFail("IO_ERROR", err.Error())
	}
	s.state.TemplateHash = sha256Hex(newTplBytes)
	s.recordControlledLocked(cfg)
	res := s.maintenanceResultLocked(cfg, sha256Hex(newCfgBytes))
	if s.state.MaintenanceReceipts == nil {
		s.state.MaintenanceReceipts = map[string]MaintenanceReceipt{}
	}
	s.state.MaintenanceReceipts[requestID] = MaintenanceReceipt{InputHash: inputHash, Result: res}
	s.pruneMaintenanceReceiptsLocked()
	if err := s.saveStateLocked(); err != nil {
		return nil, err
	}
	return res, nil
}

func (s *Supervisor) rpcRestart(requestID string) (M, error) {
	inputHash := digestValue(nil)
	if saved, ok := s.state.MaintenanceReceipts[requestID]; ok {
		return saved.Result, nil
	}
	raw, cfg, err := s.readDiskConfig()
	if err != nil {
		return nil, err
	}
	if err := s.reloadInProcessLocked(raw); err != nil {
		return nil, err
	}
	s.recordControlledLocked(cfg)
	res := s.maintenanceResultLocked(cfg, sha256Hex(raw))
	if s.state.MaintenanceReceipts == nil {
		s.state.MaintenanceReceipts = map[string]MaintenanceReceipt{}
	}
	s.state.MaintenanceReceipts[requestID] = MaintenanceReceipt{InputHash: inputHash, Result: res}
	s.pruneMaintenanceReceiptsLocked()
	if err := s.saveStateLocked(); err != nil {
		return nil, err
	}
	return res, nil
}

func (s *Supervisor) rpcMaintenanceReceipt(requestID, inputHash string) (M, error) {
	if saved, ok := s.state.MaintenanceReceipts[requestID]; ok {
		if inputHash != "" && saved.InputHash != inputHash {
			return nil, rpcFail("REQUEST_CONFLICT", "维护回执摘要不匹配")
		}
		return M{"state": "completed", "result": saved.Result}, nil
	}
	return M{"state": "none"}, nil
}

func (s *Supervisor) maintenanceResultLocked(cfg M, cfgHash string) M {
	eps := normalizeEndpoints(s.state.Endpoints)
	proof := M{
		"status":         "not_run",
		"template_hash":  s.state.TemplateHash,
		"endpoints_hash": digestValue(eps),
		"runtime_epoch":  s.activeEpoch(),
		"config_hash":    cfgHash,
		"checked_at":     nowUTC(),
	}
	if verifyRes, err := s.rpcVerifyInbounds(); err == nil {
		if p := mapVal(verifyRes["probe_verification"]); len(p) > 0 {
			proof = p
		}
	}
	return M{
		"node_id":            s.nodeID(),
		"template_hash":      s.state.TemplateHash,
		"endpoints":          eps,
		"ready":              true,
		"catalog":            s.buildCatalogLocked(cfg),
		"probe_verification": proof,
	}
}

func (s *Supervisor) pruneMaintenanceReceiptsLocked() {
	if len(s.state.MaintenanceReceipts) <= 32 {
		return
	}
	for k := range s.state.MaintenanceReceipts {
		delete(s.state.MaintenanceReceipts, k)
		if len(s.state.MaintenanceReceipts) <= 24 {
			break
		}
	}
}

func (s *Supervisor) rpcConfigSnapshot() (M, error) {
	raw, cfg, err := s.readDiskConfig()
	if err != nil {
		return nil, err
	}
	s.refreshObservationLocked(cfg)
	if err := s.saveStateLocked(); err != nil {
		return nil, err
	}
	cfgHash := sha256Hex(raw)
	applied := s.isRunning() && s.activeConfigHash() == cfgHash
	var rev int64
	if s.state.LatestRequest != nil {
		rev = s.state.LatestRequest.Revision
	}
	var projEndpoints []M
	for _, rv := range sliceVal(cfg["inbounds"]) {
		in := mapVal(rv)
		p := strVal(in["type"])
		if !isManagedProtocol(p) {
			continue
		}
		var users []M
		for _, ru := range sliceVal(in["users"]) {
			u := mapVal(ru)
			users = append(users, M{
				"name":        strVal(u["name"]),
				"fingerprint": sha256Hex(canonicalBytes(M{"password": u["password"], "uuid": u["uuid"]})),
			})
		}
		projEndpoints = append(projEndpoints, M{"tag": strVal(in["tag"]), "protocol": p, "port": intVal(in["listen_port"]), "users": users})
	}
	if projEndpoints == nil {
		projEndpoints = []M{}
	}
	return M{
		"node_id":       s.nodeID(),
		"event_seq":     s.state.ConfigEventSeq,
		"semantic_hash": s.state.SemanticHash,
		"config_hash":   cfgHash,
		"runtime_epoch": s.activeEpoch(),
		"node_revision": rev,
		"template_hash": s.state.TemplateHash,
		"applied":       applied,
		"external":      s.observedExternalChangeLocked(),
		"config":        cfg,
		"projection":    M{"endpoints": projEndpoints},
	}, nil
}

func (s *Supervisor) rpcAdoptConfig(adoption M) (M, error) {
	var r NodeRequest
	if err := json.Unmarshal(canonicalBytes(adoption["request"]), &r); err != nil {
		return nil, rpcFail("REQUEST_INVALID", "接管请求无效")
	}
	if err := r.VerifyHash(); err != nil {
		return nil, err
	}
	raw, cfg, err := s.readDiskConfig()
	if err != nil {
		return nil, err
	}
	s.refreshObservationLocked(cfg)
	cfgHash := sha256Hex(raw)
	if !s.isRunning() || s.activeConfigHash() != cfgHash ||
		s.state.ConfigEventSeq != intVal(adoption["event_seq"]) ||
		s.state.SemanticHash != strVal(adoption["semantic_hash"]) ||
		s.activeEpoch() != strVal(adoption["runtime_epoch"]) {
		return nil, rpcFail("CONFIG_CHANGED", "节点配置或运行周期已变化，请重新同步")
	}

	nextEps, tplObj, err := projectExternalConfig(s.state.Endpoints, cfg)
	if err != nil {
		return nil, err
	}
	tplBytes := append(canonicalBytes(tplObj), '\n')
	tplHash := sha256Hex(tplBytes)
	if r.NodeID != s.nodeID() || r.TemplateHash != tplHash {
		return nil, rpcFail("NODE_BINDING", "配置接管目标不一致")
	}
	if err := s.beginChange(nil, tplBytes); err != nil {
		return nil, err
	}
	if err := atomicWriteFile(s.templatePath(), tplBytes, 0600); err != nil {
		return nil, rpcFail("IO_ERROR", err.Error())
	}
	s.state.Endpoints = nextEps
	s.state.TemplateHash = tplHash
	s.state.AdoptedHash = s.state.SemanticHash
	s.state.PendingSync = false
	if s.state.Revoked == nil {
		s.state.Revoked = map[string]bool{}
	}
	for _, fp := range r.Revoked {
		s.state.Revoked[fp] = true
	}
	now := nowUTC()
	s.state.LatestRequest = &RequestRecord{
		ID: r.RequestID, Revision: r.NodeRevision, PayloadHash: r.PayloadHash,
		State: "verified", AcceptedAt: now, AppliedAt: now, VerifiedAt: now,
		ConfigHash: cfgHash, AppliedEpoch: s.activeEpoch(), Document: r,
	}
	if err := s.saveStateLocked(); err != nil {
		return nil, err
	}
	proof := M{
		"template_hash":  tplHash,
		"endpoints_hash": digestValue(nextEps),
		"runtime_epoch":  s.activeEpoch(),
		"config_hash":    cfgHash,
		"checked_at":     now,
	}
	return M{
		"node_id":            s.nodeID(),
		"event_seq":          s.state.ConfigEventSeq,
		"semantic_hash":      s.state.SemanticHash,
		"template_hash":      tplHash,
		"endpoints":          nextEps,
		"node_revision":      r.NodeRevision,
		"request_id":         r.RequestID,
		"probe_verification": proof,
	}, nil
}

func projectExternalConfig(currentEps []Endpoint, cfg M) ([]Endpoint, M, error) {
	tpl, _ := decodeObject(canonicalBytes(cfg))
	byTag := map[string]M{}
	for _, rv := range sliceVal(tpl["inbounds"]) {
		in := mapVal(rv)
		tag := strVal(in["tag"])
		if tag == "" {
			continue
		}
		if byTag[tag] != nil {
			return nil, nil, rpcFail("BINDING_CONFLICT", "入口标签重复，暂停此节点授权")
		}
		byTag[tag] = in
	}
	eps := normalizeEndpoints(currentEps)
	claimed := map[string]bool{}
	for i := range eps {
		e := &eps[i]
		in := byTag[e.Tag]
		if in == nil || strVal(in["type"]) != e.Protocol {
			var candidates []M
			for _, cand := range byTag {
				if strVal(cand["type"]) == e.Protocol {
					candidates = append(candidates, cand)
				}
			}
			if len(candidates) != 1 {
				return nil, nil, rpcFail("BINDING_CONFLICT", "受管入口缺失或无法唯一匹配")
			}
			in = candidates[0]
			e.Tag = strVal(in["tag"])
		}
		if claimed[e.Tag] {
			return nil, nil, rpcFail("BINDING_CONFLICT", "多个入口绑定到同一标签")
		}
		claimed[e.Tag] = true
		populateEndpointFromInbound(e, in, false)
		var kept []any
		for _, ru := range sliceVal(in["users"]) {
			um := mapVal(ru)
			name := strVal(um["name"])
			if name == "" {
				name = strVal(um["username"])
			}
			if !strings.HasPrefix(name, "usr_") && name != "sys_probe" {
				kept = append(kept, ru)
			}
		}
		in["users"] = kept
	}
	return eps, tpl, nil
}

func (s *Supervisor) rpcHostMetrics() (M, error) {
	if s.hostMetrics == nil {
		s.hostMetrics = newHostMetricsSampler(s.stateDir)
	}
	sample := s.hostMetrics.Sample(true)
	out, err := decodeObject(canonicalBytes(sample))
	if err != nil {
		return nil, rpcFail("METRICS_FAILED", "序列化主机资源指标失败: "+err.Error())
	}
	if _, cfg, cfgErr := s.readDiskConfig(); cfgErr == nil {
		if acme := collectACMEStatus(cfg); len(acme) > 0 {
			out["acme_status"] = acme
		}
	}
	return out, nil
}

func (s *Supervisor) rpcLogs(limit int, level, query string) (M, error) {
	lines, total := s.logRing.Query(limit, level, query)
	if lines == nil {
		lines = []LogEntry{}
	}
	return M{
		"lines": lines,
		"total": total,
	}, nil
}

var _ = netip.ParseAddr
