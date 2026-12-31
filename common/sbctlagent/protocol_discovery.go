package sbctlagent

import (
	"os"
	"strings"
)

// Catalog discovery indexes existing listeners only. No config rewrite, Box
// reload, local user replacement or credential issuance is needed.
func (s *Supervisor) discoverEndpoints(raw []byte, cfg, discovery M) error {
	host := strVal(discovery["server"])
	if host == "" || s.state.TemplateHash == "" || discovery["template_hash"] != s.state.TemplateHash ||
		discovery["semantic_hash"] != digestValue(cfg) || !s.isRunning() || s.activeConfigHash() != sha256Hex(raw) {
		return rpcFail("CONFIG_CHANGED", "配置已变化，等待运行配置同步")
	}
	tplBytes, err := os.ReadFile(s.templatePath())
	if err != nil || sha256Hex(tplBytes) != s.state.TemplateHash {
		return rpcFail("TEMPLATE_MISMATCH", "节点模板已变化")
	}
	tpl, err := decodeObject(tplBytes)
	if err != nil {
		return rpcFail("TEMPLATE_INVALID", "节点模板无效")
	}
	known := map[string]bool{}
	for _, ep := range s.state.Endpoints {
		known[ep.Tag] = true
	}
	eps := normalizeEndpoints(s.state.Endpoints)
	for _, value := range sliceVal(discovery["tags"]) {
		tag := strVal(value)
		if tag == "" || known[tag] {
			continue
		}
		in := findInboundByTag(cfg, tag)
		if !isAutoAdoptProtocol(strVal(in["type"])) || !isGrantableInbound(in) || digestValue(in) != digestValue(findInboundByTag(tpl, tag)) {
			continue
		}
		for _, u := range sliceVal(in["users"]) {
			name := strVal(mapVal(u)["name"])
			if strings.HasPrefix(name, "usr_") || name == "sys_probe" {
				return rpcFail("BINDING_CONFLICT", "入口包含未绑定的面板身份")
			}
		}
		id := s.state.DisabledInboundIDs[tag]
		if id == "" {
			id = legacyInboundID(strVal(in["type"]), tag)
		}
		ep := Endpoint{Tag: tag, Server: host, InboundID: id}
		populateEndpointFromInbound(&ep, in, false)
		eps = append(eps, ep)
		known[tag] = true
	}
	if len(eps) == len(s.state.Endpoints) {
		return nil
	}
	old := s.state.Endpoints
	s.state.Endpoints = normalizeEndpoints(eps)
	if err := s.saveStateLocked(); err != nil {
		s.state.Endpoints = old
		return err
	}
	return nil
}
