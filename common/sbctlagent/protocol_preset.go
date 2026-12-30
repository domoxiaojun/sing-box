package sbctlagent

// protocolSource constructs only the supported inlet fields. The normal
// protocol_change transaction still owns credential replacement and rollback.
func protocolSource(cfg M, disabled []M, change M) (M, error) {
	tag := strVal(change["tag"])
	port := intVal(change["port"])
	for _, item := range disabled {
		if strVal(item["tag"]) == tag {
			return nil, rpcFail("TAG_CONFLICT", "入口标签已用于停用的协议")
		}
	}
	for _, raw := range sliceVal(cfg["inbounds"]) {
		if intVal(mapVal(raw)["listen_port"]) == port {
			return nil, rpcFail("PORT_CONFLICT", "入口端口已经使用")
		}
	}
	srcTag := strVal(change["source_tag"])
	if change["preset"] == nil {
		if srcTag == "" {
			return nil, rpcFail("NOT_FOUND", "缺少源协议模板")
		}
		if src := findInboundByTag(cfg, srcTag); src != nil {
			return src, nil
		}
		for _, d := range disabled {
			if strVal(d["tag"]) == srcTag {
				return d, nil
			}
		}
		return nil, rpcFail("NOT_FOUND", "未找到源协议模板")
	}
	if srcTag != "" || port < 1 || port > 65535 || !validStatTag(tag) {
		return nil, rpcFail("INVALID_REQUEST", "新入口参数无效")
	}
	p := mapVal(change["preset"])
	kind := strVal(p["kind"])
	secret := strVal(change["preset_secret"])
	switch kind {
	case "vless_reality":
		host := strVal(p["handshake_server"])
		if host == "" || secret == "" || strVal(p["short_id"]) == "" {
			return nil, rpcFail("INVALID_REQUEST", "缺少 Reality 参数")
		}
		return M{"type": "vless", "users": []any{M{"flow": "xtls-rprx-vision"}}, "tls": M{"enabled": true, "server_name": host, "reality": M{"enabled": true, "private_key": secret, "short_id": []string{strVal(p["short_id"])}, "handshake": M{"server": host, "server_port": intVal(p["handshake_port"])}}}}, nil
	case "shadowsocks_2022":
		method := strVal(p["method"])
		if secret == "" || (method != "2022-blake3-aes-128-gcm" && method != "2022-blake3-aes-256-gcm" && method != "2022-blake3-chacha20-poly1305") {
			return nil, rpcFail("INVALID_REQUEST", "无效的 Shadowsocks 预设")
		}
		return M{"type": "shadowsocks", "method": method, "password": secret}, nil
	case "shadowsocks_legacy":
		method := strVal(p["method"])
		if method == "" {
			method = "aes-256-gcm"
		}
		if secret == "" {
			return nil, rpcFail("INVALID_REQUEST", "缺少 Shadowsocks 密码")
		}
		return M{"type": "shadowsocks", "method": method, "password": secret, "managed": true}, nil
	case "shadowtls":
		host := strVal(p["handshake_server"])
		if host == "" {
			host = "www.microsoft.com"
		}
		hp := intVal(p["handshake_port"])
		if hp <= 0 {
			hp = 443
		}
		return M{"type": "shadowtls", "version": 3, "handshake": M{"server": host, "server_port": hp}, "strict_mode": true}, nil
	case "socks", "mixed", "http":
		return M{"type": kind}, nil
	case "vless_tls", "tuic", "hysteria2", "anytls", "trojan", "vmess", "naive":
		inType := kind
		if kind == "vless_tls" {
			inType = "vless"
		}
		in := M{"type": inType}
		cert, key := strVal(p["certificate_path"]), strVal(p["key_path"])
		tlsMode := strVal(p["tls_mode"])
		if ttype := strVal(p["transport_type"]); ttype != "" {
			tr := M{"type": ttype}
			if path := strVal(p["transport_path"]); path != "" {
				tr["path"] = path
			}
			in["transport"] = tr
		} else if kind == "vmess" || kind == "vless_tls" {
			wsPath := strVal(p["ws_path"])
			if wsPath == "" {
				wsPath = "/ws"
			}
			in["transport"] = M{"type": "ws", "path": wsPath}
			if kind == "vmess" && tlsMode != "acme" && cert == "" && key == "" {
				return in, nil
			}
		}
		var tls M
		if tlsMode == "acme" {
			acme := M{"domain": []string{strVal(change["server_name"])}}
			if email := strVal(p["acme_email"]); email != "" {
				acme["email"] = email
			}
			if dir := strVal(p["acme_data_dir"]); dir != "" {
				acme["data_directory"] = dir
			}
			tls = M{"enabled": true, "acme": acme}
		} else {
			if cert == "" || key == "" || cert == key {
				return nil, rpcFail("INVALID_REQUEST", "请填写容器内证书和私钥路径")
			}
			tls = M{"enabled": true, "certificate_path": cert, "key_path": key}
		}
		in["tls"] = tls
		if kind == "tuic" || kind == "hysteria2" {
			tls["alpn"] = []string{"h3"}
		}
		if kind == "tuic" {
			in["congestion_control"] = "bbr"
		}
		if kind == "hysteria2" {
			for _, k := range []string{"up_mbps", "down_mbps"} {
				if v := intVal(p[k]); v > 0 {
					in[k] = v
				}
			}
			if obfs := strVal(p["obfs_password"]); obfs != "" {
				in["obfs"] = M{"type": "salamander", "password": obfs}
			}
		}
		return in, nil
	default:
		return nil, rpcFail("INVALID_REQUEST", "未知协议预设")
	}
}
