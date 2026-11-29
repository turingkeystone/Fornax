// F20 节点部署配置校验工具（构建机无 Docker/Incus）。规格见
// docs/specs/F20-node-deploy.md。校验 warpgate.yaml 与渲染后的 Incus preseed
// 的 YAML 语法与结构（docker-compose.yml 另用 deploy/control-plane/validate）。
// 独立 module（go.yaml.in/yaml/v3），不影响主模块。真实 Incus 初始化/Compose
// 启动在目标节点验证（docs/deployment/node.md）。
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"
)

func main() {
	dir := ".."
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	var errs []string
	fail := func(format string, a ...any) { errs = append(errs, fmt.Sprintf(format, a...)) }

	checkWarpgate(filepath.Join(dir, "warpgate.yaml"), fail)
	checkPreseed(filepath.Join(dir, "incus.yaml"), fail)

	if len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "  错误：%s\n", e)
		}
		os.Exit(1)
	}
	fmt.Println("节点配置 YAML 校验通过（warpgate.yaml + incus.yaml 渲染）")
}

func readYAML(path string, fail func(string, ...any)) map[string]any {
	data, err := os.ReadFile(path)
	if err != nil {
		fail("读取 %s: %v", path, err)
		return nil
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		fail("%s YAML 语法错误: %v", path, err)
		return nil
	}
	return doc
}

// checkWarpgate 校验 warpgate.yaml 结构（v0.30.4 配置键，规格 §Warpgate）。
func checkWarpgate(path string, fail func(string, ...any)) {
	doc := readYAML(path, fail)
	if doc == nil {
		return
	}
	if s, _ := doc["database_url"].(string); !strings.HasPrefix(s, "sqlite:") {
		fail("warpgate database_url 须为 sqlite:（持久化卷），得到 %q", s)
	}
	ssh, _ := doc["ssh"].(map[string]any)
	if ssh == nil {
		fail("warpgate 缺少 ssh 段")
	} else {
		if en, _ := ssh["enable"].(bool); !en {
			fail("warpgate ssh.enable 须为 true")
		}
		for _, k := range []string{"listen", "keys", "host_key_verification"} {
			if s, _ := ssh[k].(string); s == "" {
				fail("warpgate ssh.%s 缺失", k)
			}
		}
		if v, _ := ssh["host_key_verification"].(string); v != "auto_reject" {
			fail("warpgate ssh.host_key_verification 应为 auto_reject（fail-closed），得到 %q", v)
		}
	}
	http, _ := doc["http"].(map[string]any)
	if http == nil {
		fail("warpgate 缺少 http 段")
	} else {
		for _, k := range []string{"listen", "certificate", "key"} {
			if s, _ := http[k].(string); s == "" {
				fail("warpgate http.%s 缺失（HTTP 监听强制 TLS）", k)
			}
		}
	}
}

// checkPreseed 以示例值渲染 incus.yaml（完整 preseed 模板：storage_pools +
// networks + profiles），校验渲染结果为合法 YAML 且结构符合 api.InitPreseed。
// 占位符替换与 init-incus.sh 同款（sed 等价）。
func checkPreseed(path string, fail func(string, ...any)) {
	data, err := os.ReadFile(path)
	if err != nil {
		fail("读取 incus.yaml: %v", err)
		return
	}
	repl := strings.NewReplacer(
		"${FNX_BRIDGE_NAME}", "incusbr0",
		"${FNX_BRIDGE_IPV4}", "10.20.0.1/24",
		"${FNX_BRIDGE_DHCP_RANGE}", "10.20.0.100-10.20.0.200",
		"${FNX_BRIDGE_DHCP_EXPIRY}", "1h",
		"${FNX_BRIDGE_DNS_DOMAIN}", "incus",
		"${FNX_STORAGE_POOL}", "local",
		"${FNX_ZFS_SOURCE}", "tank/incus",
	)
	full := repl.Replace(string(data))
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(full), &doc); err != nil {
		fail("渲染 preseed YAML 语法错误: %v", err)
		return
	}
	pools, _ := doc["storage_pools"].([]any)
	if len(pools) != 1 {
		fail("preseed storage_pools 应恰 1 项")
	} else {
		p, _ := pools[0].(map[string]any)
		if d, _ := p["driver"].(string); d != "zfs" {
			fail("preseed storage_pools[0].driver 应为 zfs，得到 %q", d)
		}
		cfg, _ := p["config"].(map[string]any)
		if s, _ := cfg["source"].(string); s == "" {
			fail("preseed storage_pools[0].config.source 缺失")
		}
	}
	nets, _ := doc["networks"].([]any)
	if len(nets) != 1 {
		fail("preseed networks 应恰 1 项")
	} else {
		n, _ := nets[0].(map[string]any)
		if t, _ := n["type"].(string); t != "bridge" {
			fail("preseed networks[0].type 应为 bridge，得到 %q", t)
		}
		cfg, _ := n["config"].(map[string]any)
		if v, _ := cfg["ipv6.address"].(string); v != "none" {
			fail("preseed networks[0].config ipv6.address 应为 none，得到 %q", v)
		}
		if v, _ := cfg["ipv4.address"].(string); v != "10.20.0.1/24" {
			fail("preseed ipv4.address 渲染不符: %q", v)
		}
	}
	profiles, _ := doc["profiles"].([]any)
	if len(profiles) != 1 {
		fail("preseed profiles 应恰 1 项（default 根盘）")
	}
}
