// F19 部署配置校验工具（构建机无 Docker）。规格见 docs/specs/F19-control-plane-deploy.md §9。
// 校验 docker-compose.yml 的 YAML 语法与引用一致性：service→network/volume 存在、
// depends_on 目标存在、宿主机发布端口唯一、镜像引用非空、env_file 引用。
// 独立 module（go.yaml.in/yaml/v3），不影响主模块。目标环境 `docker compose config` 与实机启动另列部署验证清单。
package main

import (
	"fmt"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"
)

func main() {
	path := "docker-compose.yml"
	if len(os.Args) > 1 {
		path = os.Args[1]
	}
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "读取失败：%v\n", err)
		os.Exit(1)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		fmt.Fprintf(os.Stderr, "YAML 语法错误：%v\n", err)
		os.Exit(1)
	}
	var errs []string
	fail := func(format string, a ...any) { errs = append(errs, fmt.Sprintf(format, a...)) }

	services := asMap(doc["services"])
	networks := asMap(doc["networks"])
	volumes := asMap(doc["volumes"])
	if len(services) == 0 {
		fail("services 为空")
	}

	hostPorts := map[string]string{} // hostPort -> service
	for name, raw := range services {
		svc := asMap(raw)
		if svc == nil {
			fail("service %s 非映射", name)
			continue
		}
		if img, _ := svc["image"].(string); strings.TrimSpace(img) == "" {
			fail("service %s 缺少 image", name)
		}
		// networks：list 或 map 两种形式。
		switch n := svc["networks"].(type) {
		case []any:
			for _, v := range n {
				checkRef(fail, networks, fmt.Sprint(v), "service "+name+" 网络")
			}
		case map[string]any:
			for k := range n {
				checkRef(fail, networks, k, "service "+name+" 网络")
			}
		}
		// volumes：命名卷须在顶层 volumes；绑定挂载（含 / 或 .）跳过。
		if vs, ok := svc["volumes"].([]any); ok {
			for _, v := range vs {
				s := fmt.Sprint(v)
				src := strings.SplitN(s, ":", 2)[0]
				// 绑定挂载：含路径分隔符/点，或 ${VAR} 插值（部署时解析为路径）。
				if strings.ContainsAny(src, "/.") || strings.HasPrefix(src, "${") {
					continue
				}
				checkRef(fail, volumes, src, "service "+name+" 卷")
			}
		}
		// depends_on：map 或 list。
		switch d := svc["depends_on"].(type) {
		case map[string]any:
			for k := range d {
				checkRef(fail, services, k, "service "+name+" depends_on")
			}
		case []any:
			for _, v := range d {
				checkRef(fail, services, fmt.Sprint(v), "service "+name+" depends_on")
			}
		}
		// 宿主机发布端口唯一性（"HOST:CONTAINER" 或 "HOST:CONTAINER/proto"）。
		if ps, ok := svc["ports"].([]any); ok {
			for _, p := range ps {
				s := fmt.Sprint(p)
				host := strings.SplitN(s, ":", 2)[0]
				host = strings.Trim(host, "\"'")
				if prev, dup := hostPorts[host]; dup {
					fail("宿主机端口 %s 冲突：%s 与 %s", host, prev, name)
				}
				hostPorts[host] = name
			}
		}
		// env_file 引用（仅记录，存在性由部署阶段保证）。
		switch e := svc["env_file"].(type) {
		case string:
			fmt.Printf("  service %s env_file: %s\n", name, e)
		case []any:
			for _, v := range e {
				fmt.Printf("  service %s env_file: %v\n", name, v)
			}
		}
	}

	fmt.Printf("解析 %s：services=%d networks=%d volumes=%d\n", path, len(services), len(networks), len(volumes))
	if len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "  错误：%s\n", e)
		}
		os.Exit(1)
	}
	fmt.Println("引用一致性校验通过")
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func checkRef(fail func(string, ...any), m map[string]any, key, what string) {
	if _, ok := m[key]; !ok {
		fail("%s 引用未定义：%s", what, key)
	}
}