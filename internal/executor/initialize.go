package executor

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// 账户与 SSH 初始化（设计 §7.1/§7.2/§9.1，规格 §6/§7）：普通账户
//（无 sudo）、目录权限、sshd 配置（仅公钥、禁 root、禁密码）、
// authorized_keys（容器 root 管理，只登记本节点公钥）、Host 公钥可信读取。
//
// exec 命令白名单化：只提交固定操作模板，命令与参数由常量 + 已校验输入
// 构造，RPC 不接受任意命令参数；execFixed 提交前逐命令复核（纵深防御）；
// Command 数组直接执行，不经 shell 解释。

// HostKey 为 LXC Host 公钥（可信本地路径读取，上报供 SSH 期望配置 F15）。
type HostKey struct {
	Type string `json:"type"` // ed25519/rsa/ecdsa
	Key  string `json:"key"`  // 公钥行（<类型> <base64> [注释]）
}

// execFixed 提交固定白名单命令（root 执行）。拒绝白名单外命令与携带
// shell 元字符/空白的参数（注入尝试纵深防御；入参校验已先行拒绝）。
func (e *Executor) execFixed(ctx context.Context, project, name string, command ...string) (*ExecResult, error) {
	if len(command) == 0 {
		return nil, fmt.Errorf("executor: 空命令")
	}
	if !execWhitelist[command[0]] {
		return nil, fmt.Errorf("%w: 命令不在白名单: %q", ErrCondition, command[0])
	}
	for _, arg := range command[1:] {
		if arg == "" || strings.ContainsAny(arg, " \t\r\n;&|$`\\<>\"'(){}[]!#~*?") {
			return nil, fmt.Errorf("%w: 命令参数含非法字符（拒绝注入）: %q", ErrCondition, arg)
		}
	}
	return e.client.Exec(ctx, project, name, command)
}

// execWhitelist 为固定操作命令白名单（规格 §6/§7；无任意命令入口）。
var execWhitelist = map[string]bool{
	"getent": true, "groupadd": true, "useradd": true,
	"mkdir": true, "chown": true, "chmod": true, "test": true,
	"apt-get": true, "dnf": true, "apk": true, "pacman": true, "zypper": true,
	"systemctl": true, "ssh-keygen": true,
}

// execOK 执行固定命令并要求退出码 0（非零返回含 stderr 的错误）。
func (e *Executor) execOK(ctx context.Context, project, name string, command ...string) error {
	res, err := e.execFixed(ctx, project, name, command...)
	if err != nil {
		return err
	}
	if res.ReturnCode != 0 {
		return fmt.Errorf("%w: 命令 %v 退出码 %d: %s", ErrCondition, command, res.ReturnCode, strings.TrimSpace(res.Stderr))
	}
	return nil
}

// initializeInstance 账户/SSH 初始化序列（创建与重建后启动共用；幂等：
// 创建或核验语义）。返回读取到的 LXC Host 公钥。
func (e *Executor) initializeInstance(ctx context.Context, project, name string, acct AccountMapping, nodeKey string) ([]HostKey, error) {
	if err := validateAccount(acct); err != nil {
		return nil, err
	}
	if err := validateNodeSSHPublicKey(nodeKey); err != nil {
		return nil, err
	}
	if err := e.ensureAccount(ctx, project, name, acct); err != nil {
		return nil, fmt.Errorf("账户初始化: %w", err)
	}
	if err := e.ensureHomeDirs(ctx, project, name, acct); err != nil {
		return nil, fmt.Errorf("目录权限: %w", err)
	}
	if err := e.ensureSSHD(ctx, project, name); err != nil {
		return nil, fmt.Errorf("SSH 配置: %w", err)
	}
	if err := e.injectAuthorizedKey(ctx, project, name, acct, nodeKey); err != nil {
		return nil, fmt.Errorf("authorized_keys 注入: %w", err)
	}
	keys, err := e.readHostKeys(ctx, project, name)
	if err != nil {
		return nil, fmt.Errorf("Host 公钥读取: %w", err)
	}
	return keys, nil
}

// ensureAccount 创建或核验普通账户（无 sudo）：冲突核验 → groupadd →
// useradd（固定命令，数字身份由平台下发，Executor 复核）。
func (e *Executor) ensureAccount(ctx context.Context, project, name string, acct AccountMapping) error {
	home := "/home/" + acct.Username
	// 用户名存在性：已存在则 UID/GID/Home 必须与映射一致（创建或核验）。
	res, err := e.execFixed(ctx, project, name, "getent", "passwd", acct.Username)
	if err != nil {
		return err
	}
	switch res.ReturnCode {
	case 0:
		fields := strings.Split(strings.TrimSpace(res.Stdout), ":")
		if len(fields) < 6 {
			return fmt.Errorf("%w: getent passwd 输出非法", ErrCondition)
		}
		uid, _ := strconv.ParseInt(fields[2], 10, 64)
		gid, _ := strconv.ParseInt(fields[3], 10, 64)
		if uid != acct.UID || gid != acct.GID || fields[5] != home {
			return fmt.Errorf("%w: 账号冲突（已有账户 %s 数字身份/Home 与下发映射不符）", ErrCondition, acct.Username)
		}
		return nil // 核验通过，不重复创建
	case 2:
		// 不存在：UID 不得被其他账户占用。
		byUID, err := e.execFixed(ctx, project, name, "getent", "passwd", strconv.FormatInt(acct.UID, 10))
		if err != nil {
			return err
		}
		if byUID.ReturnCode == 0 {
			return fmt.Errorf("%w: UID %d 已被其他账户占用", ErrCondition, acct.UID)
		}
		if byUID.ReturnCode != 2 {
			return fmt.Errorf("%w: getent passwd %d 失败（退出码 %d）", ErrCondition, acct.UID, byUID.ReturnCode)
		}
	default:
		return fmt.Errorf("%w: getent passwd %s 失败（退出码 %d）", ErrCondition, acct.Username, res.ReturnCode)
	}

	// 组核验：组名/GID 交叉一致；缺失则 groupadd（固定命令）。
	byName, err := e.execFixed(ctx, project, name, "getent", "group", acct.Username)
	if err != nil {
		return err
	}
	switch byName.ReturnCode {
	case 0:
		fields := strings.Split(strings.TrimSpace(byName.Stdout), ":")
		if len(fields) < 3 {
			return fmt.Errorf("%w: getent group 输出非法", ErrCondition)
		}
		gid, _ := strconv.ParseInt(fields[2], 10, 64)
		if gid != acct.GID {
			return fmt.Errorf("%w: 组冲突（组 %s 现有 GID %d 与下发 %d 不符）", ErrCondition, acct.Username, gid, acct.GID)
		}
	case 2:
		byGID, err := e.execFixed(ctx, project, name, "getent", "group", strconv.FormatInt(acct.GID, 10))
		if err != nil {
			return err
		}
		if byGID.ReturnCode == 0 {
			return fmt.Errorf("%w: GID %d 已被其他组占用", ErrCondition, acct.GID)
		}
		if byGID.ReturnCode != 2 {
			return fmt.Errorf("%w: getent group %d 失败（退出码 %d）", ErrCondition, acct.GID, byGID.ReturnCode)
		}
		if err := e.execOK(ctx, project, name, "groupadd", "--gid", strconv.FormatInt(acct.GID, 10), acct.Username); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w: getent group %s 失败（退出码 %d）", ErrCondition, acct.Username, byName.ReturnCode)
	}

	// useradd：无 sudo（不指定任何特权组），Home 在独立卷挂载点内。
	return e.execOK(ctx, project, name, "useradd",
		"--uid", strconv.FormatInt(acct.UID, 10),
		"--gid", strconv.FormatInt(acct.GID, 10),
		"--home-dir", home,
		"--shell", "/bin/bash",
		"--no-create-home",
		acct.Username)
}

// ensureHomeDirs 个人目录与 .ssh 目录权限（固定命令；mkdir -p 保留卷中
// 已有数据，chown 复核平台下发的数字身份归属，设计 §6.3）。
func (e *Executor) ensureHomeDirs(ctx context.Context, project, name string, acct AccountMapping) error {
	home := "/home/" + acct.Username
	sshDir := home + "/.ssh"
	owner := strconv.FormatInt(acct.UID, 10) + ":" + strconv.FormatInt(acct.GID, 10)
	for _, cmd := range [][]string{
		{"mkdir", "-p", home},
		{"chown", owner, home},
		{"chmod", "0750", home},
		{"mkdir", "-p", sshDir},
		{"chown", owner, sshDir},
		{"chmod", "0700", sshDir},
	} {
		if err := e.execOK(ctx, project, name, cmd...); err != nil {
			return err
		}
	}
	return nil
}

// sshdDropInPath 为平台托管 sshd 配置 drop-in（覆盖写，只含平台固定项）。
const sshdDropInPath = "/etc/ssh/sshd_config.d/99-fornax-platform.conf"

// sshdDropIn 为 sshd 固定配置项：仅公钥、禁 root、禁密码（设计 §9.1）。
const sshdDropIn = `# server-control platform managed (publickey only)
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
AuthorizedKeysFile .ssh/authorized_keys
UsePAM yes
`

const sshdIncludeLine = "Include /etc/ssh/sshd_config.d/*.conf"

// hasTopLevelSSHDInclude 逐行解析主配置顶层非注释 Include（复查 M12）：
// 被注释（#Include …）或 Match 块内的 Include 均不生效（drop-in 不被
// sshd 读取，镜像默认策略可能允许密码/root 登录），子串匹配会误判已含
// Include 而跳过回写。sshd 关键字大小写不敏感；Match 之后的 Include 属
// 条件块，不算顶层。
func hasTopLevelSSHDInclude(main string) bool {
	for _, line := range strings.Split(main, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if strings.EqualFold(fields[0], "Match") {
			break // Match 块内 Include 条件生效，不算顶层
		}
		if strings.EqualFold(fields[0], "Include") {
			for _, arg := range fields[1:] {
				if arg == "/etc/ssh/sshd_config.d/*.conf" {
					return true
				}
			}
		}
	}
	return false
}

// ensureSSHD sshd 受控安装（镜像缺失时）+ 配置 + 服务启用核验。
func (e *Executor) ensureSSHD(ctx context.Context, project, name string) error {
	res, err := e.execFixed(ctx, project, name, "test", "-x", "/usr/sbin/sshd")
	if err != nil {
		return err
	}
	if res.ReturnCode != 0 {
		if err := e.installSSHD(ctx, project, name); err != nil {
			return err
		}
		res, err = e.execFixed(ctx, project, name, "test", "-x", "/usr/sbin/sshd")
		if err != nil {
			return err
		}
		if res.ReturnCode != 0 {
			return fmt.Errorf("%w: 受控安装后仍缺 OpenSSH Server", ErrCondition)
		}
	}

	// 主配置确保 Include drop-in 目录（读-改-写经 files 可信路径）。
	main, err := e.client.ReadFile(ctx, project, name, "/etc/ssh/sshd_config")
	if err != nil && !IsNotFound(err) {
		return err
	}
	if err != nil || !hasTopLevelSSHDInclude(string(main)) {
		updated := sshdIncludeLine + "\n" + string(main)
		if err := e.client.WriteFile(ctx, project, name, "/etc/ssh/sshd_config", []byte(updated), 0, 0, 0o644); err != nil {
			return err
		}
	}
	if err := e.client.WriteFile(ctx, project, name, sshdDropInPath, []byte(sshdDropIn), 0, 0, 0o644); err != nil {
		return err
	}

	// 服务启用（两固定单元名依次尝试）+ 运行核验。
	unit := "sshd.service"
	res, err = e.execFixed(ctx, project, name, "systemctl", "enable", "--now", unit)
	if err != nil {
		return err
	}
	if res.ReturnCode != 0 {
		unit = "ssh.service"
		res, err = e.execFixed(ctx, project, name, "systemctl", "enable", "--now", unit)
		if err != nil {
			return err
		}
		if res.ReturnCode != 0 {
			return fmt.Errorf("%w: sshd 服务启用失败（sshd.service/ssh.service）: %s", ErrCondition, strings.TrimSpace(res.Stderr))
		}
	}
	res, err = e.execFixed(ctx, project, name, "systemctl", "is-active", "--quiet", unit)
	if err != nil {
		return err
	}
	if res.ReturnCode != 0 {
		return fmt.Errorf("%w: sshd 服务未运行（%s）", ErrCondition, unit)
	}
	return nil
}

// installSSHD 受控安装：/etc/os-release 识别发行版 → 固定包管理命令
// （白名单映射，未知发行版拒绝，不猜测任意命令）。
func (e *Executor) installSSHD(ctx context.Context, project, name string) error {
	raw, err := e.client.ReadFile(ctx, project, name, "/etc/os-release")
	if err != nil {
		// %w 保留内层错误链（复查 M11）：传输错误（url/net）须可被
		// uncertainErr 经 errors.As 识别为结果不明，不得误判明确失败清理。
		return fmt.Errorf("%w: 读取 /etc/os-release 失败（无法识别发行版）: %w", ErrCondition, err)
	}
	id, idLike := parseOSRelease(string(raw))
	cmds := sshdInstallCommands(id, idLike)
	if len(cmds) == 0 {
		return fmt.Errorf("%w: 发行版 %q 不在受控安装白名单", ErrCondition, id)
	}
	for _, cmd := range cmds {
		if err := e.execOK(ctx, project, name, cmd...); err != nil {
			return fmt.Errorf("受控安装 OpenSSH Server: %w", err)
		}
	}
	return nil
}

// parseOSRelease 解析 ID 与 ID_LIKE（去引号）。
func parseOSRelease(content string) (id string, idLike []string) {
	for _, line := range strings.Split(content, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"`)
		switch strings.TrimSpace(k) {
		case "ID":
			id = v
		case "ID_LIKE":
			idLike = strings.Fields(v)
		}
	}
	return id, idLike
}

// knownDistro 为受控安装白名单发行版标识。
func knownDistro(id string) bool {
	switch id {
	case "debian", "ubuntu", "fedora", "rhel", "centos", "rocky", "almalinux",
		"alpine", "arch", "opensuse", "sles":
		return true
	default:
		return false
	}
}

// sshdInstallCommands 为发行版 → 固定安装命令映射（白名单；ID 不识别
// 时按 ID_LIKE 首个受支持派生族回退，未知拒绝）。
func sshdInstallCommands(id string, idLike []string) [][]string {
	family := id
	if !knownDistro(family) {
		family = ""
		for _, like := range idLike {
			if knownDistro(like) {
				family = like
				break
			}
		}
	}
	switch family {
	case "debian", "ubuntu":
		return [][]string{
			{"apt-get", "update"},
			{"apt-get", "install", "-y", "--no-install-recommends", "openssh-server"},
		}
	case "fedora", "rhel", "centos", "rocky", "almalinux":
		return [][]string{{"dnf", "install", "-y", "openssh-server"}}
	case "alpine":
		return [][]string{{"apk", "add", "--no-cache", "openssh"}}
	case "arch":
		return [][]string{{"pacman", "-S", "--noconfirm", "openssh"}}
	case "opensuse", "sles":
		return [][]string{{"zypper", "--non-interactive", "install", "openssh"}}
	default:
		return nil
	}
}

// injectAuthorizedKey 注入本节点 SSH Client 公钥（容器 root 管理，
// 覆盖写只登记本节点公钥；属主为账户数字身份，0600，设计 §9.1）。
func (e *Executor) injectAuthorizedKey(ctx context.Context, project, name string, acct AccountMapping, nodeKey string) error {
	path := "/home/" + acct.Username + "/.ssh/authorized_keys"
	return e.client.WriteFile(ctx, project, name, path, []byte(nodeKey+"\n"), acct.UID, acct.GID, 0o600)
}

// readHostKeys 经可信本地路径读取 LXC Host 公钥（incus files，不经网络/
// 容器内账户）；全部缺失 → 固定 ssh-keygen -A 生成后重读。
func (e *Executor) readHostKeys(ctx context.Context, project, name string) ([]HostKey, error) {
	keys, err := e.collectHostKeys(ctx, project, name)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		if err := e.execOK(ctx, project, name, "ssh-keygen", "-A"); err != nil {
			return nil, err
		}
		keys, err = e.collectHostKeys(ctx, project, name)
		if err != nil {
			return nil, err
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: 生成后仍无可用 Host 公钥", ErrCondition)
	}
	return keys, nil
}

func (e *Executor) collectHostKeys(ctx context.Context, project, name string) ([]HostKey, error) {
	var keys []HostKey
	for _, t := range []string{"ed25519", "rsa", "ecdsa"} {
		raw, err := e.client.ReadFile(ctx, project, name, "/etc/ssh/ssh_host_"+t+"_key.pub")
		if err != nil {
			if IsNotFound(err) {
				continue
			}
			return nil, err
		}
		line := strings.TrimSpace(string(raw))
		if line == "" || strings.ContainsAny(line, "\r\n") {
			return nil, fmt.Errorf("%w: Host 公钥 %s 内容非法", ErrCondition, t)
		}
		keys = append(keys, HostKey{Type: t, Key: line})
	}
	return keys, nil
}

// accountFromMeta 从元数据解析平台下发的账户映射与节点公钥（重建后启动
// 补做初始化用；rebuild 保留配置，留档即创建时平台下发值）。
func accountFromMeta(cfg map[string]string) (AccountMapping, string, error) {
	raw := cfg[MetaAccount]
	parts := strings.Split(raw, ":")
	if len(parts) != 3 {
		return AccountMapping{}, "", fmt.Errorf("%w: 元数据 %s 缺失/非法（重建后初始化须有账户留档）", ErrMetadataMissing, MetaAccount)
	}
	uid, err1 := strconv.ParseInt(parts[1], 10, 64)
	gid, err2 := strconv.ParseInt(parts[2], 10, 64)
	if err1 != nil || err2 != nil {
		return AccountMapping{}, "", fmt.Errorf("%w: 元数据 %s 数字身份非法", ErrCondition, MetaAccount)
	}
	acct := AccountMapping{Username: parts[0], UID: uid, GID: gid}
	key := cfg[MetaNodeSSHPubkey]
	if err := validateAccount(acct); err != nil {
		return AccountMapping{}, "", err
	}
	if err := validateNodeSSHPublicKey(key); err != nil {
		return AccountMapping{}, "", err
	}
	return acct, key, nil
}
