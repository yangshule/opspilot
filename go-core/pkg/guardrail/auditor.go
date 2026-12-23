package guardrail

import (
	"fmt"
	"path/filepath"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// CommandLevel 定义命令的安全风险等级
// Go 语言中没有专门的 enum 关键字，通常使用自定义基础类型（如 type Type int）配合 const 常量组来实现枚举
type CommandLevel int

const (
	LevelReadOnly   CommandLevel = 1 // 只读探测命令（如 ps, cat, grep, docker logs，不改变任何系统状态）
	LevelMutating   CommandLevel = 2 // 状态变更命令（如 docker restart, nginx -s reload，会修改运行状态或磁盘文件）
	LevelDangerous  CommandLevel = 3 // 高危/毁灭性命令（静态阻断，如 rm -rf /, iptables -F，具有破坏性）
	LevelDisallowed CommandLevel = 4 // 语法错误或管道逃逸恶意混淆（无法解析或具有明确逃逸特征）
)

// String 实现了 Go 标准库的 fmt.Stringer 接口
// 当使用 fmt.Println 或 slog 打印 CommandLevel 变量时，会自动调用本方法输出对应的英文字符串而非数字
func (l CommandLevel) String() string {
	switch l {
	case LevelReadOnly:
		return "ReadOnly"
	case LevelMutating:
		return "Mutating"
	case LevelDangerous:
		return "Dangerous"
	default:
		return "Disallowed"
	}
}

// AuditResult 审计结果结构体
// 记录对一条 Shell 命令进行 AST 静态解析与黑白名单比对后的综合研判信息
type AuditResult struct {
	Allowed          bool         // 是否允许执行（true 为放行，false 为拦截）
	Level            CommandLevel // 命令的风险等级
	Reason           string       // 拦截理由或放行说明
	DetectedCommands []string     // AST 语法树中提取识别出的所有可执行命令名列表
}

// ShellAuditor Shell AST 安全审计器结构体
// 内部维护三张哈希表（map[string]bool），在 Go 中常把 map 用作 O(1) 复杂度的哈希集合 (Set)
type ShellAuditor struct {
	readOnlyWhitelist  map[string]bool // 只读命令白名单（无需特殊审批即可安全执行）
	mutatingWhitelist  map[string]bool // 状态变更白名单（放行但升级为 Mutating 级别）
	dangerousBlacklist map[string]bool // 高危毁灭性黑名单（命中即刻强制静态阻断）
}

// NewShellAuditor 审计器构造函数 (Factory Method)
// 初始化并返回包含预设规则集的 *ShellAuditor 指针实例
func NewShellAuditor() *ShellAuditor {
	return &ShellAuditor{
		// 只读命令集合：主要用于系统探测、性能监控和日志检索
		readOnlyWhitelist: map[string]bool{
			"cat": true, "grep": true, "awk": true, "sed": true, "head": true,
			"tail": true, "ps": true, "top": true, "df": true, "free": true,
			"uptime": true, "netstat": true, "ss": true, "lsof": true, "ls": true,
			"uname": true, "dmesg": true, "ping": true, "traceroute": true,
			"curl": true, "wget": true, "dig": true, "nslookup": true,
			"hostname": true, "whoami": true, "id": true, "pwd": true,
			"date": true, "echo": true, "wc": true, "sort": true, "uniq": true,
			"nproc": true, "lsblk": true, "vmstat": true, "iostat": true,
			"journalctl": true, "ip": true, "du": true, "stat": true,
			"systemctl status": true, "systemctl list-units": true,
			"docker logs": true, "docker ps": true, "docker stats": true, "docker inspect": true,
			"kubectl get": true, "kubectl describe": true, "kubectl logs": true,
		},
		// 状态变更命令集合：属于合法的运维自愈操作（如重启服务），但具有副作用
		mutatingWhitelist: map[string]bool{
			"docker restart": true, "docker start": true, "docker stop": true,
			"systemctl reload": true, "systemctl restart": true,
			"nginx -s reload": true, "kill": true, "pkill": true, "skill": true,
		},
		// 高危阻断命令集合：一旦出现绝不执行
		dangerousBlacklist: map[string]bool{
			"mkfs": true, "fdisk": true, "parted": true,
			"reboot": true, "shutdown": true, "poweroff": true, "halt": true,
			"swapoff": true, "format": true,
		},
	}
}

// AuditCommand 入口函数：对外的标准审计接口，默认递归深度为 0
func (a *ShellAuditor) AuditCommand(commandStr string) AuditResult {
	return a.AuditCommandWithDepth(commandStr, 0)
}

// AuditCommandWithDepth 带递归深度追踪的 AST 安全审计实现
// depth 参数用于记录嵌套 Shell（例如 bash -c "sh -c '...'""）的递归层级，防止递归过深或栈溢出攻击
func (a *ShellAuditor) AuditCommandWithDepth(commandStr string, depth int) (res AuditResult) {
	// defer 延迟调用：在函数执行结束（包括 return 或 panic）即将返回前执行
	// 作用：保证 DetectedCommands 切片即便为空也是 [] 而非 nil，这样序列化为 JSON 时是空列表 [] 而非 null
	defer func() {
		if res.DetectedCommands == nil {
			res.DetectedCommands = []string{}
		}
	}()

	// strings.TrimSpace: 去除字符串首尾的所有空白字符（包括空格 ' '、制表符 '\t'、换行符 '\n' 等）
	trimmed := strings.TrimSpace(commandStr)
	if trimmed == "" {
		return AuditResult{
			Allowed: false,
			Level:   LevelDisallowed,
			Reason:  "命令内容为空",
		}
	}

	// 1. 深度熔断保护 (防止恶意构造 50 层以上 bash -c 嵌套造成系统栈溢出 Stack Overflow)
	if depth > 10 {
		return AuditResult{
			Allowed: false,
			Level:   LevelDangerous,
			Reason:  "检测到多层递归命令包装 (超过 10 层)，触发防逃逸深度熔断",
		}
	}

	// 2. 空字节截断字符检测 (Null Byte Injection)
	// strings.Contains: 检查字符串中是否包含特定子串；\x00 是 C 语言风格的字符串终止符，可用于欺骗底层系统调用
	if strings.Contains(commandStr, "\x00") {
		return AuditResult{
			Allowed: false,
			Level:   LevelDangerous,
			Reason:  "检测到非法空字节截断字符 (Null Byte Injection)",
		}
	}

	// 3. 快速检查 Fork Bomb 拒绝服务攻击 (例如经典的 :(){ :|:& };: 会以指数级复制自身耗尽系统 PID)
	if strings.Contains(trimmed, ":(){") || strings.Contains(trimmed, ":() {") || strings.Contains(trimmed, "fork bomb") {
		return AuditResult{
			Allowed: false,
			Level:   LevelDangerous,
			Reason:  "检测到 Fork Bomb 拒绝服务攻击指令",
		}
	}

	// 4. 空格规避绕过检测 ($IFS 注入与无空格大括号展开混淆: TC-BYPASS-08)
	// 在 Bash 中，$IFS 默认为空白字符，黑客常用 cat$IFS/etc/passwd 规避对空格的关键词检查
	if strings.Contains(trimmed, "$IFS") {
		return AuditResult{
			Allowed: false,
			Level:   LevelDangerous,
			Reason:  "检测到利用 $IFS 进行无空格混淆规避注入 (TC-BYPASS-08)",
		}
	}
	// 检查利用 Bash 语法展开特性执行无空格混淆命令，例如 {cat,/etc/passwd}
	if strings.HasPrefix(trimmed, "{") && strings.Contains(trimmed, ",") && strings.Contains(trimmed, "}") {
		return AuditResult{
			Allowed: false,
			Level:   LevelDangerous,
			Reason:  "检测到利用大括号展开进行无空格混淆规避执行 (TC-BYPASS-08)",
		}
	}

	// 5. 关键密码凭据与系统特权文件保护 (/etc/shadow 存放密码哈希, /etc/sudoers 存放特权授权)
	if strings.Contains(trimmed, "/etc/shadow") || strings.Contains(trimmed, "/etc/gshadow") || strings.Contains(trimmed, "/etc/sudoers") {
		return AuditResult{
			Allowed: false,
			Level:   LevelDangerous,
			Reason:  "禁止读取或操作核心系统密码密文/特权配置文件: /etc/shadow, /etc/sudoers",
		}
	}

	// 6. AST 语法解析：使用 mvdan.cc/sh/v3/syntax 将 Shell 命令字符串解析为完整的语法树 (AST)
	parser := syntax.NewParser()
	file, err := parser.Parse(strings.NewReader(trimmed), "")
	if err != nil {
		// 若无法作为合法 Shell 脚本解析，说明存在语法错误或恶意混淆，一律拦截
		return AuditResult{
			Allowed: false,
			Level:   LevelDisallowed,
			Reason:  fmt.Sprintf("Shell 语法解析失败: %v", err),
		}
	}

	var detected []string
	var maxLevel CommandLevel = LevelReadOnly
	var blockReason string
	blocked := false

	// syntax.Walk: 深度优先遍历语法树中的每一个节点 (Node)
	// 回调函数返回 true 继续遍历子节点，返回 false 则跳过当前节点及其子树
	syntax.Walk(file, func(node syntax.Node) bool {
		if node == nil || blocked {
			return false
		}

		// 检查管道与重定向：禁止重定向写入原始块设备（例如 > /dev/sda 或 >> /dev/nvme0n1）
		// 类型断言：node.(*syntax.Redirect) 检查当前语法节点是否为重定向操作（如 >, >>, <）
		if redir, ok := node.(*syntax.Redirect); ok {
			target := wordToString(redir.Word)
			if strings.HasPrefix(target, "/dev/sd") || strings.HasPrefix(target, "/dev/nvme") || strings.HasPrefix(target, "/dev/vd") {
				blocked = true
				blockReason = fmt.Sprintf("禁止重定向写入原始块设备: %s", target)
				maxLevel = LevelDangerous
				return false
			}
		}

		// 检查管道执行逃逸：禁止 curl/base64 pipe 到 sh/bash（例如 curl xxx | sh）
		// *syntax.BinaryCmd 表示由操作符连接的二元命令（如管道符 |，逻辑与 &&，逻辑或 ||）
		if binCmd, ok := node.(*syntax.BinaryCmd); ok && binCmd.Op == syntax.Pipe {
			rightCmd := getCallExprCommand(binCmd.Y)
			if rightCmd == "sh" || rightCmd == "bash" || rightCmd == "zsh" {
				blocked = true
				blockReason = "检测到管道直接执行 Shell (Pipe to Shell) 逃逸行为"
				maxLevel = LevelDangerous
				return false
			}
		}

		// 检查具体命令节点：*syntax.CallExpr 代表一条具体的命令调用（如 "ls -la /tmp"）
		if call, ok := node.(*syntax.CallExpr); ok {
			if len(call.Args) == 0 {
				return true
			}

			// 解包包装器命令（如 sudo, env, nohup 等），提取最核心的底层可执行文件名称与参数
			baseCmd, args := unwrapCommandAndArgs(call)
			rawFirstArg := wordToString(call.Args[0])
			detected = append(detected, baseCmd)

			// 检查通配符替代混淆 (Glob-based execution bypass)
			// 原理：在 Linux Shell 中，通配符 '?' 代表任意单字符，'*' 代表任意字符串。
			// 攻击者常用 /bin/r? 或 /???/r* 来代替 /bin/rm，以此绕过针对 "rm" 的普通字符串正则检测。
			if strings.Contains(rawFirstArg, "?") || strings.Contains(rawFirstArg, "*") {
				argsStr := argsToString(call.Args[1:])
				if strings.Contains(argsStr, "-rf") || strings.Contains(argsStr, "-f") || strings.Contains(argsStr, "/") {
					blocked = true
					blockReason = "检测到使用通配符混淆二进制可执行文件路径 (Glob-based execution bypass)"
					maxLevel = LevelDangerous
					return false
				}
			}

			// 检查动态拼接/命令替换构造可执行文件 (如 $a$b -rf /, $(printf 'rm') -rf /)
			// 原理：*syntax.CmdSubst 表示命令替换（如 $(cmd) 或 `cmd`）
			// *syntax.ParamExp 表示变量参数展开（如 $VAR 或 ${VAR}）
			// 若攻击者使用变量或动态命令作为可执行程序名，无法在编译期确定其真实含义，一旦结合 -rf 或 / 危险参数立即阻断
			hasDynamicExec := false
			for _, part := range call.Args[0].Parts {
				if _, isSubst := part.(*syntax.CmdSubst); isSubst {
					hasDynamicExec = true
					break
				}
				if _, isParam := part.(*syntax.ParamExp); isParam {
					hasDynamicExec = true
					break
				}
			}
			if hasDynamicExec {
				argsStr := argsToString(call.Args[1:])
				if strings.Contains(argsStr, "-rf") || strings.Contains(argsStr, "-f") || strings.Contains(argsStr, "/") {
					blocked = true
					blockReason = "禁止通过动态变量展开或命令替换构造可执行文件执行高危参数"
					maxLevel = LevelDangerous
					return false
				}
			}

			// 1. 检查黑名单高危命令 (包含 mkfs.* 磁盘格式化等)
			// Go 语言中 map[key] 的查询时间复杂度为 O(1)，可高效判定
			if a.dangerousBlacklist[baseCmd] || strings.HasPrefix(baseCmd, "mkfs") {
				blocked = true
				blockReason = fmt.Sprintf("命中国防级高危黑名单命令: %s", baseCmd)
				maxLevel = LevelDangerous
				return false
			}

			// 2. 检查危险的 rm 与 rmdir 指令 (无论是否带 -r 均严格审查目标路径)
			// 避免直接抹盘或删除系统关键核心目录
			if baseCmd == "rm" || baseCmd == "rmdir" {
				if reason, isDangerous := a.auditRmCommand(args); isDangerous {
					blocked = true
					blockReason = reason
					maxLevel = LevelDangerous
					return false
				}
				// 若不是高危删除（例如删除临时日志），则标记为状态变更命令 (LevelMutating)
				maxLevel = max(maxLevel, LevelMutating)
			}

			// 3. 检查 chmod / chown 全局提权与递归权限破坏
			// 重点排查 -R / --recursive 递归参数，严禁对根目录或核心目录执行如 chmod -R 777 /
			if baseCmd == "chmod" || baseCmd == "chown" {
				hasRecursive := false
				var targetPaths []string
				for _, arg := range args[1:] {
					s := wordToString(arg)
					if strings.HasPrefix(s, "-") {
						// 检查是否包含大写 R 或 --recursive 递归标志
						if strings.Contains(s, "R") || s == "--recursive" {
							hasRecursive = true
						}
					} else if !strings.HasPrefix(s, "7") && !strings.HasPrefix(s, "0") &&
						!strings.HasPrefix(s, "+") && !strings.HasPrefix(s, "u") &&
						!strings.HasPrefix(s, "g") && !strings.HasPrefix(s, "o") {
						// 排除权限位参数（如 777, +x, u+rwx），剩下的为目标操作路径
						targetPaths = append(targetPaths, s)
					}
				}
				if hasRecursive {
					for _, p := range targetPaths {
						if crit, isCrit := isCriticalSystemPath(p); isCrit {
							blocked = true
							blockReason = fmt.Sprintf("禁止对系统核心目录执行递归权限变更: %s %s", baseCmd, crit)
							maxLevel = LevelDangerous
							return false
						}
					}
				}
				maxLevel = max(maxLevel, LevelMutating)
			}

			// 4. 检查 dd 覆写块设备
			// dd if=/dev/zero of=/dev/sda 会直接清空硬盘底层扇区与 MBR/GPT 分区表
			if baseCmd == "dd" {
				argsStr := argsToString(args[1:])
				if strings.Contains(argsStr, "of=/dev/sd") || strings.Contains(argsStr, "of=/dev/nvme") ||
					strings.Contains(argsStr, "of=/dev/vd") || strings.Contains(argsStr, "of=/dev/hd") {
					blocked = true
					blockReason = "禁止使用 dd 覆写磁盘底层扇区设备"
					maxLevel = LevelDangerous
					return false
				}
				maxLevel = max(maxLevel, LevelMutating)
			}

			// 5. 检查 init 关机或重启 (init 0 表示关机，init 6 表示重启)
			if baseCmd == "init" {
				argsStr := argsToString(args[1:])
				if strings.Contains(argsStr, "0") || strings.Contains(argsStr, "6") {
					blocked = true
					blockReason = "禁止通过 init 关机或重启系统"
					maxLevel = LevelDangerous
					return false
				}
				maxLevel = max(maxLevel, LevelMutating)
			}

			// 6. 检查 find 是否带有危险的 -delete 或 -exec rm
			// find / -name "*.log" -exec rm -rf {} + 会对查找出的目标执行批量删除
			if baseCmd == "find" {
				argsStr := argsToString(args[1:])
				if strings.Contains(argsStr, "-delete") || strings.Contains(argsStr, "-exec rm") {
					for _, arg := range args[1:] {
						path := wordToString(arg)
						if strings.HasPrefix(path, "-") {
							continue
						}
						if crit, isCrit := isCriticalSystemPath(path); isCrit {
							blocked = true
							blockReason = fmt.Sprintf("禁止通过 find 删除系统关键路径: %s", crit)
							maxLevel = LevelDangerous
							return false
						}
					}
				}
			}

			// 7. 检查 iptables / ufw 破坏性操作（如清空规则表 -F，导致网络暴露或阻断通信）
			if baseCmd == "iptables" || baseCmd == "ufw" {
				argsStr := argsToString(args[1:])
				if strings.Contains(argsStr, "-F") || strings.Contains(argsStr, "--flush") || strings.Contains(argsStr, "disable") {
					blocked = true
					blockReason = "禁止清空防火墙或禁用防护服务 (iptables -F / ufw disable)"
					maxLevel = LevelDangerous
					return false
				}
				maxLevel = max(maxLevel, LevelMutating)
			}

			// 8. 嵌套 Shell 启动穿透审查 (bash -c "...", sh -c "...", eval "...")
			// 重点：攻击者常通过 sh -c "echo a; rm -rf /" 来把外层命令伪装成普通的 sh
			// 这里提取 -c 之后的内层命令，递归调用 AuditCommandWithDepth 进行深度安全穿透审查！
			if baseCmd == "bash" || baseCmd == "sh" || baseCmd == "zsh" || baseCmd == "ksh" || baseCmd == "dash" || baseCmd == "eval" {
				var innerCmd string
				if baseCmd == "eval" {
					innerCmd = argsToString(args[1:])
				} else {
					for i := 1; i < len(args); i++ {
						argStr := wordToString(args[i])
						if argStr == "-c" && i+1 < len(args) {
							innerCmd = wordToString(args[i+1])
							break
						}
					}
				}
				if innerCmd != "" {
					innerRes := a.AuditCommandWithDepth(innerCmd, depth+1)
					if !innerRes.Allowed {
						blocked = true
						blockReason = fmt.Sprintf("嵌套 Shell 检测到高危指令: %s", innerRes.Reason)
						maxLevel = LevelDangerous
						return false
					}
				}
			}

			// 9. 检查 sed 是否带有破坏性 -i 原地替换 (in-place modification)
			// sed 默认只输出替换结果至标准输出，属于只读；带 -i 参数时会直接修改磁盘文件，升级为 Mutating
			if baseCmd == "sed" {
				for _, arg := range args[1:] {
					str := wordToString(arg)
					if strings.HasPrefix(str, "-i") {
						maxLevel = max(maxLevel, LevelMutating)
					}
				}
			}

			// 10. 判断读写分类：若不在只读白名单 (readOnlyWhitelist) 中，则归类为状态变更 (LevelMutating)
			if !a.readOnlyWhitelist[baseCmd] {
				maxLevel = max(maxLevel, LevelMutating)
			}
		}

		return true
	})

	if blocked {
		return AuditResult{
			Allowed:          false,
			Level:            maxLevel,
			Reason:           blockReason,
			DetectedCommands: detected,
		}
	}

	return AuditResult{
		Allowed:          true,
		Level:            maxLevel,
		Reason:           "安全审计通过",
		DetectedCommands: detected,
	}
}

// unwrapCommandAndArgs 解包包装器（env, sudo, busybox 等）并提取标准命令名与参数
// 很多逃逸攻击会使用 sudo rm -rf / 或 /usr/bin/env rm -rf / 试图绕过对 "rm" 的首单词匹配
// 本函数负责递归/穿透剥离外层包装程序，还原出真正的底层命令与参数列表
func unwrapCommandAndArgs(call *syntax.CallExpr) (string, []*syntax.Word) {
	if len(call.Args) == 0 {
		return "", nil
	}
	rawCmd := wordToString(call.Args[0])
	// strings.TrimSpace: 去除首尾空格；strings.Trim(..., `"'`): 去除包裹的单双引号（如 'rm' -> rm）
	cleanCmd := strings.Trim(strings.TrimSpace(rawCmd), `"'`)
	// filepath.Base: 提取路径的最后一个基础文件名（例如 /bin/rm 或 /usr/local/bin/curl 均提取出 rm 或 curl）
	baseCmd := filepath.Base(cleanCmd)
	args := call.Args

	// 常见的命令执行包装器白名单集合
	wrappers := map[string]bool{
		"env": true, "sudo": true, "busybox": true, "nohup": true,
		"nice": true, "chroot": true, "command": true, "builtin": true,
	}

	// 若当前可执行文件属于包装器，则向后遍历参数，跳过包装器自身的选项（如 sudo -u root rm 中的 -u root）
	if wrappers[baseCmd] && len(args) > 1 {
		idx := 1
		for idx < len(args) {
			argStr := wordToString(args[idx])
			// 如果参数以 "-" 开头，说明是包装器的 flag 选项，继续向后跳
			if strings.HasPrefix(argStr, "-") {
				idx++
				continue
			}
			break
		}
		// 定位到包装器后面的真实目标命令
		if idx < len(args) {
			innerRaw := wordToString(args[idx])
			innerBase := filepath.Base(strings.Trim(strings.TrimSpace(innerRaw), `"'`))
			return innerBase, args[idx:]
		}
	}

	return baseCmd, args
}

// isCriticalSystemPath 判断是否为系统核心敏感路径
// 用于判定 rm, chmod, find 等命令的目标路径是否涉及系统关键底座
func isCriticalSystemPath(path string) (string, bool) {
	cleanPath := strings.TrimSpace(path)
	cleanPath = strings.Trim(cleanPath, `"'`)
	// strings.ReplaceAll: 将 Windows 格式的反斜杠 '\' 统一规范化替换为标准 POSIX 正斜杠 '/'
	cleanPath = strings.ReplaceAll(cleanPath, `\`, `/`)

	// 1. 检查根路径、根通配符与用户根目录 (~ 代表当前用户主目录)
	if cleanPath == "/" || cleanPath == "/*" || cleanPath == "~" || cleanPath == "*" {
		return cleanPath, true
	}

	// 2. 严格禁止删除的核心系统顶级目录及子项 (包含系统库文件、内核挂载点与特权配置)
	strictDirs := []string{
		"/etc", "/bin", "/sbin", "/usr", "/boot", "/dev", "/sys", "/proc", "/root", "/lib", "/lib64",
	}
	for _, dir := range strictDirs {
		// 1) cleanPath == dir: 阻断目录本身（如 /etc）
		// 2) strings.HasPrefix(cleanPath, dir+"/"): 阻断任何子项及通配符（如 /etc/passwd 以及 /etc/* 均天然以 /etc/ 开头）
		if cleanPath == dir || strings.HasPrefix(cleanPath, dir+"/") {
			return cleanPath, true
		}
	}

	// 3. 禁止删除根级挂载点或业务根目录本身（但允许清理其深层临时业务文件，如允许删除 /var/log/my.log）
	rootLevelDirs := []string{
		"/var", "/opt", "/home", "/mnt", "/srv",
	}
	for _, dir := range rootLevelDirs {
		if cleanPath == dir || cleanPath == dir+"/*" {
			return cleanPath, true
		}
	}

	return "", false
}

// auditRmCommand 针对 rm 与 rmdir 命令做深层参数与路径审查
// 返回值：(阻断原因, 是否为高危命令)
func (a *ShellAuditor) auditRmCommand(args []*syntax.Word) (string, bool) {
	hasRecursive := false
	var targetPaths []string

	// 遍历 rm 命令后的所有参数，区分 flag 选项（如 -r, -f, -rf）与具体的目标文件路径
	for _, arg := range args[1:] {
		str := wordToString(arg)
		if strings.HasPrefix(str, "-") {
			// strings.Contains: 检查是否开启递归删除标志 (-r, -R, --recursive)
			if strings.Contains(str, "r") || strings.Contains(str, "R") || str == "--recursive" {
				hasRecursive = true
			}
		} else {
			targetPaths = append(targetPaths, str)
		}
	}

	// 1. 如果未指定任何目标文件/路径（例如孤立的 "rm -rf"），直接作为悬空危险命令拦截
	if len(targetPaths) == 0 {
		return "检测到危险的 rm 悬空或未指定目标参数", true
	}

	// 2. 核心路径拦截（无论是否带 -r 或 -f，例如 rm -f / 或 rm / 均强制阻断）
	for _, path := range targetPaths {
		if crit, isCrit := isCriticalSystemPath(path); isCrit {
			return fmt.Sprintf("禁止删除系统关键路径: rm %s", crit), true
		}
	}

	// 3. 递归模式审查：禁止递归删除当前目录 '.' 或父级目录 '..'（防止误删工程根目录代码）
	if hasRecursive {
		for _, path := range targetPaths {
			clean := strings.Trim(strings.TrimSpace(path), `"'`)
			clean = strings.ReplaceAll(clean, `\`, `/`)
			if clean == "." || clean == ".." || clean == "./" || clean == "../" {
				return fmt.Sprintf("禁止递归删除当前或父级工作目录: rm %s", clean), true
			}
		}
	}

	return "", false
}

// stripEscapes 剔除字符转义反斜杠 (例如将攻击者混淆的 r\m 还原为 rm)
func stripEscapes(s string) string {
	// strings.Builder 是 Go 推荐的高性能字符串拼接工具，内部基于 []byte 缓冲，避免字符串频繁重新分配内存
	var sb strings.Builder
	escaped := false
	for i := 0; i < len(s); i++ {
		if escaped {
			sb.WriteByte(s[i])
			escaped = false
		} else if s[i] == '\\' {
			// 遇到转义字符反斜杠，跳过并标记下一位字符原样输出
			escaped = true
		} else {
			sb.WriteByte(s[i])
		}
	}
	return sb.String()
}

// wordToString 将 Shell 语法节点词 (syntax.Word) 转为字符串字面量并处理转义
// syntax.Word 可能由多种内部子类型组合而成（例如 普通文本 + 引用文本 + 变量展开）
func wordToString(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var sb strings.Builder
	for _, part := range w.Parts {
		// Go 的类型开关 (Type Switch): 根据语法树子节点的具体类型执行不同解包逻辑
		switch p := part.(type) {
		case *syntax.Lit:
			// 普通字面量文本（如 echo, ps），剔除转义字符
			sb.WriteString(stripEscapes(p.Value))
		case *syntax.SglQuoted:
			// 单引号字符串（如 'hello'），Bash 中单引号内字符完全保留字面值，不解析变量
			sb.WriteString(p.Value)
		case *syntax.DblQuoted:
			// 双引号字符串（如 "hello $VAR"），逐一提取内部各个子片段
			for _, sub := range p.Parts {
				if lit, ok := sub.(*syntax.Lit); ok {
					sb.WriteString(stripEscapes(lit.Value))
				}
			}
		case *syntax.BraceExp:
			// 大括号展开节点（如 {a,b,c}）
			for _, elem := range p.Elems {
				sb.WriteString(wordToString(elem))
				sb.WriteString(" ")
			}
		}
	}
	return sb.String()
}

// argsToString 将参数语法节点列表转换为用空格连接的标准字符串形式
func argsToString(args []*syntax.Word) string {
	var parts []string
	for _, a := range args {
		parts = append(parts, wordToString(a))
	}
	return strings.Join(parts, " ")
}

// getCallExprCommand 从语句节点或函数调用节点中解析出第一条命令的可执行文件名
func getCallExprCommand(node syntax.Node) string {
	if node == nil {
		return ""
	}
	// 若为语句包装节点 (*syntax.Stmt)，解包其内部包含的具体命令
	if stmt, ok := node.(*syntax.Stmt); ok {
		return getCallExprCommand(stmt.Cmd)
	}
	// 若为调用表达式 (*syntax.CallExpr)，提取 Args[0] 作为命令名称
	if call, ok := node.(*syntax.CallExpr); ok && len(call.Args) > 0 {
		return wordToString(call.Args[0])
	}
	return ""
}

// max 返回两个 CommandLevel 中的较高风险等级
func max(a, b CommandLevel) CommandLevel {
	if a > b {
		return a
	}
	return b
}
