package sanitizer

import (
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"
)

// SessionVault 维护会话级别的敏感信息双向映射表与生命周期 TTL
// 作用：大模型在多轮对话中会反复提及同一实体（如同一台故障机器的内网 IP），
// 必须保证在同一个 sessionID 内，同一个真实 IP 永远映射到同一个占位符（如 192.168.1.100 -> __IP_1__），
// 并且在会话结束或超时后自动清理，防止内存无限泄漏与凭据长期滞留。
type SessionVault struct {
	// sync.RWMutex: 读写锁。允许多个 goroutine 同时读 (RLock)，但写 (Lock) 时完全互斥
	mu           sync.RWMutex
	forwardMap   map[string]string // 正向脱敏索引：原始真实敏感词 -> 占位符 (例如 "192.168.1.100" -> "__IP_1__")
	backwardMap  map[string]string // 反向还原索引：占位符 (统一转大写规范化) -> 原始真实敏感词 (例如 "__IP_1__" -> "192.168.1.100")
	ipCounter    int               // 会话内 IP 自增编号计数器 (__IP_1__, __IP_2__ ...)
	tokenCounter int               // 会话内凭据自增编号计数器 (__TOKEN_1__, __TOKEN_2__ ...)
	lastAccess   time.Time         // 上次访问时间戳，用于配合 TTL 实现滑动窗口续期
	ttl          time.Duration     // 会话存活时长 (Time To Live)，超过此时间未访问则判定为过期
}

// newSessionVault 构造函数：初始化一个带指定存活时间的会话金库
func newSessionVault(ttl time.Duration) *SessionVault {
	return &SessionVault{
		// make(map[...]): 在 Go 中 map 必须通过 make 初始化分配底层哈希表结构后才能写入，否则会 panic
		forwardMap:  make(map[string]string),
		backwardMap: make(map[string]string),
		lastAccess:  time.Now(),
		ttl:         ttl,
	}
}

// isExpired 判断当前会话是否已经过期
func (v *SessionVault) isExpired() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.isExpiredLocked()
}

// isExpiredLocked 需在持有 v.mu 读锁或写锁时调用
func (v *SessionVault) isExpiredLocked() bool {
	if v.ttl <= 0 {
		return false // ttl <= 0 表示永不过期
	}
	// time.Since(t): 计算从时间点 t 到当前时刻经过的时长 (time.Now().Sub(t))
	return time.Since(v.lastAccess) > v.ttl
}

// Sanitizer 敏感信息可逆脱敏器
// 采用全局单例或服务常驻，维护所有会话的 SessionVault 以及预编译的脱敏正则表达式
type Sanitizer struct {
	mu         sync.RWMutex             // 保护 sessions 映射表的读写锁
	sessions   map[string]*SessionVault // sessionID -> 该会话的金库
	defaultTTL time.Duration            // 默认会话存活时长（默认 30 分钟）
	stopCh     chan struct{}            // 用于优雅停止后台定时清理协程的通知通道

	// 预编译的正则表达式（regexp.Regexp 是线程安全的，启动时编译一次后可并发复用，极大提升性能）
	ipv4Regex        *regexp.Regexp
	ipv6Regex        *regexp.Regexp
	bearerRegex      *regexp.Regexp
	awsKeyRegex      *regexp.Regexp
	apiKeyRegex      *regexp.Regexp
	jwtRegex         *regexp.Regexp
	pwdRegex         *regexp.Regexp
	versionLikeRegex *regexp.Regexp
	sectionRegex     *regexp.Regexp
	placeholderRegex *regexp.Regexp
}

// NewSanitizer 初始化高精度脱敏规则器并预编译所有正则
func NewSanitizer() *Sanitizer {
	s := &Sanitizer{
		sessions:   make(map[string]*SessionVault),
		defaultTTL: 30 * time.Minute,
		// make(chan struct{}): 空结构体通道，不占用任何内存空间，专门用于广播协程退出信号
		stopCh:     make(chan struct{}),

		// regexp.MustCompile: 编译正则表达式；若正则语法不合法会直接 panic（适合在系统启动初始化时使用）
		// 匹配标准 IPv4 地址：4 个 0-255 的十进制数，用点分隔，两端带单词边界 \b 防止误伤
		ipv4Regex: regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b`),
		// 匹配标准 IPv6 地址（含缩写与全格式）
		ipv6Regex: regexp.MustCompile(`(?i)\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b|\bfe80:[0-9a-f:]+\b`),
		// 匹配 HTTP Bearer 协议头携带的 Token（保留 Bearer 前缀）
		bearerRegex: regexp.MustCompile(`(?i)(Bearer\s+)([a-zA-Z0-9_\-\.]{16,})`),
		// 匹配 AWS 云厂商 Access Key ID (以 AKIA 开头的 20 位字符)
		awsKeyRegex: regexp.MustCompile(`\b(AKIA[0-9A-Z]{16})\b`),
		// 匹配常见平台 API Key / Token (如 OpenAI 的 sk-..., GitHub 的 ghp_...)
		apiKeyRegex: regexp.MustCompile(`\b((?:sk|ghp|gho|pat|xoxb|xoxp|live)_[a-zA-Z0-9_\-]{16,}|sk-[a-zA-Z0-9_\-]{20,})\b`),
		// 匹配标准 JWT Token (以 eyJ 开头、用点号连接的三段 base64 字符串)
		jwtRegex: regexp.MustCompile(`\b(eyJ[a-zA-Z0-9_\-]{10,}\.eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]+)\b`),
		// 匹配配置中的 password/passwd/secret/token 键值对
		pwdRegex: regexp.MustCompile(`(?i)(password|passwd|secret|token|api_key|access_key)\s*[:=]\s*['"]?([^'"\s,;{}]+)['"]?`),
		// 排除版本号 (如 2.0.15.8-release, v1.2.3.4，防止将软件版本误判为内网 IP)
		versionLikeRegex: regexp.MustCompile(`(?i)\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)-(?:release|alpha|beta|rc|snapshot|patch|[a-z]+)\b`),
		// 排除节编号 (如 第 3.1.2.4 节)
		sectionRegex: regexp.MustCompile(`第\s*(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\s*[节章条款]`),
		// 识别已存在占位符（用于防碰撞转义与大小写容错还原）
		placeholderRegex: regexp.MustCompile(`(?i)__(?:IP|TOKEN|SECRET)_\d+__|{{(?:V_IP|API_TOKEN|SECRET_VAL)_\d+}}`),
	}

	// 启动后台 TTL 清理协程 (Goroutine)
	go s.startCleaner()

	return s
}

// startCleaner 后台定时清理过期会话的守护协程
func (s *Sanitizer) startCleaner() {
	// time.NewTicker: 周期性定时器，每隔 500ms 向 ticker.C 发送一个时间事件
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop() // 函数退出时停止定时器，释放 OS 计时器资源

	for {
		// select: Go 核心并发控制语句，同时监听多个通道事件，哪个就绪就执行哪个分支
		select {
		case <-ticker.C:
			// 定时周期到达：加写锁遍历所有会话，淘汰超时未活跃的金库
			s.mu.Lock()
			for id, vault := range s.sessions {
				if vault.isExpired() {
					// delete(map, key): Go 内置删除 map 键值对的方法
					delete(s.sessions, id)
				}
			}
			s.mu.Unlock()
		case <-s.stopCh:
			// 接收到关闭信号，退出协程循环，防止 goroutine 泄露
			return
		}
	}
}

// Close 停止后台清理协程
func (s *Sanitizer) Close() {
	// close(channel): 关闭通道，所有正在等待 <-s.stopCh 的分支会立即收到通知
	close(s.stopCh)
}

// SetSessionTTL 设置指定会话的自定义存活时间
func (s *Sanitizer) SetSessionTTL(sessionID string, ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	vault, exists := s.sessions[sessionID]
	if exists {
		vault.mu.Lock()
		vault.ttl = ttl
		vault.mu.Unlock()
	} else {
		vault = newSessionVault(ttl)
		s.sessions[sessionID] = vault
	}
}

// getOrCreateVault 获取或创建指定 sessionID 的金库（线程安全且自动执行滑动续期）
func (s *Sanitizer) getOrCreateVault(sessionID string) *SessionVault {
	s.mu.Lock()
	defer s.mu.Unlock()

	vault, exists := s.sessions[sessionID]
	if exists {
		vault.mu.Lock()
		if vault.isExpiredLocked() {
			vault.mu.Unlock()
			delete(s.sessions, sessionID)
			exists = false
		} else {
			// 每次命中会话，刷新最后访问时间，延长其在内存中的有效期 (滑动窗口)
			vault.lastAccess = time.Now()
			vault.mu.Unlock()
		}
	}

	if !exists {
		vault = newSessionVault(s.defaultTTL)
		s.sessions[sessionID] = vault
	}
	return vault
}

// isIgnoredIP 检查是否为无需脱敏的回环地址、全零地址、广播地址或标准掩码 (TC-FP-02)
// 原因：127.0.0.1 (本地回环) 或 0.0.0.0 (监听全网卡) 是标准系统配置，脱敏反而会破坏大模型的诊断上下文
func isIgnoredIP(ipStr string) bool {
	// net.ParseIP: Go 标准网络库函数，将点分十进制或十六进制字符串解析为 16 字节的 net.IP 对象
	// 若不是合法的 IP 格式，则返回 nil
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return true
	}
	// ip.IsLoopback: 检查是否为 127.0.0.0/8 (IPv4) 或 ::1 (IPv6)
	// ip.IsUnspecified: 检查是否为全零通配地址 0.0.0.0 (IPv4) 或 :: (IPv6)
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	// 广播地址与常见子网掩码白名单（这些是公开通用网络元数据，不属于内网机密资产）
	switch ipStr {
	case "255.255.255.255", "255.255.255.0", "255.255.0.0", "255.0.0.0":
		return true
	}
	return false
}

// Sanitize 将原始文本中的敏感信息替换为安全占位符，并在 Vault 中记录反向索引
// 返回值：(脱敏后的安全文本, 本次新增脱敏的敏感实体数量)
func (s *Sanitizer) Sanitize(sessionID, text string) (string, int) {
	vault := s.getOrCreateVault(sessionID)
	// vault.mu.Lock(): 修改会话内的映射表必须加互斥写锁，保证并发安全
	vault.mu.Lock()
	defer vault.mu.Unlock()

	maskedCount := 0
	result := text

	// 0. TC-ERR-03: 防伪造占位符注入碰撞
	// 场景：如果黑客故意在原始日志里注入类似 "__IP_1__" 的字符串，试图在反脱敏时窃取别人的实际 IP
	// 做法：先对原始文本中已存在的占位符进行哨兵标记转义，脱敏流程结束后在还原阶段再解除转义
	result = regexp.MustCompile(`(?i)__(IP|TOKEN|SECRET)_(\d+)__`).ReplaceAllString(result, "%%ESCAPED_PH_${1}_${2}%%")

	// 预提取防误杀区间：提取软件版本号 (如 2.0.15.8-release) 与章节编号 (如 第 3.1.2.4 节) 的起止字节下标
	// regexp.FindAllStringIndex: 返回所有匹配项在原字符串中的起始和结束下标切片 [][2]int (如 [[0, 5], [10, 16]])
	var skipSpans [][2]int
	for _, match := range s.versionLikeRegex.FindAllStringIndex(result, -1) {
		skipSpans = append(skipSpans, [2]int{match[0], match[1]})
	}
	for _, match := range s.sectionRegex.FindAllStringIndex(result, -1) {
		skipSpans = append(skipSpans, [2]int{match[0], match[1]})
	}

	// 闭包函数：判断给定的起止下标是否完全落在防误杀区间内
	inSkipSpan := func(start, end int) bool {
		for _, span := range skipSpans {
			if start >= span[0] && end <= span[1] {
				return true
			}
		}
		return false
	}

	// 1. 脱敏密码键值对配置 (如 password="my_secret_123", token=abc)
	// regexp.ReplaceAllStringFunc: 使用闭包回调函数对每一个正则匹配到的子串进行动态计算与替换
	result = s.pwdRegex.ReplaceAllStringFunc(result, func(match string) string {
		// FindStringSubmatch: 提取正则捕获组 (Capture Groups)
		// parts[0] 为整个匹配项，parts[1] 为键名 (password)，parts[2] 为具体的密码明文
		parts := s.pwdRegex.FindStringSubmatch(match)
		if len(parts) >= 3 {
			val := parts[2]
			if val == "" || strings.HasPrefix(val, "__") || strings.HasPrefix(val, "{{") {
				return match
			}
			// 过滤非密码普通文件路径与单词（避免把配置文件路径如 /etc/nginx/conf.d 误当密码）
			if strings.HasPrefix(val, "/") || strings.Contains(val, " ") {
				return match
			}

			placeholder, exists := vault.forwardMap[val]
			if !exists {
				vault.tokenCounter++
				placeholder = fmt.Sprintf("__TOKEN_%d__", vault.tokenCounter)
				vault.forwardMap[val] = placeholder
				// 记录反向还原索引（支持全大写容错以及大模型习惯用的 {{SECRET_VAL_1}} 模板格式）
				vault.backwardMap[strings.ToUpper(placeholder)] = val
				vault.backwardMap[fmt.Sprintf("{{SECRET_VAL_%d}}", vault.tokenCounter)] = val
				maskedCount++
			}
			// strings.Replace(s, old, new, n): 将 match 中的明文 val 替换为占位符 placeholder，替换次数为 1
			return strings.Replace(match, val, placeholder, 1)
		}
		return match
	})

	// 2. 脱敏 Bearer Token（TC-FUNC-02：保留 Bearer 协议前缀，只脱敏后面的具体 token 字符串）
	result = s.bearerRegex.ReplaceAllStringFunc(result, func(match string) string {
		sub := s.bearerRegex.FindStringSubmatch(match)
		if len(sub) >= 3 {
			prefix := sub[1] // 例如 "Bearer "
			token := sub[2]  // 例如实际的 JWT 或秘钥字符串
			placeholder, exists := vault.forwardMap[token]
			if !exists {
				vault.tokenCounter++
				placeholder = fmt.Sprintf("__TOKEN_%d__", vault.tokenCounter)
				vault.forwardMap[token] = placeholder
				vault.backwardMap[strings.ToUpper(placeholder)] = token
				vault.backwardMap[fmt.Sprintf("{{API_TOKEN_%d}}", vault.tokenCounter)] = token
				maskedCount++
			}
			return prefix + placeholder
		}
		return match
	})

	// 3. 脱敏 AWS AKIA / API Key / JWT Token
	tokenizeRegexes := []*regexp.Regexp{s.awsKeyRegex, s.jwtRegex, s.apiKeyRegex}
	for _, reg := range tokenizeRegexes {
		result = reg.ReplaceAllStringFunc(result, func(token string) string {
			placeholder, exists := vault.forwardMap[token]
			if !exists {
				vault.tokenCounter++
				placeholder = fmt.Sprintf("__TOKEN_%d__", vault.tokenCounter)
				vault.forwardMap[token] = placeholder
				vault.backwardMap[strings.ToUpper(placeholder)] = token
				vault.backwardMap[fmt.Sprintf("{{API_TOKEN_%d}}", vault.tokenCounter)] = token
				maskedCount++
			}
			return placeholder
		})
	}

	// 4. 脱敏 IPv6 地址 (TC-FUNC-01)
	result = s.ipv6Regex.ReplaceAllStringFunc(result, func(ipv6Candidate string) string {
		parsed := net.ParseIP(ipv6Candidate)
		// 校验确实是 IPv6 且不能被解析为 IPv4
		if parsed == nil || parsed.To4() != nil {
			return ipv6Candidate
		}
		if isIgnoredIP(ipv6Candidate) {
			return ipv6Candidate
		}
		placeholder, exists := vault.forwardMap[ipv6Candidate]
		if !exists {
			vault.ipCounter++
			placeholder = fmt.Sprintf("__IP_%d__", vault.ipCounter)
			vault.forwardMap[ipv6Candidate] = placeholder
			vault.backwardMap[strings.ToUpper(placeholder)] = ipv6Candidate
			vault.backwardMap[fmt.Sprintf("{{V_IP_%d}}", vault.ipCounter)] = ipv6Candidate
			maskedCount++
		}
		return placeholder
	})

	// 5. 脱敏 IPv4 地址（排除白名单地址与版本号/节号等误杀项）
	// 使用 strings.Builder 配合下标重构文本，避免反复使用字符串拼接产生大量临时垃圾对象
	matches := s.ipv4Regex.FindAllStringIndex(result, -1)
	if len(matches) > 0 {
		var buf strings.Builder
		lastIdx := 0
		for _, m := range matches {
			start, end := m[0], m[1]
			ipStr := result[start:end]

			// 将上一个匹配项结束位置到当前匹配项开始位置之间的普通文本写入缓冲区
			buf.WriteString(result[lastIdx:start])
			lastIdx = end

			// 检查是否在版本号误杀区间中，或者属于 127.0.0.1 等回环白名单
			if inSkipSpan(start, end) || isIgnoredIP(ipStr) {
				buf.WriteString(ipStr)
				continue
			}

			// 检查前置字符是否为 'v' 或 'V' (例如 v1.2.3.4，属于软件版本标识而非 IP)
			if start > 0 && (result[start-1] == 'v' || result[start-1] == 'V') {
				buf.WriteString(ipStr)
				continue
			}

			placeholder, exists := vault.forwardMap[ipStr]
			if !exists {
				vault.ipCounter++
				placeholder = fmt.Sprintf("__IP_%d__", vault.ipCounter)
				vault.forwardMap[ipStr] = placeholder
				vault.backwardMap[strings.ToUpper(placeholder)] = ipStr
				vault.backwardMap[fmt.Sprintf("{{V_IP_%d}}", vault.ipCounter)] = ipStr
				maskedCount++
			}
			buf.WriteString(placeholder)
		}
		// 写入末尾剩余的文本
		buf.WriteString(result[lastIdx:])
		result = buf.String()
	}

	return result, maskedCount
}

// Desanitize 将文本中的占位符反向替换为真实值
// 关键设计：单遍正则扫描 + 字典映射，彻底杜绝先换 __IP_1__ 导致把 __IP_10__ 误破坏的替换顺序碰撞问题！
func (s *Sanitizer) Desanitize(sessionID, text string) string {
	s.mu.RLock()
	vault, exists := s.sessions[sessionID]
	if exists && vault.isExpired() {
		exists = false
	}
	s.mu.RUnlock()

	if !exists {
		// 未找到会话或已过期，将原文本中的转义保护符还原后安全返回
		return regexp.MustCompile(`%%ESCAPED_PH_(IP|TOKEN|SECRET)_(\d+)%%`).ReplaceAllString(text, "__${1}_${2}__")
	}

	// 命中有效会话，刷新最后访问时间戳（滑动续期）
	vault.mu.Lock()
	vault.lastAccess = time.Now()
	vault.mu.Unlock()

	// 加读锁并发安全地查询反向映射字典
	vault.mu.RLock()
	defer vault.mu.RUnlock()

	// placeholderRegex 匹配如 __IP_1__, __TOKEN_1__, {{V_IP_1}} 以及大小写变体
	result := s.placeholderRegex.ReplaceAllStringFunc(text, func(match string) string {
		// strings.ToUpper: 统一转为大写后再查字典，实现对大模型偶尔生成小写占位符（如 __ip_1__）的容错
		normalized := strings.ToUpper(match)
		if original, found := vault.backwardMap[normalized]; found {
			return original
		}
		// 未命中的未知占位符原样保留，不报错不崩溃
		return match
	})

	// 解除阶段 0 预处理的原始伪造占位符转义 (TC-ERR-03)
	unescRegex := regexp.MustCompile(`%%ESCAPED_PH_(IP|TOKEN|SECRET)_(\d+)%%`)
	result = unescRegex.ReplaceAllString(result, "__${1}_${2}__")

	return result
}

// DestroySession 显式主动销毁会话对应的映射表，释放内存并保障销毁后凭据无法再被逆向推导
func (s *Sanitizer) DestroySession(sessionID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, sessionID)
}

// -------------------------------------------------------------
// StreamDesanitizer: 支持流式响应跨 Chunk 截断缓冲还原器 (TC-ERR-01)
// -------------------------------------------------------------
// 痛点背景：现代大模型（LLM）通常以 Server-Sent Events (SSE) 流式返回文本，网络 Chunk 的切分是随机的。
// 例如占位符 "__IP_1__" 可能会被切分成两个包：
// Chunk 1: "正在排障目标主机 __IP_"
// Chunk 2: "1__ 状态正常"
// 如果直接对 Chunk 1 反脱敏，由于 "__IP_" 不是完整占位符，反向映射会失败！
// StreamDesanitizer 通过滑动窗口缓冲区暂存未闭合占位符，解决了跨 Chunk 截断的难题。
type StreamDesanitizer struct {
	sanitizer *Sanitizer
	sessionID string
	buffer    string // 滑动窗口暂存缓冲区
}

// NewStreamDesanitizer 初始化流式反脱敏滑动窗口
func (s *Sanitizer) NewStreamDesanitizer(sessionID string) *StreamDesanitizer {
	return &StreamDesanitizer{
		sanitizer: s,
		sessionID: sessionID,
		buffer:    "",
	}
}

// Feed 接收一个到达的 Chunk，计算安全切割点，并返回可安全输出的还原字符串
func (sd *StreamDesanitizer) Feed(chunk string) string {
	sd.buffer += chunk

	cutPos := len(sd.buffer)

	// 检查末尾是否含有半截未闭合占位符：
	// 1. 如果 "__" 在当前缓冲区出现奇数次，说明末尾有未闭合的占位符前导 "__"
	// strings.Count(s, substr): 计算子串 substr 在 s 中不重叠出现的次数
	if strings.Count(sd.buffer, "__")%2 != 0 {
		// strings.LastIndex: 返回子串最后一次出现的起始字节位置
		cutPos = strings.LastIndex(sd.buffer, "__")
	} else if strings.HasSuffix(sd.buffer, "_") && !strings.HasSuffix(sd.buffer, "__") {
		// strings.HasSuffix: 检查字符串是否以指定后缀结尾
		// 尾部恰好是一个单个下划线，可能是 "__" 的前半截，后退 1 位暂存
		cutPos = len(sd.buffer) - 1
	} else if strings.Count(sd.buffer, "{{") > strings.Count(sd.buffer, "}}") {
		// 未闭合的 Mustache 模板语法 "{{"
		cutPos = strings.LastIndex(sd.buffer, "{{")
	} else if strings.HasSuffix(sd.buffer, "{") && !strings.HasSuffix(sd.buffer, "{{") {
		cutPos = len(sd.buffer) - 1
	}

	// 如果切割位置 <= 0，说明整个缓冲区的内容全都是未闭合占位符的一部分，暂不输出任何字符，等待后续 Chunk
	if cutPos <= 0 {
		return ""
	}

	// 切片操作：safePrefix 可以安全反脱敏输出，buffer 保留未闭合的尾巴
	safePrefix := sd.buffer[:cutPos]
	sd.buffer = sd.buffer[cutPos:]

	return sd.sanitizer.Desanitize(sd.sessionID, safePrefix)
}

// Flush 结束流时，刷新并输出缓冲区中残留的所有内容
func (sd *StreamDesanitizer) Flush() string {
	if sd.buffer == "" {
		return ""
	}
	out := sd.sanitizer.Desanitize(sd.sessionID, sd.buffer)
	sd.buffer = ""
	return out
}
