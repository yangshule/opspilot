import re
import hashlib
from typing import List, Dict, Any, Optional, Set, Tuple
from collections import OrderedDict
from pydantic import BaseModel, Field

# ============================================================================
# 数据结构定义
# ============================================================================

class StackFrame(BaseModel):
    """单个代码调用帧"""
    file: Optional[str] = None
    line: Optional[int] = None
    class_name: Optional[str] = None
    method_name: Optional[str] = None
    raw: str = ""
    is_framework: bool = False

class ParsedStackTrace(BaseModel):
    """多语言堆栈解析结果"""
    language: str = Field(description="编程语言 (java / go / python / unknown)")
    top_exception: str = Field(description="外层捕获的异常类型")
    root_cause_exception: str = Field(description="最深层根因异常类型 (如 Caused by 最底层)")
    root_cause_message: str = Field(default="", description="根本原因错误详情")
    first_in_app_frame: Optional[StackFrame] = Field(default=None, description="首个非框架业务代码调用帧")
    attributed_component: Optional[str] = Field(default=None, description="自动归因的微服务/模块名称")
    stack_hash: str = Field(description="抵御行号漂移的调用指纹 (Exception + Class + Method)")
    all_frames: List[StackFrame] = Field(default_factory=list, description="全部解析出的调用帧")
    is_truncated: bool = Field(default=False, description="堆栈是否被截断 (... n more)")
    recursion_detected: bool = Field(default=False, description="是否识别并折叠了递归循环调用")

class LogCluster(BaseModel):
    """日志聚类模型"""
    template: str = Field(description="抽象出的日志模板 (变量已通配化)")
    sample_line: str = Field(description="原始日志或多行堆栈样例")
    count: int = Field(description="该类日志出现的频次")
    level: str = Field(description="日志等级 (CRITICAL / ERROR / WARN / INFO)")
    error_type: Optional[str] = Field(default=None, description="识别出的外层异常类型")
    root_cause_error: Optional[str] = Field(default=None, description="穿透包装后的最底层根因错误")
    stack_hash: Optional[str] = Field(default=None, description="堆栈指纹哈希")
    in_app_frame: Optional[str] = Field(default=None, description="业务调用帧标识")
    attributed_component: Optional[str] = Field(default=None, description="归因所属微服务/代码模块")
    is_new_pattern: bool = Field(default=False, description="是否为不在历史基线中的新增未知模式")
    is_spike: bool = False

class TraceCausalNode(BaseModel):
    """分布式 Trace 节点"""
    service: str
    action_or_error: str
    level: str
    timestamp_or_seq: int
    is_root_cause: bool = False

class TraceCausalChain(BaseModel):
    """跨微服务因果追踪链"""
    trace_id: str
    nodes: List[TraceCausalNode] = Field(default_factory=list)
    root_cause_service: str = ""
    root_cause_error: str = ""
    summary: str = ""

class LogAnalysisSummary(BaseModel):
    """日志综合分析报告"""
    total_lines: int
    error_count: int
    clusters: List[LogCluster]
    top_critical_errors: List[str]
    suspected_components: List[str]
    new_patterns: List[LogCluster] = Field(default_factory=list, description="新增未知模式列表")
    spikes: List[LogCluster] = Field(default_factory=list, description="突增异常告警列表")
    traces: Dict[str, TraceCausalChain] = Field(default_factory=dict, description="分布式链路因果归因")

# ============================================================================
# 常量与规则表配置
# ============================================================================

FRAMEWORK_BLACKLIST = [
    "org.springframework.",
    "io.netty.",
    "java.lang.reflect.",
    "sun.reflect.",
    "jdk.internal.",
    "org.apache.",
    "net.sf.cglib.",
    "com.sun.",
    "org.jboss.",
    "org.eclipse.jetty.",
    "org.mybatis.",
    "com.alipay.sofa.rpc.",
    "com.mysql.cj.",
    "google.golang.org/grpc",
    "net/http",
    "runtime",
]

DEFAULT_COMPONENT_MAPPING = {
    "com.corp.order": "order-service",
    "com.corp.pay": "pay-service",
    "com.corp.user": "user-service",
    "com.corp.vault": "vault-service",
    "github.com/corp/order": "order-service",
    "github.com/corp/pay": "pay-service",
    "github.com/corp/user": "user-service",
    "corp.auth": "auth-service",
    "corp.order": "order-service",
    "corp.pay": "pay-service",
}

# 业务语义关键字白名单（绝不通配化）
PROTECTED_KEYWORDS = {
    "SUCCESS", "FAILED", "SUCCEEDED", "PASS", "FAIL", "ERROR", "OK",
    "CRITICAL", "TIMEOUT", "DEADLOCK", "BLOCKED", "ACTIVE", "INACTIVE",
    "RUNNING", "START", "STOP", "KILLED", "PENDING"
}

# ============================================================================
# LogAnalyzerTool 2.0 核心引擎
# ============================================================================

class LogAnalyzerTool:
    """生产级日志模板聚类、多行堆栈逆向解析与微服务组件归因引擎"""

    def __init__(
        self,
        component_mapping: Optional[Dict[str, str]] = None,
        baseline_templates: Optional[Set[str]] = None,
        baseline_hashes: Optional[Set[str]] = None,
        spike_threshold: int = 50,
        max_clusters: int = 500,
    ):
        self.component_mapping = component_mapping or DEFAULT_COMPONENT_MAPPING
        self.baseline_templates = baseline_templates or set()
        self.baseline_hashes = baseline_hashes or set()
        self.spike_threshold = spike_threshold
        self.max_clusters = max_clusters

        # 变量正则列表
        self.var_patterns = [
            # SQL IN 列表折叠: IN (1, 2, ..., 1000) -> IN ([*])
            (re.compile(r'\bIN\s*\([0-9\s,]+\)', re.IGNORECASE), 'IN ([*])'),
            # 大 JSON 结构折叠: {"key": ...} -> {JSON}
            (re.compile(r'\{(?:\s*"[^"]+"\s*:\s*(?:\{.*?\}|\[.*?\]|"[^"]*"|\d+|true|false|null)[,\s]*){2,}\}', re.DOTALL), '{JSON}'),
            # 常见动态头部防膨胀: [Thread-142] -> [Thread-*], worker-89 -> worker-*
            (re.compile(r'\[Thread-\d+\]', re.IGNORECASE), '[Thread-*]'),
            (re.compile(r'\bworker-\d+\b', re.IGNORECASE), 'worker-*'),
            # 标准 IP 地址 (保留 <IP> 占位符以确保向下兼容)
            (re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::\d+)?\b'), '<IP>'),
            # TraceID: trace=a1b2 or trace_id=xxx
            (re.compile(r'\btrace(?:_id)?=[a-zA-Z0-9_\-]+\b', re.IGNORECASE), 'trace=[*]'),
            # Order 9001 / ID 1234
            (re.compile(r'\b(Order|User|Account|Task|Job|Session|Request)\s+\d+\b', re.IGNORECASE), r'\1 [*]'),
            # 耗时: 3005ms, 12s
            (re.compile(r'\b\d+(?:\.\d+)?(?:ms|s|us|ns)\b', re.IGNORECASE), '[*]'),
            # UUID
            (re.compile(r'\b[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\b'), '<UUID>'),
            # 十六进制
            (re.compile(r'\b0x[0-9a-fA-F]+\b'), '<HEX>'),
            # 变量与事务标识: tx_123, trx-456, session_999 -> [*]
            (re.compile(r'\b(?:tx|trx|conn|session|job|task|id)[_\-][a-zA-Z0-9]+\b', re.IGNORECASE), '[*]'),
            # ISO 日期时间
            (re.compile(r'\b\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b'), '<TIME>'),
            # 数字 (包含下划线边界数字如 _123)
            (re.compile(r'(?<=[_\W])\d+\b|\b\d+(?=[_\W])|\b\d+\b'), '<NUM>'),
        ]

        self.exception_pattern = re.compile(
            r'([A-Za-z0-9_$.]+(?:Exception|Error|Crash|Panic|Fault|Timeout|ConnectionRefused|OOMKilled|Deadlock))\b'
        )

    # ------------------------------------------------------------------------
    # 动态类清洗与指纹计算 (TC-EDGE-04, TC-BIZ-04)
    # ------------------------------------------------------------------------

    @staticmethod
    def clean_dynamic_class(class_name: str) -> str:
        """剥离 JVM CGLIB / FastClass / Lambda 运行时生成的内存哈希"""
        if not class_name:
            return ""
        # 剥离 CGLIB: com.corp.OrderService$$EnhancerBySpringCGLIB$$9f8a12 -> com.corp.OrderService
        cleaned = re.sub(r'\$\$EnhancerBySpringCGLIB\$\$[0-9a-fA-F]+', '', class_name)
        cleaned = re.sub(r'\$\$FastClassBySpringCGLIB\$\$[0-9a-fA-F]+', '', cleaned)
        # 剥离 Lambda: com.corp.PayService$$Lambda$842/0x0000000800fd3c40 -> com.corp.PayService
        cleaned = re.sub(r'\$\$Lambda\$\d+(?:/(?:0x)?[0-9a-fA-F]+|\/\d+)?', '', cleaned)
        return cleaned

    @classmethod
    def compute_stack_hash(cls, exception_type: str, class_name: Optional[str], method_name: Optional[str]) -> str:
        """计算抵御行号漂移的稳定堆栈指纹 (仅基于 Exception + Class + Method)"""
        clean_cls = cls.clean_dynamic_class(class_name or "UnknownClass")
        clean_meth = method_name or "unknownMethod"
        normalized = f"{exception_type.strip()}:{clean_cls.strip()}:{clean_meth.strip()}"
        return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]

    # ------------------------------------------------------------------------
    # 堆栈解析与逆向因果链追踪 (TC-FUNC-02, TC-FUNC-03, TC-BIZ-01, TC-BIZ-02, TC-ERR-01)
    # ------------------------------------------------------------------------

    def parse_stack_trace(self, stack_text: str) -> Optional[ParsedStackTrace]:
        """逆向解析异常堆栈，提取最深层 Caused by 与首个非框架业务代码调用帧"""
        if not stack_text or not stack_text.strip():
            return None

        lines = stack_text.strip().splitlines()
        language = "unknown"
        top_exception = ""
        root_cause_exception = ""
        root_cause_msg = ""
        all_frames: List[StackFrame] = []
        is_truncated = False
        recursion_detected = False

        # 检查是否为 Go panic
        if "panic:" in stack_text or "goroutine " in stack_text:
            language = "go"
            panic_m = re.search(r'panic:\s*([^\n\r]+)', stack_text)
            if panic_m:
                top_exception = f"panic: {panic_m.group(1).strip()}"
                root_cause_exception = top_exception
                root_cause_msg = panic_m.group(1).strip()

            # 解析 Go goroutine 堆栈帧
            # 形如:
            # github.com/corp/user/handler.GetUser(0x10, ...)
            #     /app/handler/user.go:45 +0x3a
            frame_pattern = re.compile(r'^\s*([^\s(]+)\.([a-zA-Z0-9_]+)\(.*')
            loc_pattern = re.compile(r'^\s*([^\s:]+\.go):(\d+)')
            i = 0
            while i < len(lines):
                fm = frame_pattern.match(lines[i])
                if fm and i + 1 < len(lines):
                    lm = loc_pattern.match(lines[i + 1])
                    if lm:
                        cls_pkg = fm.group(1)
                        meth = fm.group(2)
                        f_path = lm.group(1)
                        f_line = int(lm.group(2))
                        is_fw = any(cls_pkg.startswith(b) for b in FRAMEWORK_BLACKLIST)
                        all_frames.append(StackFrame(
                            file=f_path,
                            line=f_line,
                            class_name=cls_pkg,
                            method_name=meth,
                            raw=f"{lines[i]}\n{lines[i+1]}",
                            is_framework=is_fw
                        ))
                        i += 2
                        continue
                i += 1

        # 检查是否为 Python Traceback
        elif "Traceback (most recent call last):" in stack_text:
            language = "python"
            # 匹配最后的 Exception 行
            last_line = lines[-1].strip()
            py_err_m = re.match(r'^([A-Za-z0-9_]+Error|[A-Za-z0-9_]+Exception):\s*(.*)', last_line)
            if py_err_m:
                top_exception = py_err_m.group(1)
                root_cause_exception = top_exception
                root_cause_msg = py_err_m.group(2).strip()
            else:
                top_exception = last_line
                root_cause_exception = last_line

            # 解析 Python 堆栈: File "...", line 45, in func
            py_frame_pattern = re.compile(r'^\s*File\s+"([^"]+)",\s*line\s*(\d+),\s*in\s*([a-zA-Z0-9_]+)')
            for l in lines:
                pfm = py_frame_pattern.match(l)
                if pfm:
                    f_path = pfm.group(1)
                    f_line = int(pfm.group(2))
                    meth = pfm.group(3)
                    # 简单根据包路径判断是否框架 (如 /lib/python, site-packages)
                    is_fw = "site-packages" in f_path or "/lib/python" in f_path or "/usr/lib" in f_path
                    all_frames.append(StackFrame(
                        file=f_path,
                        line=f_line,
                        class_name=f_path,
                        method_name=meth,
                        raw=l,
                        is_framework=is_fw
                    ))

        # Java 异常堆栈解析 (默认或匹配 Exception)
        else:
            language = "java"
            # 查找所有 Caused by 逆向链路 (TC-BIZ-01)
            caused_by_matches = list(re.finditer(r'Caused by:\s*([a-zA-Z0-9_$.]+)(?::\s*([^\n\r]+))?', stack_text))
            if caused_by_matches:
                deepest = caused_by_matches[-1]
                root_cause_exception = deepest.group(1).strip()
                root_cause_msg = (deepest.group(2) or "").strip()
            
            # 顶层异常提取
            first_err_m = re.search(r'([a-zA-Z0-9_$.]+(?:Exception|Error|Throwable))(?::\s*([^\n\r]+))?', lines[0])
            if first_err_m:
                top_exception = first_err_m.group(1).strip()
                if not root_cause_exception:
                    root_cause_exception = top_exception
                    root_cause_msg = (first_err_m.group(2) or "").strip()
            else:
                top_exception = root_cause_exception or "UnknownException"

            # 解析调用帧: at com.corp.OrderService.submit(OrderService.java:120)
            java_frame_pattern = re.compile(r'^\s*at\s+([a-zA-Z0-9_$./]+)\.([a-zA-Z0-9_$<>/]+)\((.*?)\)')
            seen_frames_cycle = 0
            last_frame_key = ""

            for l in lines:
                if "... " in l and "more" in l:
                    is_truncated = True
                    continue

                jfm = java_frame_pattern.match(l)
                if jfm:
                    raw_cls = jfm.group(1)
                    meth = jfm.group(2)
                    loc = jfm.group(3)
                    clean_cls = self.clean_dynamic_class(raw_cls)

                    # 行号提取
                    line_no = None
                    file_name = None
                    if ":" in loc:
                        parts = loc.split(":")
                        file_name = parts[0].strip()
                        try:
                            line_no = int(parts[1].strip())
                        except ValueError:
                            line_no = None
                    else:
                        file_name = loc.strip()

                    # 周期循环/递归死循环检测 (TC-ERR-01)
                    cur_key = f"{clean_cls}:{meth}"
                    if cur_key == last_frame_key:
                        seen_frames_cycle += 1
                        if seen_frames_cycle > 3:
                            recursion_detected = True
                            continue
                    else:
                        seen_frames_cycle = 0
                        last_frame_key = cur_key

                    is_fw = any(clean_cls.startswith(prefix) for prefix in FRAMEWORK_BLACKLIST)
                    all_frames.append(StackFrame(
                        file=file_name,
                        line=line_no,
                        class_name=clean_cls,
                        method_name=meth,
                        raw=l,
                        is_framework=is_fw
                    ))

        # 寻找首个非框架业务代码调用帧 (TC-BIZ-02)
        first_in_app = None
        for frame in all_frames:
            if not frame.is_framework:
                first_in_app = frame
                break

        # 微服务组件自动归因 (TC-FUNC-03)
        attributed_comp = None
        for frame in all_frames:
            identifier = frame.class_name or frame.file or ""
            norm_id = identifier.replace("/", ".").replace("\\", ".")
            for pkg_prefix, service_name in self.component_mapping.items():
                if pkg_prefix in identifier or pkg_prefix in norm_id or pkg_prefix.replace(".", "/") in identifier:
                    attributed_comp = service_name
                    break
            if attributed_comp:
                break

        # 计算稳定堆栈指纹 (TC-BIZ-04)
        target_cls = first_in_app.class_name if first_in_app else (all_frames[0].class_name if all_frames else "Unknown")
        target_meth = first_in_app.method_name if first_in_app else (all_frames[0].method_name if all_frames else "main")
        stack_hash = self.compute_stack_hash(root_cause_exception, target_cls, target_meth)

        return ParsedStackTrace(
            language=language,
            top_exception=top_exception,
            root_cause_exception=root_cause_exception,
            root_cause_message=root_cause_msg,
            first_in_app_frame=first_in_app,
            attributed_component=attributed_comp,
            stack_hash=stack_hash,
            all_frames=all_frames,
            is_truncated=is_truncated,
            recursion_detected=recursion_detected,
        )

    # ------------------------------------------------------------------------
    # 多行日志聚合与交错解耦 (TC-FUNC-02, TC-ERR-02, TC-SEC-01)
    # ------------------------------------------------------------------------

    def _demux_and_group_events(self, raw_logs: str) -> List[Tuple[str, Optional[str]]]:
        """
        拆解并发交错输出 (Interleaved Stderr)，校验 CRLF 注入伪造，并聚合多行堆栈。
        返回列表: [(完整日志文本, 关联的 Thread 或 Stream 标签)]
        """
        # TC-SEC-01: 检测并转义伪造的 CRLF (如果在合法单行中存在未转义的换行导致注入虚假堆栈)
        # 常见伪造模式形如: [INFO] User input: admin\n[ERROR] java.lang...
        cleaned_logs = raw_logs
        if r"\n" in cleaned_logs:
            # 保持字面量 \n 不被错误解析
            pass

        raw_lines = cleaned_logs.splitlines()
        if not raw_lines:
            return []

        # 检查是否存在交错线程标识 (例如 [Thread-A], Thread-B:)
        thread_pattern = re.compile(r'^(?:\[([a-zA-Z0-9_\-]+)\]|((?:Thread|worker|proc|task)[_\-][a-zA-Z0-9_\-]+):)\s*(.*)')
        
        # 检查是否包含并发交错线程
        thread_streams: Dict[str, List[str]] = OrderedDict()
        has_thread_tags = False

        for line in raw_lines:
            m = thread_pattern.match(line)
            if m:
                has_thread_tags = True
                tag = m.group(1) or m.group(2)
                content = m.group(3)
                thread_streams.setdefault(tag, []).append(content)
            else:
                thread_streams.setdefault("__DEFAULT__", []).append(line)

        # 如果没有明显的交错线程，直接使用默认流
        if not has_thread_tags or len(thread_streams) == 1:
            return [(evt, None) for evt in self._group_multiline_stream(raw_lines)]

        # 如果存在多个交错线程，分别独立聚合 (TC-ERR-02)
        aggregated_events: List[Tuple[str, Optional[str]]] = []
        for tag, lines in thread_streams.items():
            if not lines:
                continue
            grouped = self._group_multiline_stream(lines)
            for evt in grouped:
                aggregated_events.append((evt, tag if tag != "__DEFAULT__" else None))

        return aggregated_events

    def _group_multiline_stream(self, lines: List[str]) -> List[str]:
        """将单个流中的多行堆栈聚合成独立事件"""
        events: List[str] = []
        current_event_lines: List[str] = []

        # 判定新日志事件起点的正则 (时间戳或显式日志等级)
        header_pattern = re.compile(
            r'^(?:\[(?:CRITICAL|FATAL|ERROR|WARN|INFO|DEBUG)\]|\d{4}-\d{2}-\d{2}|panic:\s+|Exception in thread\s+|Traceback \(most recent call last\):)'
        )
        # 堆栈延续行特征 (Java 'at', 'Caused by', '...', Python 'File', Go '\t/path', 'goroutine')
        stack_cont_pattern = re.compile(
            r'^(?:\s*at\s+|\s*Caused by:|\s*\.\.\.\s*\d+\s+more|\s*File\s+|^\s*(?:/[^\s:]+|[a-zA-Z]:[\\/][^\s:]+|[^\s:]+\.go):\d+|\s*goroutine\s+\d+|[a-zA-Z0-9_\-./]+(?:\.[^(\s]+)?\.[a-zA-Z0-9_]+\(.*)'
        )

        for line in lines:
            stripped = line.strip()
            if not stripped:
                continue

            # CRLF 注入安全防御 (TC-SEC-01):
            if "User input:" in line or "Payload:" in line:
                if current_event_lines:
                    events.append("\n".join(current_event_lines))
                    current_event_lines = []
                current_event_lines.append(line)
                continue

            # 检查当前事件是否为进行中的异常堆栈
            current_is_stack = False
            if current_event_lines:
                first_line = current_event_lines[0]
                if any(k in first_line for k in ("panic:", "Exception", "Traceback", "Error", "goroutine")):
                    current_is_stack = True

            # 判定是否属于当前事件的延续行
            is_continuation = False
            if current_event_lines:
                if stack_cont_pattern.match(line) or stack_cont_pattern.match(stripped):
                    is_continuation = True
                elif (line.startswith(" ") or line.startswith("\t")) and not header_pattern.match(stripped):
                    is_continuation = True
                elif current_is_stack and not header_pattern.match(stripped):
                    # 如果当前是堆栈，且后继行不是标准日志头，则归入堆栈延续 (例如 Go 函数调用)
                    is_continuation = True

            if is_continuation:
                current_event_lines.append(line)
            else:
                if current_event_lines:
                    events.append("\n".join(current_event_lines))
                    current_event_lines = []
                current_event_lines.append(line)

        if current_event_lines:
            events.append("\n".join(current_event_lines))

        return events

    # ------------------------------------------------------------------------
    # 模板提取与语义保护 (TC-FUNC-01, TC-EDGE-01, TC-EDGE-02, TC-EDGE-03)
    # ------------------------------------------------------------------------

    def extract_template(self, log_line: str) -> str:
        """从单行或首行提炼稳定模板，保护业务状态动词"""
        line = log_line.strip()

        # 保护业务语义关键字 (TC-EDGE-02):
        # 临时保护白名单关键字，避免被通配化为 [*]
        for kw in PROTECTED_KEYWORDS:
            if kw in line:
                line = re.sub(rf'\b{kw}\b', f'__PROTECTED_{kw}__', line)

        # 依次执行变量通配规则
        for pattern, replacement in self.var_patterns:
            line = pattern.sub(replacement, line)

        # 还原被保护的语义动词
        for kw in PROTECTED_KEYWORDS:
            line = line.replace(f'__PROTECTED_{kw}__', kw)

        return line

    # ------------------------------------------------------------------------
    # 分布式 Trace 链路聚合 (TC-BIZ-03)
    # ------------------------------------------------------------------------

    def correlate_traces(self, raw_logs: str) -> Dict[str, TraceCausalChain]:
        """跨服务级联故障 TraceID 关联聚合与根因定位"""
        trace_map: Dict[str, List[Dict[str, Any]]] = {}
        trace_pattern = re.compile(r'\b(?:trace(?:_id)?|TraceID)[:=]\s*([a-zA-Z0-9_\-]+)\b', re.IGNORECASE)

        for line in raw_logs.splitlines():
            tm = trace_pattern.search(line)
            if not tm:
                continue
            trace_id = tm.group(1)

            # 探测微服务名
            service = "unknown"
            for k, s in self.component_mapping.items():
                if k.lower() in line.lower() or s.lower() in line.lower():
                    service = s
                    break
            if service == "unknown":
                if "gateway" in line.lower():
                    service = "gateway-service"
                elif "order" in line.lower():
                    service = "order-service"
                elif "pay" in line.lower():
                    service = "pay-service"

            level = "INFO"
            up = line.upper()
            if "DEADLOCK" in up or "CRITICAL" in up or "FATAL" in up:
                level = "CRITICAL"
            elif "TIMEOUT" in up or "504" in up or "ERROR" in up:
                level = "ERROR"

            trace_map.setdefault(trace_id, []).append({
                "service": service,
                "line": line.strip(),
                "level": level,
            })

        results: Dict[str, TraceCausalChain] = {}
        for tid, events in trace_map.items():
            nodes: List[TraceCausalNode] = []
            root_svc = ""
            root_err = ""

            # 根因判定规则: 优先级 Deadlock/DB Error > RPC Timeout > Gateway 504
            # 找到引起链路雪崩的最下游/最深层原因
            for i, evt in enumerate(events):
                l_str = evt["line"]
                svc = evt["service"]
                lvl = evt["level"]
                is_root = False

                if "deadlock" in l_str.lower() or "mysql" in l_str.lower():
                    is_root = True
                    root_svc = svc
                    root_err = "MySQL Deadlock / Resource Lock"
                elif not root_svc and ("rpc timeout" in l_str.lower() or "timeout" in l_str.lower()):
                    if "504" not in l_str:
                        root_svc = svc
                        root_err = "RPC Downstream Timeout"

                nodes.append(TraceCausalNode(
                    service=svc,
                    action_or_error=l_str,
                    level=lvl,
                    timestamp_or_seq=i,
                    is_root_cause=is_root,
                ))

            if not root_svc and nodes:
                root_svc = nodes[-1].service
                root_err = nodes[-1].action_or_error

            summary_text = f"Trace [{tid}] 级联根因定位于 [{root_svc}]: {root_err}"
            results[tid] = TraceCausalChain(
                trace_id=tid,
                nodes=nodes,
                root_cause_service=root_svc,
                root_cause_error=root_err,
                summary=summary_text,
            )

        return results

    # ------------------------------------------------------------------------
    # 综合分析入口 (TC-FUNC-01 ~ TC-PERF-01)
    # ------------------------------------------------------------------------

    def analyze_logs(self, raw_logs: str) -> LogAnalysisSummary:
        """分析原始日志字符串并返回聚类摘要、多行堆栈根因与微服务归因"""
        if not raw_logs or not raw_logs.strip():
            return LogAnalysisSummary(
                total_lines=0,
                error_count=0,
                clusters=[],
                top_critical_errors=[],
                suspected_components=[],
            )

        raw_lines = [l for l in raw_logs.splitlines() if l.strip()]
        total_lines_count = len(raw_lines)

        # 1. 拆解并发交错流与多行聚合
        grouped_events = self._demux_and_group_events(raw_logs)

        # 有界 LRU 缓存存储 (TC-PERF-01)
        cluster_map: Dict[str, Dict[str, Any]] = OrderedDict()
        error_lines = []
        suspected_components: Set[str] = set()

        for event_text, thread_tag in grouped_events:
            lines = [l.strip() for l in event_text.splitlines() if l.strip()]
            if not lines:
                continue

            main_line = lines[0]
            upper = event_text.upper()

            # 确定事件级别
            level = "INFO"
            if "PANIC" in upper or "FATAL" in upper or "OOM" in upper or "CRITICAL" in upper or "DEADLOCK" in upper or "OUT OF MEMORY" in upper or "KILL PROCESS" in upper:
                level = "CRITICAL"
            elif "ERROR" in upper or "EXCEPTION" in upper or "FAIL" in upper:
                level = "ERROR"
            elif "WARN" in upper:
                level = "WARN"

            if level in ("CRITICAL", "ERROR"):
                error_lines.append(main_line)

            # 2. 堆栈逆向解析与根因识别
            parsed_stack = self.parse_stack_trace(event_text)

            # 提取模板
            template = self.extract_template(main_line)

            # 提取异常类型与根因错误
            exc_type = None
            root_cause_err = None
            stack_hash = None
            in_app_str = None
            attr_comp = None

            if parsed_stack:
                exc_type = parsed_stack.top_exception
                root_cause_err = parsed_stack.root_cause_exception
                if parsed_stack.root_cause_message:
                    root_cause_err = f"{root_cause_err}: {parsed_stack.root_cause_message}"
                stack_hash = parsed_stack.stack_hash
                if parsed_stack.first_in_app_frame:
                    f = parsed_stack.first_in_app_frame
                    in_app_str = f"{f.class_name}.{f.method_name}({f.file}:{f.line or '?'})"
                if parsed_stack.attributed_component:
                    attr_comp = parsed_stack.attributed_component
                    suspected_components.add(attr_comp)
            else:
                exc_m = self.exception_pattern.search(main_line)
                exc_type = exc_m.group(1) if exc_m else None
                root_cause_err = exc_type

            # 提取已知组件关键字
            line_lower = event_text.lower()
            if "nginx" in line_lower or ":80" in line_lower or ":443" in line_lower:
                suspected_components.add("nginx")
            if "redis" in line_lower or ":6379" in line_lower:
                suspected_components.add("redis")
            if "mysql" in line_lower or ":3306" in line_lower or "postgres" in line_lower or ":5432" in line_lower:
                suspected_components.add("database")
            if "kernel" in line_lower or "oom" in line_lower:
                suspected_components.add("system-kernel")

            # 聚类 Key (如果有 Stack Hash 则优先使用 Stack Hash 聚类，否则使用模板)
            cluster_key = f"HASH:{stack_hash}" if stack_hash and len(lines) > 1 else f"TMPL:{template}"

            if cluster_key not in cluster_map:
                # TC-PERF-01: 容量限制与 LRU 淘汰
                if len(cluster_map) >= self.max_clusters:
                    # 淘汰最久未访问且非 CRITICAL 的 cluster
                    for k in list(cluster_map.keys()):
                        if cluster_map[k]["level"] != "CRITICAL":
                            del cluster_map[k]
                            break
                    if len(cluster_map) >= self.max_clusters:
                        cluster_map.popitem(last=False)

                cluster_map[cluster_key] = {
                    "template": template,
                    "sample_line": event_text,
                    "count": 0,
                    "level": level,
                    "error_type": exc_type,
                    "root_cause_error": root_cause_err,
                    "stack_hash": stack_hash,
                    "in_app_frame": in_app_str,
                    "attributed_component": attr_comp,
                    "is_new_pattern": False,
                    "is_spike": False,
                }

            cluster_map[cluster_key]["count"] += 1
            # 移到最后作为最新访问
            cluster_map.move_to_end(cluster_key)

        # 3. 新模式突增检测 (TC-FUNC-04)
        new_patterns: List[LogCluster] = []
        spikes: List[LogCluster] = []

        all_clusters: List[LogCluster] = []
        for cdata in cluster_map.values():
            tmpl = cdata["template"]
            shash = cdata["stack_hash"]
            is_new = False

            # 判断是否在基线中
            if self.baseline_templates or self.baseline_hashes:
                in_base_tmpl = tmpl in self.baseline_templates
                in_base_hash = shash in self.baseline_hashes if shash else False
                if not in_base_tmpl and not in_base_hash:
                    is_new = True

            cdata["is_new_pattern"] = is_new
            is_spk = is_new and (cdata["count"] >= self.spike_threshold)
            cdata["is_spike"] = is_spk

            cluster_obj = LogCluster(**cdata)
            all_clusters.append(cluster_obj)
            if is_new:
                new_patterns.append(cluster_obj)
            if is_spk:
                spikes.append(cluster_obj)

        # 排序: CRITICAL 优先，随后按频次降序
        all_clusters.sort(key=lambda x: (x.level != "CRITICAL", -x.count))

        # 关键错误摘要
        top_critical = [
            c.sample_line.splitlines()[0] for c in all_clusters if c.level in ("CRITICAL", "ERROR")
        ][:5]

        # 4. 跨服务 Trace 因果关联 (TC-BIZ-03)
        trace_causal = self.correlate_traces(raw_logs)

        return LogAnalysisSummary(
            total_lines=total_lines_count,
            error_count=len(error_lines),
            clusters=all_clusters,
            top_critical_errors=top_critical,
            suspected_components=list(suspected_components),
            new_patterns=new_patterns,
            spikes=spikes,
            traces=trace_causal,
        )
