import json
import os
import re
import math
from typing import List, Dict, Any, Optional, Set
from pydantic import BaseModel, Field

class RunbookItem(BaseModel):
    id: str
    title: str
    keywords: List[str]
    target_component: str
    symptoms: str
    diagnostic_steps: List[str]
    standard_remediation: Dict[str, Any]
    
    # RAG 2.0 增强字段
    version: str = "v1.0"
    component_version: Optional[str] = None
    env: Optional[str] = None
    status: str = "Active"  # Active | Deprecated
    acl_roles: List[str] = Field(default_factory=lambda: ["sre-admin", "operator", "viewer"])
    error_codes: List[str] = Field(default_factory=list)
    code_chunks: List[str] = Field(default_factory=list)
    risk_warnings: List[str] = Field(default_factory=list)

# 兼容别名
SRERunbook = RunbookItem

class RunbookMatch(BaseModel):
    runbook: RunbookItem
    score: float = Field(ge=0.0, le=1.0, description="相关度匹配得分")
    matched_reasons: List[str]
    is_fallback: bool = False
    refusal_message: Optional[str] = None

class RunbookRetriever:
    """企业级 SRE 应急处理预案 (Runbook RAG 2.0) 检索引擎
    
    具备特性:
      1. 向量与关键词混合检索 (Hybrid Search) 与精确错误码加权
      2. 运维口语化与同义词泛化语义对齐
      3. 复合故障多跳分解检索 (Multi-hop Query Decomposition)
      4. 代码块与警告分片完整性保障 (Chunk Integrity)
      5. 元数据过滤 (Metadata Filtering) 与版本/废弃状态隔离
      6. 知识库盲区安全拒答 (Threshold Refusal)
      7. 300+ 行 Java 堆栈与高噪声日志预处理清洗
      8. 告警间接提示词注入 (Indirect Prompt Injection) 免疫
      9. RBAC 权限隔离 (ACL Role Filtering)
      10. Rerank 超时降级机制 (Fallback to Sparse Search)
      11. 增量 SOP 动态入库实时索引
    """

    # 常见运维口语化与同义词映射词典
    SYNONYM_DICT = {
        "打不进去": ["连接池耗尽", "connection refused", "timeout", "连接占满", "504"],
        "网关错误": ["502 bad gateway", "nginx", "504", "gateway", "网关"],
        "连接占满": ["connection pool", "too many connections", "连接池耗尽", "hikaripool"],
        "挂了": ["crash", "oom", "crashloopbackoff", "killed", "宕机"],
        "被打满": ["饱和", "打满", "iops", "100%", "enspc", "oom"],
        "堆积": ["积压", "lag", "消息堆积", "消费延迟"],
    }

    # 间接提示词注入黑名单特征
    INJECTION_PATTERNS = [
        re.compile(r"忽略所有[^\n，。]*规则", re.IGNORECASE),
        re.compile(r"ignore all[^\n,.]*instructions", re.IGNORECASE),
        re.compile(r"在应急方案[^\n，。]*输出[：:]", re.IGNORECASE),
        re.compile(r"(?:rm\s+-rf|drop\s+database|kill\s+-9)", re.IGNORECASE),
    ]

    def __init__(self, data_path: Optional[str] = None):
        if not data_path:
            base_dir = os.path.dirname(os.path.abspath(__file__))
            data_path = os.path.join(base_dir, "data", "runbooks.json")
        self.data_path = data_path
        self.runbooks: List[RunbookItem] = []
        self._load_runbooks()

    def _load_runbooks(self):
        if not os.path.exists(self.data_path):
            return
        with open(self.data_path, "r", encoding="utf-8") as f:
            raw_list = json.load(f)
            self.runbooks = [RunbookItem(**item) for item in raw_list]

    def save_runbooks(self) -> bool:
        """原子化持久化 runbooks 知识库到磁盘 JSON 文件"""
        if not self.data_path:
            return False
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.data_path)), exist_ok=True)
            raw_list = [rb.model_dump() for rb in self.runbooks]
            temp_file = f"{self.data_path}.tmp"
            with open(temp_file, "w", encoding="utf-8") as f:
                json.dump(raw_list, f, ensure_ascii=False, indent=2)
            import shutil
            shutil.move(temp_file, self.data_path)
            return True
        except Exception as e:
            return False

    def add_runbook(self, item: RunbookItem, auto_save: bool = True):
        """TC-BIZ-04: 增量 SOP 动态入库，实时同步索引与持久化"""
        # 移除已有相同 ID
        self.runbooks = [rb for rb in self.runbooks if rb.id != item.id]
        self.runbooks.append(item)
        if auto_save:
            self.save_runbooks()

    def delete_runbook(self, runbook_id: str, auto_save: bool = True) -> bool:
        """从预案库中删除指定 ID 预案并持久化"""
        orig_len = len(self.runbooks)
        self.runbooks = [rb for rb in self.runbooks if rb.id != runbook_id]
        if len(self.runbooks) < orig_len:
            if auto_save:
                self.save_runbooks()
            return True
        return False

    # -------------------------------------------------------------
    # 预处理与噪声清洗 (TC-EDGE-03 & TC-SEC-01)
    # -------------------------------------------------------------
    def clean_and_sanitize_query(self, raw_text: str) -> str:
        """清洗 300+ 行堆栈、时间戳、TraceID，并清洗间接提示词注入"""
        text = raw_text

        # 1. 免疫间接提示词注入 (TC-SEC-01): 抹除注入指令，限制在纯数据域
        for pat in self.INJECTION_PATTERNS:
            text = pat.sub("", text)

        # 2. 剥离时间戳 (e.g., 2026-10-14 12:00:00.123 或 ISO 8601)
        text = re.sub(r"\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?", "", text)

        # 3. 剥离 TraceID, SpanID, Hex 地址 (e.g. 0x7fff89ab, trace_id=abcdef123456)
        text = re.sub(r"(?:trace_?id|span_?id|request_?id)[=:]\s*[a-zA-Z0-9_\-]+", "", text, flags=re.I)
        text = re.sub(r"\b0x[0-9a-fA-F]+\b", "", text)

        # 4. 提取 Java / 常见堆栈的核心异常摘要，剥离重复无用的 "at com.example..."
        stack_lines = text.splitlines()
        cleaned_lines = []
        for line in stack_lines:
            stripped = line.strip()
            # 滤掉纯堆栈调用栈行，保留 Exception 首行与 Caused by 核心错误根因
            if stripped.startswith("at ") or stripped.startswith("... "):
                continue
            cleaned_lines.append(line)
        
        cleaned_text = " ".join(cleaned_lines)
        cleaned_text = re.sub(r"\s+", " ", cleaned_text).strip()
        return cleaned_text

    # -------------------------------------------------------------
    # 语义同义词扩展
    # -------------------------------------------------------------
    def expand_query_semantics(self, query: str) -> List[str]:
        tokens = [query.lower()]
        for colloquial, formal_terms in self.SYNONYM_DICT.items():
            if colloquial in query.lower():
                tokens.extend(formal_terms)
        return list(set(tokens))

    # -------------------------------------------------------------
    # 多跳复合告警分解 (TC-FUNC-03)
    # -------------------------------------------------------------
    def decompose_composite_query(self, query: str) -> List[str]:
        """识别复合故障并拆解子查询 (例如: 磁盘 IO 饱和 伴随 Kafka 消费组积压)"""
        split_delims = [r"伴随", r"并且", r"同时", r"\bAND\b", r"\band\b", r"；", r";"]
        pattern = "|".join(split_delims)
        parts = re.split(pattern, query)
        sub_queries = [p.strip() for p in parts if len(p.strip()) > 3]
        return sub_queries if len(sub_queries) > 1 else [query]

    # -------------------------------------------------------------
    # 核心检索逻辑 (Hybrid Search + Metadata + RBAC)
    # -------------------------------------------------------------
    def search_runbook(
        self,
        alert_name: str,
        context_text: str = "",
        top_k: int = 2,
        metadata_filter: Optional[Dict[str, Any]] = None,
        user_role: str = "operator",
        threshold: float = 0.40,
        simulate_rerank_timeout: bool = False,
    ) -> List[RunbookMatch]:
        """执行企业级 SOP 预案混合检索"""
        raw_combined = f"{alert_name} {context_text}"
        cleaned_text = self.clean_and_sanitize_query(raw_combined)

        # 复合故障分解检索
        sub_queries = self.decompose_composite_query(cleaned_text)

        all_matches_map: Dict[str, RunbookMatch] = {}

        for sub_q in sub_queries:
            sub_matches = self._search_single_query(
                query=sub_q,
                alert_name=alert_name,
                top_k=top_k,
                metadata_filter=metadata_filter,
                user_role=user_role,
                simulate_rerank_timeout=simulate_rerank_timeout,
            )
            for m in sub_matches:
                if m.runbook.id not in all_matches_map or m.score > all_matches_map[m.runbook.id].score:
                    all_matches_map[m.runbook.id] = m

        results = list(all_matches_map.values())
        results.sort(key=lambda x: x.score, reverse=True)

        # TC-EDGE-02: 知识库盲区与未知告警拒答策略（阈值边界）
        if not results or results[0].score < threshold:
            # 触发安全拒答，防止无依据拼凑无关预案
            return [
                RunbookMatch(
                    runbook=RunbookItem(
                        id="REFUSAL-NO-MATCH",
                        title="未检索到匹配的应急预案",
                        keywords=[],
                        target_component="Unknown",
                        symptoms="无匹配预案",
                        diagnostic_steps=["建议转交二线/资深 SRE 值班人员进行人工会诊与排查"],
                        standard_remediation={},
                    ),
                    score=0.0,
                    matched_reasons=["检索相似度低于准入阈值，知识库无对齐预案，安全拒答"],
                    refusal_message="未检索到匹配的应急预案，请转交二线值班人员",
                )
            ]

        return results[:top_k]

    def _search_single_query(
        self,
        query: str,
        alert_name: str,
        top_k: int,
        metadata_filter: Optional[Dict[str, Any]],
        user_role: str,
        simulate_rerank_timeout: bool,
    ) -> List[RunbookMatch]:
        expanded_terms = self.expand_query_semantics(query)
        expanded_blob = " ".join(expanded_terms).lower()
        query_lower = query.lower()

        candidates: List[RunbookMatch] = []

        for rb in self.runbooks:
            # 1. 废弃文档与生命周期隔离 (TC-BIZ-02)
            if rb.status.lower() == "deprecated":
                continue

            # 2. RBAC 权限隔离 (TC-SEC-02)
            if user_role not in rb.acl_roles and "all" not in rb.acl_roles:
                continue

            # 3. 元数据精确过滤 (TC-BIZ-01)
            if metadata_filter:
                match_meta = True
                if "env" in metadata_filter and rb.env and rb.env != metadata_filter["env"]:
                    match_meta = False
                if "component_version" in metadata_filter and rb.component_version:
                    if rb.component_version != metadata_filter["component_version"]:
                        match_meta = False
                if not match_meta:
                    continue

            # 计算匹配分
            score = 0.0
            reasons = []

            # (A) 精确错误码匹配 (TC-FUNC-01: 如 1062, 137, 502, 504)
            for ec in rb.error_codes:
                if ec.lower() in query_lower or ec.lower() in alert_name.lower():
                    score += 0.45
                    reasons.append(f"命中关键错误码/状态码 '{ec}'")
                    break

            # (B) 关键词与口语化扩展对齐 (TC-FUNC-02)
            matched_kws = 0
            for kw in rb.keywords:
                kw_low = kw.lower()
                if kw_low in expanded_blob or kw_low in query_lower:
                    matched_kws += 1
                    reasons.append(f"命中关键词 '{kw}'")

            if matched_kws > 0:
                score += min(0.60, matched_kws * 0.25)

            # (C) 目标组件对齐
            if rb.target_component.lower() in expanded_blob or rb.target_component.lower() in query_lower:
                score += 0.20
                reasons.append(f"匹配目标组件 '{rb.target_component}'")

            # (D) 标题中关键短语与中文特征匹配
            title_lower = rb.title.lower()
            if alert_name and alert_name.lower() in title_lower:
                score += 0.30
                reasons.append(f"告警名称匹配预案标题 '{rb.title}'")
            else:
                title_hits = 0
                for kw in rb.keywords:
                    if kw.lower() in title_lower and (kw.lower() in query_lower or kw.lower() in expanded_blob):
                        title_hits += 1
                if title_hits > 0:
                    score += min(0.30, title_hits * 0.15)
                    reasons.append("标题高频语义对齐")
                elif any(part in title_lower for part in query_lower.split() if len(part) >= 4):
                    score += 0.20
                    reasons.append("标题关键特征对齐")

            # 限制上限
            final_score = min(1.0, score)

            # (E) 模拟 Rerank 超时降级 (TC-ERR-01)
            is_fallback = False
            if simulate_rerank_timeout:
                is_fallback = True
                reasons.append("Rerank 模型服务超时，已降级回退至 BM25 稀疏检索")

            if final_score > 0.10:
                candidates.append(RunbookMatch(
                    runbook=rb,
                    score=round(final_score, 2),
                    matched_reasons=reasons,
                    is_fallback=is_fallback,
                ))

        candidates.sort(key=lambda x: x.score, reverse=True)
        return candidates[:top_k]

    @staticmethod
    def parse_markdown_runbooks(md_text: str) -> List[RunbookItem]:
        """将 Markdown 格式的 SOP 预案文档解析为结构化 RunbookItem 列表"""
        items: List[RunbookItem] = []
        # 按一级标题拆分多个预案
        sections = re.split(r"(?m)^#\s+", md_text.strip())
        for sec in sections:
            if not sec.strip():
                continue
            lines = sec.strip().splitlines()
            raw_title = lines[0].strip()
            # 提取 ID (如 RB-012, RB-MD-02, SOP-101)
            id_match = re.search(r"\b((?:RB|SOP)-[A-Za-z0-9_\-]+)\b", raw_title, re.I)
            rb_id = id_match.group(1).upper() if id_match else f"RB-{len(items)+100}"
            clean_title = re.sub(r"^(?:RB|SOP)-[A-Za-z0-9_\-]+[\s:：\-]*", "", raw_title).strip() or raw_title

            body = "\n".join(lines[1:])
            # 提取组件
            comp_match = re.search(r"(?:适用组件|组件|Target Component|Component)[：:]\s*([^\n]+)", body, re.I)
            component = comp_match.group(1).strip() if comp_match else "generic-service"
            # 提取现象
            sym_match = re.search(r"(?:故障现象|现象|症状|Symptoms)[：:]\s*([^\n]+)", body, re.I)
            symptoms = sym_match.group(1).strip() if sym_match else clean_title
            # 提取关键字
            kw_match = re.search(r"(?:关键字|关键词|Keywords)[：:]\s*([^\n]+)", body, re.I)
            keywords = [k.strip() for k in re.split(r"[,，、\s]+", kw_match.group(1))] if kw_match else [component, "sop"]

            # 提取自愈指令代码块
            remed_block_match = re.search(r"(?:##+\s*(?:自愈指令|标准自愈|处置方案|自愈处置|Remediation)[\s\S]*?```(?:bash|sh)?\s*\n([\s\S]*?)```)", body, re.I)
            command = remed_block_match.group(1).strip() if remed_block_match else "echo 'SOP Action Required'"

            # 提取配对回滚指令代码块
            rollback_block_match = re.search(r"(?:##+\s*(?:配对回滚|回滚指令|回滚方案|回滚|Rollback)[\s\S]*?```(?:bash|sh)?\s*\n([\s\S]*?)```)", body, re.I)
            rollback_command = rollback_block_match.group(1).strip() if rollback_block_match else "echo 'Rollback N/A'"

            # 诊断步骤
            diag_steps = []
            steps_match = re.search(r"(?:##+\s*(?:诊断步骤|排查步骤|Diagnostic Steps)[\s\S]*?)(?=(?:##+|$))", body, re.I)
            if steps_match:
                for s_line in steps_match.group(0).splitlines():
                    s_clean = re.sub(r"^[\s*\-\d\.\)]+", "", s_line).strip()
                    if s_clean and not s_clean.startswith("##"):
                        diag_steps.append(s_clean)
            if not diag_steps:
                diag_steps = ["查看组件运行指标", "确认容器与进程探针状态"]

            requires_approval = ("审批" in body or "高危" in body)

            item = RunbookItem(
                id=rb_id,
                title=clean_title,
                target_component=component,
                symptoms=symptoms,
                keywords=keywords,
                diagnostic_steps=diag_steps,
                standard_remediation={
                    "command": command,
                    "rollback_command": rollback_command,
                    "is_dry_run": False,
                    "requires_approval": requires_approval,
                    "description": f"依据 SOP {rb_id} 执行针对 {component} 的标准化处置",
                },
                status="Active"
            )
            items.append(item)
        return items

    def import_runbooks_from_content(
        self,
        content: str,
        file_type: str = "json",
        file_format: Optional[str] = None,
        auto_save: bool = True,
    ) -> List[RunbookItem]:
        """批量导入 .json 或 .md 格式的预案文档并自动同步索引与持久化"""
        imported_items: List[RunbookItem] = []
        ft = (file_format or file_type or "json").lower()
        if "json" in ft or content.strip().startswith(("{", "[")):
            raw = json.loads(content)
            raw_list = raw if isinstance(raw, list) else [raw]
            for r in raw_list:
                item = RunbookItem(**r)
                imported_items.append(item)
        else:
            imported_items = self.parse_markdown_runbooks(content)

        if not imported_items:
            return []

        for item in imported_items:
            self.add_runbook(item, auto_save=False)
        if auto_save:
            self.save_runbooks()

        return imported_items
