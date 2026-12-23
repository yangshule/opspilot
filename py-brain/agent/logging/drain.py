"""
Drain 3.0 在线日志模板挖掘引擎 (Online Log Parser & Template Mining)
基于固定深度前缀树 (Parse Tree) 与语义相似度阈值，实现毫秒级流式日志结构化解析与模板归约
"""
import re
import hashlib
from typing import List, Tuple, Optional, Dict
from agent.logging.models import LogTemplate

class DrainNode:
    """Drain 解析树内部节点"""
    def __init__(self, depth: int = 1):
        self.depth = depth
        self.children: Dict[str, 'DrainNode'] = {}
        self.templates: List[LogTemplate] = []

class DrainParser:
    """Drain 在线日志模式聚类解析器"""

    def __init__(
        self,
        depth: int = 3,
        similarity_threshold: float = 0.5,
        max_children: int = 100
    ):
        self.depth = depth
        self.st = similarity_threshold
        self.max_children = max_children
        self.root = DrainNode(depth=1)
        self.template_registry: Dict[str, LogTemplate] = {}

        # 预清洗正则规则表 (将高基数变量预转换为标准标签)
        self.mask_regexes = [
            (re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?'), '<TIME>'),
            (re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::\d+)?\b'), '<IP>'),
            (re.compile(r'\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b'), '<UUID>'),
            (re.compile(r'\b0x[0-9a-fA-F]+\b'), '<HEX>'),
            (re.compile(r'\b[0-9a-fA-F]{16,64}\b'), '<HEX>'),
            (re.compile(r'\b\d+(?=[a-zA-Z%])'), '<NUM>'),
            (re.compile(r'\b\d+\b'), '<NUM>'),
        ]

    def preprocess(self, message: str) -> str:
        """预处理日志：替换时间、IP、UUID、十六进制、纯数字等动态变量"""
        cleaned = message.strip()
        for regex, tag in self.mask_regexes:
            cleaned = regex.sub(tag, cleaned)
        return cleaned

    def parse_message(self, raw_message: str, service: str = "default", timestamp: str = "") -> Tuple[str, List[str]]:
        """
        对单条日志进行 Drain 匹配或模板衍生
        返回: (template_id, extracted_parameters)
        """
        masked = self.preprocess(raw_message)
        tokens = masked.split()
        if not tokens:
            tokens = ["<EMPTY>"]

        log_len = len(tokens)
        matched_template, params = self._tree_search(self.root, tokens)

        if matched_template:
            matched_template.count += 1
            matched_template.last_seen = timestamp
            if service not in matched_template.services:
                matched_template.services.append(service)
            return matched_template.template_id, params
        else:
            # 创建新模板
            new_pattern = " ".join(tokens)
            tid = f"tpl_{hashlib.md5(new_pattern.encode('utf-8')).hexdigest()[:8]}"
            new_tpl = LogTemplate(
                template_id=tid,
                pattern=new_pattern,
                sample_message=raw_message,
                count=1,
                services=[service],
                first_seen=timestamp,
                last_seen=timestamp,
                anomaly_score=0.1,  # 初始稀有度
            )
            self._tree_insert(self.root, tokens, new_tpl)
            self.template_registry[tid] = new_tpl
            return tid, []

    def _get_similarity(self, seq1: List[str], seq2: List[str]) -> Tuple[float, int]:
        """计算两个分词序列的相似度与相同词数"""
        if len(seq1) != len(seq2):
            return 0.0, 0
        sim_tokens = 0
        total_tokens = len(seq1)
        for t1, t2 in zip(seq1, seq2):
            if t1 == t2:
                sim_tokens += 1
        return sim_tokens / total_tokens, sim_tokens

    def _tree_search(self, root: DrainNode, tokens: List[str]) -> Tuple[Optional[LogTemplate], List[str]]:
        """在前缀树中搜索匹配度最高的叶节点模板 (支持深度优先回溯匹配)"""
        log_len = len(tokens)
        len_str = str(log_len)

        # 第 1 层: 日志长度强匹配
        if len_str not in root.children:
            return None, []
        len_node = root.children[len_str]

        def search_node(curr_node: DrainNode, depth_idx: int) -> Tuple[Optional[LogTemplate], List[str]]:
            if depth_idx >= len(tokens) or curr_node.depth >= self.depth:
                # 叶子节点：在候选模板列表中计算最大相似度
                best_match: Optional[LogTemplate] = None
                max_sim = -1.0
                max_param_list: List[str] = []

                for candidate in curr_node.templates:
                    cand_tokens = candidate.pattern.split()
                    sim, _ = self._get_similarity(tokens, cand_tokens)
                    if sim >= self.st and sim > max_sim:
                        max_sim = sim
                        best_match = candidate
                        new_tokens = []
                        params = []
                        for t1, t2 in zip(tokens, cand_tokens):
                            if t1 == t2:
                                new_tokens.append(t1)
                            else:
                                new_tokens.append("<*>")
                                params.append(t1)
                        best_match.pattern = " ".join(new_tokens)
                        max_param_list = params

                return best_match, max_param_list

            tok = tokens[depth_idx]
            # 1. 优先精准前缀词匹配
            if tok in curr_node.children:
                match, params = search_node(curr_node.children[tok], depth_idx + 1)
                if match:
                    return match, params

            # 2. 匹配已有通配符节点
            if "<*>" in curr_node.children:
                match, params = search_node(curr_node.children["<*>"], depth_idx + 1)
                if match:
                    return match, params

            # 3. 语义回溯尝试同层其他候选分支
            for child_tok, child_node in curr_node.children.items():
                if child_tok != tok and child_tok != "<*>":
                    match, params = search_node(child_node, depth_idx + 1)
                    if match:
                        return match, params

            return None, []

        return search_node(len_node, 0)

    def _tree_insert(self, root: DrainNode, tokens: List[str], template: LogTemplate) -> None:
        """将新模板挂载至前缀树"""
        log_len = len(tokens)
        len_str = str(log_len)

        if len_str not in root.children:
            root.children[len_str] = DrainNode(depth=2)
        node = root.children[len_str]

        cur_depth = 2
        for token in tokens:
            if cur_depth >= self.depth:
                break
            # 限制单层子节点膨胀
            if token not in node.children:
                if len(node.children) >= self.max_children:
                    target_key = "<*>"
                else:
                    target_key = token
                if target_key not in node.children:
                    node.children[target_key] = DrainNode(depth=cur_depth + 1)
                node = node.children[target_key]
            else:
                node = node.children[token]
            cur_depth += 1

        node.templates.append(template)

    def get_all_templates(self) -> List[LogTemplate]:
        """获取全量已收录的模板列表 (按出现频次降序排列)"""
        tpls = list(self.template_registry.values())
        tpls.sort(key=lambda t: t.count, reverse=True)
        return tpls
