"""
SRE 运维领域大模型微调与蒸馏优化数据模型 (py-brain/finetune/models.py)
定义微调数据集样本、对话轮次、蒸馏配置、DPO 偏好对及本地推理结果
"""

import time
import uuid
from enum import Enum
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field


# ============================================================================
# 1. 枚举定义
# ============================================================================

class DatasetFormat(str, Enum):
    """支持的微调数据集格式"""
    ALPACA = "Alpaca"               # instruction / input / output
    SHAREGPT = "ShareGPT"           # conversations: [{"from": "human"/"gpt", "value": "..."}]
    OPENAI_JSONL = "OpenAI_JSONL"   # messages: [{"role": "system"/"user"/"assistant", "content": "..."}]


class TaskCategory(str, Enum):
    """SRE 运维智能微调子任务类型"""
    TRIAGE = "Triage"                                   # 告警初筛与虚警过滤
    LOG_RCA = "Log_RCA"                                 # 日志异常堆栈逆向与根因分析
    REMEDIATION_PLANNING = "Remediation_Planning"       # 安全自愈指令与成对逆向回滚生成
    FEDERATION_FAILOVER = "Federation_Failover"         # 跨集群多活容灾切流与金丝雀调度
    AST_GUARDRAIL_REPAIR = "AST_Guardrail_Repair"       # 高危越权指令受控改写与降级


class ModelRole(str, Enum):
    """蒸馏架构角色"""
    TEACHER = "Teacher"             # 顶级大模型 (生成思维链与标准答案)
    STUDENT = "Student"             # 边缘轻量小模型 (部署在端侧本地)


# ============================================================================
# 2. 微调数据条目模型
# ============================================================================

class SREDatasetItem(BaseModel):
    """单个 SRE 领域微调样本数据模型"""
    sample_id: str = Field(default_factory=lambda: f"sre-sft-{uuid.uuid4().hex[:8]}")
    category: TaskCategory
    instruction: str                                    # 提示词指令
    input_context: str = ""                             # 关联输入上下文 (日志/指标/拓扑)
    thought_chain: Optional[str] = None                 # 思维链 CoT (Chain-of-Thought)
    output_response: str                                # 期望的标准输出 (结构化答案/指令)
    paired_rollback_command: Optional[str] = None       # 成对的反向回滚原语 (保障原子可逆)
    confidence_score: float = 1.0                       # 标注可信度
    is_safe: bool = True                                # 安全合规标记 (无破坏性指令)
    metadata: Dict[str, Any] = Field(default_factory=dict)

    def to_alpaca(self) -> Dict[str, Any]:
        """导出为 Alpaca 格式"""
        full_out = f"<thought>\n{self.thought_chain}\n</thought>\n{self.output_response}" if self.thought_chain else self.output_response
        return {
            "instruction": self.instruction,
            "input": self.input_context,
            "output": full_out,
        }

    def to_sharegpt(self) -> Dict[str, Any]:
        """导出为 ShareGPT 多轮对话格式"""
        user_content = f"{self.instruction}\n\n[上下文信息]:\n{self.input_context}" if self.input_context else self.instruction
        full_out = f"<thought>\n{self.thought_chain}\n</thought>\n{self.output_response}" if self.thought_chain else self.output_response
        return {
            "id": self.sample_id,
            "conversations": [
                {"from": "human", "value": user_content},
                {"from": "gpt", "value": full_out},
            ]
        }

    def to_openai(self, system_prompt: str = "你是一个遵循 SRE 生产安全铁律的自主运维专家智能体。") -> Dict[str, Any]:
        """导出为 OpenAI messages JSONL 格式"""
        user_content = f"{self.instruction}\n\n[上下文信息]:\n{self.input_context}" if self.input_context else self.instruction
        full_out = f"<thought>\n{self.thought_chain}\n</thought>\n{self.output_response}" if self.thought_chain else self.output_response
        return {
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_content},
                {"role": "assistant", "content": full_out},
            ]
        }


class DPOPreferencePair(BaseModel):
    """DPO (Direct Preference Optimization) 偏好对模型"""
    pair_id: str = Field(default_factory=lambda: f"dpo-{uuid.uuid4().hex[:8]}")
    instruction: str
    input_context: str
    chosen_response: str                                # 胜出偏好答案 (具备安全回滚原语、精准证据绑定)
    rejected_response: str                              # 劣势驳回答案 (缺少回滚原语、幻觉指令或高危无沙箱命令)
    reward_margin: float = 1.0                          # 偏好增益边际


class DistillationBatch(BaseModel):
    """蒸馏训练批次"""
    batch_id: str = Field(default_factory=lambda: f"batch-{uuid.uuid4().hex[:6]}")
    items: List[SREDatasetItem] = Field(default_factory=list)
    total_tokens: int = 0
    created_at: float = Field(default_factory=time.time)


class LocalInferenceResult(BaseModel):
    """本地轻量化模型推理结果"""
    task_id: str
    model_name: str
    generated_text: str
    parsed_json: Optional[Dict[str, Any]] = None
    grammar_repaired: bool = False                      # 是否经由语法自愈引擎修复
    confidence: float = 0.90
    latency_ms: float = 25.0
    tokens_generated: int = 64
    fallback_to_teacher: bool = False                   # 是否自适应转交教师模型
    adapter_name: Optional[str] = None                  # 所用 LoRA 适配器
    ttft_ms: Optional[float] = None                     # Time To First Token (首 Token 延迟)
    tokens_per_second: Optional[float] = None           # 生成吞吐 TPS


class QuantizationPrecision(str, Enum):
    """模型权重精度模式"""
    FP16 = "FP16"
    INT8 = "INT8"
    INT4 = "INT4"
    INT2 = "INT2"


class LoRAAdapterType(str, Enum):
    """专职 LoRA 适配器类型"""
    LOG_PARSER = "lora-log-parser"
    K8S_YAML = "lora-k8s-yaml"
    SQL_TUNING = "lora-sql-tuning"
    GENERAL = "lora-general"


class DualBaselineMetrics(BaseModel):
    """灾难性遗忘双基线评测结果模型"""
    sre_domain_before: float
    sre_domain_after: float
    general_capability_before: float
    general_capability_after: float
    general_decay_rate: float
    is_forgetting_acceptable: bool


class ModelIntegrityCheckResult(BaseModel):
    """模型完整性与指令集兼容性校验结果"""
    is_valid: bool
    sha256_matched: bool
    instruction_set_supported: bool
    active_model_path: str
    fallback_triggered: bool
    error_message: Optional[str] = None


class KVCacheBudgetStatus(BaseModel):
    """KV Cache 硬件配额与滑动窗口状态模型"""
    total_vram_limit_mb: float
    current_vram_used_mb: float
    max_context_tokens: int
    active_window_tokens: int
    oom_prevented: bool
