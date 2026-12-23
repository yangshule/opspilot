"""
生产级可插拔大模型 (LLM) 客户端与 SRE 智能推演引擎 (py-brain/agent/llm_client.py)
全面支持: DeepSeek, 通义千问 (Qwen), OpenAI, 智谱 (GLM), 本地 Ollama, 本地 vLLM 等 OpenAI 兼容服务
具备:
  1. 会话级自动读取根目录 .env
  2. 健壮的 JSON 结构化提取与容错自愈
  3. 异常与断网无缝降级 (Graceful Fallback)
  4. 专用 SRE Triage, RCA, Planning 与 Re-planning 推演提示词工程
"""

import os
import re
import json
import time
import logging
from typing import Dict, Any, Optional, List, Tuple
from pathlib import Path
from pydantic import BaseModel, Field

try:
    from dotenv import load_dotenv
except ImportError:
    def load_dotenv(*args, **kwargs):
        pass

import httpx

from agent.models import (
    TelemetryEvent,
    IncidentSeverity,
    Evidence,
    RootCauseReport,
    RemediationAction,
    RemediationPlan,
)
from rag.runbook_retriever import RunbookMatch

logger = logging.getLogger("agent.llm")


# ============================================================================
# 1. 配置加载与解析
# ============================================================================

class LLMConfig(BaseModel):
    provider: str = "deepseek"
    api_key: str = ""
    base_url: str = "https://api.deepseek.com/v1"
    model_name: str = "deepseek-chat"
    temperature: float = 0.1
    timeout_seconds: float = 30.0
    enable_fallback: bool = True

    @classmethod
    def from_env(cls) -> "LLMConfig":
        # 寻找项目根目录下的 .env
        current_dir = Path(__file__).resolve().parent
        potential_env_paths = [
            current_dir / ".env",
            current_dir.parent / ".env",
            current_dir.parent.parent / ".env",
            Path.cwd() / ".env",
        ]
        for p in potential_env_paths:
            if p.is_file():
                load_dotenv(dotenv_path=str(p), override=False)
                break

        provider = os.getenv("LLM_PROVIDER", "deepseek").strip().lower()
        api_key = os.getenv("LLM_API_KEY", "").strip()
        base_url = os.getenv("LLM_BASE_URL", "").strip()
        model_name = os.getenv("LLM_MODEL_NAME", "").strip()

        # 根据提供商设定默认 base_url 与 model_name
        if not base_url:
            if provider == "deepseek":
                base_url = "https://api.deepseek.com/v1"
            elif provider == "qwen":
                base_url = "https://dashscope.aliyuncs.com/compatible-mode/v1"
            elif provider == "zhipu":
                base_url = "https://open.bigmodel.cn/api/paas/v4"
            elif provider == "ollama":
                base_url = "http://localhost:11434/v1"
            elif provider == "vllm":
                base_url = "http://localhost:8000/v1"
            else:
                base_url = "https://api.openai.com/v1"

        if not model_name:
            if provider == "deepseek":
                model_name = "deepseek-chat"
            elif provider == "qwen":
                model_name = "qwen-plus"
            elif provider == "zhipu":
                model_name = "glm-4-flash"
            elif provider == "ollama":
                model_name = "qwen2.5-coder:7b"
            elif provider == "vllm":
                model_name = "Qwen2.5-Coder-7B-Instruct"
            else:
                model_name = "gpt-4o-mini"

        try:
            temperature = float(os.getenv("LLM_TEMPERATURE", "0.1"))
        except ValueError:
            temperature = 0.1

        try:
            timeout_seconds = float(os.getenv("LLM_TIMEOUT_SECONDS", "30.0"))
        except ValueError:
            timeout_seconds = 30.0

        enable_fallback = os.getenv("LLM_ENABLE_FALLBACK", "true").strip().lower() in ["true", "1", "yes"]

        return cls(
            provider=provider,
            api_key=api_key,
            base_url=base_url.rstrip("/"),
            model_name=model_name,
            temperature=temperature,
            timeout_seconds=timeout_seconds,
            enable_fallback=enable_fallback,
        )


# ============================================================================
# 2. 生产级 OpenAI 兼容客户端
# ============================================================================

class OpsLLMClient:
    """
    SRE 大模型异步统一接口
    """

    def __init__(self, config: Optional[LLMConfig] = None):
        self.config = config or LLMConfig.from_env()

    def reload_config(self) -> None:
        """重新加载 .env 配置"""
        self.config = LLMConfig.from_env()

    def is_configured(self) -> bool:
        """检查 API Key 是否有效配置 (非空且非默认占位符)"""
        key = self.config.api_key.strip()
        if not key:
            return False
        if key.startswith("sk-your") or key == "sk-xxxx":
            return False
        return len(key) >= 6

    async def test_connection(self) -> Dict[str, Any]:
        """连通性与延迟测试探针"""
        if not self.is_configured():
            return {
                "success": False,
                "error": "未在根目录 .env 中配置有效的 LLM_API_KEY",
                "config": self.config.model_dump(exclude={"api_key"}),
            }

        start = time.perf_counter()
        try:
            prompt_messages = [
                {"role": "system", "content": "你是一个严谨的 SRE 运维智能助手。"},
                {"role": "user", "content": "请回复 PING 并附带不超过 10 个字的问候语。"},
            ]
            response = await self.chat_completion(prompt_messages, temperature=0.0)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return {
                "success": True,
                "provider": self.config.provider,
                "model": self.config.model_name,
                "base_url": self.config.base_url,
                "latency_ms": elapsed_ms,
                "reply": response.strip(),
            }
        except Exception as e:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return {
                "success": False,
                "provider": self.config.provider,
                "model": self.config.model_name,
                "latency_ms": elapsed_ms,
                "error": str(e),
            }

    async def chat_completion(
        self,
        messages: List[Dict[str, str]],
        temperature: Optional[float] = None,
        json_mode: bool = False,
    ) -> str:
        """
        发起异步 OpenAI 格式 Chat Completion 请求
        """
        temp = temperature if temperature is not None else self.config.temperature
        endpoint = f"{self.config.base_url}/chat/completions"

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.config.api_key}",
        }

        payload: Dict[str, Any] = {
            "model": self.config.model_name,
            "messages": messages,
            "temperature": temp,
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}

        async with httpx.AsyncClient(timeout=self.config.timeout_seconds) as client:
            resp = await client.post(endpoint, headers=headers, json=payload)
            if resp.status_code != 200:
                raise RuntimeError(
                    f"LLM API 请求失败 [{resp.status_code}]: {resp.text}"
                )
            data = resp.json()
            return data["choices"][0]["message"]["content"]

    def extract_json_from_response(self, text: str) -> Optional[Dict[str, Any]]:
        """从大模型输出中稳健提取 JSON (剥离 markdown 代码块、末尾多余逗号等)"""
        # 1. 尝试直接解析
        try:
            return json.loads(text.strip())
        except Exception:
            pass

        # 2. 提取 ```json ... ``` 代码块
        match = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", text)
        if match:
            try:
                return json.loads(match.group(1).strip())
            except Exception:
                pass

        # 3. 截取最外层 { ... }
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end != -1 and end > start:
            snippet = text[start:end+1]
            # 清理末尾逗号
            snippet = re.sub(r",\s*\}", "}", snippet)
            snippet = re.sub(r",\s*\]", "]", snippet)
            try:
                return json.loads(snippet)
            except Exception:
                pass

        return None

    # ========================================================================
    # 3. 运维专职节点 AI 推演函数 (Triage / RCA / Plan / Replan)
    # ========================================================================

    async def triage_incident(self, event: TelemetryEvent) -> Optional[Dict[str, Any]]:
        """
        节点 1: 告警初筛与虚警研判 (LLM Triage)
        """
        if not self.is_configured():
            return None

        system_prompt = (
            "你是一个资深 SRE 专家。请对监控告警事件进行快速研判，识别其严重程度，"
            "并严格判定其是否为瞬时毛刺误报（如仅单次网络丢包或短于 10 秒的瞬时抖动）。\n"
            "输出必须为严格的 JSON 格式，包含以下字段：\n"
            "{\n"
            '  "severity": "P0" | "P1" | "P2" | "P3",\n'
            '  "is_false_alarm": true | false,\n'
            '  "confidence": 0.0 到 1.0,\n'
            '  "reason": "研判理由与现象分析"\n'
            "}"
        )

        user_content = (
            f"告警事件详情:\n"
            f"- Incident ID: {event.incident_id}\n"
            f"- 目标服务: {event.service_name}\n"
            f"- 告警名称: {event.alert_name}\n"
            f"- 严重度: {event.severity.value}\n"
            f"- 指标上下文: {json.dumps(event.metrics, ensure_ascii=False)}\n"
            f"- 原始错误日志: {event.raw_logs or '无'}"
        )

        try:
            content = await self.chat_completion([
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_content},
            ], json_mode=True)
            return self.extract_json_from_response(content)
        except Exception as e:
            logger.warning(f"LLM Triage 研判异常 (将自动降级为规则引擎): {e}")
            return None

    async def analyze_root_cause(
        self,
        event: TelemetryEvent,
        evidences: List[Evidence],
        log_summary: str,
    ) -> Optional[RootCauseReport]:
        """
        节点 4: 多维证据链聚合与底层根因推导 (LLM Root Cause Analysis)
        """
        if not self.is_configured():
            return None

        system_prompt = (
            "你是一个专业负责故障归因分析的 Supervisor SRE 智能体。请结合多路指标探针、"
            "Drain 日志模板聚类与首个崩溃业务帧，推导最底层的崩溃根因 (Root Cause)。\n"
            "严格要求：必须是事实驱动 (Evidence-Grounded)，严禁凭空编造外部不存在的故障。\n"
            "输出必须为严格的 JSON 格式：\n"
            "{\n"
            '  "primary_fault": "简明扼要的一句话故障根因描述",\n'
            '  "root_cause_component": "具体故障组件 (例如: trade-svc:Memory 或 mysql:Deadlock)",\n'
            '  "confidence": 0.0 到 1.0 的浮点数,\n'
            '  "explanation": "详尽的因果推导链说明 (现象 -> 证据交叉验证 -> 最终结论)"\n'
            "}"
        )

        ev_desc = "\n".join([f"- [{e.source_type}] {e.query_or_target}: {e.observed_value}" for e in evidences])
        user_content = (
            f"故障服务: {event.service_name}\n"
            f"告警事件: {event.alert_name}\n"
            f"指标与状态证据链:\n{ev_desc or '无明确指标'}\n\n"
            f"日志聚类提取总结:\n{log_summary or event.raw_logs or '无日志'}"
        )

        try:
            content = await self.chat_completion([
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_content},
            ], json_mode=True)
            parsed = self.extract_json_from_response(content)
            if not parsed or "primary_fault" not in parsed:
                return None

            return RootCauseReport(
                incident_id=event.incident_id,
                primary_fault=parsed.get("primary_fault", f"{event.service_name} 故障"),
                root_cause_component=parsed.get("root_cause_component", event.service_name),
                confidence=float(parsed.get("confidence", 0.90)),
                evidence_chain=evidences,
                explanation=parsed.get("explanation", "大模型通过关联证据链推导。"),
            )
        except Exception as e:
            logger.warning(f"LLM RCA 推演异常 (将自动降级为规则引擎): {e}")
            return None

    async def plan_remediation(
        self,
        event: TelemetryEvent,
        rca: RootCauseReport,
        runbooks: List[RunbookMatch],
    ) -> Optional[RemediationPlan]:
        """
        节点 5: 基于 Runbook 知识库规划自愈动作并生成成对逆向回滚原语 (LLM Planner)
        """
        if not self.is_configured():
            return None

        system_prompt = (
            "你是一个精通生产高可用架构与容灾自愈的 Planner SRE 智能体。\n"
            "你的任务是为当前故障生成切实可行的自愈方案。\n"
            "生产安全铁律：\n"
            "1. 必须成对生成逆向原子回滚原语 (rollback_command)，如扩容必须配对缩容，滚动重启必须配对 undo；\n"
            "2. 严禁生成裸删除命令 (如 rm -rf, drop table)，高危动作必须标注 requires_approval: true；\n"
            "3. 优先参考提供的官方 Runbook SOP 预案。\n"
            "输出必须为严格的 JSON 格式：\n"
            "{\n"
            '  "action_name": "动作名称 (如 RollingRestart 或 ScaleUp)",\n'
            '  "command": "具体执行的 Shell/Kubectl/Docker 指令",\n'
            '  "rollback_command": "成对的反向回滚指令",\n'
            '  "risk_level": "LOW" | "MEDIUM" | "HIGH" | "CRITICAL",\n'
            '  "requires_approval": true | false,\n'
            '  "explanation": "方案规划说明"\n'
            "}"
        )

        rb_lines = []
        for rb in runbooks:
            if hasattr(rb, "runbook"):
                item = rb.runbook
                title = getattr(item, "title", "未命名预案")
                rem = getattr(item, "standard_remediation", {})
                cmd = rem.get("command", "") if isinstance(rem, dict) else getattr(rem, "command", "")
            elif isinstance(rb, dict):
                item = rb.get("runbook", {})
                title = item.get("title", rb.get("title", "未命名预案"))
                rem = item.get("standard_remediation", rb.get("standard_remediation", {}))
                cmd = rem.get("command", rb.get("recommended_command", "")) if isinstance(rem, dict) else ""
            else:
                title = getattr(rb, "title", str(rb))
                cmd = getattr(rb, "recommended_command", "")
            rb_lines.append(f"- [{title}] 推荐指令: {cmd}")
        rb_text = "\n".join(rb_lines)
        user_content = (
            f"目标服务: {event.service_name}\n"
            f"告警名称: {event.alert_name}\n"
            f"根因分析结论: {rca.primary_fault} (组件: {rca.root_cause_component})\n\n"
            f"检索到的参考 SOP 预案库:\n{rb_text or '未命中标准预案，请根据根因推导通用最佳实践'}"
        )

        try:
            content = await self.chat_completion([
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_content},
            ], json_mode=True)
            parsed = self.extract_json_from_response(content)
            if not parsed or "command" not in parsed:
                return None

            action = RemediationAction(
                action_name=parsed.get("action_name", "RemediationAction"),
                action_type="scale" if "scale" in parsed.get("command", "") else "restart",
                target_service=event.service_name,
                command=parsed["command"],
                rollback_command=parsed.get("rollback_command", ""),
                risk_level=parsed.get("risk_level", "LOW"),
                requires_approval=bool(parsed.get("requires_approval", False)),
            )

            return RemediationPlan(
                incident_id=event.incident_id,
                plan_id=f"plan-llm-{int(time.time())}",
                actions=[action],
                primary_command=action.command,
                rollback_command=action.rollback_command,
                explanation=parsed.get("explanation", "大模型结合 SOP 预案规划完成。"),
                requires_approval=action.requires_approval,
            )
        except Exception as e:
            logger.warning(f"LLM Planner 规划异常 (将自动降级为内置 SOP 引擎): {e}")
            return None

    async def replan_remediation(
        self,
        event: TelemetryEvent,
        failed_action: str,
        failure_log: str,
        discredited_commands: List[str],
    ) -> Optional[RemediationPlan]:
        """
        节点 11: 一阶段失败后的二阶段自适应重规划 (LLM Re-planning)
        """
        if not self.is_configured():
            return None

        system_prompt = (
            "你是一个具备失败反思与重规划能力的 Senior SRE 智能体。\n"
            "当前一阶段自愈方案已执行完毕但后置指标验证失败或引发了负向劣化，环境已自动安全回滚至初始状态。\n"
            "你的任务是结合一阶段的失败经验，从全新维度（如切流降级、资源隔离、清理配额）生成二阶段自愈方案。\n"
            "硬性要求：严禁重复输出已被列入黑名单的失效指令 (discredited_commands)！\n"
            "输出必须为严格的 JSON 格式：\n"
            "{\n"
            '  "action_name": "二阶段动作名称",\n'
            '  "command": "二阶段全新指令",\n'
            '  "rollback_command": "对应的反向回滚指令",\n'
            '  "risk_level": "LOW" | "MEDIUM" | "HIGH" | "CRITICAL",\n'
            '  "requires_approval": true | false,\n'
            '  "explanation": "二阶段反思与重规划依据"\n'
            "}"
        )

        user_content = (
            f"目标服务: {event.service_name}\n"
            f"一阶段尝试但失败的方案: {failed_action}\n"
            f"失败上下文与指标反馈: {failure_log}\n"
            f"已失效黑名单指令 (严禁使用): {json.dumps(discredited_commands, ensure_ascii=False)}"
        )

        try:
            content = await self.chat_completion([
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_content},
            ], json_mode=True)
            parsed = self.extract_json_from_response(content)
            if not parsed or "command" not in parsed:
                return None

            action = RemediationAction(
                action_name=parsed.get("action_name", "TwoStageRemediationAction"),
                action_type="circuit_breaker" if "circuit" in parsed.get("command", "") else "fallback",
                target_service=event.service_name,
                command=parsed["command"],
                rollback_command=parsed.get("rollback_command", ""),
                risk_level=parsed.get("risk_level", "HIGH"),
                requires_approval=bool(parsed.get("requires_approval", True)),
            )

            return RemediationPlan(
                incident_id=event.incident_id,
                plan_id=f"plan-replan-llm-{int(time.time())}",
                actions=[action],
                primary_command=action.command,
                rollback_command=action.rollback_command,
                explanation=parsed.get("explanation", "大模型结合一阶段失败反馈重规划完成。"),
                requires_approval=action.requires_approval,
            )
        except Exception as e:
            logger.warning(f"LLM Replan 重规划异常 (将自动降级为备选策略池): {e}")
            return None


# 全局单例
ops_llm_client = OpsLLMClient()
