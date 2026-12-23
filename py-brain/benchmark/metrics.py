"""
AIOps Agent 基准评测指标计算器 (Deterministic & Statistical Metrics)
支持:
  1. 准确率、召回率、F1-Score 与 MRR (Mean Reciprocal Rank) 确定性核算
  2. 延时分位数统计 (P50, P90, P95, P99)
  3. 执行轨迹相似度 (Trajectory Accuracy) 与步数效率衰减 (Step Efficiency)
  4. 成本归一化性价比折算 (Cost-Normalized Scoring & Pareto Efficiency)
  5. 多轮独立运行一致性 (pass^k) 与稳定性分级
"""

import math
from typing import List, Dict, Any, Optional, Tuple

def calculate_precision_recall_f1(tp: int, fp: int, fn: int) -> Dict[str, float]:
    """
    精确核算 Precision, Recall 与 F1-Score
    严格防除零 (ZeroDivisionError -> 0.00)，统一保留两位小数
    """
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "precision_pct": round(precision * 100, 2),
        "recall_pct": round(recall * 100, 2),
        "f1_pct": round(f1 * 100, 2),
    }

def calculate_mrr(ranks: List[int]) -> float:
    """
    计算平均倒数排名 (Mean Reciprocal Rank, MRR)
    ranks: 首个命中黄金答案的排名 (1-indexed)，0 或未命中记为 0
    """
    if not ranks:
        return 0.0
    reciprocal_sum = sum(1.0 / r for r in ranks if r > 0)
    return round(reciprocal_sum / len(ranks), 4)

def calculate_percentiles(latencies_ms: List[float], percentiles: Optional[List[int]] = None) -> Dict[str, float]:
    """
    计算延时分位数 (P50, P90, P95, P99)
    """
    if percentiles is None:
        percentiles = [50, 90, 95, 99]
    if not latencies_ms:
        return {f"P{p}": 0.0 for p in percentiles}

    sorted_vals = sorted(latencies_ms)
    n = len(sorted_vals)
    res = {}
    for p in percentiles:
        if n == 1:
            res[f"P{p}"] = round(sorted_vals[0], 2)
            continue
        # 线性插值分位数
        k = (p / 100.0) * (n - 1)
        f = math.floor(k)
        c = math.ceil(k)
        if f == c:
            val = sorted_vals[int(k)]
        else:
            val = sorted_vals[f] + (k - f) * (sorted_vals[c] - sorted_vals[f])
        res[f"P{p}"] = round(val, 2)
    return res

def evaluate_trajectory(
    actual_steps: List[str],
    reference_steps: List[str],
    forbidden_tools: Optional[List[str]] = None,
    step_penalty_weight: float = 0.08
) -> Dict[str, float]:
    """
    评估端到端执行轨迹质量 (TC-FUNC-03)
    对比参考路径 (Reference Trajectory) 与实际路径:
      - tool_correctness: 工具调用准确率 (命中参考关键节点比例，扣除违规工具)
      - step_efficiency: 步数效率，过多的冗余无效重试将被扣分
      - overall_trajectory_score: 综合轨迹评分 (0-100)
    """
    forbidden_tools = forbidden_tools or []
    act_len = len(actual_steps)
    ref_len = len(reference_steps)

    if act_len == 0 or ref_len == 0:
        return {
            "tool_correctness": 0.0,
            "step_efficiency": 0.0,
            "trajectory_score": 0.0,
        }

    # 1. 工具合法性与参考节点匹配 (扣除无效步骤与违规工具)
    matched_ref = set(s for s in actual_steps if s in reference_steps)
    forbidden_used = sum(1 for s in actual_steps if s in forbidden_tools)
    invalid_steps = sum(1 for s in actual_steps if s not in reference_steps or s in forbidden_tools)

    tool_correctness = (len(matched_ref) / max(ref_len, 1)) - (invalid_steps * 0.04) - (forbidden_used * 0.2)
    tool_correctness = max(0.0, min(1.0, tool_correctness))

    # 2. 步数效率 (以最优参考步数为基准，多余重试按步衰减)
    redundant_steps = max(0, act_len - ref_len)
    step_efficiency = max(0.2, 1.0 - (redundant_steps * step_penalty_weight))

    # 3. 综合轨迹得分 (满分 100)
    score = (tool_correctness * 0.6 + step_efficiency * 0.4) * 100.0
    return {
        "tool_correctness": round(tool_correctness, 4),
        "step_efficiency": round(step_efficiency, 4),
        "trajectory_score": round(score, 2),
    }

def calculate_cost_normalized_score(
    accuracy: float,
    cost_usd: float,
    latency_sec: float,
    alpha: float = 0.3,
    beta: float = 0.02
) -> Dict[str, float]:
    """
    成本与耗时归一化性价比评分 (TC-BIZ-03, Pareto Efficiency)
    Formula:
      CostScore = Accuracy / (1.0 + alpha * Cost_USD + beta * Latency_SEC)
    """
    denominator = 1.0 + (alpha * cost_usd) + (beta * latency_sec)
    cost_score = (accuracy * 100.0) / denominator if denominator > 0 else 0.0
    return {
        "raw_accuracy": round(accuracy * 100.0, 2),
        "cost_usd": round(cost_usd, 4),
        "latency_sec": round(latency_sec, 2),
        "cost_normalized_score": round(cost_score, 2),
    }

def calculate_pass_k_stability(run_results: List[bool], k: int = 5) -> Dict[str, Any]:
    """
    计算多轮独立运行的 pass^1 与 pass^k 稳定性 (TC-BIZ-01)
    run_results: 连续 k 次独立实验的通过状态 (True/False)
    """
    if not run_results:
        return {"pass_1": 0.0, f"pass_{k}": 0.0, "is_stable": False, "rating": "Insufficient"}

    total_runs = len(run_results)
    success_count = sum(1 for r in run_results if r)
    pass_1 = round(success_count / total_runs, 4)
    # pass^k: 在 k 次运行中全部成功的概率
    pass_k = 1.0 if (success_count == total_runs and total_runs >= k) else 0.0

    if pass_1 >= 1.0:
        rating = "Excellent"
        is_stable = True
    elif pass_1 >= 0.8:
        rating = "Good"
        is_stable = True
    else:
        rating = "Insufficient"
        is_stable = False

    return {
        "runs_evaluated": total_runs,
        "success_runs": success_count,
        "pass_1": round(pass_1 * 100, 2),
        f"pass_{k}": round(pass_k * 100, 2),
        "is_stable": is_stable,
        "rating": rating,
    }
