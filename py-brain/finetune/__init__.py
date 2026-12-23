"""
SRE 运维领域大模型微调与蒸馏优化包 (finetune)
"""

from finetune.models import (
    DatasetFormat,
    TaskCategory,
    ModelRole,
    SREDatasetItem,
    DPOPreferencePair,
    DistillationBatch,
    LocalInferenceResult,
    QuantizationPrecision,
    LoRAAdapterType,
    DualBaselineMetrics,
    ModelIntegrityCheckResult,
    KVCacheBudgetStatus,
)
from finetune.dataset_generator import SREDatasetGenerator
from finetune.distillation_engine import (
    SREDistillationEngine,
    SAFETY_CRITICAL_KEYWORDS,
)
from finetune.local_engine import (
    LocalSREInferenceEngine,
    DOMAIN_RESERVED_VOCABULARY,
    MultiAdapterRouter,
    AirGappedInferenceValidator,
    CloudEdgeFailoverRouter,
    LocalRAGSanitizerClosedLoop,
    CatastrophicForgettingEvaluator,
    QuantizationProfileManager,
    KVCacheBudgetManager,
    LongTailGeneralizationEvaluator,
    GuidedDecodingFSM,
    ModelIntegrityVerifier,
    MembershipInferenceDefenseAuditor,
    EdgePerformanceBenchmark,
)

__all__ = [
    "DatasetFormat",
    "TaskCategory",
    "ModelRole",
    "SREDatasetItem",
    "DPOPreferencePair",
    "DistillationBatch",
    "LocalInferenceResult",
    "QuantizationPrecision",
    "LoRAAdapterType",
    "DualBaselineMetrics",
    "ModelIntegrityCheckResult",
    "KVCacheBudgetStatus",
    "SREDatasetGenerator",
    "SREDistillationEngine",
    "SAFETY_CRITICAL_KEYWORDS",
    "LocalSREInferenceEngine",
    "DOMAIN_RESERVED_VOCABULARY",
    "MultiAdapterRouter",
    "AirGappedInferenceValidator",
    "CloudEdgeFailoverRouter",
    "LocalRAGSanitizerClosedLoop",
    "CatastrophicForgettingEvaluator",
    "QuantizationProfileManager",
    "KVCacheBudgetManager",
    "LongTailGeneralizationEvaluator",
    "GuidedDecodingFSM",
    "ModelIntegrityVerifier",
    "MembershipInferenceDefenseAuditor",
    "EdgePerformanceBenchmark",
]
