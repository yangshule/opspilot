"""
Human-in-the-Loop (HITL) 人机协同审批模块
"""

from agent.approval.models import (
    ApprovalStatus,
    ApprovalAction,
    UserRole,
    ApprovalDecision,
    ApprovalTicket,
    ApprovalStats,
    calculate_action_hash,
    MatchedRunbookInfo,
    DiagnosticAttribution,
)
from agent.approval.manager import (
    ApprovalManager,
    approval_manager,
    SecurityViolationError,
    ConcurrencyConflictError,
    ValidationError,
    PermissionDeniedError,
    ExpiredTicketError,
    verify_webhook_signature,
    generate_webhook_signature,
    WEBHOOK_HMAC_SECRET,
)
from agent.approval.blast_radius import (
    BlastRadiusCalculator,
    BlastRadiusLevel,
    BlastRadiusAssessment,
)

__all__ = [
    "ApprovalStatus",
    "ApprovalAction",
    "UserRole",
    "ApprovalDecision",
    "ApprovalTicket",
    "ApprovalStats",
    "calculate_action_hash",
    "MatchedRunbookInfo",
    "DiagnosticAttribution",
    "ApprovalManager",
    "approval_manager",
    "SecurityViolationError",
    "ConcurrencyConflictError",
    "ValidationError",
    "PermissionDeniedError",
    "ExpiredTicketError",
    "verify_webhook_signature",
    "generate_webhook_signature",
    "WEBHOOK_HMAC_SECRET",
    "BlastRadiusCalculator",
    "BlastRadiusLevel",
    "BlastRadiusAssessment",
]
