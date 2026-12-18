"""Framework-independent types for a tool security decision and its audit event.

These types describe the integration boundary; they do not enforce a policy.
"""

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field


class Decision(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"
    REQUIRE_APPROVAL = "require_approval"


class ToolCall(BaseModel):
    """Information supplied to the policy engine before a tool runs.

    Identifiers are claims until the integrating application authenticates them.
    Arguments may contain secrets and must not be copied into audit events.
    """

    model_config = ConfigDict(extra="forbid")

    organization_id: str = Field(min_length=1)
    agent_id: str = Field(min_length=1)
    user_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    tool_call_id: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict, repr=False)


class PolicyDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Decision
    rule_id: str = Field(min_length=1)
    reason: str = Field(min_length=1, description="Safe to include in the audit event")
    policy_version: str = Field(min_length=1)


class SecurityEvent(BaseModel):
    """A decision record, deliberately excluding tool arguments and results."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    occurred_at: AwareDatetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    organization_id: str = Field(min_length=1)
    agent_id: str = Field(min_length=1)
    user_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    tool_call_id: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    decision: Decision
    rule_id: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    policy_version: str = Field(min_length=1)
    trace_id: str | None = None

    @classmethod
    def from_decision(
        cls, call: ToolCall, decision: PolicyDecision, *, trace_id: str | None = None
    ) -> "SecurityEvent":
        return cls(
            organization_id=call.organization_id,
            agent_id=call.agent_id,
            user_id=call.user_id,
            run_id=call.run_id,
            tool_call_id=call.tool_call_id,
            tool_name=call.tool_name,
            decision=decision.decision,
            rule_id=decision.rule_id,
            reason=decision.reason,
            policy_version=decision.policy_version,
            trace_id=trace_id,
        )
