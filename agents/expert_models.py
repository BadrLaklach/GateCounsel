"""Expert-stage data contracts (expert spec §4).

`ExpertVerdict` is the frozen handoff between the (reasoning-only) expert
agents and the future Exploit Agent. It is an UNEXECUTED proposal: it
carries no authority, grants no scope, and is never a finding — the Exploit
Agent must re-validate every field against the originating task and the
harmless-lab allowlist before anything is dispatched.

Specialization note (November 2026): experts are Tier-1 only — one strong
generalist LLM specialized per class via retrieval and prompting. The
`tier` field stays in the contract ("tier1_rag" today) so a future
fine-tuned variant is additive, exactly as the spec's Tier-2 plumbing
intended.
"""

from __future__ import annotations

from typing import Literal, Optional
from pydantic import BaseModel, Field, field_validator

ExpertTier = Literal["tier1_rag", "tier2_finetuned"]
InjectionPoint = Literal["query", "body", "header", "cookie"]


class ExpertVerdict(BaseModel):
    """One expert proposal for one target parameter of one PlanTask.

    16 fields, expert spec §4. Fields copied from the task (task_id,
    vuln_class, endpoint_url, method) are authoritative from the task and
    never re-decided by the model.
    """

    task_id: str
    vuln_class: str                      # copied from the PlanTask
    endpoint_url: str                    # copied from the PlanTask
    method: str                          # copied from the PlanTask
    target_param: str                    # the ONE parameter this verdict targets
    payload: str                         # exact value to send
    payload_encoding: Optional[str] = None   # "url" | "base64" | "none" | ...
    injection_point: InjectionPoint = "query"
    expected_success_signal: str         # plain-language proof the Exploit Agent looks for
    confidence: float = 0.0              # expert's own calibrated estimate, 0.0-1.0
    reasoning: str = ""
    alternate_payloads: list[str] = Field(default_factory=list)  # 0-3 fallbacks
    requires_auth_context: bool = False
    tier: ExpertTier = "tier1_rag"
    model_name: str = ""                 # exact model that produced this verdict
    retrieved_sources: list[str] = Field(default_factory=list)  # chunk ids actually in the prompt

    @field_validator("confidence")
    @classmethod
    def _clamp_confidence(cls, value: float) -> float:
        return max(0.0, min(1.0, float(value)))

    @property
    def parse_failed(self) -> bool:
        """True for the structured fallback verdict emitted when the model
        reply could not be parsed after the retry — never an exception."""
        return self.confidence == 0.0 and self.payload == ""
