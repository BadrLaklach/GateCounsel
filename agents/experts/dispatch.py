"""Route PlanTasks to their vulnerability-class expert (expert spec §9).

One shared LLM client, lazily-constructed experts (each builds its retriever
and payload library on first use), keyed by ``PlanTask.expert_route`` with
``vuln_class`` as the accepted fallback so every task the planner emits has
a matching expert.
"""

from __future__ import annotations

from agents.experts.auth_bypass_expert import AuthBypassExpert
from agents.experts.base_expert import BaseExpert, LlmCaller
from agents.experts.idor_expert import IdorExpert
from agents.experts.jwt_expert import JwtExpert
from agents.experts.open_redirect_expert import OpenRedirectExpert
from agents.experts.sqli_expert import SqliExpert
from agents.experts.ssrf_expert import SsrfExpert
from agents.experts.xss_expert import XssExpert
from agents.planner.models.plan_models import PlanTask

__all__ = ["EXPERT_ROUTES", "get_expert", "dispatch_task"]

# expert_route value (as the planner emits it) -> expert class
EXPERT_ROUTES: dict[str, type[BaseExpert]] = {
    "xss_expert": XssExpert,
    "sqli_expert": SqliExpert,
    "ssrf_expert": SsrfExpert,
    "idor_expert": IdorExpert,
    "open_redirect_expert": OpenRedirectExpert,
    "jwt_expert": JwtExpert,
    "auth_bypass_expert": AuthBypassExpert,
}

# vuln_class fallback (route missing/unknown but class known)
_CLASS_ROUTES: dict[str, str] = {
    "xss_reflected": "xss_expert",
    "sqli": "sqli_expert",
    "ssrf": "ssrf_expert",
    "idor": "idor_expert",
    "open_redirect": "open_redirect_expert",
    "jwt_misconfig": "jwt_expert",
    "auth_bypass": "auth_bypass_expert",
}


class ExpertDispatcher:
    """Shared-client, lazily-constructed expert registry."""

    def __init__(self, llm_client: LlmCaller) -> None:
        self.llm = llm_client
        self._experts: dict[str, BaseExpert] = {}

    def get_expert(self, task: PlanTask) -> BaseExpert:
        """The expert for one task; raises ValueError for unroutable tasks."""
        route = task.expert_route if task.expert_route in EXPERT_ROUTES \
            else _CLASS_ROUTES.get(task.vuln_class, "")
        if not route:
            raise ValueError(
                f"task {task.id}: no expert for route {task.expert_route!r} / "
                f"class {task.vuln_class!r}")
        expert = self._experts.get(route)
        if expert is None:
            expert = EXPERT_ROUTES[route](self.llm)
            self._experts[route] = expert
        return expert

    def dispatch_task(self, task: PlanTask) -> list:
        """All verdicts for one task (one per target parameter)."""
        return self.get_expert(task).run(task)


def get_expert(task: PlanTask, llm_client: LlmCaller) -> BaseExpert:
    """One-shot helper (builds a fresh expert; prefer ExpertDispatcher in loops)."""
    return ExpertDispatcher(llm_client).get_expert(task)
