"""LangGraph node: consume state['plan'], emit state['verdicts'] (spec §10).

Per-task failure isolation: an expert that raises (bad LLM response,
retrieval error, unroutable class) is caught and logged for THAT task; the
batch continues. Experts that return structured fallback verdicts
(confidence 0.0) flow through like any other verdict — that is the
designed degradation, not a failure.

Mirrors planner_node's isolation: imports nothing from recon; reads only
the plan the planner already validated.
"""

from __future__ import annotations

import logging
from typing import Any, Callable, TypedDict

from agents.expert_models import ExpertVerdict
from agents.experts.dispatch import ExpertDispatcher
from agents.planner.client.llm_client import LLMClient, llm_config_from_env
from agents.planner.models.plan_models import AttackPlan

log = logging.getLogger("gatecounsel.experts.node")

# test seam: a factory (config|None) -> dispatcher; the default builds the
# real shared-client dispatcher from the resolved provider config
DispatcherFactory = Callable[[dict[str, str] | None], ExpertDispatcher]


class ExpertsState(TypedDict, total=False):
    """Graph keys this node reads ('plan') and writes ('verdicts')."""

    plan: dict[str, Any]
    verdicts: list[dict[str, Any]]
    experts_done: bool
    experts_errors: list[str]
    llm_config: dict[str, str]  # optional pre-built provider config


def experts_node(state: ExpertsState,
                 make_dispatcher: DispatcherFactory | None = None) -> dict[str, Any]:
    """Dispatch every PlanTask to its expert; collect ExpertVerdicts.

    ``make_dispatcher`` is the test seam; LangGraph always calls this node
    with state only, which uses the real provider config.
    """
    plan_dict = state.get("plan")
    if not plan_dict:
        raise ValueError("experts_node: state['plan'] is missing — run the planner first")
    plan = AttackPlan.model_validate(plan_dict)

    config = state.get("llm_config")
    if config is None:
        config = llm_config_from_env()
    if not config:
        return {
            "verdicts": [],
            "experts_done": True,
            "experts_errors": ["no LLM key configured — no expert verdicts "
                               "produced (plan retained for review)"],
        }

    build = make_dispatcher or _default_dispatcher
    dispatcher = build(config)
    verdicts: list[ExpertVerdict] = []
    errors: list[str] = []
    for task in plan.tasks:
        try:
            verdicts.extend(dispatcher.dispatch_task(task))
        except Exception as exc:  # one bad task must never abort the batch
            message = f"task {task.id} ({task.vuln_class}) failed: {type(exc).__name__}: {exc}"
            errors.append(message)
            log.warning("experts: %s", message)

    log.info("experts: %d verdict(s) from %d task(s), %d task-level failure(s)",
             len(verdicts), len(plan.tasks), len(errors))
    return {
        "verdicts": [v.model_dump() for v in verdicts],
        "experts_done": True,
        "experts_errors": errors,
    }


def _default_dispatcher(config: dict[str, str]) -> ExpertDispatcher:
    return ExpertDispatcher(LLMClient(config))
