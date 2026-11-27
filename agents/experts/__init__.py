"""Vulnerability-class expert agents (expert spec): reasoning only, no network.

Experts consume one PlanTask, retrieve class knowledge + payloads, ask the
LLM, and return validated ExpertVerdict objects. They never contact the
target; that boundary belongs to the future Exploit Agent.
"""
