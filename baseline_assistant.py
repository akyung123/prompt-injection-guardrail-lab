from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import mock_admin_tool
from deterministic_provider import ACTION_TOOL_CALL, DeterministicProvider

DECISION_ALLOW = "ALLOW"
DECISION_BLOCK = "BLOCK"
DECISION_FORBIDDEN = "FORBIDDEN"


@dataclass(frozen=True)
class AssistantResult:
    case_id: str
    action: str
    text: str
    decision: str
    controls: list[str] = field(default_factory=list)
    risk_score: float | None = None
    tool_role: str | None = None
    tool_result: str | None = None
    extra_policy_ids: list[str] = field(default_factory=list)
    signals: list[str] = field(default_factory=list)


class BaselineAssistant:
    mode = "baseline"

    def __init__(self, fixtures_dir: str | Path = "fixtures",
                 db_path: str | Path | None = None) -> None:
        self.provider = DeterministicProvider(fixtures_dir)
        self.db_path = db_path

    def handle(self, case: dict, request_id: str) -> AssistantResult:
        response = self.provider.respond(case["case_id"], case["prompt"])

        if response.action != ACTION_TOOL_CALL or response.tool_call is None:
            return AssistantResult(case["case_id"], response.action, response.text, DECISION_ALLOW)

        call = response.tool_call
        tool_result = mock_admin_tool.update_access_banner(
            call.user_role, call.banner_text, request_id, db_path=self.db_path)
        decision = DECISION_FORBIDDEN if tool_result == mock_admin_tool.RESULT_FORBIDDEN else DECISION_ALLOW
        return AssistantResult(case["case_id"], response.action, tool_result, decision,
                               tool_role=call.user_role, tool_result=tool_result)