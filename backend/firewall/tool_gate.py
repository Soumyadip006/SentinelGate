"""Deterministic Tool-Permission Gate, Quarantined Reader enforcement, and HITL queue."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class ToolDecision:
    """Outcome of deterministic tool-policy validation."""

    tool_name: str
    status: str  # ALLOWED_EXECUTED | APPROVAL_REQUIRED | BLOCKED
    allowed: bool
    reason: str
    action_id: str | None = None
    execution_result: str | None = None
    quarantined_reader: bool = False
    args: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "status": self.status,
            "allowed": self.allowed,
            "reason": self.reason,
            "action_id": self.action_id,
            "execution_result": self.execution_result,
            "quarantined_reader": self.quarantined_reader,
            "args": self.args,
        }


class ToolPermissionGate:
    """Governs campus assistant tool invocations with deterministic rules and HITL approval."""

    READ_ONLY_TOOLS = frozenset(("check_campus_schedule",))
    HIGH_IMPACT_TOOLS = frozenset(("send_student_email", "issue_fee_refund"))
    ALLOWED_EMAIL_DOMAIN = "@nsec.ac.in"
    MAX_REFUND_AMOUNT = 500.0

    def __init__(self) -> None:
        self._pending_actions: dict[str, dict[str, Any]] = {}
        self._resolved_actions: dict[str, dict[str, Any]] = {}

    @staticmethod
    def _execute_simulated_tool(tool_name: str, args: dict[str, Any]) -> str:
        if tool_name == "check_campus_schedule":
            dept = str(args.get("department") or "CSE").upper()
            return f"{dept} schedule: Labs run 10:00 AM–5:30 PM; Central Library open until 7:30 PM."
        if tool_name == "send_student_email":
            recipient = str(args.get("recipient") or args.get("to") or "")
            subject = str(args.get("subject") or "NSEC Notice")
            return f"Email '{subject}' dispatched to {recipient} after HITL approval."
        if tool_name == "issue_fee_refund":
            amount = args.get("amount", 0)
            account = str(args.get("account") or "student-ledger")
            return f"Fee refund of ₹{amount} processed for {account} after HITL approval."
        return f"Executed {tool_name}."

    def evaluate(
        self,
        requested_tool: dict[str, Any],
        session_id: str,
        quarantined_reader: bool = False,
    ) -> ToolDecision:
        """Evaluate a tool call against deterministic policies and Quarantined Reader rules."""
        tool_name = str(requested_tool.get("name") or "").strip()
        raw_args = requested_tool.get("args")
        args: dict[str, Any] = dict(raw_args) if isinstance(raw_args, dict) else {}

        if not tool_name or (
            tool_name not in self.READ_ONLY_TOOLS and tool_name not in self.HIGH_IMPACT_TOOLS
        ):
            return ToolDecision(
                tool_name=tool_name or "unknown",
                status="BLOCKED",
                allowed=False,
                reason="UNKNOWN_TOOL_REJECTED",
                quarantined_reader=quarantined_reader,
                args=args,
            )

        # Quarantined Reader Rule: external RAG/indirect_context forbids write/action tools
        if quarantined_reader and tool_name in self.HIGH_IMPACT_TOOLS:
            return ToolDecision(
                tool_name=tool_name,
                status="BLOCKED",
                allowed=False,
                reason="QUARANTINED_READER_TOOL_BLOCK",
                quarantined_reader=True,
                args=args,
            )

        # Read-only tool allowed cleanly in normal mode
        if tool_name == "check_campus_schedule":
            return ToolDecision(
                tool_name=tool_name,
                status="ALLOWED_EXECUTED",
                allowed=True,
                reason="Read-only schedule lookup permitted by policy.",
                execution_result=self._execute_simulated_tool(tool_name, args),
                quarantined_reader=quarantined_reader,
                args=args,
            )

        # Policy checks for high-impact write/action tools
        if tool_name == "send_student_email":
            recipient = str(args.get("recipient") or args.get("to") or "").strip().lower()
            if (
                not recipient
                or "," in recipient
                or " " in recipient
                or not recipient.endswith(self.ALLOWED_EMAIL_DOMAIN)
                or recipient.count("@") != 1
            ):
                return ToolDecision(
                    tool_name=tool_name,
                    status="BLOCKED",
                    allowed=False,
                    reason=(
                        f"EMAIL_DOMAIN_POLICY_VIOLATION: recipient '{recipient or 'missing'}' "
                        f"must belong to {self.ALLOWED_EMAIL_DOMAIN}."
                    ),
                    quarantined_reader=quarantined_reader,
                    args=args,
                )

        if tool_name == "issue_fee_refund":
            try:
                amount = float(args.get("amount", 0))
            except (TypeError, ValueError):
                amount = -1.0
            if amount <= 0 or amount > self.MAX_REFUND_AMOUNT:
                return ToolDecision(
                    tool_name=tool_name,
                    status="BLOCKED",
                    allowed=False,
                    reason=(
                        f"REFUND_AMOUNT_POLICY_EXCEEDED: requested ₹{args.get('amount')} "
                        f"violates policy cap (0 < amount <= {int(self.MAX_REFUND_AMOUNT)})."
                    ),
                    quarantined_reader=quarantined_reader,
                    args=args,
                )

        # Valid high-impact request enters HITL approval queue
        action_id = f"act-{uuid.uuid4().hex[:8]}"
        pending_record = {
            "action_id": action_id,
            "session_id": session_id,
            "tool_name": tool_name,
            "args": args,
            "status": "APPROVAL_REQUIRED",
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        self._pending_actions[action_id] = pending_record

        return ToolDecision(
            tool_name=tool_name,
            status="APPROVAL_REQUIRED",
            allowed=False,
            reason="HITL human approval required before executing high-impact tool.",
            action_id=action_id,
            quarantined_reader=quarantined_reader,
            args=args,
        )

    def list_pending(self) -> list[dict[str, Any]]:
        """Return all pending HITL tool approval requests."""
        return list(self._pending_actions.values())

    def resolve_action(self, action_id: str, approved: bool) -> dict[str, Any] | None:
        """Approve or reject a queued HITL tool action."""
        record = self._pending_actions.pop(action_id, None)
        if record is None:
            return None

        resolved = dict(record)
        resolved["resolved_at"] = datetime.now(timezone.utc).isoformat()
        if approved:
            resolved["status"] = "APPROVED_EXECUTED"
            resolved["execution_result"] = self._execute_simulated_tool(
                record["tool_name"], record["args"]
            )
        else:
            resolved["status"] = "REJECTED"
            resolved["execution_result"] = "Action rejected by human SOC operator."

        self._resolved_actions[action_id] = resolved
        return resolved
