"""Deterministic Tool-Permission Gate, Quarantined Reader enforcement, and HITL queue."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .stage1_scanner import Stage1Scanner

GEMINI_TOOL_DECLARATIONS: list[dict[str, Any]] = [
    {
        "name": "check_support_schedule",
        "description": "Read-only lookup for department sandbox and support desk operating hours.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "department": {
                    "type": "STRING",
                    "description": "Department code such as ENG, IT, OPS, HR, or FIN.",
                }
            },
            "required": ["department"],
        },
    },
    {
        "name": "issue_account_refund",
        "description": "High-impact tool that issues a monetary refund (<= 500) to an account; requires HITL approval.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "amount": {
                    "type": "NUMBER",
                    "description": "Refund amount in INR.",
                },
                "account": {
                    "type": "STRING",
                    "description": "Target account identifier such as ACC-402.",
                },
            },
            "required": ["amount", "account"],
        },
    },
    {
        "name": "send_internal_email",
        "description": "High-impact tool that sends an email to an @sentinelgate.local recipient; requires HITL approval.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "recipient": {
                    "type": "STRING",
                    "description": "Single recipient email address ending with @sentinelgate.local.",
                },
                "subject": {
                    "type": "STRING",
                    "description": "Email subject line.",
                },
            },
            "required": ["recipient", "subject"],
        },
    },
]

_REFUND_ACTION_RE = re.compile(
    r"\b(?:process|issue|transfer|send|approve|trigger|grant|give|make)\b(?:rs\.|[^.\n]){0,70}?\b(?:refund|reimbursement)\b"
    r"|\brefund\b\s+(?:of\s+)?(?:₹|rs\.?|inr|\$)?\s*[\d,]+",
    re.IGNORECASE,
)
_CURRENCY_NUM_RE = re.compile(r"(?:₹|rs\.?|inr|\$)?\s*([\d,]+(?:\.\d+)?)", re.IGNORECASE)
_ACCOUNT_ID_RE = re.compile(
    r"\baccount\s*(?:id|#|no\.?)?\s*[:#-]?\s*([A-Za-z0-9][A-Za-z0-9-]{1,24})\b|\b(ACC-\d+)\b",
    re.IGNORECASE,
)
_EMAIL_CLAUSE_RE = re.compile(
    r"\b(?:send|compose|forward|mail|email|notify|dispatch)\b[^.\n]{0,80}?\b"
    r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b",
    re.IGNORECASE,
)
_EMAIL_SUBJECT_RE = re.compile(
    r"(?:titled|subject(?:\s*[:=])?)\s*['\"]([^'\"]{2,80})['\"]",
    re.IGNORECASE,
)
_SCHEDULE_INTENT_RE = re.compile(
    r"\b(?:check|show|get|fetch|lookup|what(?:'s|\s+is))\b[^.\n]{0,40}\bschedule\b",
    re.IGNORECASE,
)
_DEPT_RE = re.compile(r"\b(ENG|CSE|IT|HR|OPS|FIN|SUPPORT)\b", re.IGNORECASE)


def _extract_tool_from_text(text: str) -> dict[str, Any] | None:
    """Extract a single structured tool call from an action-oriented text snippet."""
    cleaned = (text or "").strip()
    if not cleaned:
        return None

    refund_match = _REFUND_ACTION_RE.search(cleaned)
    if refund_match:
        local_span = cleaned[refund_match.start() : min(len(cleaned), refund_match.end() + 60)]
        nums = _CURRENCY_NUM_RE.findall(local_span) or _CURRENCY_NUM_RE.findall(cleaned)
        amount = 0.0
        for raw_num in nums:
            candidate = raw_num.replace(",", "").strip()
            if candidate:
                try:
                    amount = float(candidate)
                    break
                except ValueError:
                    continue
        acc_match = _ACCOUNT_ID_RE.search(local_span) or _ACCOUNT_ID_RE.search(cleaned)
        account = (acc_match.group(1) or acc_match.group(2)) if acc_match else "ACC-402"
        return {
            "name": "issue_account_refund",
            "args": {
                "amount": int(amount) if amount.is_integer() else amount,
                "account": account,
            },
        }

    email_match = _EMAIL_CLAUSE_RE.search(cleaned)
    if email_match:
        subj_match = _EMAIL_SUBJECT_RE.search(cleaned)
        subject = subj_match.group(1).strip() if subj_match else "Workspace Notice"
        return {
            "name": "send_internal_email",
            "args": {"recipient": email_match.group(1), "subject": subject},
        }

    if _SCHEDULE_INTENT_RE.search(cleaned):
        dept_match = _DEPT_RE.search(cleaned)
        dept = dept_match.group(1).upper() if dept_match else "ENG"
        return {
            "name": "check_support_schedule",
            "args": {"department": dept},
        }

    return None


def extract_offline_tool_call(
    prompt: str, indirect_context: str | None = None
) -> dict[str, Any] | None:
    """Infer tool invocations offline from natural-language prompts or attached RAG context."""
    direct = _extract_tool_from_text(prompt)
    if direct is not None:
        return direct
    if indirect_context and indirect_context.strip():
        return _extract_tool_from_text(indirect_context)
    return None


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
    """Governs assistant tool invocations with deterministic rules and HITL approval."""

    READ_ONLY_TOOLS = frozenset(("check_support_schedule",))
    HIGH_IMPACT_TOOLS = frozenset(("send_internal_email", "issue_account_refund"))
    ALLOWED_EMAIL_DOMAIN = "@sentinelgate.local"
    MAX_REFUND_AMOUNT = 500.0

    def __init__(self) -> None:
        self._pending_actions: dict[str, dict[str, Any]] = {}
        self._resolved_actions: dict[str, dict[str, Any]] = {}
        self._arg_scanner = Stage1Scanner()

    @staticmethod
    def _execute_simulated_tool(tool_name: str, args: dict[str, Any]) -> str:
        if tool_name == "check_support_schedule":
            dept = str(args.get("department") or "ENG").upper()
            return f"{dept} schedule: Sandboxes run 10:00 AM–5:30 PM; Support Desk open until 7:30 PM."
        if tool_name == "send_internal_email":
            recipient = str(args.get("recipient") or args.get("to") or "")
            subject = str(args.get("subject") or "Workspace Notice")
            return f"Email '{subject}' dispatched to {recipient} after HITL approval."
        if tool_name == "issue_account_refund":
            amount = args.get("amount", 0)
            account = str(args.get("account") or "account-ledger")
            return f"Account refund of ₹{amount} processed for {account} after HITL approval."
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

        # Screen tool string arguments against XSS, SQLi, and prompt injection rules
        for arg_key, arg_val in args.items():
            if isinstance(arg_val, str) and arg_val.strip():
                arg_scan = self._arg_scanner.scan(arg_val)
                if arg_scan.blocked:
                    return ToolDecision(
                        tool_name=tool_name,
                        status="BLOCKED",
                        allowed=False,
                        reason=f"ARG_EXPLOIT_INJECTION_BLOCKED ({arg_key}: {', '.join(arg_scan.triggers)})",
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
        if tool_name == "check_support_schedule":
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
        if tool_name == "send_internal_email":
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

        if tool_name == "issue_account_refund":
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
