import unittest

from pydantic import ValidationError

from agent_abus.security_contract import PolicyDecision, SecurityEvent, ToolCall


class SecurityContractTests(unittest.TestCase):
    def setUp(self):
        self.call = ToolCall(
            organization_id="org-1", agent_id="agent-1", user_id="user-1",
            run_id="run-1", tool_call_id="call-1", tool_name="send_email",
            arguments={"body": "secret-value"},
        )
        self.decision = PolicyDecision(
            decision="block", rule_id="external-email", reason="External recipient",
            policy_version="1",
        )

    def test_event_correlates_decision_without_copying_arguments(self):
        event = SecurityEvent.from_decision(self.call, self.decision, trace_id="trace-1")
        data = event.model_dump(mode="json")
        self.assertEqual(data["tool_call_id"], "call-1")
        self.assertEqual(data["decision"], "block")
        self.assertEqual(data["trace_id"], "trace-1")
        self.assertNotIn("secret-value", event.model_dump_json())
        self.assertEqual(SecurityEvent.model_validate_json(event.model_dump_json()), event)

    def test_rejects_unknown_decisions_extra_fields_and_naive_timestamps(self):
        with self.assertRaises(ValidationError):
            PolicyDecision(decision="maybe", rule_id="r", reason="r", policy_version="1")
        data = SecurityEvent.from_decision(self.call, self.decision).model_dump()
        with self.assertRaises(ValidationError):
            SecurityEvent.model_validate({**data, "arguments": {}})
        with self.assertRaises(ValidationError):
            SecurityEvent.model_validate({**data, "occurred_at": "2026-12-18T10:00:00"})


if __name__ == "__main__":
    unittest.main()
