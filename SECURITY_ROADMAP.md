# Reusable agent security: step 1

The first integration boundary is defined in `agent_abus/security_contract.py`.
It is framework-independent and can be used by an adapter before a tool runs.
This step defines data types only: no policy is evaluated, tool call blocked,
event stored, or alert sent yet.

## Contract

1. The adapter constructs `ToolCall` with organization, agent, user, run, call,
   and tool identifiers, plus the arguments the policy must inspect.
2. A policy engine returns `PolicyDecision`: `allow`, `block`, or
   `require_approval`, with a rule ID, safe reason, and policy version.
3. `SecurityEvent.from_decision()` produces a versioned decision record, with
   an optional Langfuse trace ID. Tool arguments and results are not copied.

`require_approval` is not permission to execute: an eventual integration must
keep the action pending until an authorized approval is checked. A decision
event records the policy result, not proof that an action was executed or
stopped. Execution outcomes will need their own explicit record when the
adapter is built.

## Trust and privacy boundaries

The application authenticates users and organizations and supplies trusted
identity to the adapter; identifiers in a `ToolCall` are not authentication.
Arguments may contain sensitive data, so do not log the request or serialize it
to an audit sink. Event identifiers and reasons can themselves be sensitive:
use opaque IDs and fixed, sanitized policy reasons, and apply access and
retention controls. The schema alone cannot enforce these operational controls.

The eventual service must define tenant isolation, failure handling, approval
authorization, concurrent calls, durable audit records, and trace delivery.
The schema does not provide any of these guarantees. Langfuse remains an
observability destination, not the enforcement point.

## Acceptance and next step

The contract accepts a valid decision, supports JSON round trips, rejects unknown
decisions and fields, requires timezone-aware event timestamps, and keeps tool
arguments out of generated audit events. Run:

```bash
.venv/bin/python -m unittest discover -s tests -v
```

Next, build a Pydantic AI adapter that evaluates this contract before tool
execution, with a local policy and a demonstrable blocked call. Preserve the
existing lab's vulnerable mode for before/after comparisons.
