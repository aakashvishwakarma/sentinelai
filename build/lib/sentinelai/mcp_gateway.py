"""Transport-neutral MCP authorization gateway; tool execution must pass this boundary."""

from .core import Decision, ToolCall, authorize


class MCPGateway:
    def authorize_call(self, call: ToolCall):
        return authorize(call)

    async def execute(self, call: ToolCall, executor):
        decision, reason, risk = self.authorize_call(call)
        if decision != Decision.ALLOW:
            return {
                "executed": False,
                "decision": decision.value,
                "reason": reason,
                "risk_score": risk,
            }
        result = await executor(call.tool, call.arguments)
        return {"executed": True, "decision": decision.value, "result": result}
