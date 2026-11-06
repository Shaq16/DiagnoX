"""
Tracer module for DiagnoX agent observability.

Records agent decisions, node executions, and tool calls in real-time
with rich terminal output and database persistence.
"""

from datetime import datetime, timezone
from typing import Any, Optional

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from diagno_x.db.database import Database


# Shared rich console for colored output
_console = Console()

# Action type constants
ACTION_NODE = "node_execution"
ACTION_TOOL = "tool_call"
ACTION_DECISION = "decision"


class Tracer:
    """Records and displays agent execution traces for observability.

    Captures timestamped events for every node execution, tool call,
    and decision made by the agent during a scan. Events are printed
    to the terminal in real-time using rich and persisted to the database.

    Args:
        scan_id: The scan this tracer is attached to.
        db: Database instance for persistence.

    Example:
        >>> tracer = Tracer("scan-123", db)
        >>> tracer.trace_node("recon_node", "Starting recon", "Found 5 pages")
        >>> tracer.save_trace()
    """

    def __init__(self, scan_id: str, db: Database) -> None:
        """Initialize the tracer.

        Args:
            scan_id: Unique scan identifier.
            db: Database instance for persisting trace logs.
        """
        self.scan_id = scan_id
        self.db = db
        self._trace: list[dict[str, Any]] = []

    def trace_node(
        self,
        node_name: str,
        input_summary: str,
        output_summary: str,
        decision: str = "",
    ) -> None:
        """Record a LangGraph node execution.

        Args:
            node_name: Name of the node being executed.
            input_summary: Brief summary of node input.
            output_summary: Brief summary of node output.
            decision: Optional decision description.
        """
        timestamp = datetime.now(timezone.utc)
        entry = {
            "timestamp": timestamp.isoformat(),
            "node": node_name,
            "action": ACTION_NODE,
            "input": input_summary,
            "output": output_summary,
            "decision": decision,
        }
        self._trace.append(entry)

        # Real-time terminal output
        title = Text(f"🔄 Node: {node_name}", style="bold cyan")
        body = Text()
        body.append("Input:  ", style="bold")
        body.append(f"{input_summary}\n")
        body.append("Output: ", style="bold")
        body.append(f"{output_summary}")
        if decision:
            body.append("\n")
            body.append("Decision: ", style="bold yellow")
            body.append(decision)

        _console.print(Panel(body, title=title, border_style="cyan", expand=False))

    def trace_tool(
        self,
        tool_name: str,
        input_data: Any,
        output_data: Any,
        success: bool = True,
    ) -> None:
        """Record a tool call (HTTP request, browser action, etc.).

        Args:
            tool_name: Name of the tool invoked.
            input_data: Input passed to the tool.
            output_data: Output returned by the tool.
            success: Whether the tool call succeeded.
        """
        timestamp = datetime.now(timezone.utc)

        # Truncate large data for trace storage
        input_str = self._truncate(input_data)
        output_str = self._truncate(output_data)

        entry = {
            "timestamp": timestamp.isoformat(),
            "node": tool_name,
            "action": ACTION_TOOL,
            "input": input_str,
            "output": output_str,
            "decision": f"success={success}",
        }
        self._trace.append(entry)

        # Real-time terminal output
        status_icon = "✅" if success else "❌"
        status_style = "green" if success else "red"
        title = Text(f"🔧 Tool: {tool_name} {status_icon}", style=f"bold {status_style}")

        body = Text()
        body.append("Input:  ", style="bold")
        body.append(f"{input_str}\n")
        body.append("Output: ", style="bold")
        body.append(f"{output_str}")

        _console.print(Panel(body, title=title, border_style=status_style, expand=False))

    def trace_decision(
        self,
        node_name: str,
        decision: str,
        reasoning: str,
    ) -> None:
        """Record an agent decision point.

        Args:
            node_name: Name of the node making the decision.
            decision: The decision that was made.
            reasoning: Reasoning behind the decision.
        """
        timestamp = datetime.now(timezone.utc)
        entry = {
            "timestamp": timestamp.isoformat(),
            "node": node_name,
            "action": ACTION_DECISION,
            "input": reasoning,
            "output": decision,
            "decision": decision,
        }
        self._trace.append(entry)

        # Real-time terminal output
        title = Text(f"🧠 Decision: {node_name}", style="bold magenta")
        body = Text()
        body.append("Decision:  ", style="bold yellow")
        body.append(f"{decision}\n")
        body.append("Reasoning: ", style="bold")
        body.append(reasoning)

        _console.print(Panel(body, title=title, border_style="magenta", expand=False))

    def get_trace(self) -> list[dict[str, Any]]:
        """Return the full trace as a list of dictionaries.

        Returns:
            List of trace entry dictionaries with timestamp, node, action,
            input, output, and decision fields.
        """
        return list(self._trace)

    def save_trace(self) -> None:
        """Persist all trace entries to the database.

        Saves each trace entry as a TraceLog record. Entries that fail
        to save are logged but don't block other entries.
        """
        for entry in self._trace:
            try:
                self.db.save_trace_log({
                    "scan_id": self.scan_id,
                    "node_name": entry["node"],
                    "action": entry["action"],
                    "input_data": entry.get("input", ""),
                    "output_data": entry.get("output", ""),
                    "decision": entry.get("decision", ""),
                    "timestamp": datetime.fromisoformat(entry["timestamp"]),
                })
            except Exception as e:
                _console.print(
                    f"[red]Warning: Failed to save trace entry: {e}[/red]"
                )

    def get_formatted_trace(self) -> str:
        """Return a human-readable summary of the full trace.

        Returns:
            Formatted string with all trace events, suitable for
            inclusion in reports or logs.
        """
        if not self._trace:
            return "No trace events recorded."

        lines: list[str] = []
        lines.append("=" * 70)
        lines.append(f"  EXECUTION TRACE — Scan: {self.scan_id}")
        lines.append("=" * 70)

        for i, entry in enumerate(self._trace, 1):
            ts = entry["timestamp"]
            # Parse and format timestamp for readability
            try:
                dt = datetime.fromisoformat(ts)
                ts_display = dt.strftime("%H:%M:%S.%f")[:-3]
            except (ValueError, TypeError):
                ts_display = str(ts)

            action = entry["action"]
            node = entry["node"]

            # Choose icon based on action type
            if action == ACTION_NODE:
                icon = "🔄"
                label = "NODE"
            elif action == ACTION_TOOL:
                icon = "🔧"
                label = "TOOL"
            elif action == ACTION_DECISION:
                icon = "🧠"
                label = "DECISION"
            else:
                icon = "📝"
                label = action.upper()

            lines.append(f"\n  [{i:03d}] {icon} {label}: {node}  @ {ts_display}")
            lines.append(f"        Input:  {entry.get('input', 'N/A')}")
            lines.append(f"        Output: {entry.get('output', 'N/A')}")
            if entry.get("decision"):
                lines.append(f"        Decision: {entry['decision']}")
            lines.append("  " + "-" * 66)

        lines.append(f"\n  Total events: {len(self._trace)}")
        lines.append("=" * 70)

        return "\n".join(lines)

    @staticmethod
    def _truncate(data: Any, max_length: int = 500) -> str:
        """Truncate data to a maximum string length for storage.

        Args:
            data: Data to truncate (converted to string first).
            max_length: Maximum character length.

        Returns:
            Truncated string representation.
        """
        text = str(data)
        if len(text) > max_length:
            return text[:max_length] + "... [truncated]"
        return text
