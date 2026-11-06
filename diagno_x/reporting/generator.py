"""
Report Generator Module for DiagnoX.

Formats scan findings, risk scores, and evidence artifacts into markdown, HTML, and JSON.
"""

import json
from pathlib import Path
from typing import Any, Optional


class ReportGenerator:
    """Utilities for rendering and converting DiagnoX security reports."""

    @staticmethod
    def to_json(report_data: dict[str, Any]) -> str:
        """Convert report dict to formatted JSON string."""
        return json.dumps(report_data, indent=2)

    @staticmethod
    def save_markdown(markdown_text: str, output_path: str) -> str:
        """Save raw markdown report to destination file path."""
        p = Path(output_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(markdown_text, encoding="utf-8")
        return str(p.resolve())

