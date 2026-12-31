"""Sandboxed tool protocol and mock world."""

from taintgate.tools.base import Tool, ToolResult
from taintgate.tools.mock import MockWorld

__all__ = ["MockWorld", "Tool", "ToolResult"]
