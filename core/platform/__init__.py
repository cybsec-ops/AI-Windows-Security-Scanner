"""Shared platform services for the EDR/SOC application."""

from .events import SecurityEvent
from .storage import EventStore

__all__ = ["SecurityEvent", "EventStore"]
