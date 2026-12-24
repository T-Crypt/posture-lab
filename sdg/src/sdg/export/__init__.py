"""Baseline builders: tenant exports in, SecurityEnvironment out (adr/0007).

Builders are pure: they take parsed export documents and return an IR dict.
The CLI validates the result and writes it. Builders never touch the network;
fetching lives in sdg.auth.entra.
"""

from sdg.export.entra import build_environment, referenced_groups
from sdg.export.firewall import build_environment as build_firewall_environment

__all__ = ["build_environment", "build_firewall_environment", "referenced_groups"]