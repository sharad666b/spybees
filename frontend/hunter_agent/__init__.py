"""Spybees Hunter Agent — runs Playwright locally on a user's machine.

Architecture: HTTPS long-poll client against the central Spybees backend.
Target credentials are decrypted locally (never seen by backend after
dispatch). Playwright + Chromium run on the user's own OS.

Supported platforms: Windows 10+, Linux (glibc 2.31+), macOS 12+.
"""
__version__ = "1.0.0"
