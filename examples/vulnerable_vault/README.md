"""Synthetic vulnerable Move project for demo audits.

This file lives in examples/ so users can run:
    python -m movesentry scan examples/vulnerable_vault
    python -m movesentry audit examples/vulnerable_vault --out examples/report.md

It intentionally contains common Sui Move bugs the auditor should catch.
DO NOT use any of this code in production.
"""
