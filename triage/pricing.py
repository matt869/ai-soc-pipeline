"""Token prices and cost accounting, shared by the budget guard and the evaluation."""

from __future__ import annotations

from typing import Any

# USD per million tokens: input, output, cache read, cache write (5-minute TTL).
PRICES: dict[str, tuple[float, float, float, float]] = {
    "claude-opus-5-5": (4.00, 20.00, 0.20, 5.00),
    "claude-sonnet-5-5": (2.00, 10.00, 0.20, 2.50),
    "claude-opus-5": (5.00, 25.00, 0.50, 6.25),
    "claude-opus-4-8": (5.00, 25.00, 0.50, 6.25),
    "claude-haiku-4-5": (1.00, 5.00, 0.10, 1.25),
    "gemini-2.5-pro": (1.25, 10.00, 0.3125, 0.0),
    "gemini-2.5-flash-lite": (0.10, 0.40, 0.025, 0.0),
    "gemini-2.5-flash": (0.30, 2.50, 0.075, 0.0),
}
# Unknown models (e.g. a new fallback target) are costed at the most expensive known rate,
# so a budget errs on the side of stopping early.
_WORST_CASE = max(PRICES.values(), key=lambda p: p[1])
# Longest prefix first so gemini-2.5-flash-lite-001 matches gemini-2.5-flash-lite before gemini-2.5-flash.
_PREFIXES = sorted(PRICES, key=len, reverse=True)

BATCH_DISCOUNT = 0.5  # Message Batches API requests are billed at half the live price


def resolve_price(model: str | None) -> tuple[float, float, float, float]:
    if not model:
        return _WORST_CASE
    if model in PRICES:
        return PRICES[model]
    for prefix in _PREFIXES:
        if model.startswith(f"{prefix}-"):
            return PRICES[prefix]
    return _WORST_CASE


def cost_usd(usage: dict[str, Any] | None, model: str | None, batch: bool = False) -> float:
    if not usage:
        return 0.0
    price = resolve_price(model)
    usd = (usage.get("input_tokens", 0) * price[0] + usage.get("output_tokens", 0) * price[1]
           + usage.get("cache_read_input_tokens", 0) * price[2]
           + usage.get("cache_creation_input_tokens", 0) * price[3]) / 1e6
    return usd * BATCH_DISCOUNT if batch else usd
