#!/usr/bin/env python3
"""
Chance Slots — Provably Fair Verification

Accepts JSON from GET /api/mini-games/slots/proof/{round_id}.
Only the Python standard library is needed.

Usage:
    python slots.py path/to/slots-proof.json
    python slots.py path/to/slots-proof.json --rolls

How a round is verified:
  1. server_seed_hash == SHA-256(server_seed): the hash was committed before the bet.
  2. Rolls are drawn from HMAC_SHA256(key=server_seed, message=f"{client_seed}:{nonce}"):
     each 32-byte digest is read 4 bytes at a time (big-endian unsigned int).
     Values >= 4_294_000_000 are skipped to avoid modulo bias; otherwise
     roll = word % 1_000_000. Once the 32 bytes are exhausted, the next block
     uses message f"{client_seed}:{nonce}:{block}" for block = 1, 2, ...
  3. Note: payout tables (RTP / hit / tumble / shard weights) live in server config
     and are not included in the proof payload; the server vouches for the
     table replay via `verified`, while this script independently verifies the
     seed commitment and every RNG roll.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
from decimal import Decimal, InvalidOperation, ROUND_DOWN
from pathlib import Path
from typing import Any

ROLL_BOUND = 1_000_000
UINT32_LIMIT = (2**32 // ROLL_BOUND) * ROLL_BOUND  # 4_294_000_000
VALID_ROLL_TYPES = frozenset(
    {"hit", "win", "tumble", "scatter", "multipliers", "multiplier"}
)
_MILLI = Decimal("0.001")
LINE = "─" * 78


def hmac_hex(server_seed: str, message: str) -> str:
    return hmac.new(server_seed.encode(), message.encode(), hashlib.sha256).hexdigest()


def recompute_rolls(
    server_seed: str, client_seed: str, nonce: int, count: int
) -> list[int]:
    """Recompute the first `count` outcome rolls from the seeds."""
    base_message = f"{client_seed}:{nonce}"
    block = 0
    buf = b""
    pos = 0
    rolls: list[int] = []

    while len(rolls) < count:
        if pos + 4 > len(buf):
            msg = base_message if block == 0 else f"{base_message}:{block}"
            buf = bytes.fromhex(hmac_hex(server_seed, msg))
            pos = 0
            block += 1
        word = int.from_bytes(buf[pos : pos + 4], "big")
        pos += 4
        if word < UINT32_LIMIT:
            rolls.append(word % ROLL_BOUND)

    return rolls


def mark(ok: bool | None, *, note: str = "") -> str:
    if ok is None:
        return "SKIPPED"
    base = "OK" if ok else "FAIL"
    return f"{base} ({note})" if note else base


def _parse_decimal(value: Any) -> Decimal | None:
    if value is None:
        return None
    try:
        return Decimal(str(value))
    except InvalidOperation:
        return None


def print_report(data: dict[str, Any], *, show_rolls: bool = False) -> int:
    seed_hash = data.get("server_seed_hash") or data.get("seed_hash")
    required = {
        "server_seed_hash": seed_hash,
        "server_seed": data.get("server_seed"),
        "client_seed": data.get("client_seed"),
        "nonce": data.get("nonce"),
        "rolls": data.get("rolls"),
    }
    missing = [key for key, value in required.items() if value is None]
    if missing:
        print(f"Missing required fields: {', '.join(missing)}")
        return 1

    if not isinstance(data["rolls"], list):
        print("`rolls` must be a list.")
        return 1

    server_seed = str(data["server_seed"])
    client_seed = str(data["client_seed"])
    nonce = int(data["nonce"])
    raw_rolls: list[Any] = data["rolls"]

    hash_ok = hashlib.sha256(server_seed.encode()).hexdigest() == str(seed_hash).lower()

    parsed_rolls: list[tuple[int, str, int]] = []
    rolls_format_ok = True
    for item in raw_rolls:
        if not isinstance(item, dict):
            rolls_format_ok = False
            break
        try:
            spin = int(item["spin"])
            roll_type = str(item["roll"])
            value = int(item["value"])
        except (KeyError, TypeError, ValueError):
            rolls_format_ok = False
            break
        if spin < 0 or roll_type not in VALID_ROLL_TYPES or not 0 <= value < ROLL_BOUND:
            rolls_format_ok = False
            break
        parsed_rolls.append((spin, roll_type, value))

    expected_rolls = recompute_rolls(server_seed, client_seed, nonce, len(parsed_rolls))
    mismatch_idx: int | None = None
    if rolls_format_ok:
        for idx, ((_, _, actual), expected) in enumerate(
            zip(parsed_rolls, expected_rolls, strict=True)
        ):
            if actual != expected:
                mismatch_idx = idx
                break
        rolls_ok = mismatch_idx is None
    else:
        rolls_ok = False

    buy_bonus = bool(data.get("buy_bonus", False))
    bonus_triggered = data.get("bonus_triggered")
    bonus_ok: bool | None = None
    if bonus_triggered is not None and rolls_format_ok:
        has_free_spin_rolls = any(spin > 0 for spin, _, _ in parsed_rolls)
        if buy_bonus:
            bonus_ok = bool(bonus_triggered) is True
        elif has_free_spin_rolls:
            bonus_ok = bool(bonus_triggered) is True
        else:
            bonus_ok = True

    bet = _parse_decimal(data.get("bet_amount"))
    multiplier = _parse_decimal(data.get("multiplier"))
    won = _parse_decimal(data.get("won_amount"))
    payout_ok: bool | None = None
    payout_note = ""
    if bet is not None and multiplier is not None and won is not None:
        raw_won = (bet * multiplier).quantize(_MILLI, rounding=ROUND_DOWN)
        if won == raw_won:
            payout_ok = True
        elif Decimal(0) <= won < raw_won:
            payout_ok = True
            payout_note = f"capped from {raw_won}"
        else:
            payout_ok = False

    verified_field = data.get("verified")
    server_verified_ok: bool | None = (
        None if verified_field is None else bool(verified_field) is True
    )

    spins_count = (max((s for s, _, _ in parsed_rolls), default=0) + 1) if parsed_rolls else 0

    print(LINE)
    print("SLOTS LEGIT CHECK")
    print(LINE)
    print(f"Round ID       : {data.get('round_id', '?')}")
    print(f"Created at     : {data.get('created_at') or '-'}")
    print(f"Mode           : {'buy bonus' if buy_bonus else 'spin'}")
    print(f"Bet            : {data.get('bet_amount', '?')}")
    print(f"Multiplier     : x{data.get('multiplier', '?')}")
    print(f"Won            : {data.get('won_amount', '?')}")
    print(f"Bonus          : {bonus_triggered if bonus_triggered is not None else '?'}")
    print(f"Seed hash      : {seed_hash}")
    print(f"Server seed    : {server_seed}")
    print(f"Client seed    : {client_seed}")
    print(f"Nonce          : {nonce}")
    print(f"Spins / rolls  : {spins_count} spin(s), {len(raw_rolls)} roll(s)")
    print(LINE)

    if show_rolls and parsed_rolls:
        print("Rolls")
        for idx, ((spin, rtype, actual), expected) in enumerate(
            zip(parsed_rolls, expected_rolls, strict=True)
        ):
            status = "OK" if actual == expected else f"FAIL (expected {expected})"
            print(f"  #{idx:<3} spin={spin:<3} {rtype:<12} value={actual:>6}  [{status}]")
        print(LINE)

    print("Verification")
    print(f"  seed hash    : {mark(hash_ok)}")
    print(f"  hmac / rolls : {mark(rolls_ok)}")
    if bonus_ok is not None:
        print(f"  bonus flag   : {mark(bonus_ok)}")
    if payout_ok is not None:
        print(f"  payout / cap : {mark(payout_ok, note=payout_note)}")
    if server_verified_ok is not None:
        print(f"  server proof : {mark(server_verified_ok)}")
    print(LINE)

    if not hash_ok:
        print("Reason: sha256(server_seed) does not match server_seed_hash.")
    if not rolls_format_ok:
        print("Reason: malformed item in `rolls`.")
    elif not rolls_ok and mismatch_idx is not None:
        spin, rtype, actual = parsed_rolls[mismatch_idx]
        expected = expected_rolls[mismatch_idx]
        print(
            f"Reason: roll #{mismatch_idx} (spin={spin}, {rtype}) is {actual}, "
            f"expected {expected} from HMAC_SHA256."
        )
    if bonus_ok is False:
        print("Reason: bonus_triggered is inconsistent with buy_bonus / free spin rolls.")
    if payout_ok is False:
        print("Reason: won_amount exceeds bet_amount * multiplier.")
    if server_verified_ok is False:
        print("Reason: server reported verified=false.")

    checks = (hash_ok, rolls_ok, bonus_ok, payout_ok, server_verified_ok)
    return 0 if all(check is not False for check in checks) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Slots legit-check verifier")
    parser.add_argument("json_file", type=Path, help="Path to slots proof JSON file")
    parser.add_argument(
        "--rolls",
        action="store_true",
        help="Print every recomputed roll",
    )
    args = parser.parse_args()

    payload = json.loads(args.json_file.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        print("Top-level JSON must be an object.")
        return 1
    return print_report(payload, show_rolls=args.rolls)


if __name__ == "__main__":
    raise SystemExit(main())
