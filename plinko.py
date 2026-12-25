#!/usr/bin/env python3
"""
Chance Plinko — Provably Fair Verification

Accepts JSON from GET /api/mini-games/plinko/proof/{round_id}.
Only the Python standard library is needed.

Usage:
    python plinko.py path/to/plinko-proof.json

How a drop is verified:
  1. server_seed_hash == SHA-256(server_seed): the hash was committed before the
     drop. Every drop (or one batch of balls) has its own server seed.
  2. h    = HMAC_SHA256(key=server_seed, message=f"{client_seed}:{nonce}")
     roll = int(h, 16) % roll_range          (roll_range = sum(slot_weights))
  3. The ball lands in the first slot whose cumulative weight is greater than
     roll; payout = floor_milli(bet * multiplier_table[slot]). This step needs
     `slot_weights`; when the proof does not carry them, steps 1, 2, 4 and
     payout are still checked here and the server vouches for the slot via
     `verified`.
  4. The path is cosmetic: HMAC_SHA256(server_seed, f"{client_seed}:{nonce}:path")
     shuffles the rows and the first `bin` of them go right.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
from decimal import Decimal, InvalidOperation, ROUND_DOWN, ROUND_HALF_UP
from pathlib import Path
from typing import Any

_MILLI = Decimal("0.001")
_MULT_QUANT = Decimal("0.1")
RISK_MODE_LABELS = {
    "x10": "easy",
    "x25": "medium",
    "x50": "hard",
}
LINE = "─" * 78


def hmac_hex(server_seed: str, message: str) -> str:
    return hmac.new(server_seed.encode(), message.encode(), hashlib.sha256).hexdigest()


def slot_for_roll(roll: int, slot_weights: list[int]) -> int:
    cumulative = 0
    for slot, weight in enumerate(slot_weights):
        cumulative += weight
        if roll < cumulative:
            return slot
    return len(slot_weights) - 1


def build_path(
    server_seed: str, client_seed: str, nonce: int, rows: int, slot: int
) -> list[str]:
    digest = bytes.fromhex(hmac_hex(server_seed, f"{client_seed}:{nonce}:path"))
    order = list(range(rows))
    for i in range(rows - 1, 0, -1):
        j = digest[(rows - 1 - i) % len(digest)] % (i + 1)
        order[i], order[j] = order[j], order[i]
    right_rows = set(order[:slot])
    return ["R" if i in right_rows else "L" for i in range(rows)]


def mark(ok: bool | None, *, note: str = "") -> str:
    if ok is None:
        return f"SKIPPED ({note})" if note else "SKIPPED"
    base = "OK" if ok else "FAIL"
    return f"{base} ({note})" if note else base


def _parse_decimal(value: Any) -> Decimal | None:
    if value is None:
        return None
    try:
        parsed = Decimal(str(value))
    except InvalidOperation:
        return None
    return parsed if parsed.is_finite() else None


def _normalize_path(raw_path: Any) -> list[str] | None:
    if raw_path is None:
        return None
    if isinstance(raw_path, str):
        return list(raw_path)
    if isinstance(raw_path, list):
        return [str(step) for step in raw_path]
    return []


def print_report(data: dict[str, Any]) -> int:
    server_seed_hash = data.get("server_seed_hash")
    seed_hash_alias = data.get("seed_hash")
    seed_hash = server_seed_hash or seed_hash_alias

    required = {
        "server_seed_hash": seed_hash,
        "server_seed": data.get("server_seed"),
        "client_seed": data.get("client_seed"),
        "nonce": data.get("nonce"),
        "roll_range": data.get("roll_range"),
        "bin": data.get("bin"),
        "rows": data.get("rows"),
    }
    missing = [key for key, value in required.items() if value is None]
    if missing:
        print(f"Missing required fields: {', '.join(missing)}")
        return 1

    try:
        server_seed = str(data["server_seed"])
        client_seed = str(data["client_seed"])
        nonce = int(data["nonce"])
        roll_range = int(data["roll_range"])
        rows = int(data["rows"])
        paid_bin = int(data["bin"])
    except (TypeError, ValueError):
        print("nonce, roll_range, rows and bin must be integers.")
        return 1

    if nonce < 0 or roll_range <= 0 or rows <= 0 or not 0 <= paid_bin <= rows:
        print("nonce, roll_range, rows or bin is out of range.")
        return 1

    computed_hash = hashlib.sha256(server_seed.encode()).hexdigest()
    hash_ok = computed_hash == str(seed_hash).lower()
    if server_seed_hash and seed_hash_alias:
        hash_ok = hash_ok and str(server_seed_hash).lower() == str(seed_hash_alias).lower()

    digest = hmac_hex(server_seed, f"{client_seed}:{nonce}")
    roll = int(digest, 16) % roll_range
    roll_ok = (
        data.get("hmac_hex") is None or str(data["hmac_hex"]).lower() == digest
    ) and (data.get("roll") is None or int(data["roll"]) == roll)

    slot_ok: bool | None = None
    computed_slot: int | None = None
    raw_weights = data.get("slot_weights")
    if raw_weights is not None:
        if not isinstance(raw_weights, list):
            slot_ok = False
        else:
            try:
                weights = [int(w) for w in raw_weights]
            except (TypeError, ValueError):
                slot_ok = False
            else:
                if (
                    len(weights) == rows + 1
                    and all(w >= 0 for w in weights)
                    and sum(weights) == roll_range
                ):
                    computed_slot = slot_for_roll(roll, weights)
                    slot_ok = computed_slot == paid_bin
                else:
                    slot_ok = False

    path = build_path(server_seed, client_seed, nonce, rows, paid_bin)
    payload_path = _normalize_path(data.get("path"))
    path_ok = payload_path is None or payload_path == path

    raw_table = data.get("multiplier_table")
    table_mult: Decimal | None = None
    table_valid = True
    if raw_table is not None:
        if isinstance(raw_table, list) and len(raw_table) == rows + 1:
            table_mult = _parse_decimal(raw_table[paid_bin])
            table_valid = table_mult is not None
        else:
            table_valid = False

    payload_mult = _parse_decimal(data.get("multiplier"))
    multiplier_ok: bool | None = None
    if raw_table is not None and data.get("multiplier") is not None:
        if not table_valid or table_mult is None or payload_mult is None:
            multiplier_ok = False
        else:
            rounded_table_mult = table_mult.quantize(_MULT_QUANT, rounding=ROUND_HALF_UP)
            multiplier_ok = payload_mult in (table_mult, rounded_table_mult)

    bet = _parse_decimal(data.get("bet_amount"))
    won = _parse_decimal(data.get("won_amount"))
    payout_mult = table_mult if table_mult is not None else payload_mult
    payout_ok: bool | None = None
    if bet is not None and won is not None and payout_mult is not None:
        expected_won = (bet * payout_mult).quantize(_MILLI, rounding=ROUND_DOWN)
        payout_ok = won == expected_won

    verified_field = data.get("verified")
    server_verified_ok: bool | None = (
        None if verified_field is None else bool(verified_field) is True
    )

    risk_mode = data.get("risk_mode")
    if risk_mode is not None:
        label = RISK_MODE_LABELS.get(str(risk_mode))
        board_label = f"{risk_mode} ({label})" if label else str(risk_mode)
    else:
        board_label = "-"

    is_demo = data.get("is_demo")
    mode_str = "demo" if is_demo is True else ("real" if is_demo is False else "-")

    print(LINE)
    print("PLINKO LEGIT CHECK")
    print(LINE)
    print(f"Round ID       : {data.get('round_id', '?')}")
    print(f"Game number    : {data.get('number', '?')}")
    print(f"Played at      : {data.get('played_at') or '-'}")
    print(f"Mode           : {mode_str}")
    print(f"Board          : {board_label}, {rows} rows")
    print(f"Bet            : {data.get('bet_amount', '?')}")
    print(f"Seed hash      : {seed_hash}")
    print(f"Server seed    : {server_seed}")
    print(f"Client seed    : {client_seed}")
    print(f"Nonce          : {nonce}")
    print(LINE)
    print(f"HMAC           : {digest}")
    print(f"Roll           : {roll} of {roll_range}")
    if computed_slot is not None:
        print(f"Slot by roll   : {computed_slot}")
    print(f"Slot           : {paid_bin}")
    if table_mult is not None:
        print(f"Multiplier     : x{table_mult}")
    elif data.get("multiplier") is not None:
        print(f"Multiplier     : x{data['multiplier']}")
    print(f"Won            : {data.get('won_amount', '?')}")
    print(f"Path           : {''.join(path)}")
    print(LINE)
    print("Verification")
    print(f"  seed hash    : {mark(hash_ok)}")
    print(f"  hmac / roll  : {mark(roll_ok)}")
    print(
        f"  roll -> slot : {mark(slot_ok, note='the proof has no slot_weights' if slot_ok is None else '')}"
    )
    print(f"  path         : {mark(path_ok)}")
    if multiplier_ok is not None:
        print(f"  multiplier   : {mark(multiplier_ok)}")
    if payout_ok is not None:
        print(f"  payout       : {mark(payout_ok)}")
    if server_verified_ok is not None:
        print(f"  server proof : {mark(server_verified_ok)}")
    print(LINE)

    if not hash_ok:
        print("Reason: sha256(server_seed) does not match server_seed_hash.")
    if not roll_ok:
        print("Reason: recomputed HMAC / roll do not match the payload.")
    if slot_ok is False:
        print("Reason: the roll does not give this slot on these slot_weights.")
    if not path_ok:
        print("Reason: recomputed path does not match the payload path.")
    if multiplier_ok is False:
        print("Reason: multiplier does not match multiplier_table[bin].")
    if payout_ok is False:
        print("Reason: won_amount does not match floor_milli(bet_amount * multiplier).")
    if server_verified_ok is False:
        print("Reason: server reported verified=false.")

    checks = (
        hash_ok,
        roll_ok,
        slot_ok,
        path_ok,
        multiplier_ok,
        payout_ok,
        server_verified_ok,
    )
    return 0 if all(check is not False for check in checks) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Plinko legit-check verifier")
    parser.add_argument("json_file", type=Path, help="Path to plinko proof JSON file")
    args = parser.parse_args()

    payload = json.loads(args.json_file.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        print("Top-level JSON must be an object.")
        return 1
    return print_report(payload)


if __name__ == "__main__":
    raise SystemExit(main())
