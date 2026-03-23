#!/usr/bin/env python3
# ruff: noqa: D101, EXE001, T201
"""
Arena legit-check CLI.

Accepts JSON from GET /api/arena/proof/{round_id} (structured response).

Usage:
    python arena.py path/to/arena_legit.json
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
from dataclasses import dataclass
from decimal import ROUND_DOWN, Decimal, getcontext
from pathlib import Path
from typing import Any

getcontext().prec = 60

TWO_256 = Decimal(2) ** 256
LINE = "─" * 78


@dataclass(slots=True)
class PlayerWeight:
    user_id: int
    weight: Decimal
    chance_percent: Decimal
    total_bet_ton: Decimal


def d(value: Any, default: str = "0") -> Decimal:
    if value is None:
        return Decimal(default)
    return Decimal(str(value))


def fmt_money(value: Decimal) -> str:
    q = value.quantize(Decimal("0.01"))
    return f"{q:,.2f}".replace(",", " ")


def fmt_pct(value: Decimal) -> str:
    return f"{value.quantize(Decimal('0.01'))}%"


def winner_from_weights(
    *,
    server_seed: str,
    client_seed: str,
    nonce: int,
    players: list[PlayerWeight],
) -> tuple[int, str, Decimal, Decimal]:
    message = f"{client_seed}:{nonce}".encode()
    digest = hmac.new(server_seed.encode(), message, hashlib.sha256).hexdigest()
    total_weight = sum((p.weight for p in players), Decimal("0"))
    roll = (Decimal(int(digest, 16)) / TWO_256) * total_weight
    roll = roll.quantize(Decimal("0.000000001"), rounding=ROUND_DOWN)

    acc = Decimal("0")
    for p in players:
        acc += p.weight
        if roll < acc:
            return p.user_id, digest, roll, total_weight
    # Safety fallback for edge cases at the upper border.
    last = players[-1]
    return last.user_id, digest, roll, total_weight


def parse_players(data: dict[str, Any]) -> list[PlayerWeight]:
    participants = data.get("participants") or []
    total_weight = d(data.get("total_weight"))
    players = []
    allocated = Decimal("0")
    for idx, row in enumerate(participants):
        user = row.get("user") or {}
        user_id = int(user["id"])
        chance = d(row.get("chance_percent"))
        # Reconstruct per-user weight from chance + total_weight.
        if idx < len(participants) - 1:
            weight = (total_weight * chance / Decimal("100")).quantize(
                Decimal("0.000000001"),
                rounding=ROUND_DOWN,
            )
            allocated += weight
        else:
            weight = (total_weight - allocated).quantize(
                Decimal("0.000000001"),
                rounding=ROUND_DOWN,
            )
        players.append(
            PlayerWeight(
                user_id=user_id,
                weight=weight,
                chance_percent=chance,
                total_bet_ton=d(row.get("total_bet_ton")),
            )
        )
    return players


def winner_from_payload(data: dict[str, Any]) -> int | None:
    winner = data.get("winner")
    if isinstance(winner, dict) and winner.get("id") is not None:
        return int(winner["id"])
    return None


def awarded_from_payload(winner_id: int, players: list[PlayerWeight]) -> Decimal:
    pot = sum((p.total_bet_ton for p in players), Decimal("0"))
    own = next((p.total_bet_ton for p in players if p.user_id == winner_id), Decimal("0"))
    return pot - own


def print_report(data: dict[str, Any]) -> int:
    required = ("seed_hash", "server_seed", "client_seed", "nonce", "total_weight")
    missing = [k for k in required if data.get(k) is None]
    if missing:
        print(f"Missing required fields: {', '.join(missing)}")
        return 1

    participants = data.get("participants")
    if not isinstance(participants, list):
        print("Expected new format: 'participants' must be a list.")
        return 1

    players = parse_players(data)
    if not players:
        print("No players in payload.")
        return 1

    server_seed = str(data["server_seed"])
    client_seed = str(data["client_seed"])
    nonce = int(data["nonce"])
    seed_hash = str(data["seed_hash"])
    payload_winner = winner_from_payload(data)

    computed_winner, computed_hmac, roll, total_weight = winner_from_weights(
        server_seed=server_seed,
        client_seed=client_seed,
        nonce=nonce,
        players=players,
    )

    hash_ok = hashlib.sha256(server_seed.encode()).hexdigest() == seed_hash
    hmac_ok = True
    if data.get("hmac_hex") is not None:
        hmac_ok = str(data["hmac_hex"]).lower() == computed_hmac.lower()
    winner_ok = payload_winner is None or payload_winner == computed_winner

    won_ton = awarded_from_payload(computed_winner, players)

    round_id = data.get("round_id", "?")
    started_at = data.get("started_at") or data.get("generated_at") or "-"
    ended_at = data.get("ended_at") or "-"

    print(LINE)
    print("ARENA LEGIT CHECK")
    print(LINE)
    print(f"Round ID       : {round_id}")
    print(f"Started at     : {started_at}")
    print(f"Ended at       : {ended_at}")
    print(f"Client seed    : {client_seed}")
    print(f"Nonce          : {nonce}")
    print(f"Total weight   : {total_weight}")
    print(f"Roll value     : {roll}")
    print(LINE)
    print("Verification")
    print(f"  seed hash    : {'OK' if hash_ok else 'FAIL'}")
    print(f"  hmac         : {'OK' if hmac_ok else 'FAIL'}")
    print(f"  winner match : {'OK' if winner_ok else 'FAIL'}")
    print(LINE)
    print("Players")
    for idx, p in enumerate(players, start=1):
        print(
            f"  {idx}. user_id={p.user_id} | chance={fmt_pct(p.chance_percent)} | "
            f"weight={p.weight} | bet={fmt_money(p.total_bet_ton)} TON"
        )
    print(LINE)
    print(f"Winner (computed): user_id={computed_winner}")
    if payload_winner is not None:
        print(f"Winner (payload) : user_id={payload_winner}")
    print(f"Won TON equivalent: {fmt_money(won_ton)}")
    print(LINE)

    if not hash_ok:
        print("Reason: sha256(server_seed) does not match seed_hash.")
    if not hmac_ok:
        print("Reason: recomputed HMAC does not match payload hmac_hex.")
    if not winner_ok:
        print("Reason: recomputed winner does not match payload winner.")

    return 0 if hash_ok and hmac_ok and winner_ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Arena legit-check verifier")
    parser.add_argument("json_file", type=Path, help="Path to legit-check JSON file")
    args = parser.parse_args()

    payload = json.loads(args.json_file.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        print("Top-level JSON must be an object.")
        return 1
    return print_report(payload)


if __name__ == "__main__":
    raise SystemExit(main())
