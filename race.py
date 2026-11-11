#!/usr/bin/env python3
"""
Race legit-check CLI.

Accepts JSON from GET /api/race/proof/{round_id} (the file the "Legit Check"
window of a race downloads). Only the Python standard library is needed.

Usage:
    python race.py path/to/race-proof.json

How a race is drawn:
  1. Before betting opens the server publishes seed_hash = SHA-256(server_seed).
     The server seed itself is revealed once the race has started.
  2. Every runner has a fixed chance in permille (the six chances sum to 1000).
  3. For nonce k = 0..4:
         h    = HMAC_SHA256(key=server_seed, message=f"{client_seed}:{k}")
         roll = int(h[:13], 16) % (sum of permille of runners still in the race)
     Runners are walked in ascending slot order; the first one whose cumulative
     permille exceeds the roll takes the next place and leaves the race.
     Nonce 0 picks the winner out of all six runners (roll is 0..999),
     nonces 1..4 pick places 2..5, the runner left over is 6th.
  4. display_seed = HMAC_SHA256(server_seed, f"{client_seed}:display")[:16]
     only drives the race animation.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

ROLL_HEX_CHARS = 13
DISPLAY_SEED_HEX_CHARS = 16
PERMILLE_TOTAL = 1000
LINE = "─" * 78


def hmac_hex(server_seed: str, message: str) -> str:
    return hmac.new(server_seed.encode(), message.encode(), hashlib.sha256).hexdigest()


def parse_runners(data: dict[str, Any]) -> list[dict[str, Any]]:
    runners = [
        {
            "slot": int(row["slot"]),
            "permille": int(row["permille"]),
            "name": str(row.get("name_en") or row.get("code") or row["slot"]),
            "odds": str(row.get("odds", "?")),
        }
        for row in data["runners"]
    ]
    return sorted(runners, key=lambda r: r["slot"])


def replay(
    server_seed: str, client_seed: str, runners: list[dict[str, Any]]
) -> dict[str, Any]:
    """Re-draw the whole finish order from the revealed seed."""
    remaining = list(runners)
    order: list[int] = []
    draws: list[dict[str, Any]] = []
    for nonce in range(len(runners) - 1):
        modulo = sum(r["permille"] for r in remaining)
        digest = hmac_hex(server_seed, f"{client_seed}:{nonce}")
        roll = int(digest[:ROLL_HEX_CHARS], 16) % modulo
        cumulative = 0
        picked = remaining[-1]
        for runner in remaining:
            cumulative += runner["permille"]
            if roll < cumulative:
                picked = runner
                break
        draws.append(
            {
                "nonce": nonce,
                "hmac_hex": digest,
                "modulo": modulo,
                "roll": roll,
                "slot": picked["slot"],
            }
        )
        order.append(picked["slot"])
        remaining = [r for r in remaining if r["slot"] != picked["slot"]]
    order.append(remaining[0]["slot"])
    return {
        "roll": draws[0]["roll"],
        "winner_slot": order[0],
        "finish_order": order,
        "display_seed": hmac_hex(server_seed, f"{client_seed}:display")[
            :DISPLAY_SEED_HEX_CHARS
        ],
        "draws": draws,
    }


def draws_match(data: dict[str, Any], draws: list[dict[str, Any]]) -> bool:
    """Compare the per-nonce rolls published in the proof with the replay."""
    published = data.get("nonces")
    if published is None:
        return True
    by_nonce = {int(row["nonce"]): row for row in published}
    for draw in draws:
        got = by_nonce.get(draw["nonce"])
        if got is None:
            return False
        if str(got.get("hmac_hex", "")).lower() != draw["hmac_hex"]:
            return False
        if any(got.get(key) != draw[key] for key in ("modulo", "roll", "slot")):
            return False
    return True


def print_report(data: dict[str, Any]) -> int:
    seed_hash = data.get("seed_hash") or data.get("server_seed_hash")
    required = {
        "seed_hash": seed_hash,
        "server_seed": data.get("server_seed"),
        "client_seed": data.get("client_seed"),
        "runners": data.get("runners"),
        "finish_order": data.get("finish_order"),
    }
    missing = [key for key, value in required.items() if value is None]
    if missing:
        print(f"Missing required fields: {', '.join(missing)}")
        return 1
    if not isinstance(data["runners"], list) or not data["runners"]:
        print("Expected 'runners' to be a non-empty list.")
        return 1

    server_seed = str(data["server_seed"])
    client_seed = str(data["client_seed"])
    runners = parse_runners(data)
    names = {r["slot"]: r["name"] for r in runners}
    result = replay(server_seed, client_seed, runners)

    chances_ok = sum(r["permille"] for r in runners) == PERMILLE_TOTAL
    hash_ok = hashlib.sha256(server_seed.encode()).hexdigest() == str(seed_hash).lower()
    hmac_ok = draws_match(data, result["draws"])
    payload_winner = data.get("winner_slot")
    winner_ok = payload_winner is None or int(payload_winner) == result["winner_slot"]
    payload_order = [int(slot) for slot in data["finish_order"]]
    order_ok = payload_order == result["finish_order"]
    payload_display = data.get("display_seed")
    display_ok = not payload_display or payload_display == result["display_seed"]

    print(LINE)
    print("RACE LEGIT CHECK")
    print(LINE)
    print(f"Round ID       : {data.get('round_id', '?')}")
    print(f"Game number    : {data.get('game_number', '?')}")
    print(f"Started at     : {data.get('started_at') or '-'}")
    print(f"Ended at       : {data.get('ended_at') or '-'}")
    print(f"Seed hash      : {seed_hash}")
    print(f"Server seed    : {server_seed}")
    print(f"Client seed    : {client_seed}")
    print(LINE)
    print("Runners")
    for r in runners:
        print(
            f"  {r['slot']}. {r['name']:<12} | odds=x{r['odds']:<6} | "
            f"chance={r['permille'] / 10:.1f}% ({r['permille']} of 1000)"
        )
    print(LINE)
    print("Draws")
    for place, draw in enumerate(result["draws"], start=1):
        print(
            f"  nonce {draw['nonce']} | hmac={draw['hmac_hex'][:ROLL_HEX_CHARS]}… | "
            f"roll={draw['roll']:>3} of {draw['modulo']:<4} | "
            f"place {place}: slot {draw['slot']} ({names[draw['slot']]})"
        )
    last = result["finish_order"][-1]
    print(f"  left over{' ' * 45}| place {len(runners)}: slot {last} ({names[last]})")
    print(LINE)
    print("Verification")
    print(f"  chances sum  : {'OK' if chances_ok else 'FAIL'}")
    print(f"  seed hash    : {'OK' if hash_ok else 'FAIL'}")
    print(f"  hmac / rolls : {'OK' if hmac_ok else 'FAIL'}")
    print(f"  winner match : {'OK' if winner_ok else 'FAIL'}")
    print(f"  finish order : {'OK' if order_ok else 'FAIL'}")
    print(f"  display seed : {'OK' if display_ok else 'FAIL'}")
    print(LINE)
    winner = result["winner_slot"]
    print(f"Winner (computed): slot {winner} ({names[winner]})")
    if payload_winner is not None:
        print(f"Winner (payload) : slot {payload_winner}")
    print(f"Finish (computed): {result['finish_order']}")
    print(f"Finish (payload) : {payload_order}")
    print(LINE)

    if not chances_ok:
        print("Reason: runner chances do not sum to 1000 permille.")
    if not hash_ok:
        print("Reason: sha256(server_seed) does not match seed_hash.")
    if not hmac_ok:
        print("Reason: recomputed HMAC / rolls do not match payload nonces.")
    if not winner_ok:
        print("Reason: recomputed winner does not match payload winner_slot.")
    if not order_ok:
        print("Reason: recomputed finish order does not match payload finish_order.")
    if not display_ok:
        print("Reason: recomputed display seed does not match payload display_seed.")

    checks = (chances_ok, hash_ok, hmac_ok, winner_ok, order_ok, display_ok)
    return 0 if all(checks) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Race legit-check verifier")
    parser.add_argument("json_file", type=Path, help="Path to legit-check JSON file")
    args = parser.parse_args()

    payload = json.loads(args.json_file.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        print("Top-level JSON must be an object.")
        return 1
    return print_report(payload)


if __name__ == "__main__":
    raise SystemExit(main())
