#!/usr/bin/env python3
"""
Chance Mines — Provably Fair Verification

Accepts JSON from GET /api/mini-games/mines/proof/{round_id}.
Only the Python standard library is needed.

Usage:
    python mines.py path/to/mines-proof.json

How a round is verified:
  1. seed_hash == SHA-256(server_seed): the hash was published before the round.
  2. Every click k = 1, 2, ...:
         h    = HMAC_SHA256(key=server_seed, message=f"{client_seed}:{k}")
         roll = int(h[:13], 16) % 1 000 000
     The click is safe iff roll < chance(k), where
         chance(k) = floor((25 - mines - (k-1)) / (25 - (k-1)) * 1 000 000).
  3. Final board: the exploded cell is a mine; the remaining mines take the
     closed cells with the smallest
         HMAC_SHA256(server_seed, f"{client_seed}:cell:{i}")   (hex, ascending).
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

GRID_SIZE = 25
ROLL_HEX_CHARS = 13
CHANCE_SCALE = 1_000_000
LINE = "─" * 78


def hmac_hex(server_seed: str, message: str) -> str:
    return hmac.new(server_seed.encode(), message.encode(), hashlib.sha256).hexdigest()


def fair_chance(mines: int, click: int) -> int:
    """Chance to pass click k, out of CHANCE_SCALE (board geometry)."""
    opened = click - 1
    return int((GRID_SIZE - mines - opened) / (GRID_SIZE - opened) * CHANCE_SCALE)


def final_board(
    server_seed: str,
    client_seed: str,
    mines: int,
    revealed: list[int],
    exploded_cell: int | None,
) -> list[int]:
    taken = set(revealed)
    board: list[int] = []
    if exploded_cell is not None:
        board.append(exploded_cell)
        taken.add(exploded_cell)
    closed = sorted(
        (cell for cell in range(GRID_SIZE) if cell not in taken),
        key=lambda cell: hmac_hex(server_seed, f"{client_seed}:cell:{cell}"),
    )
    board.extend(closed[: mines - len(board)])
    return sorted(board)


def draw_board(
    mine_positions: list[int], revealed: list[int], exploded: int | None
) -> list[str]:
    rows = []
    for row in range(5):
        cells = []
        for col in range(5):
            cell = row * 5 + col
            if cell == exploded:
                cells.append("X")
            elif cell in mine_positions:
                cells.append("*")
            elif cell in revealed:
                cells.append("o")
            else:
                cells.append(".")
        rows.append("  " + " ".join(cells))
    return rows


def print_report(data: dict[str, Any]) -> int:
    seed_hash = data.get("seed_hash") or data.get("server_seed_hash")
    required = {
        "seed_hash": seed_hash,
        "server_seed": data.get("server_seed"),
        "client_seed": data.get("client_seed"),
        "mines_count": data.get("mines_count"),
        "revealed": data.get("revealed"),
        "mine_positions": data.get("mine_positions"),
    }
    missing = [key for key, value in required.items() if value is None]
    if missing:
        print(f"Missing required fields: {', '.join(missing)}")
        return 1

    server_seed = str(data["server_seed"])
    client_seed = str(data["client_seed"])
    mines = int(data["mines_count"])
    revealed = [int(cell) for cell in data["revealed"]]
    exploded = data.get("exploded_cell")
    exploded = None if exploded is None else int(exploded)
    payload_board = sorted(int(cell) for cell in data["mine_positions"])
    status = data.get("status")
    if not 1 <= mines < GRID_SIZE:
        print("mines_count must be 1..24.")
        return 1

    cells = revealed + ([] if exploded is None else [exploded])
    steps = GRID_SIZE - mines

    # Build fair chance table.
    chances = [fair_chance(mines, k) for k in range(1, steps + 1)]

    # Verify published chances match (optional field).
    chances_ok = True
    if data.get("chances") is not None:
        published = [int(c) for c in data["chances"]]
        chances_ok = len(published) == len(chances) and all(
            abs(a - b) <= 1 for a, b in zip(published, chances, strict=True)
        )

    hash_ok = hashlib.sha256(server_seed.encode()).hexdigest() == str(seed_hash).lower()

    # Replay every click.
    cells_ok = (
        len(set(cells)) == len(cells)
        and all(0 <= cell < GRID_SIZE for cell in cells)
        and len(revealed) <= steps
    )
    by_click = {int(row["click"]): row for row in data.get("clicks") or []}
    rows: list[dict[str, Any]] = []
    clicks_ok = cells_ok
    hmac_ok = True
    if cells_ok:
        for click, cell in enumerate(cells, start=1):
            if click > steps:
                clicks_ok = False
                break
            chance = chances[click - 1]
            digest = hmac_hex(server_seed, f"{client_seed}:{click}")
            roll = int(digest[:ROLL_HEX_CHARS], 16) % CHANCE_SCALE
            safe = roll < chance
            is_last_and_exploded = exploded is not None and click == len(cells)
            if safe == is_last_and_exploded:
                clicks_ok = False
            got = by_click.get(click)
            if data.get("clicks") is not None and (
                got is None
                or str(got.get("hmac_hex", "")).lower() != digest
                or got.get("roll") != roll
                or got.get("chance") != chance
                or int(got.get("cell", -1)) != cell
            ):
                hmac_ok = False
            rows.append(
                {
                    "click": click,
                    "cell": cell,
                    "hmac": digest,
                    "roll": roll,
                    "chance": chance,
                    "safe": safe,
                }
            )

    board = final_board(server_seed, client_seed, mines, revealed, exploded)
    board_ok = cells_ok and board == payload_board

    result_ok = True
    if status == "cashed_out":
        result_ok = exploded is None
    elif status == "busted":
        result_ok = exploded is not None

    print(LINE)
    print("MINES LEGIT CHECK")
    print(LINE)
    print(f"Round ID       : {data.get('round_id', '?')}")
    print(f"Game number    : {data.get('number', '?')}")
    print(f"Started at     : {data.get('started_at') or '-'}")
    print(f"Ended at       : {data.get('ended_at') or '-'}")
    print(f"Status         : {status or '-'}")
    print(f"Mines          : {mines}")
    print(f"Seed hash      : {seed_hash}")
    print(f"Server seed    : {server_seed}")
    print(f"Client seed    : {client_seed}")
    print(LINE)
    print("Clicks (safe if roll < chance, both out of 1 000 000)")
    for row in rows:
        print(
            f"  click {row['click']:>2} | cell {row['cell']:>2} | "
            f"hmac={row['hmac'][:ROLL_HEX_CHARS]}… | roll={row['roll']:>6} | "
            f"chance={row['chance']:>6} ({row['chance'] / 10_000:.4f}%) | "
            f"{'safe' if row['safe'] else 'MINE'}"
        )
    if not rows:
        print("  no clicks")
    print(LINE)
    print("Board (X exploded, * mine, o opened, . closed)")
    for line in draw_board(board, revealed, exploded):
        print(line)
    print(LINE)
    print("Verification")
    print(f"  seed hash    : {'OK' if hash_ok else 'FAIL'}")
    print(f"  chances      : {'OK' if chances_ok else 'FAIL'}")
    print(f"  hmac / rolls : {'OK' if hmac_ok else 'FAIL'}")
    print(f"  clicks       : {'OK' if clicks_ok else 'FAIL'}")
    print(f"  board        : {'OK' if board_ok else 'FAIL'}")
    print(f"  result       : {'OK' if result_ok else 'FAIL'}")
    print(LINE)
    print(f"Mines (computed): {board}")
    print(f"Mines (payload) : {payload_board}")
    if status == "cashed_out" and revealed:
        multiplier = data.get("multiplier", "?")
        print(f"Multiplier      : x{multiplier}")
    print(LINE)

    if not hash_ok:
        print("Reason: sha256(server_seed) does not match seed_hash.")
    if not chances_ok:
        print("Reason: published chances do not match fair board chances.")
    if not hmac_ok:
        print("Reason: recomputed HMAC / rolls do not match payload clicks.")
    if not clicks_ok:
        print("Reason: the rolls do not give this sequence of safe cells and mine.")
    if not board_ok:
        print("Reason: recomputed mine positions do not match payload mine_positions.")
    if not result_ok:
        print("Reason: status does not match the replayed round.")

    checks = (hash_ok, chances_ok, hmac_ok, clicks_ok, board_ok, result_ok)
    return 0 if all(checks) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Mines legit-check verifier")
    parser.add_argument("json_file", type=Path, help="Path to legit-check JSON file")
    args = parser.parse_args()

    payload = json.loads(args.json_file.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        print("Top-level JSON must be an object.")
        return 1
    return print_report(payload)


if __name__ == "__main__":
    raise SystemExit(main())
