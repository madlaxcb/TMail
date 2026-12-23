# Tmail Desktop — Iced Frontend (V2.0, Reserved)

This directory is **reserved** for the V2.0 software-rendered [Iced](https://github.com/iced-rs/iced)
frontend. It is intentionally **not** part of the V1.0 Cargo workspace members and contains no
buildable code today.

## Scope

When implemented, this frontend will:

- Consume `mail-core::presentation` as its only interface to view models, actions, and status badges.
- Read visual constants (spacing, layout, motion, typography, colors) from `design/tokens.toml`,
  keeping visual parity with the V1.0 GPUI + `gpui-component` frontend.
- Stay strictly in the presentation layer: **no changes to core logic**, storage, protocol, or
  security crates.
- Never depend directly on `mail-renderer`; untrusted message parsing and CPU tile rendering stay
  isolated inside `apps/content-worker` via framework-agnostic IPC/SHM (`RGBA8`/`RGB8` negotiation).

## Why it exists

Reserving the path now locks the architectural boundary early: both frontends are thin adapters over
the same `mail-core::presentation` view models, `design/tokens.toml`, and sandboxed worker tiles.
