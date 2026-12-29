//! UI-framework-agnostic desktop host layer shared by `apps/desktop` (GPUI) and
//! `apps/desktop-iced` (pure-CPU software-rendered Iced fallback).

#![forbid(unsafe_code)]

pub mod backup_manager;
pub mod fixtures;
pub mod storage_bridge;
pub mod worker_client;
