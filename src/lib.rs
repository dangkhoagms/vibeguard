//! vibeguard: người gác cổng bảo mật cho dân vibecode (xem DESIGN.md).

pub mod config;
pub mod detect;
pub mod mustpatch;
pub mod extract;
pub mod finding;
pub mod i18n;
pub mod report;
pub mod ruledb;
pub mod rules;
pub mod scan;
pub mod stacks;
pub mod verify;
pub mod walk;
pub mod web;
pub mod wordpress;

#[doc(hidden)]
pub mod testkeys;
