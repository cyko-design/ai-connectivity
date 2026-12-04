//! Explicit synthetic fixture protocol, not the real Claude Code CLI contract.
use serde::{Deserialize, Serialize};
pub const MARKER: &str = "AI_POC_DISPOSABLE_CLAUDE_FIXTURE_V1_20261127";
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Specialist {
    MarketAnalyst,
    StockAnalyst,
    NewsAnalyst,
    TradeStrategist,
    RiskManager,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Analyze,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Scenario {
    Success,
    Malformed,
    WrongAttribution,
    UnknownField,
    Nonzero,
    Timeout,
    StdoutFlood,
    StderrFlood,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u8,
    pub request_id: String,
    pub specialist: Specialist,
    pub operation: Operation,
    pub question: String,
    pub synthetic_permission: bool,
    pub scenario: Scenario,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    pub provenance: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub version: u8,
    pub marker: String,
    pub request_id: String,
    pub specialist: Specialist,
    pub summary: String,
    pub synthetic_pid: u32,
    pub usage: Usage,
}
