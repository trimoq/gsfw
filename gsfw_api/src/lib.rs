use std::net::IpAddr;

use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub enum Message {
    FirewallChangeRequest(FirewallChangeRequest),
    FirewallChangeResponse(FirewallChangeResponse),
    FirewallStatusRequest(FirewallStatusRequest),
    FirewallStatusResponse(FirewallStatusResponse),
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub struct FirewallChangeRequest {
    pub action: FirewallChangeAction,
    pub name: String,
    pub ip: IpAddr,
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub struct FirewallChangeResponse {
    pub status: FirewallChangeStatus,
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub enum FirewallChangeAction {
    Open,
    Close,
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub enum FirewallChangeStatus {
    Ok,
    Err(String),
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub struct FirewallStatusRequest {}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub struct FirewallStatusResponse {
    pub entries: Vec<FirewallStatusResponseEntry>,
}
#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub struct FirewallStatusResponseEntry {
    pub name: String,
    pub ip: IpAddr,
}
