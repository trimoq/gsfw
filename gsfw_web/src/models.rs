use std::{collections::HashMap, sync::Arc};

use axum::extract::FromRef;
use serde::Serialize;

use crate::{
    GsfwdFirewallUds,
    config::{Config, ServiceConfig},
};

#[derive(Clone, FromRef, Debug)]
pub(crate) struct AppState {
    pub config: Config,
    pub services: HashMap<usize, ServiceConfig>,
    // pub
    pub firewall: Arc<GsfwdFirewallUds>,
}

#[derive(Serialize)]
pub struct DashboardDto {
    pub title: String,
    pub username: String,
    pub name: String,
    pub ip: String,
    pub services: Vec<FwService>,
}

#[derive(Serialize)]
pub struct FwService {
    pub id: usize,
    pub name: String,
    pub is_open: bool,
    pub icon: String,
}
impl FwService {
    pub(crate) fn of(i: &usize, s: &ServiceConfig) -> FwService {
        FwService {
            id: *i,
            name: s.name.clone(),
            is_open: false,
            icon: s.icon.clone(),
        }
    }
}
