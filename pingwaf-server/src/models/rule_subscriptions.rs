//! Last validated subscription document per site. Local rules are independent.
use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(
    Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize,
)]
#[sea_orm(table_name = "rule_subscriptions")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub site_id: Uuid,
    pub name: String,
    pub kind: String,
    pub source_url: Option<String>,
    pub mode: String,
    pub auto_update: bool,
    pub interval_minutes: i32,
    #[sea_orm(column_type = "JsonBinary")]
    pub rules: Json,
    pub version: Option<String>,
    pub checksum: Option<String>,
    pub last_checked_at: Option<DateTimeUtc>,
    pub last_synced_at: Option<DateTimeUtc>,
    pub last_error: Option<String>,
    pub updated_at: DateTimeUtc,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}
impl ActiveModelBehavior for ActiveModel {}
