//! Atomic starter reservations. Every mutation takes the counter write lock before
//! reading grants. Recounting under that lock makes day normalization and refunds
//! one transaction, including a refund before the first admission after midnight.
use crate::{ChannelOpenOperation, StorageError};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StarterGrant {
    pub request_id: String,
    pub requester_node_id: String,
    pub ln_pubkey: String,
    pub network: String,
    pub invite_id: String,
    pub state: String,
    pub reason: Option<String>,
    pub retry_after_unix: Option<i64>,
    pub attempts: i64,
    pub capacity_sats: i64,
    pub push_sats: i64,
    pub utc_day: String,
    pub open_operation_id: String,
    pub channel_id: Option<String>,
    pub user_channel_id: Option<String>,
    pub funding_txid: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}
/// The `invite_id` of a grant given without an invite. No invite can have the nil
/// UUID, so a node that does not know this value reads such a grant as "not invited".
pub const UNINVITED: &str = "00000000-0000-0000-0000-000000000000";
/// The window of [`StarterLimits::max_uninvited_opens_per_hour`].
pub const UNINVITED_WINDOW_SECS: i64 = 3600;
/// When the next place in the hour opens, if it is full. `admitted` holds the
/// admission times in the window, oldest first.
pub fn uninvited_retry(admitted: &[i64], max_per_hour: i64) -> Option<i64> {
    let over = admitted.len().checked_sub(usize::try_from(max_per_hour).ok()?)?;
    Some(admitted.get(over).copied()? + UNINVITED_WINDOW_SECS)
}
impl StarterGrant {
    pub fn uninvited(&self) -> bool {
        self.invite_id == UNINVITED
    }
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        request_id: String,
        requester_node_id: String,
        ln_pubkey: String,
        network: String,
        invite_id: String,
        capacity_sats: i64,
        push_sats: i64,
        now: i64,
    ) -> Self {
        Self {
            open_operation_id: request_id.clone(),
            request_id,
            requester_node_id,
            ln_pubkey: ln_pubkey.to_ascii_lowercase(),
            network,
            invite_id,
            state: "admitted".into(),
            reason: None,
            retry_after_unix: None,
            attempts: 0,
            capacity_sats,
            push_sats,
            utc_day: utc_day(now),
            channel_id: None,
            user_channel_id: None,
            funding_txid: None,
            created_at: now,
            updated_at: now,
        }
    }
}
pub fn utc_day(now: i64) -> String {
    chrono::DateTime::from_timestamp(now, 0)
        .expect("valid Unix timestamp")
        .format("%Y-%m-%d")
        .to_string()
}
/// Hot-path reads never materialize the grant history. Pages use a fixed bound
/// and keyset cursors so a failed grant cannot starve later recovery work.
#[derive(Debug)]
pub enum StarterQuery {
    Request(String),
    Identity {
        requester: String,
        ln_pubkey: String,
    },
    LatestRequester(String),
    Work {
        after: String,
    },
    /// Admissions without an invite after `since`, oldest first, those that ended
    /// refused included.
    Uninvited {
        since: i64,
    },
    Recent {
        since: i64,
        after: (i64, String),
    },
}
pub const STARTER_PAGE_SIZE: usize = 128;

#[derive(Debug, Clone)]
pub struct StarterLimits {
    pub max_opens_per_day: i64,
    pub max_concurrent_opens: i64,
    pub lifetime_budget_sats: i64,
    /// For grants without an invite, on top of the limits above. 0 admits none.
    pub max_uninvited_opens_per_hour: i64,
}
#[derive(Debug, Default)]
pub struct StarterOutcome {
    pub grant: Option<StarterGrant>,
    pub reason: Option<String>,
    pub original_request_id: Option<String>,
    /// With a refusal that was not stored.
    pub retry_after_unix: Option<i64>,
    pub claimed: bool,
}
#[derive(Debug)]
pub struct StarterCounters {
    pub utc_day: String,
    pub day_count: i64,
    pub inflight_count: i64,
    pub committed_sats: i64,
}
#[derive(Debug)]
pub enum StarterUpdate {
    Admit {
        grant: StarterGrant,
        limits: StarterLimits,
    },
    /// Insert operation and transition grant BEFORE the caller can dispatch.
    Claim {
        id: String,
        operation: ChannelOpenOperation,
    },
    /// Release an invalid invite only while no dispatch operation exists.
    CancelInvalidInvite {
        id: String,
    },
    /// Time limit of every grant without an invite, so that a box that asks and goes
    /// away cannot hold a concurrency slot. One that never reached dispatch is refused
    /// and refunded (at once when `allowed` is false). One that was dispatched only
    /// gives back its slot: its money and identity stay charged, and a channel that
    /// becomes ready later is still recorded. Not while a dispatch is running.
    ExpireUninvited {
        max_age_secs: i64,
        allowed: bool,
    },
    /// Only the live dispatcher may supply proven PaymentNotDispatched evidence.
    NonDispatch {
        id: String,
        reason: String,
        terminal: bool,
    },
    Observe {
        id: String,
        channel_id: String,
        user_channel_id: Option<String>,
        funding_txid: Option<String>,
        ready: bool,
    },
    /// Operator accepts the possible loss. Never refunds capital or identity.
    ResolveUncertain {
        id: String,
    },
    MarkUncertain {
        id: String,
    },
    Rebuild,
}

macro_rules! from_row {
    ($row:ty) => {
        impl sqlx::FromRow<'_, $row> for StarterGrant {
            fn from_row(r: &$row) -> Result<Self, sqlx::Error> {
                use sqlx::Row;
                Ok(Self {
                    request_id: r.try_get("request_id")?,
                    requester_node_id: r.try_get("requester_node_id")?,
                    ln_pubkey: r.try_get("ln_pubkey")?,
                    network: r.try_get("network")?,
                    invite_id: r.try_get("invite_id")?,
                    state: r.try_get("state")?,
                    reason: r.try_get("reason")?,
                    retry_after_unix: r.try_get("retry_after_unix")?,
                    attempts: r.try_get("attempts")?,
                    capacity_sats: r.try_get("capacity_sats")?,
                    push_sats: r.try_get("push_sats")?,
                    utc_day: r.try_get("utc_day")?,
                    open_operation_id: r.try_get("open_operation_id")?,
                    channel_id: r.try_get("channel_id")?,
                    user_channel_id: r.try_get("user_channel_id")?,
                    funding_txid: r.try_get("funding_txid")?,
                    created_at: r.try_get("created_at")?,
                    updated_at: r.try_get("updated_at")?,
                })
            }
        }
        impl sqlx::FromRow<'_, $row> for StarterCounters {
            fn from_row(r: &$row) -> Result<Self, sqlx::Error> {
                use sqlx::Row;
                Ok(Self {
                    utc_day: r.try_get("utc_day")?,
                    day_count: r.try_get("day_count")?,
                    inflight_count: r.try_get("inflight_count")?,
                    committed_sats: r.try_get("committed_sats")?,
                })
            }
        }
    };
}
from_row!(sqlx::sqlite::SqliteRow);
from_row!(sqlx::postgres::PgRow);

// Keep transaction logic identical across the two SQL dialects. All placeholders
// originate in static SQL, never caller input.
macro_rules! backend {
    ($module:ident, $db:ty, $postgres:expr) => {
        pub(crate) mod $module {
            use super::*;
            fn sql(query: &str) -> String {
                if !$postgres {return query.into();}
                let mut n=0;
                query.chars().map(|c| if c=='?' {n+=1;format!("${n}")} else {c.to_string()}).collect()
            }
            pub async fn grants(pool: &sqlx::Pool<$db>) -> Result<Vec<StarterGrant>,StorageError> {
                Ok(sqlx::query_as("SELECT * FROM starter_grants ORDER BY created_at, request_id").fetch_all(pool).await?)
            }
            pub async fn query(pool: &sqlx::Pool<$db>, query: StarterQuery) -> Result<Vec<StarterGrant>,StorageError> {
                Ok(match query {
                    StarterQuery::Request(id) => sqlx::query_as(&sql("SELECT * FROM starter_grants WHERE request_id=?"))
                        .bind(id).fetch_all(pool).await?,
                    StarterQuery::Identity { requester, ln_pubkey } => sqlx::query_as(&sql("SELECT * FROM starter_grants WHERE state<>'refused' AND requester_node_id=? UNION ALL SELECT * FROM starter_grants WHERE state<>'refused' AND ln_pubkey=? LIMIT 1"))
                        .bind(requester).bind(ln_pubkey).fetch_all(pool).await?,
                    StarterQuery::LatestRequester(requester) => sqlx::query_as(&sql("SELECT * FROM starter_grants WHERE requester_node_id=? ORDER BY created_at DESC, request_id DESC LIMIT 1"))
                        .bind(requester).fetch_all(pool).await?,
                    StarterQuery::Work { after } => {
                        // Drive ready-bookkeeping repair from unsettled invites, not
                        // from the ever-growing completed grant history. Invite IDs
                        // are binary in both backends; grant IDs are canonical UUIDs.
                        let hex = if $postgres { "encode(i.id,'hex')" } else { "lower(hex(i.id))" };
                        let id = format!("substr({hex},1,8)||'-'||substr({hex},9,4)||'-'||substr({hex},13,4)||'-'||substr({hex},17,4)||'-'||substr({hex},21,12)");
                        sqlx::query_as(&sql(&format!("SELECT * FROM starter_grants WHERE state IN ('admitted','opening','resolved') AND request_id>? UNION ALL SELECT g.* FROM invites_issued i CROSS JOIN starter_grants g WHERE g.invite_id={id} AND i.state IN ('pending','opening') AND g.state='ready' AND g.request_id>? ORDER BY request_id LIMIT {STARTER_PAGE_SIZE}")))
                            .bind(&after).bind(&after).fetch_all(pool).await?
                    },
                    StarterQuery::Uninvited { since } => sqlx::query_as(&sql(&format!("SELECT * FROM starter_grants WHERE invite_id=? AND created_at>? AND (state<>'refused' OR attempts>0) ORDER BY created_at,request_id LIMIT {STARTER_PAGE_SIZE}")))
                        .bind(UNINVITED).bind(since).fetch_all(pool).await?,
                    StarterQuery::Recent { since, after } => sqlx::query_as(&sql(&format!("SELECT * FROM starter_grants WHERE updated_at>=? AND (updated_at,request_id)>(?,?) ORDER BY updated_at,request_id LIMIT {STARTER_PAGE_SIZE}")))
                        .bind(since).bind(after.0).bind(after.1).fetch_all(pool).await?,
                })
            }
            pub async fn has_served_invite(pool: &sqlx::Pool<$db>, peer: &[u8;32]) -> Result<bool,StorageError> {
                let found:Option<i32> = sqlx::query_scalar(&sql("SELECT 1 FROM invites_issued WHERE invitee_pubkey=? AND state IN ('opening','accepted') LIMIT 1"))
                    .bind(peer.as_slice()).fetch_optional(pool).await?;
                Ok(found.is_some())
            }
            pub async fn pending_invite_id(pool: &sqlx::Pool<$db>, peer: &[u8;32]) -> Result<Option<uuid::Uuid>,StorageError> {
                let id:Option<Vec<u8>> = sqlx::query_scalar(&sql("SELECT id FROM invites_issued WHERE invitee_pubkey=? AND state='pending' ORDER BY created_at DESC LIMIT 1"))
                    .bind(peer.as_slice()).fetch_optional(pool).await?;
                id.map(|id|uuid::Uuid::from_slice(&id).map_err(|_|StorageError::Conversion("invalid invite id".into()))).transpose()
            }
            pub async fn counters(pool: &sqlx::Pool<$db>) -> Result<StarterCounters,StorageError> {
                Ok(sqlx::query_as("SELECT * FROM starter_hub_counters WHERE id=1").fetch_one(pool).await?)
            }
            async fn recount(tx: &mut sqlx::Transaction<'_, $db>, day: &str) -> Result<(),StorageError> {
                sqlx::query(&sql("UPDATE starter_hub_counters SET utc_day=?, day_count=(SELECT COUNT(*) FROM starter_grants WHERE state<>'refused' AND utc_day=?), inflight_count=(SELECT COUNT(*) FROM starter_grants WHERE state IN ('admitted','opening')), committed_sats=(SELECT COALESCE(SUM(capacity_sats),0) FROM starter_grants WHERE state<>'refused') WHERE id=1"))
                    .bind(day).bind(day).execute(&mut **tx).await?;
                Ok(())
            }
            /// An invite that already settles whether this box gets a channel: one spent
            /// on it, or one the owner took back.
            async fn settled_invite(tx: &mut sqlx::Transaction<'_, $db>, requester: &str) -> Result<Option<&'static str>,StorageError> {
                let peer=hex::decode(requester).map_err(|_|StorageError::Conversion("invalid starter requester".into()))?;
                let state:Option<String>=sqlx::query_scalar(&sql("SELECT state FROM invites_issued WHERE invitee_pubkey=? AND state IN ('opening','accepted','revoked') ORDER BY CASE WHEN state='revoked' THEN 1 ELSE 0 END LIMIT 1"))
                    .bind(peer).fetch_optional(&mut **tx).await?;
                Ok(state.map(|state|if state=="revoked" {"not_invited"} else {"already_served"}))
            }
            pub async fn update(pool: &sqlx::Pool<$db>, update: StarterUpdate, now: Option<i64>) -> Result<StarterOutcome,StorageError> {
                let mut tx=pool.begin().await?;
                // First statement is a WRITE: SQLite acquires its reserved writer
                // lock before any reads (equivalent to BEGIN IMMEDIATE here), and
                // Postgres holds this row exclusively until commit. RAII rollback
                // also protects cancellation at every await.
                sqlx::query("UPDATE starter_hub_counters SET id=id WHERE id=1").execute(&mut *tx).await?;
                let now=now.unwrap_or_else(||chrono::Utc::now().timestamp());
                let day=utc_day(now);
                recount(&mut tx,&day).await?;
                let mut out=StarterOutcome::default();
                let id=match update {
                    StarterUpdate::Admit {mut grant,limits} => {
                        if let Some(existing)=sqlx::query_as::<_,StarterGrant>(&sql("SELECT * FROM starter_grants WHERE request_id=?")).bind(&grant.request_id).fetch_optional(&mut *tx).await? {
                            if existing.requester_node_id!=grant.requester_node_id || existing.ln_pubkey!=grant.ln_pubkey || existing.network!=grant.network {
                                out.reason=Some("operation_mismatch".into());
                            } else {out.grant=Some(existing);}
                            tx.commit().await?;return Ok(out);
                        }
                        let existing:Option<StarterGrant>=sqlx::query_as(&sql("SELECT * FROM starter_grants WHERE state<>'refused' AND (requester_node_id=? OR ln_pubkey=?) LIMIT 1")).bind(&grant.requester_node_id).bind(&grant.ln_pubkey).fetch_optional(&mut *tx).await?;
                        if let Some(existing)=existing {out.reason=Some("already_served".into());out.original_request_id=Some(existing.request_id);tx.commit().await?;return Ok(out);}
                        let c:StarterCounters=sqlx::query_as("SELECT * FROM starter_hub_counters WHERE id=1").fetch_one(&mut *tx).await?;
                        if grant.state!="refused" {
                            let reason=if c.day_count>=limits.max_opens_per_day {Some("daily_cap_reached")}
                            else if c.inflight_count>=limits.max_concurrent_opens {Some("hub_busy")}
                            else if grant.capacity_sats<=0 || c.committed_sats.checked_add(grant.capacity_sats).is_none_or(|v|v>limits.lifetime_budget_sats) {Some("budget_exhausted")}
                            else {None};
                            let mut hour=None;
                            let reason=match reason {
                                None if grant.uninvited() => if limits.max_uninvited_opens_per_hour<=0 {Some("not_invited")}
                                    else if let Some(settled)=settled_invite(&mut tx,&grant.requester_node_id).await? {Some(settled)}
                                    else {
                                        let admitted:Vec<i64>=sqlx::query_scalar(&sql("SELECT created_at FROM starter_grants WHERE invite_id=? AND created_at>? AND (state<>'refused' OR attempts>0) ORDER BY created_at"))
                                            .bind(UNINVITED).bind(now-UNINVITED_WINDOW_SECS).fetch_all(&mut *tx).await?;
                                        hour=uninvited_retry(&admitted,limits.max_uninvited_opens_per_hour);
                                        hour.map(|_|"rate_limited")
                                    },
                                reason=>reason,
                            };
                            if let Some(reason)=reason {grant.state="refused".into();grant.reason=Some(reason.into());grant.retry_after_unix=match reason {"daily_cap_reached"=>Some((now/86400+1)*86400),"hub_busy"=>Some(now+600),"rate_limited"=>hour,_=>None};}
                        }
                        // Ids cost nothing to make, so a refusal without an invite leaves no row.
                        if grant.uninvited() && grant.state=="refused" {
                            out.reason=grant.reason;out.retry_after_unix=grant.retry_after_unix;
                            tx.commit().await?;return Ok(out);
                        }
                        // Only the newest refusal is useful for the requester throttle.
                        // Never prune a reservation or dispatch evidence from a live grant, nor an
                        // admission without an invite while it still counts in the hour.
                        sqlx::query(&sql("DELETE FROM starter_grants WHERE requester_node_id=? AND state='refused' AND NOT (invite_id=? AND attempts>0 AND created_at>?)"))
                            .bind(&grant.requester_node_id).bind(UNINVITED).bind(now-UNINVITED_WINDOW_SECS).execute(&mut *tx).await?;
                        grant.utc_day=day.clone();
                        // ON CONFLICT covers partial-index races as well as PKs;
                        // it does not abort a Postgres transaction with a 500.
                        let inserted=sqlx::query(&sql("INSERT INTO starter_grants (request_id,requester_node_id,ln_pubkey,network,invite_id,state,reason,retry_after_unix,attempts,capacity_sats,push_sats,utc_day,open_operation_id,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING"))
                            .bind(&grant.request_id).bind(&grant.requester_node_id).bind(&grant.ln_pubkey).bind(&grant.network).bind(&grant.invite_id).bind(&grant.state).bind(&grant.reason).bind(grant.retry_after_unix).bind(grant.attempts).bind(grant.capacity_sats).bind(grant.push_sats).bind(&day).bind(&grant.open_operation_id).bind(now).bind(now).execute(&mut *tx).await?.rows_affected();
                        if inserted==0 {let winner:Option<StarterGrant>=sqlx::query_as(&sql("SELECT * FROM starter_grants WHERE state<>'refused' AND (requester_node_id=? OR ln_pubkey=?) LIMIT 1")).bind(&grant.requester_node_id).bind(&grant.ln_pubkey).fetch_optional(&mut *tx).await?;out.reason=Some("already_served".into());out.original_request_id=winner.map(|g|g.request_id);None}
                        else {out.reason=grant.reason.clone();Some(grant.request_id)}
                    }
                    StarterUpdate::Claim {id,operation} => {
                        if id!=operation.operation_id {return Err(StorageError::Conversion("starter operation id mismatch".into()));}
                        let admitted:Option<StarterGrant>=sqlx::query_as(&sql("SELECT * FROM starter_grants WHERE request_id=? AND state='admitted'")).bind(&id).fetch_optional(&mut *tx).await?;
                        if let Some(mut grant)=admitted {
                            if grant.uninvited() {
                                if let Some(reason)=settled_invite(&mut tx,&grant.requester_node_id).await? {
                                    sqlx::query(&sql("UPDATE starter_grants SET state='refused',reason=?,updated_at=? WHERE request_id=?")).bind(reason).bind(now).bind(&id).execute(&mut *tx).await?;
                                    recount(&mut tx,&day).await?;
                                    tx.commit().await?;
                                    return Ok(StarterOutcome{reason:Some(reason.into()),..Default::default()});
                                }
                                // Invited after it asked: this open spends that invite.
                                let peer=hex::decode(&grant.requester_node_id).map_err(|_|StorageError::Conversion("invalid starter requester".into()))?;
                                let invite:Option<Vec<u8>>=sqlx::query_scalar(&sql("SELECT id FROM invites_issued WHERE invitee_pubkey=? AND state='pending' AND expiry_unix>? ORDER BY created_at DESC LIMIT 1"))
                                    .bind(peer).bind(now).fetch_optional(&mut *tx).await?;
                                if let Some(invite)=invite {
                                    grant.invite_id=uuid::Uuid::from_slice(&invite).map_err(|_|StorageError::Conversion("invalid invite id".into()))?.to_string();
                                    sqlx::query(&sql("UPDATE starter_grants SET invite_id=? WHERE request_id=?")).bind(&grant.invite_id).bind(&id).execute(&mut *tx).await?;
                                }
                            }
                            let invite=uuid::Uuid::parse_str(&grant.invite_id).map_err(|_|StorageError::Conversion("invalid starter invite id".into()))?;
                            // Compete with ONB5's pending->opening CAS in this
                            // transaction. A grant alone never permits two openers.
                            let reserved=if grant.uninvited() {1} else {sqlx::query(&sql("UPDATE invites_issued SET state='opening',accepted_at=? WHERE id=? AND expiry_unix>? AND (state='pending' OR (state='opening' AND ?>0))"))
                                .bind(now).bind(invite.as_bytes().as_slice()).bind(now).bind(grant.attempts).execute(&mut *tx).await?.rows_affected()};
                            if reserved==0 {
                                sqlx::query(&sql("UPDATE starter_grants SET state='refused',reason='already_served',updated_at=? WHERE request_id=?")).bind(now).bind(&id).execute(&mut *tx).await?;
                                recount(&mut tx,&day).await?;
                                tx.commit().await?;
                                return Ok(StarterOutcome{reason:Some("already_served".into()),..Default::default()});
                            }
                            let inserted=sqlx::query(&sql("INSERT INTO channel_open_operations (operation_id,request_hash,state,request,created_at,updated_at) VALUES (?,?,'pending',?,?,?) ON CONFLICT DO NOTHING")).bind(&id).bind(&operation.request_hash).bind(&operation.request).bind(now*1000).bind(now*1000).execute(&mut *tx).await?.rows_affected();
                            if inserted==1 {sqlx::query(&sql("UPDATE starter_grants SET state='opening', attempts=attempts+1,updated_at=? WHERE request_id=?")).bind(now).bind(&id).execute(&mut *tx).await?;out.claimed=true;}
                        }
                        Some(id)
                    }
                    StarterUpdate::CancelInvalidInvite {id} => {
                        let admitted:Option<StarterGrant>=sqlx::query_as(&sql("SELECT * FROM starter_grants WHERE request_id=? AND state='admitted' AND NOT EXISTS (SELECT 1 FROM channel_open_operations WHERE operation_id=starter_grants.open_operation_id)")).bind(&id).fetch_optional(&mut *tx).await?;
                        if let Some(grant)=admitted.filter(|grant|!grant.uninvited()) {
                            let invite=uuid::Uuid::parse_str(&grant.invite_id).map_err(|_|StorageError::Conversion("invalid starter invite id".into()))?;
                            let valid:Option<i32>=sqlx::query_scalar(&sql("SELECT 1 FROM invites_issued WHERE id=? AND expiry_unix>? AND (state='pending' OR (state='opening' AND ?>0))"))
                                .bind(invite.as_bytes().as_slice()).bind(now).bind(grant.attempts).fetch_optional(&mut *tx).await?;
                            if valid.is_none() {
                                sqlx::query(&sql("UPDATE starter_grants SET state='refused',reason='not_invited',updated_at=? WHERE request_id=?")).bind(now).bind(&id).execute(&mut *tx).await?;
                            }
                        }
                        Some(id)
                    }
                    StarterUpdate::ExpireUninvited {max_age_secs,allowed} => {
                        // `attempts` marks a refusal that was admitted first, so it stays counted
                        // in the hour: asking and leaving is not a free way to try again.
                        let (reason,retry,before)=if allowed {("ln_peer_not_connected",Some(now+600),now-max_age_secs)} else {("not_invited",None,now)};
                        sqlx::query(&sql("UPDATE starter_grants SET state='refused',reason=?,retry_after_unix=?,attempts=CASE WHEN attempts>0 THEN attempts ELSE 1 END,updated_at=? WHERE invite_id=? AND state='admitted' AND created_at<=? AND NOT EXISTS (SELECT 1 FROM channel_open_operations WHERE operation_id=starter_grants.open_operation_id)"))
                            .bind(reason).bind(retry).bind(now).bind(UNINVITED).bind(before).execute(&mut *tx).await?;
                        let stuck="request_id IN (SELECT operation_id FROM channel_open_operations WHERE created_at<=?)";
                        let before=(now-max_age_secs).saturating_mul(1000);
                        sqlx::query(&sql(&format!("UPDATE channel_open_operations SET state='uncertain',last_error='slot_time_limit',updated_at=? WHERE state='pending' AND created_at<=? AND operation_id IN (SELECT request_id FROM starter_grants WHERE invite_id=? AND state='opening' AND {stuck})")))
                            .bind(now*1000).bind(before).bind(UNINVITED).bind(before).execute(&mut *tx).await?;
                        sqlx::query(&sql(&format!("UPDATE starter_grants SET state='resolved',reason='slot_time_limit',updated_at=? WHERE invite_id=? AND state='opening' AND {stuck}")))
                            .bind(now).bind(UNINVITED).bind(before).execute(&mut *tx).await?;
                        None
                    }
                    StarterUpdate::NonDispatch {id,reason,terminal} => {
                        // Only pending operations can carry live-dispatch proof.
                        let pending=sqlx::query(&sql("DELETE FROM channel_open_operations WHERE operation_id=? AND state='pending' AND EXISTS (SELECT 1 FROM starter_grants WHERE request_id=? AND state='opening')")).bind(&id).bind(&id).execute(&mut *tx).await?.rows_affected();
                        if pending==1 {
                            if terminal {
                                let grant:StarterGrant=sqlx::query_as(&sql("SELECT * FROM starter_grants WHERE request_id=?")).bind(&id).fetch_one(&mut *tx).await?;
                                let invite=uuid::Uuid::parse_str(&grant.invite_id).map_err(|_|StorageError::Conversion("invalid starter invite id".into()))?;
                                sqlx::query(&sql("UPDATE invites_issued SET state='pending',accepted_at=NULL WHERE id=? AND state='opening'"))
                                    .bind(invite.as_bytes().as_slice()).execute(&mut *tx).await?;
                            }
                            sqlx::query(&sql("UPDATE starter_grants SET state=?,reason=?,retry_after_unix=?,updated_at=? WHERE request_id=?")).bind(if terminal {"refused"}else{"admitted"}).bind(if terminal {Some(reason)}else{None}).bind(if terminal {Some(now+3600)}else{None}).bind(now).bind(&id).execute(&mut *tx).await?;}
                        Some(id)
                    }
                    StarterUpdate::Observe {id,channel_id,user_channel_id,funding_txid,ready} => {
                        sqlx::query(&sql("UPDATE starter_grants SET state=CASE WHEN state='resolved' AND ?='opening' THEN 'resolved' ELSE ? END,channel_id=?,user_channel_id=?,funding_txid=?,updated_at=? WHERE request_id=? AND state IN ('opening','resolved')"))
                            .bind(if ready {"ready"}else{"opening"}).bind(if ready {"ready"}else{"opening"}).bind(channel_id).bind(user_channel_id).bind(funding_txid).bind(now).bind(&id).execute(&mut *tx).await?;
                        Some(id)
                    }
                    StarterUpdate::MarkUncertain {id} => {
                        sqlx::query(&sql("UPDATE channel_open_operations SET state='uncertain',last_error='no_unique_channel_match',updated_at=? WHERE operation_id=? AND state IN ('pending','opened') AND created_at<=? AND EXISTS (SELECT 1 FROM starter_grants WHERE request_id=? AND state='opening')"))
                            .bind(now*1000).bind(&id).bind(now.saturating_mul(1000)-600_000).bind(&id).execute(&mut *tx).await?;
                        Some(id)
                    }
                    StarterUpdate::ResolveUncertain {id} => {
                        sqlx::query(&sql("UPDATE starter_grants SET state='resolved',reason='operator_charged',updated_at=? WHERE request_id=? AND state='opening' AND EXISTS (SELECT 1 FROM channel_open_operations WHERE operation_id=? AND state='uncertain')")).bind(now).bind(&id).bind(&id).execute(&mut *tx).await?;
                        Some(id)
                    }
                    StarterUpdate::Rebuild=>None,
                };
                recount(&mut tx,&day).await?;
                if let Some(id)=id {out.grant=sqlx::query_as(&sql("SELECT * FROM starter_grants WHERE request_id=?")).bind(id).fetch_optional(&mut *tx).await?;}
                tx.commit().await?;
                Ok(out)
            }
        }
    }
}
backend!(sqlite, sqlx::Sqlite, false);
backend!(postgres, sqlx::Postgres, true);
