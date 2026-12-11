use std::fmt::Write as _;
use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};

use async_trait::async_trait;
use sea_orm::{DatabaseConnection, DbErr, SqlErr, SqlxPostgresConnector, SqlxSqliteConnector};
use sqlx::{PgPool, Postgres, Sqlite, SqlitePool, types::chrono};
use tower_sessions::{
    ExpiredDeletion, SessionStore,
    session::{Id as SessionId, Record as SessionRecord},
    session_store,
};
use tower_sessions_sqlx_store::{PostgresStore, SqliteStore};

pub use sqlx::{Error, types};

const PG_WRITE_LOCK_KEY: i64 = 0x4554_5742;

pub(crate) fn is_postgres_url(raw: &str) -> bool {
    raw.get(..11)
        .is_some_and(|p| p.eq_ignore_ascii_case("postgres://"))
        || raw
            .get(..13)
            .is_some_and(|p| p.eq_ignore_ascii_case("postgresql://"))
}

pub(crate) fn redacted_db_url(raw: &str) -> String {
    if !is_postgres_url(raw) {
        return raw.to_string();
    }
    let Ok(mut url) = url::Url::parse(raw) else {
        return "postgres://<redacted>".to_string();
    };
    if url.password().is_some() {
        let _ = url.set_password(Some("***"));
    }
    let pairs: Vec<_> = url
        .query_pairs()
        .map(|(k, v)| {
            let v = if k.eq_ignore_ascii_case("password") {
                "***"
            } else {
                &v
            };
            (k.into_owned(), v.to_owned())
        })
        .collect();
    if !pairs.is_empty() {
        url.query_pairs_mut().clear().extend_pairs(pairs);
    }
    url.to_string()
}

pub(crate) fn is_unique_violation(error: &DbErr) -> bool {
    matches!(error.sql_err(), Some(SqlErr::UniqueConstraintViolation(_))) || {
        let msg = error.to_string();
        msg.contains("UNIQUE constraint failed")
            || msg.contains("duplicate key value violates unique constraint")
    }
}

pub(crate) fn pg_sql(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len() + 16);
    let mut chars = sql.chars().peekable();
    let (mut quote, mut idx) = (None, 0usize);
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            out.push(c);
            if c == q && chars.next_if_eq(&q).map(|n| out.push(n)).is_none() {
                quote = None;
            }
        } else if c == '\'' || c == '"' {
            quote = Some(c);
            out.push(c);
        } else if c == '?' {
            idx += 1;
            let _ = write!(out, "${idx}");
        } else {
            out.push(c);
        }
    }
    out
}

#[derive(Debug, Clone)]
pub(crate) enum DbPool {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

impl DbPool {
    pub(crate) fn orm_connection(&self) -> DatabaseConnection {
        match self {
            Self::Sqlite(p) => SqlxSqliteConnector::from_sqlx_sqlite_pool(p.clone()),
            Self::Postgres(p) => SqlxPostgresConnector::from_sqlx_postgres_pool(p.clone()),
        }
    }

    pub(crate) fn session_store(&self) -> DbSessionStore {
        match self {
            Self::Sqlite(p) => DbSessionStore::Sqlite(SqliteStore::new(p.clone())),
            Self::Postgres(p) => DbSessionStore::Postgres(PostgresStore::new(p.clone())),
        }
    }

    pub(crate) async fn begin(&self) -> sqlx::Result<Transaction> {
        Ok(Transaction(match self {
            Self::Sqlite(p) => TxInner::Sqlite(p.begin().await?),
            Self::Postgres(p) => TxInner::Postgres(p.begin().await?),
        }))
    }

    pub(crate) async fn begin_with(&self, sql: &'static str) -> sqlx::Result<Transaction> {
        match self {
            Self::Sqlite(p) => Ok(Transaction(TxInner::Sqlite(p.begin_with(sql).await?))),
            Self::Postgres(p) => {
                let mut tx = p.begin().await?;
                sqlx::query("SELECT pg_advisory_xact_lock($1)")
                    .bind(PG_WRITE_LOCK_KEY)
                    .execute(&mut *tx)
                    .await?;
                Ok(Transaction(TxInner::Postgres(tx)))
            }
        }
    }
}

pub(crate) enum TxInner {
    Sqlite(sqlx::Transaction<'static, Sqlite>),
    Postgres(sqlx::Transaction<'static, Postgres>),
}

pub(crate) struct Transaction(TxInner);

impl Deref for Transaction {
    type Target = TxInner;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for Transaction {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Transaction {
    pub(crate) async fn commit(self) -> sqlx::Result<()> {
        match self.0 {
            TxInner::Sqlite(tx) => tx.commit().await,
            TxInner::Postgres(tx) => tx.commit().await,
        }
    }

    pub(crate) async fn rollback(self) -> sqlx::Result<()> {
        match self.0 {
            TxInner::Sqlite(tx) => tx.rollback().await,
            TxInner::Postgres(tx) => tx.rollback().await,
        }
    }
}

pub(crate) enum ExecTarget<'a> {
    SqlitePool(&'a SqlitePool),
    PgPool(&'a PgPool),
    SqliteConn(&'a mut sqlx::SqliteConnection),
    PgConn(&'a mut sqlx::PgConnection),
}

pub(crate) trait Executor<'a> {
    fn into_target(self) -> ExecTarget<'a>;
}

impl<'a> Executor<'a> for &'a DbPool {
    fn into_target(self) -> ExecTarget<'a> {
        match self {
            DbPool::Sqlite(p) => ExecTarget::SqlitePool(p),
            DbPool::Postgres(p) => ExecTarget::PgPool(p),
        }
    }
}

impl<'a> Executor<'a> for &'a mut TxInner {
    fn into_target(self) -> ExecTarget<'a> {
        match self {
            TxInner::Sqlite(tx) => ExecTarget::SqliteConn(tx),
            TxInner::Postgres(tx) => ExecTarget::PgConn(tx),
        }
    }
}

pub(crate) struct QueryResult(u64);
impl QueryResult {
    pub(crate) fn rows_affected(&self) -> u64 {
        self.0
    }
}

pub(crate) enum Param {
    I32(i32),
    I64(i64),
    Bool(bool),
    Str(String),
    OptStr(Option<String>),
    DateTime(chrono::DateTime<chrono::FixedOffset>),
}

pub(crate) trait IntoParam {
    fn into_param(self) -> Param;
}

macro_rules! impl_param {
    ($($ty:ty => |$v:ident| $expr:expr),+ $(,)?) => {$(
        impl IntoParam for $ty {
            fn into_param(self) -> Param { let $v = self; $expr }
        }
    )+};
}

impl_param!(
    i32 => |v| Param::I32(v),
    i64 => |v| Param::I64(v),
    bool => |v| Param::Bool(v),
    String => |v| Param::Str(v),
    &String => |v| Param::Str(v.clone()),
    &str => |v| Param::Str(v.to_owned()),
    Option<String> => |v| Param::OptStr(v),
    &Option<String> => |v| Param::OptStr(v.clone()),
    chrono::DateTime<chrono::FixedOffset> => |v| Param::DateTime(v),
);

macro_rules! bind_all {
    ($q:expr, $params:expr) => {{
        let mut q = $q;
        for p in $params {
            q = match p {
                Param::I32(v) => q.bind(v),
                Param::I64(v) => q.bind(v),
                Param::Bool(v) => q.bind(v),
                Param::Str(v) => q.bind(v),
                Param::OptStr(v) => q.bind(v),
                Param::DateTime(v) => q.bind(v),
            };
        }
        q
    }};
}

macro_rules! run_sql {
    ($exec:expr, $sql:expr, $params:expr, $ctor:ident, $method:ident $(, $map:ident)?) => {{
        macro_rules! go {
            ($db:ty, $s:expr, $e:expr) => {{
                let r = bind_all!(run_sql!(@new $ctor, $db, $s), $params).$method($e).await?;
                Ok(run_sql!(@ret r $(, $map)?))
            }};
        }
        match $exec.into_target() {
            ExecTarget::SqlitePool(e) => go!(Sqlite, $sql, e),
            ExecTarget::SqliteConn(e) => go!(Sqlite, $sql, e),
            ExecTarget::PgPool(e) => {
                let s = pg_sql($sql);
                go!(Postgres, &s, e)
            }
            ExecTarget::PgConn(e) => {
                let s = pg_sql($sql);
                go!(Postgres, &s, e)
            }
        }
    }};
    (@new query, $db:ty, $s:expr) => { sqlx::query::<$db>($s) };
    (@new $ctor:ident, $db:ty, $s:expr) => { sqlx::$ctor::<$db, _>($s) };
    (@ret $r:ident) => { $r };
    (@ret $r:ident, rows_affected) => { QueryResult($r.rows_affected()) };
}

pub(crate) struct Exec;
pub(crate) struct Scalar;
pub(crate) struct Row;

pub(crate) struct RawQuery<'a, K, DB, O> {
    sql: &'a str,
    params: Vec<Param>,
    _marker: PhantomData<(K, DB, O)>,
}

fn new_query<K, DB, O>(sql: &str) -> RawQuery<'_, K, DB, O> {
    RawQuery {
        sql,
        params: Vec::new(),
        _marker: PhantomData,
    }
}

pub(crate) fn query(sql: &str) -> RawQuery<'_, Exec, (), ()> {
    new_query(sql)
}
pub(crate) fn query_scalar<DB, O>(sql: &str) -> RawQuery<'_, Scalar, DB, O> {
    new_query(sql)
}
pub(crate) fn query_as<DB, O>(sql: &str) -> RawQuery<'_, Row, DB, O> {
    new_query(sql)
}

impl<'a, K, DB, O> RawQuery<'a, K, DB, O> {
    pub(crate) fn bind(mut self, val: impl IntoParam) -> Self {
        self.params.push(val.into_param());
        self
    }
}

impl<'a> RawQuery<'a, Exec, (), ()> {
    pub(crate) async fn execute<'e>(self, exec: impl Executor<'e>) -> sqlx::Result<QueryResult> {
        run_sql!(exec, self.sql, self.params, query, execute, rows_affected)
    }
}

impl<'a, O> RawQuery<'a, Scalar, (), O>
where
    O: Send
        + Unpin
        + for<'r> sqlx::Decode<'r, Sqlite>
        + sqlx::Type<Sqlite>
        + for<'r> sqlx::Decode<'r, Postgres>
        + sqlx::Type<Postgres>,
{
    pub(crate) async fn fetch_optional<'e>(
        self,
        exec: impl Executor<'e>,
    ) -> sqlx::Result<Option<O>> {
        run_sql!(exec, self.sql, self.params, query_scalar, fetch_optional)
    }
    pub(crate) async fn fetch_all<'e>(self, exec: impl Executor<'e>) -> sqlx::Result<Vec<O>> {
        run_sql!(exec, self.sql, self.params, query_scalar, fetch_all)
    }
}

impl<'a, O> RawQuery<'a, Row, (), O>
where
    O: Send
        + Unpin
        + for<'r> sqlx::FromRow<'r, sqlx::sqlite::SqliteRow>
        + for<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow>,
{
    pub(crate) async fn fetch_optional<'e>(
        self,
        exec: impl Executor<'e>,
    ) -> sqlx::Result<Option<O>> {
        run_sql!(exec, self.sql, self.params, query_as, fetch_optional)
    }
    pub(crate) async fn fetch_all<'e>(self, exec: impl Executor<'e>) -> sqlx::Result<Vec<O>> {
        run_sql!(exec, self.sql, self.params, query_as, fetch_all)
    }
}

#[derive(Debug, Clone)]
pub enum DbSessionStore {
    Sqlite(SqliteStore),
    Postgres(PostgresStore),
}

macro_rules! delegate_store {
    ($self:expr, $m:ident $(, $arg:expr)*) => {
        match $self {
            Self::Sqlite(s) => s.$m($($arg),*).await,
            Self::Postgres(s) => s.$m($($arg),*).await,
        }
    };
}

impl DbSessionStore {
    pub async fn migrate(&self) -> sqlx::Result<()> {
        delegate_store!(self, migrate)
    }
}

#[async_trait]
impl SessionStore for DbSessionStore {
    async fn save(&self, r: &SessionRecord) -> session_store::Result<()> {
        delegate_store!(self, save, r)
    }
    async fn load(&self, id: &SessionId) -> session_store::Result<Option<SessionRecord>> {
        delegate_store!(self, load, id)
    }
    async fn delete(&self, id: &SessionId) -> session_store::Result<()> {
        delegate_store!(self, delete, id)
    }
}

#[async_trait]
impl ExpiredDeletion for DbSessionStore {
    async fn delete_expired(&self) -> session_store::Result<()> {
        delegate_store!(self, delete_expired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_detection_redaction_and_sql_rewrite() {
        assert!(!is_postgres_url("sqlite://./et.db") && is_postgres_url("PostgreSQL://u@h/db"));
        assert_eq!(
            redacted_db_url("postgres://u:s@h:5432/db"),
            "postgres://u:***@h:5432/db"
        );
        assert_eq!(
            redacted_db_url("postgres://h/db?password=s"),
            "postgres://h/db?password=***"
        );
        assert_eq!(redacted_db_url("postgres://[::1"), "postgres://<redacted>");
        assert_eq!(
            pg_sql("SELECT '?', 'a''?b', \"?\" WHERE a=? AND b=?"),
            "SELECT '?', 'a''?b', \"?\" WHERE a=$1 AND b=$2"
        );
        assert!(is_unique_violation(&DbErr::Custom(
            "UNIQUE constraint failed: x".into()
        )));
        assert!(is_unique_violation(&DbErr::Custom(
            "duplicate key value violates unique constraint \"x\"".into()
        )));
    }

    #[tokio::test]
    async fn postgres_end_to_end() {
        let Ok(base_url) = std::env::var("ET_TEST_POSTGRES_URL") else {
            return;
        };
        let db_name = format!("et_pg_{}", uuid::Uuid::new_v4().simple());
        let admin = sqlx::PgPool::connect(&base_url).await.unwrap();
        sqlx::query(&format!("CREATE DATABASE \"{db_name}\""))
            .execute(&admin)
            .await
            .unwrap();
        let mut parsed = url::Url::parse(&base_url).unwrap();
        parsed.set_path(&format!("/{db_name}"));

        let outcome = futures::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(async {
            use crate::central_network::model::*;
            use crate::db::*;
            use easytier::common::config::{ConfigSource, NetworkConfig};
            use easytier_core::management::remote_client::ListNetworkProps;
            use sea_orm::ConnectionTrait as _;
            use uuid::Uuid;

            let db = Db::new(parsed.as_str()).await.unwrap();
            crate::migrator::Migrator::down(db.orm_db(), None).await.unwrap();
            crate::migrator::Migrator::up(db.orm_db(), None).await.unwrap();

            let store = db.session_store();
            store.migrate().await.unwrap();
            let rec = SessionRecord {
                id: SessionId::default(),
                data: Default::default(),
                expiry_date: tower_sessions::cookie::time::OffsetDateTime::now_utc()
                    + tower_sessions::cookie::time::Duration::hours(1),
            };
            store.save(&rec).await.unwrap();
            assert!(store.load(&rec.id).await.unwrap().is_some());
            store.delete(&rec.id).await.unwrap();
            store.delete_expired().await.unwrap();

            let (u1, u2) = (db.auto_create_user("pg1").await.unwrap().id, db.auto_create_user("pg2").await.unwrap().id);
            let (d1, d2, inst) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
            for (user_id, machine_id) in [(u1, d1), (u1, d2), (u2, d1)] {
                db.upsert_device_heartbeat(DeviceHeartbeatRecord {
                    user_id, machine_id, hostname: "h".into(), easytier_version: "2.7.1".into(),
                    device_os: "{}".into(), client_url: "tcp://127.0.0.1:12345".into(),
                }).await.unwrap();
            }
            assert!(db.set_device_alias((u1, d1), "edge".into()).await.unwrap());

            let cfg = NetworkConfig { network_name: Some("net-a".into()), ..Default::default() };
            let mk_upd = |rev: &str| ManagedConfigUpdate::Full {
                upserts: vec![ManagedConfigUpsert { instance_id: inst, network_config: cfg.clone() }],
                target_revision: Some(rev.into()),
                expected_revision: ManagedConfigExpectedRevision::Exact(None),
            };
            let (r1, r2) = tokio::join!(db.apply_managed_config_update((u1, d1), mk_upd("r1")), db.apply_managed_config_update((u1, d1), mk_upd("r2")));
            let res = [r1.unwrap(), r2.unwrap()];
            assert!(res.iter().any(|r| matches!(r, ManagedConfigApplyResult::Applied { .. })));
            assert!(res.iter().any(|r| matches!(r, ManagedConfigApplyResult::RevisionConflict { .. })));
            db.update_network_config_state((u1, d1), inst, true).await.unwrap();
            assert_eq!(db.list_network_configs((u1, d1), ListNetworkProps::DisabledOnly).await.unwrap().len(), 1);
            db.insert_or_update_user_network_config((u1, d1), inst, cfg, ConfigSource::User).await.unwrap();
            db.delete_network_configs((u1, d1), &[inst]).await.unwrap();

            let (net_id, m2_id) = (Uuid::new_v4(), Uuid::new_v4());
            let mk_intent = |user_id, id, members| CentralNetworkIntent {
                id, user_id, display_name: "gw".into(), network_name: "gw".into(), network_secret: "sec".into(),
                mode: NetworkMode::Gateway { peer_url: "tcp://127.0.0.1:11010".into() },
                virtual_cidr: Some("10.10.0.0/24".into()), secure_mode: true, acl_policy: None, members,
                credentials: vec![NetworkCredentialIntent {
                    id: "c1".into(), secret: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=".into(),
                    expiry_unix: i64::from(i32::MAX) + 100,
                    grant: CredentialGrant { acl_groups: vec![format!("member:{m2_id}")], allow_relay: true, allowed_proxy_cidrs: vec![], reusable: false },
                }],
            };
            let mk_m = |id, dev: Uuid, cred: Option<&str>| NetworkMemberIntent {
                id, device_id: dev.to_string(), hostname: Some("h".into()), virtual_ipv4: None,
                allocated_ipv4: None, config_override: None, credential_id: cred.map(str::to_owned), acl_group_secret: None,
            };
            db.save_central_network_intent(mk_intent(u1, net_id, vec![mk_m(Uuid::new_v4(), d1, None), mk_m(m2_id, d2, Some("c1"))])).await.unwrap();
            assert_eq!(db.load_central_network_intent(u1, net_id).await.unwrap().unwrap().members.len(), 2);
            assert!(matches!(db.save_central_network_intent(mk_intent(u2, Uuid::new_v4(), vec![])).await, Err(CentralIntentError::Database(ref e)) if is_unique_violation(e)));

            db.orm_db().execute_unprepared("CREATE FUNCTION fail_del() RETURNS TRIGGER AS $$ BEGIN RAISE EXCEPTION 'boom'; END; $$ LANGUAGE plpgsql; CREATE TRIGGER trg_fail BEFORE DELETE ON devices FOR EACH ROW EXECUTE FUNCTION fail_del();").await.unwrap();
            assert!(db.delete_device_with_optional_block((u1, d2), true).await.is_err() && !db.is_device_blocked((u1, d2)).await.unwrap());
            db.orm_db().execute_unprepared("DROP TRIGGER trg_fail ON devices; DROP FUNCTION fail_del();").await.unwrap();
            assert!(db.delete_device_with_optional_block((u1, d2), true).await.unwrap() && db.is_device_blocked((u1, d2)).await.unwrap());
            assert!(db.record_blocked_attempt((u1, d2), "h").await.unwrap() && db.unblock_device((u1, d2)).await.unwrap());
            let after = db.load_central_network_intent(u1, net_id).await.unwrap().unwrap();
            assert!(after.members.len() == 1 && after.credentials.is_empty());
            let users: Vec<i32> = query_scalar("SELECT user_id FROM networks WHERE id = ?").bind(net_id.to_string()).fetch_all(db.pool()).await.unwrap();
            assert_eq!(users, vec![u1]);
        })).await;

        let _ = sqlx::query(&format!(
            "DROP DATABASE IF EXISTS \"{db_name}\" WITH (FORCE)"
        ))
        .execute(&admin)
        .await;
        admin.close().await;
        if let Err(payload) = outcome {
            std::panic::resume_unwind(payload);
        }
    }
}
