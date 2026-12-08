use sea_orm_migration::prelude::*;

mod m20241029_000001_init;
mod m20260403_000002_scope_network_config_unique;
mod m20260421_000003_add_network_config_source;
mod m20260514_000004_rename_web_config_source;
mod m20260619_000005_managed_config_revisions;
mod m20260920_000007_device_registry;
mod m20260920_000009_central_network_intent;

mod m20261001_000010_member_ip_allocation;

pub struct Migrator;

pub(super) async fn exec_ddl(manager: &SchemaManager<'_>, sql: &str) -> Result<(), DbErr> {
    let db = manager.get_connection();
    if db.get_database_backend() != sea_orm_migration::sea_orm::DbBackend::Postgres {
        db.execute_unprepared(sql).await?;
        return Ok(());
    }
    let mut pg_sql = sql
        .replace("INTEGER PRIMARY KEY AUTOINCREMENT", "SERIAL PRIMARY KEY")
        .replace("_time TEXT", "_time TIMESTAMPTZ")
        .replace("expiry_unix INTEGER", "expiry_unix BIGINT");
    for col in ["secure_mode", "allow_relay", "reusable"] {
        pg_sql = pg_sql
            .replace(
                &format!("{col} INTEGER NOT NULL DEFAULT 0"),
                &format!("{col} BOOLEAN NOT NULL DEFAULT FALSE"),
            )
            .replace(&format!("CHECK ({col} IN (0, 1))"), "");
    }
    db.execute_unprepared(&pg_sql).await?;
    Ok(())
}

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20241029_000001_init::Migration),
            Box::new(m20260403_000002_scope_network_config_unique::Migration),
            Box::new(m20260421_000003_add_network_config_source::Migration),
            Box::new(m20260514_000004_rename_web_config_source::Migration),
            Box::new(m20260619_000005_managed_config_revisions::Migration),
            Box::new(m20260920_000007_device_registry::Migration),
            Box::new(m20260920_000009_central_network_intent::Migration),
            Box::new(m20261001_000010_member_ip_allocation::Migration),
        ]
    }
}
