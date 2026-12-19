use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE networks ADD COLUMN enable_derp INTEGER NOT NULL DEFAULT 0 \
                     CHECK (enable_derp IN (0, 1)); \
                 ALTER TABLE networks ADD COLUMN derp_map_url TEXT NOT NULL DEFAULT ''",
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE networks DROP COLUMN derp_map_url; \
                 ALTER TABLE networks DROP COLUMN enable_derp",
            )
            .await?;
        Ok(())
    }
}
