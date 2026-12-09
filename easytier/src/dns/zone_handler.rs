use std::collections::HashSet;
use std::sync::Arc;

use delegate::delegate;
use derive_more::Constructor;
use easytier_proto::core_config::DnsResponseCode;
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::{LowerName, RecordType, TSigResponseContext};
use hickory_server::server::Request;
use hickory_server::zone_handler::{
    AuthLookup, AxfrPolicy, LookupControlFlow, LookupError, LookupOptions, ZoneHandler, ZoneType,
};

pub type ArcZoneHandler = Arc<dyn ZoneHandler>;

#[derive(Constructor)]
pub struct FallthroughZoneHandler<H>
where
    H: ZoneHandler,
{
    handler: H,
    fallthrough: HashSet<DnsResponseCode>,
}

#[async_trait::async_trait]
impl<H> ZoneHandler for FallthroughZoneHandler<H>
where
    H: ZoneHandler,
{
    delegate! {
        to self.handler {
            fn zone_type(&self) -> ZoneType;
            fn axfr_policy(&self) -> AxfrPolicy;
            fn can_validate_dnssec(&self) -> bool;
            fn origin(&self) -> &LowerName;
            fn metrics_label(&self) -> &'static str;
        }
    }

    #[inline]
    async fn update(
        &self,
        update: &Request,
        now: u64,
    ) -> (Result<bool, ResponseCode>, Option<TSigResponseContext>) {
        self.handler.update(update, now).await
    }

    #[inline]
    async fn lookup(
        &self,
        name: &LowerName,
        rtype: RecordType,
        request: Option<&Request>,
        lookup_options: LookupOptions,
    ) -> LookupControlFlow<AuthLookup> {
        self.handler
            .lookup(name, rtype, request, lookup_options)
            .await
    }

    #[inline]
    async fn consult(
        &self,
        name: &LowerName,
        rtype: RecordType,
        request: Option<&Request>,
        lookup_options: LookupOptions,
        last_result: LookupControlFlow<AuthLookup>,
    ) -> (LookupControlFlow<AuthLookup>, Option<TSigResponseContext>) {
        self.handler
            .consult(name, rtype, request, lookup_options, last_result)
            .await
    }

    #[inline]
    async fn search(
        &self,
        request: &Request,
        lookup_options: LookupOptions,
    ) -> (LookupControlFlow<AuthLookup>, Option<TSigResponseContext>) {
        let (result, tsig) = self.handler.search(request, lookup_options).await;

        match &result {
            LookupControlFlow::Continue(Err(e)) | LookupControlFlow::Break(Err(e))
                if self.fallthrough.contains(&DnsResponseCode::Any)
                    || matches!(e, LookupError::ResponseCode(code) if DnsResponseCode::try_from(
                        i32::from(u16::from(*code))
                    )
                    .is_ok_and(|code| self.fallthrough.contains(&code))) =>
            {
                (LookupControlFlow::Skip, None)
            }
            _ => (result, tsig),
        }
    }

    #[inline]
    async fn nsec_records(
        &self,
        name: &LowerName,
        zone_cut: bool,
        lookup_options: LookupOptions,
    ) -> LookupControlFlow<AuthLookup> {
        self.handler
            .nsec_records(name, zone_cut, lookup_options)
            .await
    }
}
