mod error;
mod session;

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use error::Call;
use keldra::v1::authz_consistency::Requirement;
use keldra::v1::object_filter::Selection;
use keldra::v1::object_ref::Id;
use keldra::v1::permission_rule::Rule;
use keldra::v1::relation_definition::Kind as RelationKind;
use keldra::v1::subject::Kind as SubjectKind;
use keldra::v1::subject_selector::Selector;
use keldra::v1::tuple_mutation::Operation;
use keldra::v1::{
    AnyObjectSelector, AnyUsersetSelector, AtLeastRevision, AuthzConsistency,
    AuthzScope as ProtoScope, BindSchemaRequest, CheckPermissionRequest, CheckPermissionsRequest,
    DirectRelation, ExactRevision, GetBindingRequest, GetSchemaRequest, InheritRule,
    MutateTuplesRequest as ProtoMutateTuplesRequest,
    NamespaceDefinition as ProtoNamespaceDefinition, ObjectFilter as ProtoObjectFilter, ObjectRef,
    Permission, PermissionCheck, PermissionRule as ProtoPermissionRule, PublicSubjectSelector,
    PutSchemaRequest, ReadTuplesRequest as ProtoReadTuplesRequest,
    RelationDefinition as ProtoRelationDefinition, RelationTuple, SameResourceIdSelector,
    SchemaBinding as ProtoSchemaBinding, SchemaRef as ProtoSchemaRef, Subject as ProtoSubject,
    SubjectSelector as ProtoSubjectSelector, TupleFilter as ProtoTupleFilter,
    TupleMutation as ProtoTupleMutation, TupleToUsersetRule, Userset,
};
use session::KeldraSession;

use crate::{
    AuthzRevision, AuthzScope, BindSchemaResult, BindingGeneration, CheckDecision, CheckManyResult,
    Consistency, MutateTuplesResult, ObjectId, PermissionRule, PutSchemaResult, RebacEngine,
    RebacError, SchemaBinding, SchemaId, SchemaRef, SchemaRevision, StorageTenantId,
    TypedCheckRequest as CheckRequest, TypedMutateTuplesRequest as MutateTuplesRequest,
    TypedNamespaceDefinition as NamespaceDefinition, TypedObject as Object,
    TypedObjectFilter as ObjectFilter, TypedReadTuplesPage as ReadTuplesPage,
    TypedReadTuplesRequest as ReadTuplesRequest, TypedRelationDefinition as RelationDefinition,
    TypedSchema as Schema, TypedSubject as Subject, TypedSubjectSelector as SubjectSelector,
    TypedTuple as Tuple, TypedTupleFilter as TupleFilter, TypedTupleUpdate as TupleUpdate,
};

const KELDRA_DEFAULT_REALM: &str = "default";
const MAX_CHECKS: usize = 1_000;
const KELDRA_PUBLIC_NAMESPACE: &str = "app";
const KELDRA_PUBLIC_ID: &str = "_keldra/public";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeldraTenantId(pub String);

impl From<&str> for KeldraTenantId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for KeldraTenantId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

mod sealed {
    pub trait Identity {}
    impl Identity for String {}
    impl Identity for crate::ObjectId {}
}

/// Identity representations supported by the adapter. Implementations are sealed.
#[doc(hidden)]
pub trait IdentityCodec: sealed::Identity + Clone + Ord + Send + Sync + 'static {
    fn into_wire(self, tenant: &str) -> Result<Id, RebacError>;
    fn from_wire(id: Id, tenant: &str) -> Result<Self, RebacError>;
}

impl IdentityCodec for String {
    fn into_wire(self, _tenant: &str) -> Result<Id, RebacError> {
        Ok(Id::OpaqueId(self))
    }

    fn from_wire(id: Id, _tenant: &str) -> Result<Self, RebacError> {
        match id {
            Id::OpaqueId(id) => Ok(id),
            Id::ExactPath(_) => Err(RebacError::Internal(
                "exact-path identity requires the exact_path model".into(),
            )),
        }
    }
}

impl IdentityCodec for ObjectId {
    fn into_wire(self, tenant: &str) -> Result<Id, RebacError> {
        let id = match self {
            Self::Opaque(id) => Id::OpaqueId(id),
            Self::ExactPath {
                tenant: address_tenant,
                bucket,
                path,
            } => {
                if address_tenant != tenant {
                    return Err(RebacError::PermissionDenied(
                        "exact path tenant does not match the authenticated Keldra tenant".into(),
                    ));
                }
                // RC6 encodes exact paths relative to the authenticated tenant.
                Id::ExactPath(keldra::v1::ObjectAddress {
                    tenant: String::new(),
                    bucket,
                    path,
                })
            }
        };
        Ok(id)
    }

    fn from_wire(id: Id, tenant: &str) -> Result<Self, RebacError> {
        Ok(match id {
            Id::OpaqueId(id) => Self::Opaque(id),
            Id::ExactPath(address) if !address.tenant.is_empty() && address.tenant != tenant => {
                return Err(RebacError::PermissionDenied(
                    "Keldra returned an exact path outside the authenticated tenant".into(),
                ));
            }
            Id::ExactPath(address) => Self::ExactPath {
                tenant: tenant.into(),
                bucket: address.bucket,
                path: address.path,
            },
        })
    }
}

/// Connection credentials for one Keldra tenant.
#[derive(Clone)]
pub struct KeldraRebacConfig {
    pub endpoint: String,
    pub storage_tenant: KeldraTenantId,
    pub client_secret: String,
}

impl fmt::Debug for KeldraRebacConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeldraRebacConfig")
            .field("endpoint", &self.endpoint)
            .field("storage_tenant", &self.storage_tenant)
            .field("client_secret", &"<redacted>")
            .finish()
    }
}

/// A thin authenticated adapter over Keldra's authoritative authorization API.
#[derive(Clone)]
pub struct TypedKeldraRebacEngine<I> {
    session: Arc<KeldraSession>,
    identity: std::marker::PhantomData<I>,
}

/// The source-compatible opaque-ID adapter.
pub type KeldraRebacEngine = TypedKeldraRebacEngine<String>;

impl<I> fmt::Debug for TypedKeldraRebacEngine<I> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeldraRebacEngine")
            .field("storage_tenant", &self.session.tenant())
            .finish()
    }
}

impl<I> TypedKeldraRebacEngine<I> {
    pub async fn connect(config: KeldraRebacConfig) -> Result<Self, RebacError> {
        Ok(Self {
            session: KeldraSession::connect(config).await?,
            identity: std::marker::PhantomData,
        })
    }

    /// Use the application's existing authenticated Keldra stream.
    ///
    /// The SDK does not expose the stream's tenant. Pass the tenant verified
    /// when authenticating this connection. The engine checks all requested
    /// scopes and exact paths against that tenant. It clones the stream handle,
    /// never reconnects, and leaves credential refresh to the application.
    ///
    /// Ordinary operations still run independently of any open transaction.
    /// Use [`stage_tuples`] to stage a mutation in a caller-owned transaction.
    pub fn from_connection(
        connection: &keldra::Connection,
        authenticated_tenant: StorageTenantId,
    ) -> Result<Self, RebacError> {
        if authenticated_tenant.0.trim().is_empty() {
            return Err(RebacError::Keldra(
                "Keldra storage tenant cannot be empty".into(),
            ));
        }
        Ok(Self {
            session: Arc::new(KeldraSession::Shared {
                connection: connection.clone(),
                tenant: authenticated_tenant,
            }),
            identity: std::marker::PhantomData,
        })
    }

    fn validate_scope(&self, scope: &AuthzScope) -> Result<(), RebacError> {
        validate_scope(scope, self.session.tenant())
    }
}

fn validate_scope(scope: &AuthzScope, tenant: &str) -> Result<(), RebacError> {
    if tenant.is_empty() || scope.storage_tenant_id.0 != tenant {
        return Err(RebacError::PermissionDenied(
            "authorization tenant does not match the authenticated Keldra tenant".into(),
        ));
    }
    Ok(())
}

/// Stage a typed tuple batch in the application's existing Keldra transaction.
///
/// Pass the same authenticated connection that started the transaction (or a
/// clone of it), and the storage tenant established when opening that stream.
/// The SDK does not expose the authenticated tenant on a `Connection`.
///
/// Success means staged. The caller must commit or roll back on that stream.
/// This operation does not recheck a prior permission decision at commit.
/// Replay IDs and expected authorization revisions are rejected before sending.
pub async fn stage_tuples<I: IdentityCodec>(
    connection: &keldra::Connection,
    authenticated_tenant: &StorageTenantId,
    transaction_id: u64,
    request: MutateTuplesRequest<I>,
) -> Result<(), RebacError> {
    if transaction_id == 0 {
        return Err(RebacError::InvalidMutation(
            "staging tuples requires a nonzero Keldra transaction ID".into(),
        ));
    }
    let (scope, request) =
        mutation_request(request, &authenticated_tenant.0, Some(transaction_id))?;
    connection
        .mutate_tuples(request)
        .await
        .map_err(|status| Call::Stage(&scope).error(status))?;
    Ok(())
}

fn mutation_request<I: IdentityCodec>(
    request: MutateTuplesRequest<I>,
    tenant: &str,
    transaction_id: Option<u64>,
) -> Result<(AuthzScope, ProtoMutateTuplesRequest), RebacError> {
    let (scope, operation_id, expected_revision, updates) = request.into_parts_with_operation_id();
    validate_scope(&scope, tenant)?;
    if operation_id.is_some() {
        return Err(RebacError::InvalidMutation(
            "Keldra RC6 does not support tuple mutation replay IDs".into(),
        ));
    }
    if expected_revision.is_some() {
        return Err(RebacError::InvalidMutation(
            "Keldra RC6 does not support tuple mutation authorization revision conditions".into(),
        ));
    }
    let request = ProtoMutateTuplesRequest {
        scope: Some(scope_to_proto(&scope)),
        mutations: updates
            .into_iter()
            .map(|update| tuple_update_to_proto(update, tenant))
            .collect::<Result<Vec<_>, _>>()?,
        transaction_id,
    };
    Ok((scope, request))
}

#[async_trait]
impl<I: IdentityCodec> RebacEngine<I> for TypedKeldraRebacEngine<I> {
    async fn put_schema(
        &self,
        storage_tenant: &StorageTenantId,
        schema_id: SchemaId,
        schema: Schema<I>,
    ) -> Result<PutSchemaResult, RebacError> {
        self.put_schema_in_scope(
            &AuthzScope::new(storage_tenant.clone(), KELDRA_DEFAULT_REALM),
            schema_id,
            schema,
        )
        .await
    }

    async fn put_schema_in_scope(
        &self,
        scope: &AuthzScope,
        schema_id: SchemaId,
        schema: Schema<I>,
    ) -> Result<PutSchemaResult, RebacError> {
        self.validate_scope(scope)?;
        let request = PutSchemaRequest {
            schema_id: schema_id.0.clone(),
            namespaces: schema_to_proto(&schema, &scope.storage_tenant_id.0)?,
            scope: Some(scope_to_proto(scope)),
        };
        let response = self
            .session
            .call(Call::Schema(&schema_id), async |client| {
                client.put_schema(request).await
            })
            .await?;
        let schema_ref = response
            .schema_ref
            .ok_or_else(|| {
                RebacError::Internal("Keldra schema response omitted its reference".into())
            })
            .and_then(schema_ref_from_proto)?;
        Ok(PutSchemaResult {
            schema_ref,
            revision: None,
        })
    }

    async fn get_schema(
        &self,
        storage_tenant: &StorageTenantId,
        schema_ref: &SchemaRef,
    ) -> Result<(SchemaRef, Schema<I>), RebacError> {
        self.get_schema_in_scope(
            &AuthzScope::new(storage_tenant.clone(), KELDRA_DEFAULT_REALM),
            schema_ref,
        )
        .await
    }

    async fn get_schema_in_scope(
        &self,
        scope: &AuthzScope,
        schema_ref: &SchemaRef,
    ) -> Result<(SchemaRef, Schema<I>), RebacError> {
        self.validate_scope(scope)?;
        let request = GetSchemaRequest {
            schema_ref: Some(schema_ref_to_proto(schema_ref)),
            scope: Some(scope_to_proto(scope)),
        };
        let response = self
            .session
            .call(Call::Schema(&schema_ref.schema_id), async |client| {
                client.get_schema(request).await
            })
            .await?;
        let response_ref = response
            .schema_ref
            .ok_or_else(|| {
                RebacError::Internal("Keldra schema response omitted its reference".into())
            })
            .and_then(schema_ref_from_proto)?;
        Ok((
            response_ref,
            schema_from_proto(response.namespaces, &scope.storage_tenant_id.0)?,
        ))
    }

    async fn bind_schema(
        &self,
        scope: &AuthzScope,
        schema_ref: SchemaRef,
        expected_generation: Option<BindingGeneration>,
    ) -> Result<BindSchemaResult, RebacError> {
        self.validate_scope(scope)?;
        let request = BindSchemaRequest {
            scope: Some(scope_to_proto(scope)),
            schema_ref: Some(schema_ref_to_proto(&schema_ref)),
            expected_binding_generation: expected_generation.map(|value| value.0),
        };
        let response = self
            .session
            .call(
                Call::Bind(&schema_ref.schema_id, expected_generation),
                async |client| client.bind_schema(request).await,
            )
            .await?;
        let binding = response
            .binding
            .ok_or_else(|| RebacError::Internal("Keldra bind response omitted its binding".into()))
            .and_then(|binding| binding_from_proto(binding, scope))?;
        Ok(BindSchemaResult {
            binding,
            revision: None,
        })
    }

    async fn get_schema_binding(&self, scope: &AuthzScope) -> Result<SchemaBinding, RebacError> {
        self.validate_scope(scope)?;
        let request = GetBindingRequest {
            scope: Some(scope_to_proto(scope)),
        };
        let response = self
            .session
            .call(Call::Binding(scope), async |client| {
                client.get_binding(request).await
            })
            .await?;
        response
            .binding
            .ok_or_else(|| {
                RebacError::Internal("Keldra binding response omitted its binding".into())
            })
            .and_then(|binding| binding_from_proto(binding, scope))
    }

    async fn mutate_tuples(
        &self,
        request: MutateTuplesRequest<I>,
    ) -> Result<MutateTuplesResult, RebacError> {
        let (scope, request) = mutation_request(request, self.session.tenant(), None)?;
        self.session
            .call(Call::Mutate(&scope), async |client| {
                client.mutate_tuples(request).await
            })
            .await?;
        Ok(MutateTuplesResult {
            revision: None,
            replayed: false,
            replay_guarantee_expires_at: None,
        })
    }

    async fn read_tuples(
        &self,
        request: ReadTuplesRequest<I>,
    ) -> Result<ReadTuplesPage<I>, RebacError> {
        self.validate_scope(&request.scope)?;
        require_latest(request.consistency)?;
        if request.page_token.is_some() {
            return Err(RebacError::InvalidReadRequest(
                "Keldra RC6 tuple pagination requires an explicit transaction".into(),
            ));
        }
        if request.page_size > crate::MAX_READ_PAGE_SIZE {
            return Err(RebacError::ResourceExhausted(format!(
                "tuple page size exceeds the {} item limit",
                crate::MAX_READ_PAGE_SIZE
            )));
        }
        let tenant = &request.scope.storage_tenant_id.0;
        let filter = tuple_filter_to_proto(request.filter, tenant)?;
        let read = ProtoReadTuplesRequest {
            scope: Some(scope_to_proto(&request.scope)),
            filter: Some(filter),
            page_size: request.page_size,
            page_token: String::new(),
            transaction_id: None,
        };
        let response = self
            .session
            .call(Call::Read(&request.scope), async |client| {
                client.read_tuples(read).await
            })
            .await?;
        if !response.next_page_token.is_empty() {
            return Err(RebacError::InvalidReadRequest(
                "the matching tuples exceed one page; Keldra RC6 pagination requires an explicit transaction".into(),
            ));
        }
        let tuples = response
            .tuples
            .into_iter()
            .map(|tuple| tuple_from_proto(tuple, tenant))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ReadTuplesPage {
            tuples,
            revision: None,
            next_page_token: None,
        })
    }

    async fn check(
        &self,
        scope: &AuthzScope,
        request: CheckRequest<I>,
        consistency: Consistency,
    ) -> Result<CheckDecision, RebacError> {
        self.validate_scope(scope)?;
        let request = CheckPermissionRequest {
            scope: Some(scope_to_proto(scope)),
            check: Some(check_to_proto(request, &scope.storage_tenant_id.0)?),
            consistency: consistency_to_proto(consistency),
        };
        let response = self
            .session
            .call(Call::Check(scope, consistency), async |client| {
                client.check_permission(request).await
            })
            .await?;
        Ok(CheckDecision {
            allowed: response.allowed,
            revision: Some(check_revision(response.revision, consistency)?),
        })
    }

    async fn check_many(
        &self,
        scope: &AuthzScope,
        requests: Vec<CheckRequest<I>>,
        consistency: Consistency,
    ) -> Result<CheckManyResult, RebacError> {
        self.validate_scope(scope)?;
        if requests.is_empty() {
            return Err(RebacError::InvalidTuple(
                "permission check batch must not be empty".into(),
            ));
        }
        if requests.len() > MAX_CHECKS {
            return Err(RebacError::ResourceExhausted(format!(
                "permission check batch exceeds the {MAX_CHECKS} item limit"
            )));
        }
        let expected_results = requests.len();
        let checks = requests
            .into_iter()
            .map(|request| check_to_proto(request, &scope.storage_tenant_id.0))
            .collect::<Result<Vec<_>, _>>()?;
        let request = CheckPermissionsRequest {
            scope: Some(scope_to_proto(scope)),
            checks,
            consistency: consistency_to_proto(consistency),
        };
        let response = self
            .session
            .call(Call::Check(scope, consistency), async |client| {
                client.check_permissions(request).await
            })
            .await?;
        if response.results.len() != expected_results {
            return Err(RebacError::Internal(format!(
                "Keldra returned {} permission results for {expected_results} checks",
                response.results.len()
            )));
        }
        Ok(CheckManyResult {
            decisions: response
                .results
                .into_iter()
                .map(|result| result.allowed)
                .collect(),
            revision: Some(check_revision(response.revision, consistency)?),
        })
    }
}

fn require_token_tenant(token: &str, tenant: &KeldraTenantId) -> Result<(), RebacError> {
    #[derive(serde::Deserialize)]
    struct Claims {
        tenant_name: String,
    }

    let invalid_token =
        || RebacError::Internal("Keldra credential exchange returned invalid tenant claims".into());
    let mut parts = token.split('.');
    let header = parts.next().filter(|part| !part.is_empty());
    let payload = parts.next().filter(|part| !part.is_empty());
    let signature = parts.next().filter(|part| !part.is_empty());
    let (Some(_), Some(payload), Some(_), None) = (header, payload, signature, parts.next()) else {
        return Err(invalid_token());
    };

    // The SDK authenticates the stream. Bind its token to the configured
    // tenant before opening that stream.
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| invalid_token())?;
    let claims: Claims = serde_json::from_slice(&bytes).map_err(|_| invalid_token())?;
    if claims.tenant_name != tenant.0 {
        return Err(RebacError::PermissionDenied(
            "configured tenant does not match the authenticated Keldra tenant".into(),
        ));
    }
    Ok(())
}

fn validate_config(config: &KeldraRebacConfig) -> Result<(), RebacError> {
    for (name, value) in [
        ("endpoint", config.endpoint.as_str()),
        ("storage tenant", config.storage_tenant.0.as_str()),
        ("client secret", config.client_secret.as_str()),
    ] {
        if value.trim().is_empty() {
            return Err(RebacError::Keldra(format!("Keldra {name} cannot be empty")));
        }
    }
    Ok(())
}

fn scope_to_proto(scope: &AuthzScope) -> ProtoScope {
    ProtoScope {
        tenant: String::new(),
        realm: scope.authz_realm_id.0.clone(),
    }
}

fn schema_ref_to_proto(schema_ref: &SchemaRef) -> ProtoSchemaRef {
    ProtoSchemaRef {
        schema_id: schema_ref.schema_id.0.clone(),
        schema_revision: schema_ref.schema_revision.0,
        schema_digest: schema_ref.schema_digest.to_vec(),
    }
}

fn schema_ref_from_proto(schema_ref: ProtoSchemaRef) -> Result<SchemaRef, RebacError> {
    let digest = schema_ref
        .schema_digest
        .try_into()
        .map_err(|value: Vec<u8>| {
            RebacError::Internal(format!(
                "Keldra returned a schema digest with {} bytes instead of 32",
                value.len()
            ))
        })?;
    Ok(SchemaRef {
        schema_id: SchemaId(schema_ref.schema_id),
        schema_revision: SchemaRevision(schema_ref.schema_revision),
        schema_digest: digest,
    })
}

fn binding_from_proto(
    binding: ProtoSchemaBinding,
    expected: &AuthzScope,
) -> Result<SchemaBinding, RebacError> {
    let scope = binding
        .scope
        .ok_or_else(|| RebacError::Internal("Keldra binding omitted its scope".into()))?;
    if (!scope.tenant.is_empty() && scope.tenant != expected.storage_tenant_id.0)
        || scope.realm != expected.authz_realm_id.0
    {
        return Err(RebacError::PermissionDenied(
            "Keldra returned a binding outside the requested scope".into(),
        ));
    }
    let schema_ref = binding.schema_ref.ok_or_else(|| {
        RebacError::Internal("Keldra binding omitted its schema reference".into())
    })?;
    Ok(SchemaBinding {
        scope: expected.clone(),
        schema_ref: schema_ref_from_proto(schema_ref)?,
        binding_generation: BindingGeneration(binding.generation),
    })
}

fn object_to_proto<I: IdentityCodec>(
    object: Object<I>,
    tenant: &str,
) -> Result<ObjectRef, RebacError> {
    Ok(ObjectRef {
        namespace: object.namespace,
        id: Some(object.id.into_wire(tenant)?),
    })
}

fn object_from_proto<I: IdentityCodec>(
    object: ObjectRef,
    tenant: &str,
) -> Result<Object<I>, RebacError> {
    let id = object
        .id
        .ok_or_else(|| RebacError::Internal("Keldra authorization object omitted its ID".into()))?;
    Ok(Object {
        namespace: object.namespace,
        id: I::from_wire(id, tenant)?,
    })
}

fn subject_to_proto<I: IdentityCodec>(
    subject: Subject<I>,
    tenant: &str,
) -> Result<ProtoSubject, RebacError> {
    let kind = match subject {
        Subject::Entity(object) => SubjectKind::Object(object_to_proto(object, tenant)?),
        Subject::Userset { object, relation } => SubjectKind::Userset(Userset {
            object: Some(object_to_proto(object, tenant)?),
            relation,
        }),
        Subject::Public => SubjectKind::Object(ObjectRef {
            namespace: KELDRA_PUBLIC_NAMESPACE.into(),
            id: Some(Id::OpaqueId(KELDRA_PUBLIC_ID.into())),
        }),
    };
    Ok(ProtoSubject { kind: Some(kind) })
}

fn subject_from_proto<I: IdentityCodec>(
    subject: ProtoSubject,
    tenant: &str,
) -> Result<Subject<I>, RebacError> {
    match subject.kind {
        Some(SubjectKind::Object(object))
            if object.namespace == KELDRA_PUBLIC_NAMESPACE
                && object.id.as_ref().is_some_and(
                    |id| matches!(id, Id::OpaqueId(value) if value == KELDRA_PUBLIC_ID),
                ) =>
        {
            Ok(Subject::Public)
        }
        Some(SubjectKind::Object(object)) => object_from_proto(object, tenant).map(Subject::Entity),
        Some(SubjectKind::Userset(userset)) => {
            let object = userset.object.ok_or_else(|| {
                RebacError::Internal("Keldra userset subject omitted its object".into())
            })?;
            Ok(Subject::Userset {
                object: object_from_proto(object, tenant)?,
                relation: userset.relation,
            })
        }
        None => Err(RebacError::Internal(
            "Keldra authorization subject omitted its kind".into(),
        )),
    }
}

fn tuple_to_proto<I: IdentityCodec>(
    tuple: Tuple<I>,
    tenant: &str,
) -> Result<RelationTuple, RebacError> {
    Ok(RelationTuple {
        object: Some(object_to_proto(tuple.object, tenant)?),
        relation: tuple.relation,
        subject: Some(subject_to_proto(tuple.subject, tenant)?),
    })
}

fn tuple_from_proto<I: IdentityCodec>(
    tuple: RelationTuple,
    tenant: &str,
) -> Result<Tuple<I>, RebacError> {
    let object = tuple.object.ok_or_else(|| {
        RebacError::Internal("Keldra authorization tuple omitted its object".into())
    })?;
    let subject = tuple.subject.ok_or_else(|| {
        RebacError::Internal("Keldra authorization tuple omitted its subject".into())
    })?;
    Ok(Tuple {
        object: object_from_proto(object, tenant)?,
        relation: tuple.relation,
        subject: subject_from_proto(subject, tenant)?,
    })
}

fn tuple_update_to_proto<I: IdentityCodec>(
    update: TupleUpdate<I>,
    tenant: &str,
) -> Result<ProtoTupleMutation, RebacError> {
    let operation = match update {
        TupleUpdate::Add(tuple) => Operation::Add(tuple_to_proto(tuple, tenant)?),
        TupleUpdate::Remove(tuple) => Operation::Remove(tuple_to_proto(tuple, tenant)?),
    };
    Ok(ProtoTupleMutation {
        operation: Some(operation),
    })
}

fn tuple_filter_to_proto<I: IdentityCodec>(
    filter: TupleFilter<I>,
    tenant: &str,
) -> Result<ProtoTupleFilter, RebacError> {
    let selection = match filter.object {
        None => None,
        Some(ObjectFilter::Namespace(namespace)) => Some(Selection::Namespace(namespace)),
        Some(ObjectFilter::Exact(object)) => {
            Some(Selection::Exact(object_to_proto(object, tenant)?))
        }
    };
    Ok(ProtoTupleFilter {
        object: selection.map(|selection| ProtoObjectFilter {
            selection: Some(selection),
        }),
        relation: filter.relation,
        subject: filter
            .subject
            .map(|subject| subject_to_proto(subject, tenant))
            .transpose()?,
        subject_namespace: filter.subject_namespace,
    })
}

fn require_latest(consistency: Consistency) -> Result<(), RebacError> {
    match consistency {
        Consistency::Latest => Ok(()),
        Consistency::AtLeast(_) | Consistency::Exact(_) => Err(RebacError::RevisionUnavailable(
            "Keldra RC6 tuple reads do not support authorization revision conditions".into(),
        )),
    }
}

fn consistency_to_proto(consistency: Consistency) -> Option<AuthzConsistency> {
    let requirement = match consistency {
        Consistency::Latest => return None,
        Consistency::AtLeast(AuthzRevision(revision)) => {
            Requirement::AtLeast(AtLeastRevision { revision })
        }
        Consistency::Exact(AuthzRevision(revision)) => {
            Requirement::Exact(ExactRevision { revision })
        }
    };
    Some(AuthzConsistency {
        requirement: Some(requirement),
    })
}

fn check_revision(revision: u64, consistency: Consistency) -> Result<AuthzRevision, RebacError> {
    let satisfied = match consistency {
        Consistency::Latest => true,
        Consistency::AtLeast(minimum) => revision >= minimum.0,
        Consistency::Exact(expected) => revision == expected.0,
    };
    if revision == 0 || !satisfied {
        return Err(RebacError::RevisionUnavailable(
            "Keldra returned no matching permission-check revision".into(),
        ));
    }
    Ok(AuthzRevision(revision))
}

fn check_to_proto<I: IdentityCodec>(
    request: CheckRequest<I>,
    tenant: &str,
) -> Result<PermissionCheck, RebacError> {
    Ok(PermissionCheck {
        subject: Some(subject_to_proto(request.subject, tenant)?),
        object: Some(object_to_proto(request.object, tenant)?),
        relation: request.relation,
    })
}

fn schema_to_proto<I: IdentityCodec>(
    schema: &Schema<I>,
    tenant: &str,
) -> Result<Vec<ProtoNamespaceDefinition>, RebacError> {
    let mut namespaces = schema
        .namespaces
        .iter()
        .map(|(name, namespace)| {
            validate_component(name, "namespace")?;
            let mut relations = namespace
                .relations
                .iter()
                .map(|(name, definition)| {
                    validate_component(name, "relation")?;
                    Ok(ProtoRelationDefinition {
                        name: name.clone(),
                        kind: Some(relation_to_proto(definition.clone(), tenant)?),
                    })
                })
                .collect::<Result<Vec<_>, RebacError>>()?;
            relations.sort_by(|left, right| left.name.cmp(&right.name));
            Ok(ProtoNamespaceDefinition {
                name: name.clone(),
                relations,
            })
        })
        .collect::<Result<Vec<_>, RebacError>>()?;
    namespaces.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(namespaces)
}

fn relation_to_proto<I: IdentityCodec>(
    definition: RelationDefinition<I>,
    tenant: &str,
) -> Result<RelationKind, RebacError> {
    match definition {
        RelationDefinition::Direct { allowed_subjects } => {
            if allowed_subjects.is_empty() {
                return Err(RebacError::InvalidSchema(
                    "a direct relation must allow at least one subject selector".into(),
                ));
            }
            Ok(RelationKind::Direct(DirectRelation {
                allowed_subjects: allowed_subjects
                    .into_iter()
                    .map(|selector| selector_to_proto(selector, tenant))
                    .collect::<Result<Vec<_>, _>>()?,
            }))
        }
        RelationDefinition::Permission { rules } => {
            if rules.is_empty() {
                return Err(RebacError::InvalidSchema(
                    "a permission must contain at least one rule".into(),
                ));
            }
            Ok(RelationKind::Permission(Permission {
                rules: rules
                    .into_iter()
                    .map(rule_to_proto)
                    .collect::<Result<Vec<_>, _>>()?,
            }))
        }
    }
}

fn selector_to_proto<I: IdentityCodec>(
    selector: SubjectSelector<I>,
    tenant: &str,
) -> Result<ProtoSubjectSelector, RebacError> {
    let selector = match selector {
        SubjectSelector::AnyObject { namespace } => {
            validate_component(&namespace, "subject namespace")?;
            Selector::AnyObject(AnyObjectSelector { namespace })
        }
        SubjectSelector::AnyUserset {
            namespace,
            relation,
        } => {
            validate_component(&namespace, "subject namespace")?;
            validate_component(&relation, "userset relation")?;
            Selector::AnyUserset(AnyUsersetSelector {
                namespace,
                relation,
            })
        }
        SubjectSelector::Exact(subject) => Selector::Exact(subject_to_proto(subject, tenant)?),
        SubjectSelector::SameResourceId { namespace } => {
            validate_component(&namespace, "subject namespace")?;
            Selector::SameResourceId(SameResourceIdSelector { namespace })
        }
        SubjectSelector::Public => Selector::Public(PublicSubjectSelector {}),
    };
    Ok(ProtoSubjectSelector {
        selector: Some(selector),
    })
}

fn rule_to_proto(rule: PermissionRule) -> Result<ProtoPermissionRule, RebacError> {
    let rule = match rule {
        PermissionRule::Inherit { relation } => {
            validate_component(&relation, "inherited relation")?;
            Rule::Inherit(InheritRule { relation })
        }
        PermissionRule::TupleToUserset {
            tuple_relation,
            target_relation,
        } => {
            validate_component(&tuple_relation, "tuple relation")?;
            validate_component(&target_relation, "target relation")?;
            Rule::TupleToUserset(TupleToUsersetRule {
                tuple_relation,
                target_relation,
            })
        }
    };
    Ok(ProtoPermissionRule { rule: Some(rule) })
}

fn schema_from_proto<I: IdentityCodec>(
    namespaces: Vec<ProtoNamespaceDefinition>,
    tenant: &str,
) -> Result<Schema<I>, RebacError> {
    let mut schema = Schema::default();
    for namespace in namespaces {
        let mut relations = std::collections::HashMap::new();
        for relation in namespace.relations {
            let kind = relation.kind.ok_or_else(|| {
                RebacError::Internal("Keldra schema relation omitted its kind".into())
            })?;
            let definition = relation_from_proto(kind, tenant)?;
            relations.insert(relation.name, definition);
        }
        schema
            .namespaces
            .insert(namespace.name, NamespaceDefinition { relations });
    }
    Ok(schema)
}

fn relation_from_proto<I: IdentityCodec>(
    kind: RelationKind,
    tenant: &str,
) -> Result<RelationDefinition<I>, RebacError> {
    match kind {
        RelationKind::Direct(direct) => Ok(RelationDefinition::Direct {
            allowed_subjects: direct
                .allowed_subjects
                .into_iter()
                .map(|selector| selector_from_proto(selector, tenant))
                .collect::<Result<BTreeSet<_>, _>>()?,
        }),
        RelationKind::Permission(permission) => Ok(RelationDefinition::Permission {
            rules: permission
                .rules
                .into_iter()
                .map(rule_from_proto)
                .collect::<Result<BTreeSet<_>, _>>()?,
        }),
    }
}

fn selector_from_proto<I: IdentityCodec>(
    selector: ProtoSubjectSelector,
    tenant: &str,
) -> Result<SubjectSelector<I>, RebacError> {
    match selector.selector {
        Some(Selector::AnyObject(selector)) => Ok(SubjectSelector::AnyObject {
            namespace: selector.namespace,
        }),
        Some(Selector::AnyUserset(selector)) => Ok(SubjectSelector::AnyUserset {
            namespace: selector.namespace,
            relation: selector.relation,
        }),
        Some(Selector::Exact(subject)) => {
            subject_from_proto(subject, tenant).map(SubjectSelector::Exact)
        }
        Some(Selector::SameResourceId(selector)) => Ok(SubjectSelector::SameResourceId {
            namespace: selector.namespace,
        }),
        Some(Selector::Public(_)) => Ok(SubjectSelector::Public),
        None => Err(RebacError::Internal(
            "Keldra schema subject selector omitted its kind".into(),
        )),
    }
}

fn rule_from_proto(rule: ProtoPermissionRule) -> Result<PermissionRule, RebacError> {
    match rule.rule {
        Some(Rule::Inherit(rule)) => Ok(PermissionRule::Inherit {
            relation: rule.relation,
        }),
        Some(Rule::TupleToUserset(rule)) => Ok(PermissionRule::TupleToUserset {
            tuple_relation: rule.tuple_relation,
            target_relation: rule.target_relation,
        }),
        None => Err(RebacError::Internal(
            "Keldra schema permission rule omitted its kind".into(),
        )),
    }
}

fn validate_component(value: &str, name: &str) -> Result<(), RebacError> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.chars().any(char::is_control)
    {
        return Err(RebacError::InvalidSchema(format!(
            "invalid {name}: {value:?}"
        )));
    }
    Ok(())
}

#[cfg(test)]
#[path = "identity_tests.rs"]
mod identity_tests;

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashMap};

    use super::*;
    use crate::{
        AuthzRevision, NamespaceDefinition, Object, RelationDefinition, Schema, Subject,
        SubjectSelector, Tuple,
    };

    fn object(namespace: &str, id: &str) -> Object {
        Object {
            namespace: namespace.into(),
            id: id.into(),
        }
    }

    #[test]
    fn debug_output_redacts_the_client_secret() {
        let config = KeldraRebacConfig {
            endpoint: "https://keldra.example".into(),
            storage_tenant: "tenant-1".into(),
            client_secret: "do-not-print".into(),
        };
        let rendered = format!("{config:?}");
        assert!(!rendered.contains("do-not-print"));
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn entity_userset_and_public_subjects_round_trip() {
        let subjects = [
            Subject::Entity(object("user", "alice")),
            Subject::Userset {
                object: object("group", "engineering"),
                relation: "member".into(),
            },
            Subject::Public,
        ];
        for subject in subjects {
            let decoded = subject_from_proto(
                subject_to_proto(subject.clone(), "tenant").unwrap(),
                "tenant",
            )
            .unwrap();
            assert_eq!(decoded, subject);
        }
    }

    #[test]
    fn schema_round_trips_without_string_encoded_rules() {
        let schema = Schema {
            namespaces: HashMap::from([
                (
                    "group".into(),
                    NamespaceDefinition {
                        relations: HashMap::from([(
                            "member".into(),
                            RelationDefinition::Direct {
                                allowed_subjects: BTreeSet::from([SubjectSelector::AnyObject {
                                    namespace: "user".into(),
                                }]),
                            },
                        )]),
                    },
                ),
                (
                    "document".into(),
                    NamespaceDefinition {
                        relations: HashMap::from([
                            (
                                "reader".into(),
                                RelationDefinition::Direct {
                                    allowed_subjects: BTreeSet::from([
                                        SubjectSelector::AnyObject {
                                            namespace: "user".into(),
                                        },
                                        SubjectSelector::AnyUserset {
                                            namespace: "group".into(),
                                            relation: "member".into(),
                                        },
                                        SubjectSelector::Public,
                                    ]),
                                },
                            ),
                            (
                                "can_read".into(),
                                RelationDefinition::Permission {
                                    rules: BTreeSet::from([PermissionRule::Inherit {
                                        relation: "reader".into(),
                                    }]),
                                },
                            ),
                        ]),
                    },
                ),
            ]),
        };
        let decoded =
            schema_from_proto(schema_to_proto(&schema, "tenant").unwrap(), "tenant").unwrap();
        assert_eq!(decoded, schema);
    }

    #[test]
    fn schema_selectors_and_rules_have_canonical_set_order() {
        let selectors = BTreeSet::from([
            SubjectSelector::Public,
            SubjectSelector::AnyUserset {
                namespace: "group".into(),
                relation: "member".into(),
            },
            SubjectSelector::AnyObject {
                namespace: "user".into(),
            },
        ]);
        let same_selectors = [
            SubjectSelector::AnyObject {
                namespace: "user".into(),
            },
            SubjectSelector::Public,
            SubjectSelector::AnyUserset {
                namespace: "group".into(),
                relation: "member".into(),
            },
        ]
        .into_iter()
        .collect::<BTreeSet<_>>();
        assert_eq!(selectors, same_selectors);
        assert_eq!(
            relation_to_proto(
                RelationDefinition::Direct {
                    allowed_subjects: selectors,
                },
                "tenant"
            )
            .unwrap(),
            relation_to_proto(
                RelationDefinition::Direct {
                    allowed_subjects: same_selectors,
                },
                "tenant"
            )
            .unwrap()
        );

        let rules = BTreeSet::from([
            PermissionRule::TupleToUserset {
                tuple_relation: "parent".into(),
                target_relation: "viewer".into(),
            },
            PermissionRule::Inherit {
                relation: "reader".into(),
            },
        ]);
        let same_rules = [
            PermissionRule::Inherit {
                relation: "reader".into(),
            },
            PermissionRule::TupleToUserset {
                tuple_relation: "parent".into(),
                target_relation: "viewer".into(),
            },
        ]
        .into_iter()
        .collect::<BTreeSet<_>>();
        assert_eq!(rules, same_rules);
        assert_eq!(
            relation_to_proto::<String>(RelationDefinition::Permission { rules }, "tenant")
                .unwrap(),
            relation_to_proto::<String>(
                RelationDefinition::Permission { rules: same_rules },
                "tenant"
            )
            .unwrap()
        );
    }

    #[test]
    fn tuple_round_trip_preserves_a_typed_userset() {
        let tuple = Tuple {
            object: object("document", "roadmap"),
            relation: "reader".into(),
            subject: Subject::Userset {
                object: object("group", "engineering"),
                relation: "member".into(),
            },
        };
        assert_eq!(
            tuple_from_proto(tuple_to_proto(tuple.clone(), "tenant").unwrap(), "tenant").unwrap(),
            tuple
        );
    }

    #[test]
    fn tuple_reads_require_latest_consistency() {
        assert!(require_latest(Consistency::Latest).is_ok());
        for consistency in [
            Consistency::Exact(AuthzRevision(7)),
            Consistency::AtLeast(AuthzRevision(9)),
        ] {
            assert!(matches!(
                require_latest(consistency),
                Err(RebacError::RevisionUnavailable(_))
            ));
        }
    }

    #[test]
    fn credential_exchange_token_must_name_the_configured_tenant() {
        let payload = URL_SAFE_NO_PAD.encode(br#"{"sub":"17","tenant_name":"tenant-a"}"#);
        let token = format!("header.{payload}.signature");
        assert!(require_token_tenant(&token, &"tenant-a".into()).is_ok());
        assert!(matches!(
            require_token_tenant(&token, &"tenant-b".into()),
            Err(RebacError::PermissionDenied(_))
        ));
        assert!(matches!(
            require_token_tenant("incomplete", &"tenant-a".into()),
            Err(RebacError::Internal(_))
        ));
    }

    #[test]
    fn mutation_encoding_preserves_the_callers_transaction_and_scope() {
        let scope = AuthzScope::new("tenant", "named-realm");
        let mutation = MutateTuplesRequest::new(
            scope.clone(),
            vec![TupleUpdate::Add(Tuple {
                object: object("document", "guide"),
                relation: "reader".into(),
                subject: Subject::Entity(object("user", "alice")),
            })],
        )
        .unwrap();
        for id in [None, Some(99)] {
            let (found, wire) = mutation_request(mutation.clone(), "tenant", id).unwrap();
            assert_eq!(found, scope);
            assert_eq!(
                wire.scope,
                Some(ProtoScope {
                    tenant: String::new(),
                    realm: "named-realm".into(),
                })
            );
            assert_eq!(wire.transaction_id, id);
            assert_eq!(wire.mutations.len(), 1);
            assert!(matches!(
                mutation_request(mutation.clone(), "other", id),
                Err(RebacError::PermissionDenied(_))
            ));
            for unsupported in [
                mutation.clone().with_operation_id("unsupported").unwrap(),
                mutation.clone().with_expected_revision(AuthzRevision(1)),
            ] {
                assert!(matches!(
                    mutation_request(unsupported, "tenant", id),
                    Err(RebacError::InvalidMutation(_))
                ));
            }
        }
    }

    #[test]
    fn permission_conditions_round_trip_and_require_a_matching_check_revision() {
        let revision = AuthzRevision(7);
        let exact = Consistency::Exact(revision);
        let at_least = Consistency::AtLeast(revision);
        assert!(consistency_to_proto(Consistency::Latest).is_none());
        assert_eq!(
            consistency_to_proto(exact).unwrap().requirement,
            Some(Requirement::Exact(ExactRevision { revision: 7 }))
        );
        assert_eq!(
            consistency_to_proto(at_least).unwrap().requirement,
            Some(Requirement::AtLeast(AtLeastRevision { revision: 7 }))
        );
        assert_eq!(check_revision(7, exact).unwrap(), revision);
        assert_eq!(check_revision(8, at_least).unwrap(), AuthzRevision(8));
        assert!(check_revision(8, exact).is_err());
        assert!(check_revision(6, at_least).is_err());
        assert!(check_revision(0, Consistency::Latest).is_err());
    }

    #[test]
    fn returned_binding_cannot_switch_tenant_or_realm() {
        let expected = AuthzScope::new("tenant", "realm");
        for (tenant, realm) in [("other", "realm"), ("", "other")] {
            let binding = ProtoSchemaBinding {
                scope: Some(ProtoScope {
                    tenant: tenant.into(),
                    realm: realm.into(),
                }),
                ..Default::default()
            };
            assert!(matches!(
                binding_from_proto(binding, &expected),
                Err(RebacError::PermissionDenied(_))
            ));
        }
    }
}
