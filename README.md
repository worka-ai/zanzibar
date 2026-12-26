# Zanzibar for Rust

Model application authorization as relationships, then let the selected
backend answer the question that matters: **may this subject perform this
action on this object?**

`zanzibar` is a typed Rust API for schemas, relationship tuples, consistency,
and permission checks. It suits applications whose access rules grow beyond a
role column: shared documents, nested teams, delegated administration, tenant
resources, public objects, and other relationship-based policies. The same
`RebacEngine` API has a Keldra RC6 streaming backend and an optional PostgreSQL
backend.

With Keldra, Keldra remains the durable authority and evaluates permissions
server-side. With PostgreSQL, this crate stores and evaluates the graph in the
application's selected PostgreSQL schema. Both backends use the same schema,
tuple, and permission-check types. PostgreSQL supports revision-based
consistency and exposes transaction-aware tuple mutation and batch-check methods
for applications that need domain records and authorization tuples to commit
in one PostgreSQL transaction.

## Capabilities

| Capability | Available |
| --- | --- |
| Direct relations and derived permissions | Yes |
| Entity, userset, same-resource, exact, and public subject selectors | Yes |
| Nested userset evaluation | Yes |
| Opaque and exact-path identities, including mixed tuples and schema selectors | Yes |
| Atomic add/remove batches | Yes, up to 1,000 mutations |
| Stage tuple changes beside object writes | Keldra `stage_tuples` on a caller-owned transaction |
| Single and ordered batch permission checks | Yes, up to 1,000 checks |
| Current-state permission checks (`Consistency::Latest`) | Yes |
| Single-page filtered tuple reads | Yes, up to 1,000 tuples |
| Automatic client-credential exchange and bearer refresh | Yes |

## Install

Use Rust 1.96 or later and install `protoc`. Set `ZANZIBAR_REV` to the Git
commit of the 0.10.0 streaming adapter. Version 0.9.0 uses the older
unary API.

```sh
cargo add zanzibar --git https://github.com/worka-ai/zanzibar --rev "$ZANZIBAR_REV"
cargo add tokio --features macros,rt-multi-thread
cargo add serde_json
```

Applications passing an SDK connection to Zanzibar need the same SDK revision.
Use this dependency in `Cargo.toml`.

```toml
keldra = { git = "https://github.com/keldra-store/keldra.git", rev = "b1289836dd28cd6c22d3844baa8db1724a575cdf" }
```

[Start Keldra and provision a tenant owner](https://github.com/keldra-store/keldra/tree/b1289836dd28cd6c22d3844baa8db1724a575cdf).
Configure the endpoint, exact tenant name and path to the owner credential JSON.

```sh
export KELDRA_ENDPOINT=http://127.0.0.1:50051
export KELDRA_STORAGE_TENANT=example
export KELDRA_CREDENTIALS_FILE=/secure/path/example-credentials.json
```

The SDK accepts HTTP only on numeric loopback addresses. For networked deployments,
put Keldra behind a TLS terminator and configure its `https://` endpoint before
sending application credentials.

Applications exchange a tenant client secret for a short-lived access token.
`KeldraRebacEngine` refreshes the token before it expires and checks that the
authenticated tenant matches `KeldraRebacConfig.storage_tenant`. Engine clones
share one authenticated stream. If the SDK observes a disconnect while idle,
the next call opens a fresh stream before dispatch. A disconnect during an
operation still fails that call. The engine never replays the operation.

An application that already owns an authenticated SDK connection can pass it
to `KeldraRebacEngine::from_connection(&connection, storage_tenant)?`, using
the `StorageTenantId` verified when opening that stream. This clones the
existing stream handle. The application owns credential refresh and must
construct a new engine when replacing the connection. The same constructor
is available on `exact_path::KeldraRebacEngine`. An open transaction does
not automatically include ordinary engine calls. Use `stage_tuples` to add
a mutation to it explicitly.

## PostgreSQL backend

The PostgreSQL backend is enabled by the default `postgres` feature. It uses the
same typed `RebacEngine` operations as Keldra and requires a PostgreSQL pool and
an isolated schema name. Call `prepare` only from an explicit migration or
bootstrap command; normal service attachment should use the already prepared
schema.

```rust,no_run
# #[cfg(feature = "postgres")]
use sqlx::postgres::PgPoolOptions;
# #[cfg(feature = "postgres")]
use zanzibar::postgres::PostgresRebacEngine;

# #[cfg(not(feature = "postgres"))]
# fn main() {}
# #[cfg(feature = "postgres")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect(&std::env::var("DATABASE_URL")?)
        .await?;
    let engine = PostgresRebacEngine::<String>::new(pool, "worka_authz")?;
    engine.prepare().await?;
    Ok(())
}
```

Pass `--no-default-features` to `cargo add zanzibar` to omit the PostgreSQL
adapter and its SQLx dependency.

The PostgreSQL integration tests use PostgreSQL 19. In Worka's repository, run
`docker compose -f tests/persistence/compose.yaml up -d` before `cargo test`;
the test suite then exercises the adapter against that disposable service.

## Keldra integration tests

Use an isolated RC6 development tenant with schema, tuple and bucket management
permissions. The tests create uniquely named realms, buckets and objects.
The mode-0600 file may contain the provisioned credential JSON or the raw
tenant client secret.

```sh
export KELDRA_E2E_GRPC=http://127.0.0.1:50051
export KELDRA_E2E_TENANT=zanzibar-test
export KELDRA_E2E_CLIENT_SECRET_FILE=/secure/path/test-credentials.json
cargo test --test keldra_backend --test exact_path_backend -- --ignored --test-threads=1
```

To run the same tests on GitHub Actions, dispatch the PR workflow with a
registry image reference for an accessible Keldra RC6 image. Use a digest to
pin the supplied image. Ordinary PR runs test the crate and PostgreSQL backend.

## Define, bind, grant, and check

This complete example declares a writable `viewer` relation and a derived
`can_read` permission. It binds the schema to one authorization realm, grants
Alice access, and checks the permission after committing the mutation.

```rust,no_run
use std::collections::BTreeSet;

use zanzibar::keldra::{KeldraRebacConfig, KeldraRebacEngine};
use zanzibar::{
    AuthzScope, CheckRequest, Consistency, MutateTuplesRequest,
    NamespaceDefinition, Object, PermissionRule, RebacEngine,
    RelationDefinition, SchemaBuilder, SchemaId, Subject, SubjectSelector,
    Tuple, TupleUpdate, put_and_bind_schema,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let tenant = std::env::var("KELDRA_STORAGE_TENANT")?;
    let credentials = std::fs::read(std::env::var("KELDRA_CREDENTIALS_FILE")?)?;
    let mut credentials: serde_json::Value = serde_json::from_slice(&credentials)?;
    let serde_json::Value::String(client_secret) = credentials["client_secret"].take() else {
        return Err("credential file is missing client_secret".into());
    };
    let engine = KeldraRebacEngine::connect(KeldraRebacConfig {
        endpoint: std::env::var("KELDRA_ENDPOINT")?,
        storage_tenant: tenant.clone().into(),
        client_secret,
    })
    .await?;

    let schema = SchemaBuilder::new()
        .namespace(
            "document",
            NamespaceDefinition::new()
                .relation(
                    "viewer",
                    RelationDefinition::Direct {
                        allowed_subjects: BTreeSet::from([SubjectSelector::AnyObject {
                            namespace: "user".into(),
                        }]),
                    },
                )
                .relation(
                    "can_read",
                    RelationDefinition::Permission {
                        rules: BTreeSet::from([PermissionRule::Inherit {
                            relation: "viewer".into(),
                        }]),
                    },
                ),
        )
        .build();

    // A realm is an independent authorization graph inside this storage tenant.
    let scope = AuthzScope::new(tenant, "documents");
    put_and_bind_schema(
        &engine,
        &scope,
        SchemaId("document-access".into()),
        schema,
        None,
    )
    .await?;

    let alice = Subject::Entity(Object {
        namespace: "user".into(),
        id: "alice".into(),
    });
    let roadmap = Object {
        namespace: "document".into(),
        id: "roadmap".into(),
    };
    engine
        .mutate_tuples(MutateTuplesRequest::new(
            scope.clone(),
            vec![TupleUpdate::Add(Tuple {
                object: roadmap.clone(),
                relation: "viewer".into(),
                subject: alice.clone(),
            })],
        )?)
        .await?;

    let decision = engine
        .check(
            &scope,
            CheckRequest {
                subject: alice,
                relation: "can_read".into(),
                object: roadmap,
            },
            Consistency::Latest,
        )
        .await?;

    assert!(decision.allowed);
    println!("Alice can read the roadmap");
    Ok(())
}
```

The tenant credential needs Keldra's `manage_authz` permission to manage
schemas, bindings and tuples for the tenant.

RC6 stores schemas in a specific realm. `put_and_bind_schema` publishes and
binds in the supplied scope. For separate calls use
`put_schema_in_scope(&scope, id, schema)`, `bind_schema(&scope, reference, generation)`
and `get_schema_in_scope(&scope, &reference)`. The tenant-only `put_schema`
and `get_schema` methods select the `default` realm on Keldra. PostgreSQL
continues to share schema definitions across realms in the same tenant.

## Schemas and relationships

### Exact-path resources

Existing top-level models and `keldra::KeldraRebacEngine` keep their opaque
`String` IDs. Use the additive `exact_path` models and engine when a graph
contains path-addressed resources. This API supports both identity kinds in
one graph; paths are sent as Keldra's native `ExactPath`, never opaque strings.

The existing model names are now concrete aliases of the shared typed models.
Struct literals and qualified variants (`Subject::Entity`, `TupleUpdate::Add`)
are unchanged. Rust cannot import enum variants through a type alias: callers
using `use zanzibar::Subject::{Entity, Public}` must instead use qualified
variants, or import variants from `zanzibar::TypedSubject`. No identity or
serialization conversion is needed for existing opaque-ID values.

```rust,no_run
use zanzibar::{AuthzScope, Consistency, ObjectId, RebacEngine};
use zanzibar::exact_path::{CheckRequest, KeldraRebacEngine, Object, Subject};

async fn can_read(engine: &KeldraRebacEngine) -> Result<bool, zanzibar::RebacError> {
    let scope = AuthzScope::new("example", "documents");
    let decision = engine.check(&scope, CheckRequest {
        subject: Subject::Entity(Object {
            namespace: "user".into(),
            id: ObjectId::Opaque("alice".into()),
        }),
        relation: "can_read".into(),
        object: Object {
            namespace: "document".into(),
            id: ObjectId::ExactPath {
                tenant: "example".into(),
                bucket: "documents".into(),
                path: "folders/report.json".into(),
            },
        },
    }, Consistency::Latest).await?;
    Ok(decision.allowed)
}
```

Connect this engine using the same `KeldraRebacConfig` and `connect` method.
Use `exact_path` aliases consistently for schemas, tuples, reads and checks.
Exact addresses retain tenant, bucket and relative path, including in usersets
and exact subject selectors. The adapter verifies the address belongs to the
authenticated tenant and sends its bucket and path using Keldra's native
address type. The opaque-only reader reports an error if a response contains
an exact path.

A direct relation accepts stored tuples. Its selectors say which typed subjects
are legal. A permission is derived from direct relations or other permissions:

- `Inherit` includes another relation or permission on the same object.
- `TupleToUserset` follows a related object and evaluates a relation there.
- `AnyUserset` permits subjects such as `group:engineering#member`, enabling
  nested group and delegation models.
- `Public` permits Keldra's reserved anonymous principal as a tuple subject;
  access is granted only when that tuple is written, and protected resources
  remain private by default.

Schemas are immutable and content-addressed by their returned `SchemaRef`.
Publishing identical content returns the existing schema reference. Binding uses a generation
check, so schema changes cannot silently overwrite a concurrent update.

## Stage tuples in an application transaction

When a grant and an object must become visible together, open one transaction
on the application's authenticated `keldra::Connection`. Pass the same
connection or a clone to every operation. Supply the storage tenant established
when authenticating the stream. The SDK has no tenant accessor, so the caller
must keep this pairing correct.

```rust,no_run
use keldra::v1::PutHeader;
use zanzibar::exact_path::MutateTuplesRequest;
use zanzibar::keldra::stage_tuples;
use zanzibar::StorageTenantId;

async fn write_and_grant(
    connection: &keldra::Connection,
    tenant: &StorageTenantId,
    header: PutHeader,
    bytes: Vec<u8>,
    grants: MutateTuplesRequest,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let txn = connection.start_transaction().await?;
    if let Err(error) = keldra::put_chunks(connection, txn, header, [bytes]).await {
        let _ = connection.rollback_transaction(txn).await;
        return Err(error.into());
    }
    if let Err(error) = stage_tuples(connection, tenant, txn, grants).await {
        let _ = connection.rollback_transaction(txn).await;
        return Err(error.into());
    }
    connection.commit_transaction(txn).await?;
    Ok(())
}
```

`stage_tuples` supports both opaque and exact-path models. It borrows the
connection and only stages the changes. The caller owns commit and rollback.
The ordinary commit does **not** recheck any permission decision made before
the transaction. A revocation can race that decision. Applications that require
an authorization condition at commit cannot obtain that guarantee from this API.

## Consistency, batching, and retries

`check` and `check_many` send `Latest`, `AtLeast` or `Exact` consistency to
Keldra. Successful checks return `Some(AuthzRevision)` from the server.
RC6 uses the checking transaction's ID. A later check opens a new transaction,
so an earlier ID generally fails an `Exact` check even if no tuple changed.
The adapter never retries with weaker consistency. Use one `check_many` call
for up to 1,000 decisions at the same revision, in request order.

Tuple reads, tuple mutations, schema publication and binding return `None`
for authorization revisions. Schema reference revisions and binding generations
remain separate. To change a binding, pass its current generation. A generic
RC6 write conflict returns `RebacError::Conflict`. Reload the binding before
deciding whether to try again.

`mutate_tuples` atomically commits a nonempty batch of up to 1,000 changes.
Both mutation paths reject operation IDs and expected authorization revisions
before sending the batch. If a write or commit result is uncertain, resolve
the outcome before retrying.

Tuple reads support an exact object or object namespace, relation, subject and
subject namespace. Only `Latest` is available. The adapter returns a complete
single page or an error. For a stable multipage read, start a transaction
through the SDK and use that same connection, transaction ID and filters on
every page. A continuation token cannot serve as an authorization revision.

Object and subject discovery and ordered tuple watches are outside the adapter.

## License

Apache-2.0
