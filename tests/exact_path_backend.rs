//! Opt-in public-API regression against an existing provisioned Keldra tenant.
mod common;

use std::collections::{BTreeSet, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use keldra::v1::{
    CreateBucketRequest, Durability, GetObjectRequest, HeadObjectRequest, ObjectAddress, PutHeader,
    PutIfAbsentOperation, object_chunk, object_head, put_header,
};
use zanzibar::exact_path as ep;
use zanzibar::{
    AuthzScope, Consistency, ObjectId, PermissionRule, RebacEngine, SchemaId, StorageTenantId,
};

fn object(namespace: &str, id: ObjectId) -> ep::Object {
    ep::Object {
        namespace: namespace.into(),
        id,
    }
}

fn path(namespace: &str, tenant: &str, bucket: &str, path: &str) -> ep::Object {
    object(
        namespace,
        ObjectId::ExactPath {
            tenant: tenant.into(),
            bucket: bucket.into(),
            path: path.into(),
        },
    )
}

fn user(id: &str) -> ep::Subject {
    ep::Subject::Entity(object("user", ObjectId::Opaque(id.into())))
}

fn tuple(object: ep::Object, relation: &str, subject: ep::Subject) -> ep::Tuple {
    ep::Tuple {
        object,
        relation: relation.into(),
        subject,
    }
}

fn schema(exact_service: ep::Subject) -> ep::Schema {
    ep::SchemaBuilder::new()
        .namespace("user", ep::NamespaceDefinition::new())
        .namespace("service", ep::NamespaceDefinition::new())
        .namespace(
            "team",
            ep::NamespaceDefinition::new().relation(
                "member",
                ep::RelationDefinition::Direct {
                    allowed_subjects: BTreeSet::from([ep::SubjectSelector::AnyObject {
                        namespace: "user".into(),
                    }]),
                },
            ),
        )
        .namespace(
            "document",
            ep::NamespaceDefinition::new()
                .relation(
                    "viewer",
                    ep::RelationDefinition::Direct {
                        allowed_subjects: BTreeSet::from([
                            ep::SubjectSelector::AnyObject {
                                namespace: "user".into(),
                            },
                            ep::SubjectSelector::AnyUserset {
                                namespace: "team".into(),
                                relation: "member".into(),
                            },
                        ]),
                    },
                )
                .relation(
                    "read",
                    ep::RelationDefinition::Permission {
                        rules: BTreeSet::from([PermissionRule::Inherit {
                            relation: "viewer".into(),
                        }]),
                    },
                )
                .relation(
                    "service_reader",
                    ep::RelationDefinition::Direct {
                        allowed_subjects: BTreeSet::from([
                            ep::SubjectSelector::Exact(exact_service),
                            ep::SubjectSelector::Exact(ep::Subject::Entity(object(
                                "service",
                                ObjectId::Opaque("daemon".into()),
                            ))),
                        ]),
                    },
                ),
        )
        .build()
}

#[tokio::test]
#[ignore = "requires KELDRA_E2E_GRPC, KELDRA_E2E_TENANT, KELDRA_E2E_CLIENT_SECRET_FILE"]
async fn exact_paths_round_trip_through_schema_mutation_reads_and_checks() {
    let config = common::config();
    let tenant = config.storage_tenant.0.clone();
    let engine = ep::KeldraRebacEngine::connect(config.clone())
        .await
        .expect("typed backend connection");
    let unique = format!(
        "exact-{}-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        std::process::id()
    );
    let buckets = [format!("{unique}-a"), format!("{unique}-b")];
    let admin = ::keldra::connect_with_credentials(&config.endpoint, config.client_secret)
        .await
        .expect("streaming bucket administration");
    for bucket in &buckets {
        admin
            .create_bucket(::keldra::v1::CreateBucketRequest {
                tenant: String::new(),
                bucket: bucket.clone(),
                versioning: ::keldra::v1::ObjectVersioning::Unversioned as i32,
                payload_compression: None,
            })
            .await
            .expect("create isolated identity-test bucket");
    }
    let scope = AuthzScope::new(StorageTenantId(tenant.clone()), unique.clone());
    let service = ep::Subject::Entity(path(
        "service",
        &tenant,
        &buckets[0],
        "services/indexer.json",
    ));
    let expected_schema = schema(service.clone());
    let published = engine
        .put_schema_in_scope(&scope, SchemaId(unique), expected_schema.clone())
        .await
        .expect("publish exact-selector schema");
    let (reference, loaded) = engine
        .get_schema_in_scope(&scope, &published.schema_ref)
        .await
        .expect("decode exact-selector schema");
    assert_eq!(reference, published.schema_ref);
    assert_eq!(loaded, expected_schema);
    let binding = engine
        .bind_schema(&scope, reference, None)
        .await
        .expect("bind isolated realm");
    assert_eq!(
        engine.get_schema_binding(&scope).await.unwrap(),
        binding.binding
    );

    let document = path("document", &tenant, &buckets[0], "documents/one.json");
    let team = path("team", &tenant, &buckets[0], "teams/editors.json");
    let opaque_document = object("document", ObjectId::Opaque("documents/one.json".into()));
    let viewers = ep::Subject::Userset {
        object: team.clone(),
        relation: "member".into(),
    };
    let rows = [
        tuple(team, "member", user("alice")),
        tuple(document.clone(), "viewer", viewers.clone()),
        tuple(opaque_document.clone(), "viewer", user("bob")),
        tuple(document.clone(), "service_reader", service.clone()),
    ];
    let written = engine
        .mutate_tuples(
            ep::MutateTuplesRequest::new(
                scope.clone(),
                rows.iter().cloned().map(ep::TupleUpdate::Add).collect(),
            )
            .unwrap(),
        )
        .await
        .expect("mixed exact and opaque mutation batch");
    assert!(written.revision.is_none());
    let consistency = Consistency::Latest;
    let check = |subject, object, relation: &str| ep::CheckRequest {
        subject,
        object,
        relation: relation.into(),
    };
    let checks = vec![
        check(user("alice"), document.clone(), "read"),
        check(user("bob"), document.clone(), "read"),
        check(user("bob"), opaque_document.clone(), "read"),
        check(user("alice"), opaque_document.clone(), "read"),
        check(
            user("alice"),
            path("document", &tenant, &buckets[1], "documents/one.json"),
            "read",
        ),
        check(
            user("alice"),
            path("document", &tenant, &buckets[0], "documents/two.json"),
            "read",
        ),
        check(service, document.clone(), "service_reader"),
    ];
    let decisions = engine
        .check_many(&scope, checks.clone(), consistency)
        .await
        .expect("mixed identity check-many");
    assert_eq!(
        decisions.decisions,
        vec![true, false, true, false, false, false, true]
    );
    for (request, expected) in checks.into_iter().zip(decisions.decisions) {
        assert_eq!(
            engine
                .check(&scope, request, consistency)
                .await
                .unwrap()
                .allowed,
            expected
        );
    }
    let exact = engine
        .read_tuples(
            ep::ReadTuplesRequest::new(scope.clone())
                .with_consistency(consistency)
                .with_filter(ep::TupleFilter {
                    object: Some(ep::ObjectFilter::Exact(document.clone())),
                    relation: Some("viewer".into()),
                    subject: Some(viewers),
                    ..Default::default()
                }),
        )
        .await
        .expect("exact path and userset filters");
    assert_eq!(exact.tuples, vec![rows[1].clone()]);
    let request = ep::ReadTuplesRequest::new(scope.clone()).with_filter(ep::TupleFilter {
        object: Some(ep::ObjectFilter::Namespace("document".into())),
        ..Default::default()
    });
    let incomplete = engine
        .read_tuples(request.clone().with_page_size(1).unwrap())
        .await;
    assert!(matches!(
        incomplete,
        Err(zanzibar::RebacError::InvalidReadRequest(_))
    ));
    let page = engine
        .read_tuples(request.with_page_size(3).unwrap())
        .await
        .expect("read all three exact-path and opaque document tuples");
    assert!(page.next_page_token.is_none());
    let found: HashSet<_> = page.tuples.into_iter().collect();
    assert_eq!(found, rows[1..].iter().cloned().collect());
    let removed = engine
        .mutate_tuples(
            ep::MutateTuplesRequest::new(
                scope.clone(),
                rows.iter().cloned().map(ep::TupleUpdate::Remove).collect(),
            )
            .unwrap(),
        )
        .await
        .expect("remove mixed identity batch");
    assert!(removed.revision.is_none());
    assert!(
        !engine
            .check(
                &scope,
                check(user("alice"), document.clone(), "read"),
                Consistency::Latest
            )
            .await
            .unwrap()
            .allowed
    );
    let empty = engine
        .read_tuples(
            ep::ReadTuplesRequest::new(scope)
                .with_consistency(Consistency::Latest)
                .with_filter(ep::TupleFilter {
                    object: Some(ep::ObjectFilter::Exact(document)),
                    ..Default::default()
                }),
        )
        .await
        .expect("removed exact-path tuples");
    assert!(empty.tuples.is_empty());
    assert!(empty.next_page_token.is_none());
}

#[tokio::test]
#[ignore = "requires KELDRA_E2E_GRPC, KELDRA_E2E_TENANT, KELDRA_E2E_CLIENT_SECRET_FILE"]
async fn caller_connection_stages_object_and_tuples_for_rollback_and_commit() {
    use zanzibar::keldra::stage_tuples;
    use zanzibar::{AuthzRevision, RebacError, put_and_bind_schema};

    let config = common::config();
    let tenant = StorageTenantId(config.storage_tenant.0.clone());
    let observer = ep::KeldraRebacEngine::connect(config.clone())
        .await
        .unwrap();
    let connection = keldra::connect_with_credentials(&config.endpoint, config.client_secret)
        .await
        .expect("application connection");
    let engine = ep::KeldraRebacEngine::from_connection(&connection, tenant.clone()).unwrap();
    assert!(
        ep::KeldraRebacEngine::from_connection(&connection, StorageTenantId::from("")).is_err()
    );
    assert!(matches!(
        engine
            .get_schema_binding(&AuthzScope::new("other", "default"))
            .await,
        Err(RebacError::PermissionDenied(_))
    ));
    let bucket = format!(
        "txn-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    connection
        .create_bucket(CreateBucketRequest {
            bucket: bucket.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    let scope = AuthzScope::new(tenant.clone(), bucket.clone());
    let document = path("document", &tenant.0, &bucket, "doc");
    let address = ObjectAddress {
        bucket,
        path: "doc".into(),
        tenant: String::new(),
    };
    let schema = ep::SchemaBuilder::new()
        .namespace("user", ep::NamespaceDefinition::new())
        .namespace(
            "document",
            ep::NamespaceDefinition::new().relation(
                "viewer",
                ep::RelationDefinition::Direct {
                    allowed_subjects: BTreeSet::from([ep::SubjectSelector::AnyObject {
                        namespace: "user".into(),
                    }]),
                },
            ),
        )
        .build();
    put_and_bind_schema(
        &engine,
        &scope,
        SchemaId::from("documents"),
        schema.clone(),
        None,
    )
    .await
    .unwrap();
    let binding = engine.get_schema_binding(&scope).await.unwrap();
    assert_eq!(binding.scope, scope);
    assert_eq!(
        engine
            .get_schema_in_scope(&scope, &binding.schema_ref)
            .await
            .unwrap()
            .1,
        schema
    );
    let viewer = tuple(document.clone(), "viewer", user("alice"));
    let mutation =
        ep::MutateTuplesRequest::new(scope.clone(), vec![ep::TupleUpdate::Add(viewer.clone())])
            .unwrap();
    let read = ep::ReadTuplesRequest::new(scope.clone());
    let staged = connection.clone();
    for commit in [false, true] {
        let txn = connection.start_transaction().await.unwrap();
        let body = if commit {
            b"committed".to_vec()
        } else {
            b"rolled back".to_vec()
        };
        let version = keldra::put_chunks(
            &connection,
            txn,
            PutHeader {
                address: Some(address.clone()),
                operation: Some(put_header::Operation::PutIfAbsent(PutIfAbsentOperation {})),
                durability: Durability::Local as i32,
                ..Default::default()
            },
            [body.clone()],
        )
        .await
        .unwrap()
        .into_inner()
        .version;
        assert!(matches!(
            stage_tuples(&staged, &tenant, 0, mutation.clone()).await,
            Err(RebacError::InvalidMutation(_))
        ));
        assert!(matches!(
            stage_tuples(
                &staged,
                &StorageTenantId::from("other"),
                txn,
                mutation.clone()
            )
            .await,
            Err(RebacError::PermissionDenied(_))
        ));
        for unsupported in [
            mutation.clone().with_operation_id("unsupported").unwrap(),
            mutation.clone().with_expected_revision(AuthzRevision(1)),
        ] {
            assert!(matches!(
                stage_tuples(&staged, &tenant, txn, unsupported).await,
                Err(RebacError::InvalidMutation(_))
            ));
        }
        stage_tuples(&staged, &tenant, txn, mutation.clone())
            .await
            .expect("stage on a clone of the application's stream");

        assert_absent(&observer, &read, &connection, &address).await;
        if !commit {
            connection.rollback_transaction(txn).await.unwrap();
            assert_absent(&observer, &read, &connection, &address).await;
            continue;
        }
        connection.commit_transaction(txn).await.unwrap();
        assert_eq!(
            observer.read_tuples(read.clone()).await.unwrap().tuples,
            std::slice::from_ref(&viewer)
        );
        assert!(
            observer
                .check(
                    &scope,
                    ep::CheckRequest {
                        object: document.clone(),
                        relation: "viewer".into(),
                        subject: user("alice"),
                    },
                    Consistency::Latest
                )
                .await
                .unwrap()
                .allowed
        );
        let (actual_version, bytes) = read_object(&connection, &address).await;
        assert_eq!(actual_version, version);
        assert_eq!(bytes, body);
    }
    let check = ep::CheckRequest {
        object: document,
        relation: "viewer".into(),
        subject: user("alice"),
    };
    assert_eq!(
        engine
            .check_many(&scope, vec![check.clone()], Consistency::Latest)
            .await
            .unwrap()
            .decisions,
        [true]
    );
    engine
        .mutate_tuples(
            ep::MutateTuplesRequest::new(scope.clone(), vec![ep::TupleUpdate::Remove(viewer)])
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(engine.read_tuples(read).await.unwrap().tuples.is_empty());
    assert!(
        !engine
            .check(&scope, check, Consistency::Latest)
            .await
            .unwrap()
            .allowed
    );
}

async fn assert_absent(
    observer: &ep::KeldraRebacEngine,
    read: &ep::ReadTuplesRequest,
    connection: &keldra::Connection,
    address: &ObjectAddress,
) {
    assert!(
        observer
            .read_tuples(read.clone())
            .await
            .unwrap()
            .tuples
            .is_empty()
    );
    let head = connection
        .head_object(HeadObjectRequest {
            address: Some(address.clone()),
            transaction_id: None,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(matches!(
        head.state,
        Some(object_head::State::NeverExisted(_))
    ));
}

async fn read_object(connection: &keldra::Connection, address: &ObjectAddress) -> (u64, Vec<u8>) {
    let mut chunks = connection
        .get_object(GetObjectRequest {
            address: Some(address.clone()),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let Some(object_chunk::Value::Head(head)) = chunks.message().await.unwrap().unwrap().value
    else {
        panic!("missing object head");
    };
    let Some(object_head::State::Present(present)) = head.state else {
        panic!("committed object was not visible");
    };
    let mut bytes = Vec::new();
    while let Some(chunk) = chunks.message().await {
        let Some(object_chunk::Value::Bytes(payload)) = chunk.unwrap().value else {
            panic!("expected an object payload");
        };
        bytes.extend(payload);
    }
    (present.version, bytes)
}
