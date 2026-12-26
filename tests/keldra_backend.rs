mod common;

use std::collections::{BTreeSet, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::Mutex;
use zanzibar::keldra::KeldraRebacEngine;
use zanzibar::{
    AuthzRevision, AuthzScope, BindingGeneration, CheckRequest, Consistency, MutateTuplesRequest,
    NamespaceDefinition, Object, ObjectFilter, PermissionRule, ReadTuplesRequest, RebacEngine,
    RebacError, RelationDefinition, Schema, SchemaBuilder, SchemaId, StorageTenantId, Subject,
    SubjectSelector, Tuple, TupleFilter, TupleUpdate, put_and_bind_schema,
};

static KELDRA_E2E_LOCK: Mutex<()> = Mutex::const_new(());
static UNIQUE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn object(namespace: &str, id: &str) -> Object {
    Object {
        namespace: namespace.to_string(),
        id: id.to_string(),
    }
}

fn user(id: &str) -> Subject {
    Subject::Entity(object("user", id))
}

fn tuple(object_id: &str, relation: &str, subject: Subject) -> Tuple {
    Tuple {
        object: object("document", object_id),
        relation: relation.to_string(),
        subject,
    }
}

fn unique_id(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_nanos();
    let sequence = UNIQUE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{nanos}-{sequence}")
}

fn authorization_schema() -> Schema {
    SchemaBuilder::new()
        .namespace(
            "group",
            NamespaceDefinition::new().relation(
                "member",
                RelationDefinition::Direct {
                    allowed_subjects: BTreeSet::from([SubjectSelector::AnyObject {
                        namespace: "user".into(),
                    }]),
                },
            ),
        )
        .namespace(
            "document",
            NamespaceDefinition::new()
                .relation(
                    "viewer",
                    RelationDefinition::Direct {
                        allowed_subjects: BTreeSet::from([
                            SubjectSelector::AnyObject {
                                namespace: "user".into(),
                            },
                            SubjectSelector::AnyUserset {
                                namespace: "group".into(),
                                relation: "member".into(),
                            },
                        ]),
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
        .build()
}

fn selector_and_traversal_schema() -> Schema {
    SchemaBuilder::new()
        .namespace(
            "folder",
            NamespaceDefinition::new().relation(
                "viewer",
                RelationDefinition::Direct {
                    allowed_subjects: BTreeSet::from([SubjectSelector::AnyObject {
                        namespace: "user".into(),
                    }]),
                },
            ),
        )
        .namespace(
            "document",
            NamespaceDefinition::new()
                .relation(
                    "exact_reader",
                    RelationDefinition::Direct {
                        allowed_subjects: BTreeSet::from([SubjectSelector::Exact(
                            Subject::Entity(object("service", "indexer")),
                        )]),
                    },
                )
                .relation(
                    "self_reader",
                    RelationDefinition::Direct {
                        allowed_subjects: BTreeSet::from([SubjectSelector::SameResourceId {
                            namespace: "account".into(),
                        }]),
                    },
                )
                .relation(
                    "public_reader",
                    RelationDefinition::Direct {
                        allowed_subjects: BTreeSet::from([SubjectSelector::Public]),
                    },
                )
                .relation(
                    "parent",
                    RelationDefinition::Direct {
                        allowed_subjects: BTreeSet::from([SubjectSelector::AnyObject {
                            namespace: "folder".into(),
                        }]),
                    },
                )
                .relation(
                    "via_parent",
                    RelationDefinition::Permission {
                        rules: BTreeSet::from([PermissionRule::TupleToUserset {
                            tuple_relation: "parent".into(),
                            target_relation: "viewer".into(),
                        }]),
                    },
                ),
        )
        .build()
}

async fn engine() -> (KeldraRebacEngine, StorageTenantId) {
    let config = common::config();
    let storage_tenant = StorageTenantId(config.storage_tenant.0.clone());
    let engine = KeldraRebacEngine::connect(config)
        .await
        .expect("connect and exchange Keldra tenant credentials");
    (engine, storage_tenant)
}

async fn publish_and_bind(engine: &KeldraRebacEngine, scope: &AuthzScope) {
    put_and_bind_schema(
        engine,
        scope,
        SchemaId(unique_id("schema")),
        authorization_schema(),
        None,
    )
    .await
    .expect("publish and bind test schema");
}

#[tokio::test]
#[ignore = "requires KELDRA_E2E_GRPC, KELDRA_E2E_TENANT, KELDRA_E2E_CLIENT_SECRET_FILE"]
async fn schema_lifecycle_and_server_side_check_revisions() {
    let _guard = KELDRA_E2E_LOCK.lock().await;
    let (engine, tenant) = engine().await;
    let schema = authorization_schema();
    let schema_id = SchemaId(unique_id("schema-lifecycle"));
    let scope = AuthzScope::new(tenant.clone(), unique_id("realm-lifecycle"));

    let published = engine
        .put_schema_in_scope(&scope, schema_id.clone(), schema.clone())
        .await
        .expect("publish schema");

    let identical = engine
        .put_schema_in_scope(&scope, schema_id, schema.clone())
        .await
        .expect("publish identical schema content");
    assert_eq!(identical.schema_ref, published.schema_ref);
    assert!(identical.revision.is_none());
    assert!(published.revision.is_none());

    let (loaded_ref, loaded_schema) = engine
        .get_schema_in_scope(&scope, &published.schema_ref)
        .await
        .expect("load the exact immutable schema");
    assert_eq!(loaded_ref, published.schema_ref);
    assert_eq!(loaded_schema, schema);

    let bound = engine
        .bind_schema(&scope, published.schema_ref.clone(), None)
        .await
        .expect("bind schema to a new realm");
    let loaded_binding = engine
        .get_schema_binding(&scope)
        .await
        .expect("load schema binding");
    assert_eq!(loaded_binding, bound.binding);
    assert!(bound.revision.is_none());
    let wrong_generation = BindingGeneration(bound.binding.binding_generation.0 + 1);
    let bind_error = engine
        .bind_schema(&scope, published.schema_ref.clone(), Some(wrong_generation))
        .await
        .expect_err("bind must enforce its actual generation");
    assert!(matches!(
        bind_error,
        RebacError::Conflict(_) | RebacError::SchemaBindingGenerationConflict { .. }
    ));

    let group_members = Tuple {
        object: object("group", "engineering"),
        relation: "member".into(),
        subject: user("alice"),
    };
    let document_viewers = tuple(
        "roadmap",
        "viewer",
        Subject::Userset {
            object: object("group", "engineering"),
            relation: "member".into(),
        },
    );
    let mutation = MutateTuplesRequest::new(
        scope.clone(),
        vec![
            TupleUpdate::Add(group_members),
            TupleUpdate::Add(document_viewers),
        ],
    )
    .unwrap();
    let written = engine
        .mutate_tuples(mutation)
        .await
        .expect("write one atomic relationship batch");

    let alice = CheckRequest {
        subject: user("alice"),
        relation: "can_read".into(),
        object: object("document", "roadmap"),
    };
    let bob = CheckRequest {
        subject: user("bob"),
        relation: "can_read".into(),
        object: object("document", "roadmap"),
    };
    let single = engine
        .check(&scope, alice.clone(), Consistency::Latest)
        .await
        .expect("check nested userset permission");
    assert!(single.allowed);
    let revision = single.revision.expect("server check revision");
    assert!(revision.0 > 0);
    assert!(written.revision.is_none());
    assert!(!written.replayed);
    assert!(written.replay_guarantee_expires_at.is_none());
    let userset = engine
        .check(
            &scope,
            CheckRequest {
                subject: Subject::Userset {
                    object: object("group", "engineering"),
                    relation: "member".into(),
                },
                ..alice.clone()
            },
            Consistency::Latest,
        )
        .await
        .expect("check a typed userset subject");
    assert!(userset.allowed);

    let clone = engine.clone();
    let (fresh, batch) = tokio::join!(
        engine.check(&scope, alice.clone(), Consistency::AtLeast(revision)),
        clone.check_many(
            &scope,
            vec![bob.clone(), alice.clone()],
            Consistency::AtLeast(revision)
        )
    );
    let fresh = fresh.expect("at least the first check revision");
    assert!(fresh.allowed);
    assert!(fresh.revision.unwrap().0 >= revision.0);
    let batch = batch.expect("concurrent batch check on the shared stream");
    assert_eq!(batch.decisions, [false, true]);
    assert!(batch.revision.unwrap().0 >= revision.0);

    // Every new check opens a new transaction on Keldra. A prior check's
    // transaction ID cannot be replayed as an exact snapshot.
    for consistency in [
        Consistency::AtLeast(AuthzRevision(u64::MAX)),
        Consistency::Exact(revision),
    ] {
        assert!(matches!(
            engine.check(&scope, alice.clone(), consistency).await,
            Err(RebacError::RevisionUnavailable(_) | RebacError::RevisionExpired(_))
        ));
        assert!(matches!(
            engine
                .check_many(&scope, vec![alice.clone()], consistency)
                .await,
            Err(RebacError::RevisionUnavailable(_) | RebacError::RevisionExpired(_))
        ));
        assert!(matches!(
            engine
                .read_tuples(ReadTuplesRequest::new(scope.clone()).with_consistency(consistency))
                .await,
            Err(RebacError::RevisionUnavailable(_))
        ));
    }

    let batch = engine
        .check_many(&scope, vec![alice, bob], Consistency::Latest)
        .await
        .expect("check a permission batch");
    assert_eq!(batch.decisions, vec![true, false]);
    assert!(batch.revision.is_some());
}

#[tokio::test]
#[ignore = "requires KELDRA_E2E_GRPC, KELDRA_E2E_TENANT, KELDRA_E2E_CLIENT_SECRET_FILE"]
async fn exact_same_resource_public_and_tuple_to_userset_work_end_to_end() {
    let _guard = KELDRA_E2E_LOCK.lock().await;
    let (engine, tenant) = engine().await;
    let schema = selector_and_traversal_schema();
    let scope = AuthzScope::new(tenant.clone(), unique_id("realm-selectors"));
    let published = engine
        .put_schema_in_scope(
            &scope,
            SchemaId(unique_id("schema-selectors")),
            schema.clone(),
        )
        .await
        .expect("publish selector and traversal schema");
    engine
        .bind_schema(&scope, published.schema_ref.clone(), None)
        .await
        .expect("bind selector and traversal schema");
    let (_, loaded) = engine
        .get_schema_in_scope(&scope, &published.schema_ref)
        .await
        .expect("load canonical selector and traversal schema");
    assert_eq!(loaded, schema);

    let written = engine
        .mutate_tuples(
            MutateTuplesRequest::new(
                scope.clone(),
                vec![
                    TupleUpdate::Add(Tuple {
                        object: object("folder", "engineering"),
                        relation: "viewer".into(),
                        subject: user("alice"),
                    }),
                    TupleUpdate::Add(Tuple {
                        object: object("document", "roadmap"),
                        relation: "parent".into(),
                        subject: Subject::Entity(object("folder", "engineering")),
                    }),
                    TupleUpdate::Add(Tuple {
                        object: object("document", "search"),
                        relation: "exact_reader".into(),
                        subject: Subject::Entity(object("service", "indexer")),
                    }),
                    TupleUpdate::Add(Tuple {
                        object: object("document", "account-7"),
                        relation: "self_reader".into(),
                        subject: Subject::Entity(object("account", "account-7")),
                    }),
                    TupleUpdate::Add(Tuple {
                        object: object("document", "announcement"),
                        relation: "public_reader".into(),
                        subject: Subject::Public,
                    }),
                ],
            )
            .unwrap(),
        )
        .await
        .expect("write selector and traversal tuples");

    let checks = vec![
        CheckRequest {
            subject: user("alice"),
            relation: "via_parent".into(),
            object: object("document", "roadmap"),
        },
        CheckRequest {
            subject: Subject::Entity(object("service", "indexer")),
            relation: "exact_reader".into(),
            object: object("document", "search"),
        },
        CheckRequest {
            subject: Subject::Entity(object("account", "account-7")),
            relation: "self_reader".into(),
            object: object("document", "account-7"),
        },
        CheckRequest {
            subject: Subject::Public,
            relation: "public_reader".into(),
            object: object("document", "announcement"),
        },
    ];
    let checked = engine
        .check_many(&scope, checks, Consistency::Latest)
        .await
        .expect("check every selector and traversal result");
    assert_eq!(checked.decisions, vec![true, true, true, true]);
    assert!(checked.revision.is_some());
    assert!(written.revision.is_none());
}

#[tokio::test]
#[ignore = "requires KELDRA_E2E_GRPC, KELDRA_E2E_TENANT, KELDRA_E2E_CLIENT_SECRET_FILE"]
async fn distinct_mutations_update_relationships_and_tuple_reads_require_a_complete_page() {
    let _guard = KELDRA_E2E_LOCK.lock().await;
    let (engine, tenant) = engine().await;
    let scope = AuthzScope::new(tenant.clone(), unique_id("realm-mutations"));
    publish_and_bind(&engine, &scope).await;

    let alice_viewer = tuple("guide", "viewer", user("alice"));
    let first_add =
        MutateTuplesRequest::new(scope.clone(), vec![TupleUpdate::Add(alice_viewer.clone())])
            .unwrap();
    let added = engine
        .mutate_tuples(first_add)
        .await
        .expect("add relationship");
    assert!(added.revision.is_none());

    engine
        .mutate_tuples(
            MutateTuplesRequest::new(
                scope.clone(),
                vec![TupleUpdate::Remove(alice_viewer.clone())],
            )
            .unwrap(),
        )
        .await
        .expect("remove relationship");
    let removed = engine
        .check(
            &scope,
            CheckRequest {
                subject: user("alice"),
                relation: "viewer".into(),
                object: object("document", "guide"),
            },
            Consistency::Latest,
        )
        .await
        .expect("check removed relationship");
    assert!(!removed.allowed);

    engine
        .mutate_tuples(
            MutateTuplesRequest::new(
                scope.clone(),
                vec![
                    TupleUpdate::Add(alice_viewer),
                    TupleUpdate::Add(tuple("guide", "viewer", user("bob"))),
                ],
            )
            .unwrap(),
        )
        .await
        .expect("add the relationship again after removal");

    let filter = TupleFilter {
        object: Some(ObjectFilter::Exact(object("document", "guide"))),
        relation: Some("viewer".into()),
        subject: None,
        ..Default::default()
    };
    let request = ReadTuplesRequest::new(scope).with_filter(filter);
    let partial = engine
        .read_tuples(request.clone().with_page_size(1).unwrap())
        .await;
    assert!(matches!(partial, Err(RebacError::InvalidReadRequest(_))));
    let continuation = engine
        .read_tuples(request.clone().with_page_token("caller-cursor"))
        .await;
    assert!(matches!(
        continuation,
        Err(RebacError::InvalidReadRequest(_))
    ));

    let page = engine
        .read_tuples(request.with_page_size(2).unwrap())
        .await
        .expect("complete filtered page");
    assert!(page.revision.is_none());
    assert!(page.next_page_token.is_none());
    let subjects = page
        .tuples
        .into_iter()
        .map(|tuple| tuple.subject.id().to_string())
        .collect::<HashSet<_>>();
    assert_eq!(subjects, HashSet::from(["alice".into(), "bob".into()]));
}

#[tokio::test]
#[ignore = "requires KELDRA_E2E_GRPC, KELDRA_E2E_TENANT, KELDRA_E2E_CLIENT_SECRET_FILE"]
async fn invalid_batches_are_atomic_and_tenant_mismatches_fail_closed() {
    let _guard = KELDRA_E2E_LOCK.lock().await;
    let (engine, tenant) = engine().await;
    let scope = AuthzScope::new(tenant.clone(), unique_id("realm-atomicity"));
    publish_and_bind(&engine, &scope).await;

    let empty = MutateTuplesRequest::new(scope.clone(), Vec::new());
    assert!(matches!(empty, Err(RebacError::InvalidMutation(_))));

    let mutation = MutateTuplesRequest::new(
        scope.clone(),
        vec![TupleUpdate::Add(tuple("atomic", "viewer", user("alice")))],
    )
    .unwrap();
    let replay = mutation
        .clone()
        .with_operation_id("duplicate-protection")
        .unwrap();
    let conditional = mutation.with_expected_revision(AuthzRevision(1));
    for unsupported in [replay, conditional] {
        assert!(matches!(
            engine.mutate_tuples(unsupported).await,
            Err(RebacError::InvalidMutation(_))
        ));
    }

    let valid_tuple = tuple("atomic", "viewer", user("alice"));
    let invalid_tuple = Tuple {
        object: object("bad/slash", "atomic"),
        relation: "viewer".into(),
        subject: user("bob"),
    };
    let error = engine
        .mutate_tuples(
            MutateTuplesRequest::new(
                scope.clone(),
                vec![
                    TupleUpdate::Add(valid_tuple),
                    TupleUpdate::Add(invalid_tuple),
                ],
            )
            .unwrap(),
        )
        .await
        .expect_err("one invalid tuple must reject the complete batch");
    assert!(matches!(error, RebacError::InvalidMutation(_)));

    let decision = engine
        .check(
            &scope,
            CheckRequest {
                subject: user("alice"),
                relation: "viewer".into(),
                object: object("document", "atomic"),
            },
            Consistency::Latest,
        )
        .await
        .expect("check that the valid half was not applied");
    assert!(!decision.allowed);

    let wrong_scope = AuthzScope::new("another-tenant", unique_id("wrong-tenant"));
    let mismatch = engine
        .check(
            &wrong_scope,
            CheckRequest {
                subject: user("alice"),
                relation: "viewer".into(),
                object: object("document", "atomic"),
            },
            Consistency::Latest,
        )
        .await
        .expect_err("a scope cannot switch the authenticated storage tenant");
    assert!(matches!(mismatch, RebacError::PermissionDenied(_)));
}

#[tokio::test]
#[ignore = "requires KELDRA_E2E_GRPC, KELDRA_E2E_TENANT, KELDRA_E2E_CLIENT_SECRET_FILE"]
async fn subject_namespace_filters_before_the_page_limit() {
    let _guard = KELDRA_E2E_LOCK.lock().await;
    let (engine, tenant) = engine().await;
    let scope = AuthzScope::new(tenant.clone(), unique_id("realm-subject-page"));
    let schema = SchemaBuilder::new()
        .namespace("user", NamespaceDefinition::new())
        .namespace("service", NamespaceDefinition::new())
        .namespace(
            "group",
            NamespaceDefinition::new().relation(
                "member",
                RelationDefinition::Direct {
                    allowed_subjects: BTreeSet::from([SubjectSelector::AnyObject {
                        namespace: "user".into(),
                    }]),
                },
            ),
        )
        .namespace(
            "document",
            NamespaceDefinition::new().relation(
                "viewer",
                RelationDefinition::Direct {
                    allowed_subjects: BTreeSet::from([
                        SubjectSelector::AnyObject {
                            namespace: "user".into(),
                        },
                        SubjectSelector::AnyObject {
                            namespace: "service".into(),
                        },
                        SubjectSelector::AnyUserset {
                            namespace: "group".into(),
                            relation: "member".into(),
                        },
                    ]),
                },
            ),
        )
        .build();
    let published = engine
        .put_schema_in_scope(&scope, SchemaId(unique_id("schema-subject-page")), schema)
        .await
        .expect("publish subject-page schema");
    engine
        .bind_schema(&scope, published.schema_ref, None)
        .await
        .expect("bind subject-page schema");

    let target = object("document", "guide");
    let mut updates = (0..129)
        .map(|index| {
            TupleUpdate::Add(Tuple {
                object: target.clone(),
                relation: "viewer".into(),
                subject: Subject::Entity(Object {
                    namespace: "service".into(),
                    id: format!("indexer-{index:03}"),
                }),
            })
        })
        .collect::<Vec<_>>();
    updates.extend([
        TupleUpdate::Add(Tuple {
            object: target.clone(),
            relation: "viewer".into(),
            subject: user("alice"),
        }),
        TupleUpdate::Add(Tuple {
            object: target.clone(),
            relation: "viewer".into(),
            subject: user("bob"),
        }),
        TupleUpdate::Add(Tuple {
            object: target.clone(),
            relation: "viewer".into(),
            subject: Subject::Userset {
                object: object("group", "team"),
                relation: "member".into(),
            },
        }),
    ]);
    engine
        .mutate_tuples(MutateTuplesRequest::new(scope.clone(), updates).unwrap())
        .await
        .expect("write mixed-namespace page data");

    // The tuple service must apply the namespace before limiting this page.
    let filter = TupleFilter {
        object: Some(ObjectFilter::Exact(target.clone())),
        relation: Some("viewer".into()),
        subject: None,
        subject_namespace: None,
    }
    .with_subject_namespace("user");
    let request = ReadTuplesRequest::new(scope).with_filter(filter);
    assert!(matches!(
        engine
            .read_tuples(request.clone().with_page_size(1).unwrap())
            .await,
        Err(RebacError::InvalidReadRequest(_))
    ));

    let complete = engine
        .read_tuples(request.with_page_size(2).unwrap())
        .await
        .expect("read both matching users with a page smaller than the unfiltered data");
    assert!(complete.revision.is_none());
    assert!(complete.next_page_token.is_none());
    let tuples = complete.tuples;
    assert_eq!(tuples.len(), 2);
    let subject_ids = tuples
        .into_iter()
        .map(|tuple| match tuple.subject {
            Subject::Entity(subject) => subject.id,
            _ => panic!("namespace filter returned a non-entity subject"),
        })
        .collect::<HashSet<_>>();
    assert_eq!(subject_ids, HashSet::from(["alice".into(), "bob".into()]));
}

#[tokio::test]
#[ignore = "requires KELDRA_E2E_GRPC, KELDRA_E2E_TENANT, KELDRA_E2E_CLIENT_SECRET_FILE"]
async fn schemas_and_bindings_are_isolated_by_realm() {
    let _guard = KELDRA_E2E_LOCK.lock().await;
    let (engine, tenant) = engine().await;
    let scope = AuthzScope::new(tenant.clone(), unique_id("isolated"));
    let id = SchemaId(unique_id("schema-isolated"));
    let schema = authorization_schema();
    let published = engine
        .put_schema(&tenant, id.clone(), schema.clone())
        .await
        .unwrap();
    let (reference, loaded) = engine
        .get_schema(&tenant, &published.schema_ref)
        .await
        .unwrap();
    assert_eq!(reference, published.schema_ref);
    assert_eq!(loaded, schema);
    assert!(matches!(
        engine.get_schema_binding(&scope).await,
        Err(RebacError::SchemaBindingNotFound(found)) if found == scope
    ));
    assert!(matches!(
        engine.get_schema_in_scope(&scope, &reference).await,
        Err(RebacError::SchemaNotFound(found)) if found == id.0
    ));
    assert!(matches!(
        engine.bind_schema(&scope, reference, None).await,
        Err(RebacError::SchemaNotFound(found)) if found == id.0
    ));
    let bound = put_and_bind_schema(&engine, &scope, id, schema.clone(), None)
        .await
        .unwrap();
    assert_eq!(bound.binding.scope, scope);
    assert_eq!(
        engine
            .get_schema_in_scope(&scope, &bound.binding.schema_ref)
            .await
            .unwrap()
            .1,
        schema
    );
    let wrong = AuthzScope::new("other", "default");
    assert!(matches!(
        engine
            .get_schema_in_scope(&wrong, &bound.binding.schema_ref)
            .await,
        Err(RebacError::PermissionDenied(_))
    ));
}
