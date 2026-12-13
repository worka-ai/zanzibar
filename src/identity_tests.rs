use super::*;
use crate::exact_path as typed;

fn path(namespace: &str, tenant: &str, bucket: &str, path: &str) -> typed::Object {
    typed::Object {
        namespace: namespace.into(),
        id: ObjectId::ExactPath {
            tenant: tenant.into(),
            bucket: bucket.into(),
            path: path.into(),
        },
    }
}

#[test]
fn exact_identity_uses_the_authenticated_tenant_for_its_wire_address() {
    let tenant = "tenant-a";
    let object = path("document", tenant, "documents", "folders/report.json");
    let wire = object_to_proto(object.clone(), tenant).unwrap();
    assert!(matches!(&wire.id, Some(Id::ExactPath(address))
        if address.tenant.is_empty() && address.bucket == "documents" && address.path == "folders/report.json"));
    let mut other = wire.clone();
    let Some(Id::ExactPath(address)) = other.id.as_mut() else {
        unreachable!()
    };
    address.tenant = "tenant-b".into();
    assert!(matches!(
        object_from_proto::<ObjectId>(other, tenant),
        Err(RebacError::PermissionDenied(_))
    ));
    assert_eq!(
        object_from_proto::<ObjectId>(wire.clone(), tenant).unwrap(),
        object
    );
    assert!(object_from_proto::<String>(wire, tenant).is_err());
    let other_tenant = path("document", "tenant-b", "documents", "folders/report.json");
    assert!(matches!(
        object_to_proto(other_tenant, tenant),
        Err(RebacError::PermissionDenied(_))
    ));
    for other in [
        path("document", tenant, "other", "folders/report.json"),
        path("document", tenant, "documents", "other.json"),
        typed::Object {
            namespace: "document".into(),
            id: "folders/report.json".into(),
        },
    ] {
        assert_ne!(
            object_to_proto(other, tenant).unwrap(),
            object_to_proto(object.clone(), tenant).unwrap(),
        );
    }
}

#[test]
fn subject_namespace_filter_is_encoded() {
    let filter = tuple_filter_to_proto(
        typed::TupleFilter::default().with_subject_namespace("user"),
        "tenant",
    )
    .unwrap();
    assert_eq!(filter.subject_namespace.as_deref(), Some("user"));
}

#[test]
fn mixed_tuple_mutations_filters_checks_and_usersets_preserve_identity() {
    let object = path("document", "tenant", "docs", "report.json");
    let subjects = [
        typed::Subject::Entity(typed::Object {
            namespace: "user".into(),
            id: "alice".into(),
        }),
        typed::Subject::Entity(path("folder", "tenant", "docs", "parent.json")),
        typed::Subject::Userset {
            object: path("group", "tenant", "docs", "team.json"),
            relation: "member".into(),
        },
        typed::Subject::Public,
    ];
    for subject in subjects {
        let tuple = typed::Tuple {
            object: object.clone(),
            relation: "viewer".into(),
            subject: subject.clone(),
        };
        let wire = tuple_to_proto(tuple.clone(), "tenant").unwrap();
        assert_eq!(tuple_from_proto::<ObjectId>(wire, "tenant").unwrap(), tuple);
        for update in [
            typed::TupleUpdate::Add(tuple.clone()),
            typed::TupleUpdate::Remove(tuple.clone()),
        ] {
            let wire = tuple_update_to_proto(update, "tenant").unwrap();
            let tuple_wire = match wire.operation.unwrap() {
                Operation::Add(t) | Operation::Remove(t) => t,
            };
            assert_eq!(
                tuple_from_proto::<ObjectId>(tuple_wire, "tenant").unwrap(),
                tuple
            );
        }
        let mut filter = tuple_filter_to_proto(
            typed::TupleFilter {
                object: Some(typed::ObjectFilter::Exact(object.clone())),
                relation: Some("viewer".into()),
                subject: Some(subject.clone()),
                subject_namespace: Some("user".into()),
            },
            "tenant",
        )
        .unwrap();
        assert_eq!(
            filter.object.take().unwrap().selection,
            Some(Selection::Exact(
                object_to_proto(object.clone(), "tenant").unwrap()
            ))
        );
        assert_eq!(
            subject_from_proto::<ObjectId>(filter.subject.take().unwrap(), "tenant").unwrap(),
            subject
        );
        assert_eq!(filter.relation.take().as_deref(), Some("viewer"));
        assert_eq!(filter.subject_namespace.take().as_deref(), Some("user"));
        assert_eq!(
            filter,
            ProtoTupleFilter::default(),
            "identity conversion must not introduce additional tuple restrictions"
        );
        let request = typed::CheckRequest {
            object: object.clone(),
            relation: "viewer".into(),
            subject: subject.clone(),
        };
        let check = check_to_proto(request, "tenant").unwrap();
        assert_eq!(
            check.object,
            Some(object_to_proto(object.clone(), "tenant").unwrap())
        );
        assert_eq!(
            subject_from_proto(check.subject.unwrap(), "tenant").unwrap(),
            subject
        );
    }
}

#[test]
fn schema_exact_selectors_round_trip_in_both_identity_positions() {
    let schema = typed::SchemaBuilder::new()
        .namespace(
            "document",
            typed::NamespaceDefinition::new().relation(
                "viewer",
                typed::RelationDefinition::Direct {
                    allowed_subjects: BTreeSet::from([
                        typed::SubjectSelector::Exact(typed::Subject::Entity(path(
                            "folder",
                            "tenant",
                            "docs",
                            "parent.json",
                        ))),
                        typed::SubjectSelector::Exact(typed::Subject::Userset {
                            object: path("group", "tenant", "docs", "group.json"),
                            relation: "member".into(),
                        }),
                        typed::SubjectSelector::Exact(typed::Subject::Entity(typed::Object {
                            namespace: "user".into(),
                            id: "alice".into(),
                        })),
                    ]),
                },
            ),
        )
        .build();
    let wire = schema_to_proto(&schema, "tenant").unwrap();
    assert!(schema_from_proto::<String>(wire.clone(), "tenant").is_err());
    assert_eq!(
        schema_from_proto::<ObjectId>(wire, "tenant").unwrap(),
        schema
    );
}
