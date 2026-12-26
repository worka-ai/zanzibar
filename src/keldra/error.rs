use tonic::{Code, Status};

use crate::{AuthzScope, BindingGeneration, Consistency, RebacError, SchemaId};

#[derive(Clone, Copy)]
pub(super) enum Call<'a> {
    Connect,
    Schema(&'a SchemaId),
    Bind(&'a SchemaId, Option<BindingGeneration>),
    Binding(&'a AuthzScope),
    Mutate(&'a AuthzScope),
    Stage(&'a AuthzScope),
    Read(&'a AuthzScope),
    Check(&'a AuthzScope, Consistency),
}

impl Call<'_> {
    pub(super) fn error(self, status: Status) -> RebacError {
        // The streaming SDK wraps OperationError as Code::Unknown with a
        // serialized KeldraError. Transport failures have their own gRPC code.
        let wire = keldra::error_from_status(&status).map(|error| error.code);
        self.classify(status.code(), wire, status.message())
    }

    fn classify(self, transport: Code, wire: Option<u32>, message: &str) -> RebacError {
        use Call::*;
        use RebacError::*;

        let code = match (transport, wire) {
            (Code::Unknown, Some(number)) => match number {
                1000
                | 1003
                | 1004
                | 1009
                | 1012
                | 1212
                | 1213
                | 1217
                | 1219
                | 1222
                | 1224
                | 1225
                | 1230..=1234
                | 1236..=1238 => Code::InvalidArgument,
                1002 | 1223 | 1235 | 9000 | 9001 | 9003 | 9006 => Code::ResourceExhausted,
                1005 => Code::NotFound,
                1006 => Code::AlreadyExists,
                1100..=1111 | 1115 => Code::Unauthenticated,
                1200 | 1202 | 1214 | 1215 => Code::PermissionDenied,
                1204 | 1220 => match self {
                    Binding(scope)
                    | Mutate(scope)
                    | Stage(scope)
                    | Read(scope)
                    | Check(scope, _) => {
                        return SchemaBindingNotFound(scope.clone());
                    }
                    _ => Code::FailedPrecondition,
                },
                1216 => match self {
                    Schema(id) | Bind(id, _) => return SchemaNotFound(id.0.clone()),
                    _ => Code::Internal,
                },
                1221 => match self {
                    Bind(_, expected) => {
                        return SchemaBindingGenerationConflict {
                            expected,
                            actual: None,
                        };
                    }
                    _ => Code::Aborted,
                },
                1228 => return RevisionExpired(message.into()),
                1229 => return RevisionUnavailable(message.into()),
                3001 => Code::FailedPrecondition,
                4002 | 9002 => Code::Unavailable,
                5010 => Code::Aborted,
                _ => return Internal(format!("Keldra error {number}: {message}")),
            },
            _ => transport,
        };
        match (self, code) {
            (Schema(id) | Bind(id, _), Code::NotFound) => SchemaNotFound(id.0.clone()),
            (Binding(scope) | Mutate(scope) | Read(scope) | Check(scope, _), Code::NotFound) => {
                SchemaBindingNotFound(scope.clone())
            }
            // A staged mutation can also be missing its transaction.
            (Stage(_), Code::NotFound) => InvalidMutation(message.into()),
            (Schema(_), Code::InvalidArgument) => InvalidSchema(message.into()),
            (Mutate(_) | Stage(_), Code::InvalidArgument) => InvalidMutation(message.into()),
            (Read(_), Code::InvalidArgument) => InvalidReadRequest(message.into()),
            (Check(_, _), Code::InvalidArgument) => InvalidTuple(message.into()),
            (Bind(_, _), Code::FailedPrecondition) => SchemaBindingRejected(message.into()),
            // Keldra maps both an expired and a future check revision to 3001.
            // Neither can be used, and there is no evidence which one occurred.
            (
                Check(_, Consistency::AtLeast(_) | Consistency::Exact(_)),
                Code::FailedPrecondition,
            ) => RevisionUnavailable(message.into()),
            (_, Code::Unauthenticated) => Unauthenticated(message.into()),
            (_, Code::PermissionDenied) => PermissionDenied(message.into()),
            // A generic storage conflict, even in BindSchema, can also mean
            // contention with another writer. Only 1221 proves a stale generation.
            (_, Code::Aborted | Code::AlreadyExists) => Conflict(message.into()),
            (_, Code::ResourceExhausted) => ResourceExhausted(message.into()),
            (_, Code::Unavailable | Code::DeadlineExceeded | Code::Cancelled) => {
                Unavailable(message.into())
            }
            (_, Code::Internal | Code::DataLoss | Code::Unknown) => Internal(message.into()),
            _ => Keldra(format!("{code}: {message}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AuthzRevision;

    #[test]
    fn denial_and_transport_failures_are_distinct_from_absent_bindings() {
        let scope = AuthzScope::new("tenant", "realm");
        let probe = Call::Binding(&scope);
        for code in [1005, 1204, 1220] {
            assert!(matches!(
                probe.classify(Code::Unknown, Some(code), ""),
                RebacError::SchemaBindingNotFound(found) if found == scope
            ));
        }
        assert!(matches!(
            probe.classify(Code::Unknown, Some(1200), ""),
            RebacError::PermissionDenied(_)
        ));
        assert!(matches!(
            probe.classify(Code::Unknown, Some(1101), ""),
            RebacError::Unauthenticated(_)
        ));
        assert!(
            matches!(probe.classify(Code::Unknown, Some(9003), "rate"), RebacError::ResourceExhausted(s) if s == "rate")
        );
        assert!(matches!(
            probe.classify(Code::Unknown, Some(99999), ""),
            RebacError::Internal(_)
        ));
        assert!(matches!(
            probe.error(Status::unavailable("closed")),
            RebacError::Unavailable(_)
        ));
        assert!(matches!(
            probe.error(Status::permission_denied("forbidden")),
            RebacError::PermissionDenied(_)
        ));
        assert!(matches!(
            Call::Connect.error(Status::unauthenticated("invalid")),
            RebacError::Unauthenticated(_)
        ));
    }

    #[test]
    fn missing_schema_and_generation_errors_use_operation_context() {
        let schema = SchemaId::from("documents");
        let expected = Some(BindingGeneration(2));
        let bind = Call::Bind(&schema, expected);
        for code in [1005, 1216] {
            assert!(matches!(
                bind.classify(Code::Unknown, Some(code), ""),
                RebacError::SchemaNotFound(id) if id == "documents"
            ));
        }
        assert!(matches!(
            bind.classify(Code::Unknown, Some(1221), ""),
            RebacError::SchemaBindingGenerationConflict { expected: found, actual: None } if found == expected
        ));
        assert!(matches!(
            bind.classify(Code::Unknown, Some(5010), ""),
            RebacError::Conflict(_)
        ));
    }

    #[test]
    fn errors_for_revision_conditions_do_not_fall_back_to_latest() {
        let scope = AuthzScope::new("tenant", "realm");
        let check = Call::Check(&scope, Consistency::Exact(AuthzRevision(123)));
        assert!(matches!(
            check.classify(Code::Unknown, Some(1228), ""),
            RebacError::RevisionExpired(_)
        ));
        for code in [1229, 3001] {
            assert!(matches!(
                check.classify(Code::Unknown, Some(code), ""),
                RebacError::RevisionUnavailable(_)
            ));
        }
        assert!(matches!(
            Call::Read(&scope).classify(Code::Unknown, Some(1004), ""),
            RebacError::InvalidReadRequest(_)
        ));
        assert!(matches!(
            Call::Mutate(&scope).classify(Code::Unknown, Some(1004), ""),
            RebacError::InvalidMutation(_)
        ));
        assert!(matches!(
            check.classify(Code::Unknown, Some(1004), ""),
            RebacError::InvalidTuple(_)
        ));
    }
}
