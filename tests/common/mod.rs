use zanzibar::keldra::KeldraRebacConfig;

/// Read either a raw secret file or the credential JSON emitted by the CLI.
/// Credentials stay in the test process and never appear in its arguments.
pub fn config() -> KeldraRebacConfig {
    #[derive(serde::Deserialize)]
    struct Credential {
        client_secret: String,
    }

    let path =
        std::env::var_os("KELDRA_E2E_CLIENT_SECRET_FILE").expect("KELDRA_E2E_CLIENT_SECRET_FILE");
    let file = std::fs::read_to_string(path).expect("read test tenant credentials");
    let client_secret = if file.trim_start().starts_with('{') {
        serde_json::from_str::<Credential>(&file)
            .unwrap_or_else(|_| panic!("invalid test tenant credential JSON"))
            .client_secret
    } else {
        file.trim().to_owned()
    };
    KeldraRebacConfig {
        endpoint: std::env::var("KELDRA_E2E_GRPC").expect("KELDRA_E2E_GRPC"),
        storage_tenant: std::env::var("KELDRA_E2E_TENANT")
            .expect("KELDRA_E2E_TENANT")
            .into(),
        client_secret,
    }
}
