//! Bootstrap the disposable loopback server used by the optional live CI job.
#![cfg(unix)]

use keldra::v1::ProvisionTenantRequest;
use std::{env, fs, io::Write, os::unix::fs::OpenOptionsExt};

#[tokio::test]
#[ignore = "requires the disposable CI server and its bootstrap file"]
async fn provision_ci_tenant() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let port: u16 = env::var("KELDRA_CI_PORT")?.parse()?;
    let endpoint = format!("http://127.0.0.1:{port}");
    let bootstrap: serde_json::Value =
        serde_json::from_slice(&fs::read(env::var("KELDRA_CI_BOOTSTRAP")?)?)?;
    let secret = bootstrap["client_secret"]
        .as_str()
        .ok_or("missing CI bootstrap secret")?;
    let system = keldra::connect_with_credentials(&endpoint, secret).await?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(env::var("KELDRA_CI_OUTPUT")?)?;
    let owner = system
        .provision_tenant(ProvisionTenantRequest {
            name: "zanzibar-ci".into(),
        })
        .await?
        .into_inner()
        .credential
        .ok_or("missing CI tenant credential")?;
    file.write_all(owner.client_secret.as_bytes())?;
    file.sync_all()?;
    Ok(())
}
