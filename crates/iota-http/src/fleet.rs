//! Separate device and human identities. No private key crosses an HTTP boundary.
use super::{
    ApiError, ApiJson, ApiState, Role, SharedSiteService,
    accounts::Object,
    auth::{generate_token, token_hash},
    now_ms, recorded, write,
};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use iota_storage::{
    StorageError,
    fleet::{Certificate, DeviceAction, Management, Package, valid_label},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    path::{Path as FsPath, PathBuf},
    process::{Command, Stdio},
};
type Result<T> = std::result::Result<T, ApiError>;

fn error(e: StorageError) -> ApiError {
    ApiError::from_service(e.into())
}
fn pki() -> Option<PathBuf> {
    env::var_os("IOTA_FLEET_PKI")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}
fn admin(state: &ApiState) -> bool {
    state.roles.contains(&Role::Admin)
}
fn private(data: Value) -> Response {
    ([("cache-control", "no-store")], Json(data)).into_response()
}

pub(super) fn routes() -> Router {
    Router::new()
        .route(
            "/api/v1/sites/{site_id}/fleet",
            get(view).merge(write("fleet.manage", admin, post(manage))),
        )
        .route(
            "/api/v1/sites/{site_id}/fleet/releases",
            write(
                "fleet.release",
                admin,
                post(release).layer(DefaultBodyLimit::max(24 * 1024 * 1024)),
            ),
        )
}
pub(super) fn device_routes(service: SharedSiteService) -> Router {
    Router::new()
        .route("/api/v1/sites/{site_id}/fleet/activate", post(activate))
        .route("/api/v1/sites/{site_id}/fleet/agent", post(agent))
        .layer(DefaultBodyLimit::max(24 * 1024))
        .with_state(service)
}

async fn view(Extension(state): Extension<ApiState>) -> Result<Response> {
    let mut data = state.checked_service()?.fleet().view().map_err(error)?;
    data["enrollment_enabled"] =
        json!(pki().is_some_and(|p| p.join("ca.pem").is_file() && p.join("ca.key").is_file()));
    data["updates_enabled"] = json!(pki().is_some_and(|p| p.join("release.pub").is_file()));
    Ok(private(data))
}

async fn manage(
    Extension(state): Extension<ApiState>,
    ApiJson(Object(op)): ApiJson<Object<Management>>,
) -> Result<Response> {
    let code = if matches!(op, Management::Register { .. } | Management::Reissue { .. }) {
        Some(generate_token().map_err(|_| ApiError::Internal)?)
    } else {
        None
    };
    let hash = code
        .as_deref()
        .map(token_hash)
        .transpose()
        .map_err(|_| ApiError::Internal)?;
    let mut data = state
        .checked_service()?
        .fleet()
        .manage(&op, hash.as_ref(), now_ms()?)
        .map_err(error)?;
    let target = data["target"]
        .as_str()
        .ok_or(ApiError::Internal)?
        .to_owned();
    if let Some(code) = code {
        data["activation_code"] = json!(code)
    }
    Ok(recorded(&target, private(data)))
}

fn write_file(path: &FsPath, value: impl AsRef<[u8]>) -> Result<()> {
    fs::write(path, value).map_err(|_| ApiError::Internal)
}
fn openssl(cmd: &mut Command) -> Result<String> {
    let out = cmd
        .stdin(Stdio::null())
        .output()
        .map_err(|_| ApiError::Internal)?;
    if !out.status.success() {
        return Err(ApiError::BadRequest);
    }
    String::from_utf8(out.stdout).map_err(|_| ApiError::Internal)
}
fn verify(key: &FsPath, message: &str, signature: &str) -> Result<()> {
    if signature.len() > 2048 {
        return Err(ApiError::BadRequest);
    }
    let tmp = tempfile::tempdir().map_err(|_| ApiError::Internal)?;
    write_file(
        &tmp.path().join("sig"),
        STANDARD
            .decode(signature)
            .map_err(|_| ApiError::BadRequest)?,
    )?;
    write_file(&tmp.path().join("msg"), message)?;
    openssl(
        Command::new("openssl")
            .current_dir(tmp.path())
            .args(["dgst", "-sha256", "-verify"])
            .arg(key)
            .args(["-signature", "sig", "msg"]),
    )?;
    Ok(())
}
async fn release(
    Extension(state): Extension<ApiState>,
    ApiJson(Object(pack)): ApiJson<Object<Package>>,
) -> Result<Response> {
    let key = pki().ok_or(ApiError::Conflict)?.join("release.pub");
    let pack = tokio::task::spawn_blocking(move || {
        if !valid_label(&pack.version) || !valid_label(&pack.arch) {
            return Err(ApiError::BadRequest);
        }
        let bytes = STANDARD
            .decode(&pack.payload)
            .map_err(|_| ApiError::BadRequest)?;
        if bytes.is_empty()
            || bytes.len() > 16 * 1024 * 1024
            || format!("{:x}", Sha256::digest(bytes)) != pack.sha256
        {
            return Err(ApiError::BadRequest);
        }
        verify(
            &key,
            &format!(
                "iota-linux-agent-v1\n{}\n{}\n{}\n",
                pack.version, pack.arch, pack.sha256
            ),
            &pack.signature,
        )?;
        Ok(pack)
    })
    .await
    .map_err(|_| ApiError::Internal)??;
    state
        .checked_service()?
        .fleet()
        .store_verified(&pack, now_ms()?)
        .map_err(error)?;
    Ok(recorded(
        &format!("{}@{}", pack.version, pack.arch),
        private(json!({"sha256":pack.sha256})),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Activation {
    device_id: String,
    code: String,
    csr: String,
}

fn issue(site: &str, id: &str, csr: &str) -> Result<(Certificate, Value)> {
    if !valid_label(site) || !valid_label(id) || csr.len() > 8192 {
        return Err(ApiError::BadRequest);
    }
    let ca = pki().ok_or(ApiError::Conflict)?;
    let tmp = tempfile::tempdir().map_err(|_| ApiError::Internal)?;
    let dir = tmp.path();
    write_file(&dir.join("csr"), csr)?;
    write_file(
        &dir.join("extensions"),
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n",
    )?;
    let serial = generate_token().map_err(|_| ApiError::Internal)?[..32].to_owned();
    let until = now_ms()? + 30 * 86_400_000 - 1000;
    // Do not copy any CSR subjects, names, or extensions.
    let pem = openssl(
        Command::new("openssl")
            .current_dir(dir)
            .args([
                "x509",
                "-req",
                "-in",
                "csr",
                "-days",
                "30",
                "-sha256",
                "-set_serial",
                &format!("0x{serial}"),
                "-subj",
                &format!("/O={site}/CN={id}"),
                "-extfile",
                "extensions",
                "-CA",
            ])
            .arg(ca.join("ca.pem"))
            .arg("-CAkey")
            .arg(ca.join("ca.key")),
    )?;
    write_file(&dir.join("cert"), &pem)?;
    let pubkey = openssl(
        Command::new("openssl")
            .current_dir(dir)
            .args(["x509", "-in", "cert", "-pubkey", "-noout"]),
    )?;
    let info = json!({"cert":pem,"serial":serial,"cert_until":until,"device_id":id,"site_id":site});
    Ok((
        Certificate {
            serial,
            pubkey,
            until,
        },
        info,
    ))
}

async fn activate(
    State(shared): State<SharedSiteService>,
    Path(site): Path<String>,
    ApiJson(Object(input)): ApiJson<Object<Activation>>,
) -> Result<Response> {
    let hash = token_hash(&input.code).map_err(|_| ApiError::Forbidden)?;
    let id = input.device_id;
    {
        let mut service = shared.lock().map_err(|_| ApiError::Internal)?;
        if site != service.site_id() {
            return Err(ApiError::NotFound);
        }
        service
            .fleet()
            .can_activate(&id, &hash, now_ms()?)
            .map_err(error)?;
    }
    let data = tokio::task::spawn_blocking(move || {
        let (cert, result) = issue(&site, &id, &input.csr)?;
        shared
            .lock()
            .map_err(|_| ApiError::Internal)?
            .fleet()
            .activate(&id, &hash, &cert, now_ms()?)
            .map_err(error)?;
        Ok::<_, ApiError>(result)
    })
    .await
    .map_err(|_| ApiError::Internal)??;
    Ok(private(data))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    device_id: String,
    serial: String,
    seq: u64,
    body: String,
    signature: String,
}

async fn agent(
    State(shared): State<SharedSiteService>,
    Path(site): Path<String>,
    ApiJson(Object(input)): ApiJson<Object<Signed>>,
) -> Result<Response> {
    let Signed {
        device_id: id,
        serial,
        seq,
        body,
        signature,
    } = input;
    if !valid_label(&id) || !valid_label(&serial) || !valid_label(&site) || seq > i64::MAX as u64 {
        return Err(ApiError::BadRequest);
    }
    let key = {
        let mut service = shared.lock().map_err(|_| ApiError::Internal)?;
        if site != service.site_id() {
            return Err(ApiError::NotFound);
        }
        service
            .fleet()
            .verification_key(&id, &serial, seq, now_ms()?)
            .map_err(error)?
    };
    tokio::task::spawn_blocking(move || {
        let tmp = tempfile::tempdir().map_err(|_| ApiError::Internal)?;
        let keyfile = tmp.path().join("pub");
        write_file(&keyfile, key)?;
        verify(
            &keyfile,
            &format!("iota-fleet-v1\n{site}\n{id}\n{serial}\n{seq}\n{body}"),
            &signature,
        )
        .map_err(|_| ApiError::Forbidden)?;
        let op = serde_json::from_str(&body).map_err(|_| ApiError::BadRequest)?;
        let issued = match &op {
            DeviceAction::Rotate { csr } => Some(issue(&site, &id, csr)?),
            _ => None,
        };
        let result = shared
            .lock()
            .map_err(|_| ApiError::Internal)?
            .fleet()
            .device_action(
                &id,
                &serial,
                seq,
                &op,
                issued.as_ref().map(|(cert, _)| cert),
                now_ms()?,
            )
            .map_err(error)?;
        Ok(private(issued.map_or(result, |(_, pem)| pem)))
    })
    .await
    .map_err(|_| ApiError::Internal)?
}
