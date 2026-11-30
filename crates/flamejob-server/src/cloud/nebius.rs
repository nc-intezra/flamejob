//! Nebius cloud driver — second concrete `CloudDriver`. Nebius tops the *spot*
//! ($/hash) ranking: its preemptible tier lists datacenter cards (RTX PRO 6000,
//! H200, H100, B200) from ~$0.79–0.99/GPU-hr
//! (`claude/flamejob-gpu-cost-per-hash-ranking.md`). It is a heavier API than
//! RunPod — instances need a project (`parentId`) and a subnet — so those
//! placement fields come from the pool's `options` map, not from the generic
//! `CloudInstanceSpec`.
//!
//! As with the RunPod driver, the wire shape (endpoints, request/response JSON)
//! is modeled on Nebius's documented Compute v1 API and MUST be verified against
//! the live API before production use — Nebius's field naming has shifted across
//! API generations. Request-building and response-parsing are pure, unit-tested
//! helpers; the HTTP calls are thin and hand-verified (CI has no network). Auth
//! is a bearer **IAM token** (supplied via the pool's `api_key_env`); minting a
//! short-lived IAM token from a service-account key is a documented follow-up —
//! for now the operator supplies a token or a wrapper refreshes the env var.

use async_trait::async_trait;
use serde_json::Value;
use std::collections::BTreeMap;

use super::driver::{CloudDriver, CloudInstance, CloudInstanceSpec, InstanceState};

const DEFAULT_BASE: &str = "https://api.nebius.com";

/// Placement for a Nebius launch, read from the pool's `options` map.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Placement {
    project_id: String,
    subnet_id: String,
    /// Optional compute platform (e.g. a GPU platform id); omitted if empty.
    platform: String,
}

pub struct NebiusDriver {
    client: reqwest::Client,
    token: String,
    base: String,
    placement: Placement,
}

impl NebiusDriver {
    /// Build from an IAM token and the pool's `options`. Requires `project_id`
    /// and `subnet_id`; `platform` and `base` are optional.
    pub fn new(token: String, options: &BTreeMap<String, String>) -> anyhow::Result<Self> {
        let project_id = required(options, "project_id")?;
        let subnet_id = required(options, "subnet_id")?;
        let platform = options.get("platform").cloned().unwrap_or_default();
        let base = options
            .get("base")
            .cloned()
            .unwrap_or_else(|| DEFAULT_BASE.to_string());
        Ok(Self {
            client: reqwest::Client::new(),
            token,
            base,
            placement: Placement {
                project_id,
                subnet_id,
                platform,
            },
        })
    }

    #[cfg(test)]
    fn for_test(base: &str, placement: Placement) -> Self {
        Self {
            client: reqwest::Client::new(),
            token: "iam-token".into(),
            base: base.to_string(),
            placement,
        }
    }
}

fn required(options: &BTreeMap<String, String>, key: &str) -> anyhow::Result<String> {
    options
        .get(key)
        .filter(|v| !v.is_empty())
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("nebius pool requires option '{key}'"))
}

/// Collection endpoint for create. Pure.
fn instances_url(base: &str) -> String {
    format!("{base}/compute/v1/instances")
}

/// Single-instance endpoint for terminate. Pure.
fn instance_url(base: &str, id: &str) -> String {
    format!("{base}/compute/v1/instances/{id}")
}

/// List endpoint scoped to a project. Pure.
fn list_url(base: &str, project_id: &str) -> String {
    format!("{base}/compute/v1/instances?parentId={project_id}")
}

/// A short random suffix so concurrent launches get distinct names.
fn short_rand() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..8].to_string()
}

/// Build the create-instance request body. Pure, so it is unit-tested.
fn create_body(p: &Placement, spec: &CloudInstanceSpec) -> Value {
    let metadata: serde_json::Map<String, Value> = spec
        .env
        .iter()
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();
    let mut resources = serde_json::Map::new();
    // `preset` carries the GPU/resource size (the pool's `gpu` field).
    resources.insert("preset".into(), Value::String(spec.gpu.clone()));
    if !p.platform.is_empty() {
        resources.insert("platform".into(), Value::String(p.platform.clone()));
    }
    serde_json::json!({
        "parentId": p.project_id,
        "name": format!("{}-{}", spec.name_prefix, short_rand()),
        "resources": Value::Object(resources),
        "bootDisk": { "imageId": spec.image },
        "networkInterfaces": [ { "subnetId": p.subnet_id } ],
        "preemptible": spec.interruptible,
        "metadata": Value::Object(metadata),
    })
}

/// Map a Nebius status string to our lifecycle state. Pure.
fn state_from_str(s: &str) -> InstanceState {
    let u = s.to_ascii_uppercase();
    if u.contains("RUNNING") {
        InstanceState::Running
    } else if u.contains("STOP")
        || u.contains("DELET")
        || u.contains("CRASH")
        || u.contains("ERROR")
        || u.contains("TERMINAT")
    {
        InstanceState::Stopped
    } else {
        // PROVISIONING / STARTING / CREATING / UPDATING / unknown → provisioning.
        InstanceState::Pending
    }
}

/// Pull an instance id out of a create response, which may be the instance
/// resource or an async operation wrapping it. Pure.
fn parse_created_id(v: &Value) -> Option<String> {
    let candidates = [
        v.pointer("/metadata/instanceId"),
        v.pointer("/metadata/resourceId"),
        v.get("resourceId"),
        v.get("id"),
    ];
    candidates
        .into_iter()
        .flatten()
        .find_map(Value::as_str)
        .map(str::to_string)
}

/// Parse one instance object into a `CloudInstance`. Prefers `status`, falls
/// back to `state`. Returns `None` without an id. Pure.
fn parse_instance(v: &Value) -> Option<CloudInstance> {
    let id = v.get("id").and_then(Value::as_str)?.to_string();
    let status = v
        .get("status")
        .or_else(|| v.get("state"))
        .and_then(Value::as_str)
        .unwrap_or("PROVISIONING");
    Some(CloudInstance {
        id,
        state: state_from_str(status),
    })
}

/// Parse a list response: array, or `{ "items": [...] }` /
/// `{ "instances": [...] }`. Pure.
fn parse_list(v: &Value) -> Vec<CloudInstance> {
    let arr = if let Some(a) = v.as_array() {
        a.clone()
    } else if let Some(a) = v.get("items").and_then(Value::as_array) {
        a.clone()
    } else if let Some(a) = v.get("instances").and_then(Value::as_array) {
        a.clone()
    } else {
        Vec::new()
    };
    arr.iter().filter_map(parse_instance).collect()
}

#[async_trait]
impl CloudDriver for NebiusDriver {
    fn provider(&self) -> &'static str {
        "nebius"
    }

    async fn launch(&self, spec: &CloudInstanceSpec) -> anyhow::Result<CloudInstance> {
        let resp = self
            .client
            .post(instances_url(&self.base))
            .bearer_auth(&self.token)
            .json(&create_body(&self.placement, spec))
            .send()
            .await?;
        let status = resp.status();
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            anyhow::bail!("nebius launch failed: HTTP {status}: {body}");
        }
        let id = parse_created_id(&body)
            .ok_or_else(|| anyhow::anyhow!("nebius launch: no instance id in response: {body}"))?;
        // A freshly created instance is provisioning.
        Ok(CloudInstance {
            id,
            state: InstanceState::Pending,
        })
    }

    async fn terminate(&self, id: &str) -> anyhow::Result<()> {
        let resp = self
            .client
            .delete(instance_url(&self.base, id))
            .bearer_auth(&self.token)
            .send()
            .await?;
        let status = resp.status();
        if status.is_success() || status.as_u16() == 404 {
            return Ok(());
        }
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("nebius terminate {id} failed: HTTP {status}: {body}");
    }

    async fn list(&self) -> anyhow::Result<Vec<CloudInstance>> {
        let resp = self
            .client
            .get(list_url(&self.base, &self.placement.project_id))
            .bearer_auth(&self.token)
            .send()
            .await?;
        let status = resp.status();
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            anyhow::bail!("nebius list failed: HTTP {status}: {body}");
        }
        Ok(parse_list(&body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("project_id".to_string(), "project-abc".to_string()),
            ("subnet_id".to_string(), "subnet-xyz".to_string()),
            ("platform".to_string(), "gpu-h100-sxm".to_string()),
        ])
    }

    fn placement() -> Placement {
        Placement {
            project_id: "project-abc".into(),
            subnet_id: "subnet-xyz".into(),
            platform: "gpu-h100-sxm".into(),
        }
    }

    fn spec() -> CloudInstanceSpec {
        CloudInstanceSpec {
            gpu: "gpu-h100-sxm-1".into(),
            count: 1,
            image: "image-ubuntu-fj".into(),
            name_prefix: "fj-runpod-spot".into(),
            env: vec![
                ("FJ_POOL".into(), "cloud-burst".into()),
                (
                    "FJ_SERVER".into(),
                    "wss://flamejob.example/agent/stream".into(),
                ),
            ],
            interruptible: true,
        }
    }

    #[test]
    fn new_requires_project_and_subnet() {
        assert!(NebiusDriver::new("t".into(), &opts()).is_ok());
        let mut missing = opts();
        missing.remove("subnet_id");
        // Avoid unwrap_err (would require Debug on the token-bearing driver).
        let err = match NebiusDriver::new("t".into(), &missing) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("expected error for missing subnet_id"),
        };
        assert!(err.contains("subnet_id"), "{err}");
        // empty value is treated as missing
        let mut empty = opts();
        empty.insert("project_id".into(), String::new());
        assert!(NebiusDriver::new("t".into(), &empty).is_err());
    }

    #[test]
    fn new_defaults_base_when_absent() {
        let d = NebiusDriver::new("t".into(), &opts()).unwrap();
        assert_eq!(d.base, DEFAULT_BASE);
        let mut o = opts();
        o.insert("base".into(), "https://api.eu.nebius.test".into());
        let d2 = NebiusDriver::new("t".into(), &o).unwrap();
        assert_eq!(d2.base, "https://api.eu.nebius.test");
    }

    #[test]
    fn urls_are_built_correctly() {
        assert_eq!(
            instances_url("https://api.nebius.com"),
            "https://api.nebius.com/compute/v1/instances"
        );
        assert_eq!(
            instance_url("https://api.nebius.com", "compute-1"),
            "https://api.nebius.com/compute/v1/instances/compute-1"
        );
        assert_eq!(
            list_url("https://api.nebius.com", "project-abc"),
            "https://api.nebius.com/compute/v1/instances?parentId=project-abc"
        );
    }

    #[test]
    fn create_body_carries_placement_image_preset_and_metadata() {
        let b = create_body(&placement(), &spec());
        assert_eq!(b["parentId"], "project-abc");
        assert_eq!(b["resources"]["preset"], "gpu-h100-sxm-1");
        assert_eq!(b["resources"]["platform"], "gpu-h100-sxm");
        assert_eq!(b["bootDisk"]["imageId"], "image-ubuntu-fj");
        assert_eq!(b["networkInterfaces"][0]["subnetId"], "subnet-xyz");
        assert_eq!(b["preemptible"], true);
        assert_eq!(b["metadata"]["FJ_POOL"], "cloud-burst");
        assert!(b["name"].as_str().unwrap().starts_with("fj-runpod-spot-"));
    }

    #[test]
    fn create_body_omits_platform_when_empty() {
        let mut p = placement();
        p.platform = String::new();
        let b = create_body(&p, &spec());
        assert!(b["resources"].get("platform").is_none());
        assert_eq!(b["resources"]["preset"], "gpu-h100-sxm-1");
    }

    #[test]
    fn state_mapping() {
        assert_eq!(state_from_str("RUNNING"), InstanceState::Running);
        assert_eq!(state_from_str("PROVISIONING"), InstanceState::Pending);
        assert_eq!(state_from_str("STARTING"), InstanceState::Pending);
        assert_eq!(state_from_str("STOPPED"), InstanceState::Stopped);
        assert_eq!(state_from_str("DELETING"), InstanceState::Stopped);
        assert_eq!(state_from_str("CRASHED"), InstanceState::Stopped);
    }

    #[test]
    fn parse_created_id_prefers_metadata_instance_id() {
        let op = serde_json::json!({
            "id": "operation-999",
            "metadata": { "instanceId": "compute-123" }
        });
        assert_eq!(parse_created_id(&op).as_deref(), Some("compute-123"));
        // falls back to resourceId, then top-level id
        let r = serde_json::json!({"resourceId": "compute-456"});
        assert_eq!(parse_created_id(&r).as_deref(), Some("compute-456"));
        let bare = serde_json::json!({"id": "compute-789"});
        assert_eq!(parse_created_id(&bare).as_deref(), Some("compute-789"));
        assert_eq!(parse_created_id(&serde_json::json!({"foo": 1})), None);
    }

    #[test]
    fn parse_list_handles_array_and_wrapped() {
        let wrapped = serde_json::json!({
            "items": [
                {"id": "compute-1", "status": "RUNNING"},
                {"id": "compute-2", "status": "DELETING"}
            ]
        });
        let got = parse_list(&wrapped);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].id, "compute-1");
        assert!(got[0].is_live());
        assert_eq!(got[1].state, InstanceState::Stopped);

        let arr = serde_json::json!([{"id": "compute-3", "state": "PROVISIONING"}]);
        let got2 = parse_list(&arr);
        assert_eq!(got2.len(), 1);
        assert_eq!(got2[0].state, InstanceState::Pending);

        assert!(parse_list(&serde_json::json!({"nope": 1})).is_empty());
    }

    #[test]
    fn for_test_builds_and_reports_provider() {
        let d = NebiusDriver::for_test("http://localhost:9", placement());
        assert_eq!(d.provider(), "nebius");
        assert_eq!(d.base, "http://localhost:9");
    }
}
