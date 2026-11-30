//! RunPod cloud driver — the first concrete `CloudDriver`. RunPod tops the
//! on-demand $/hash ranking (consumer GPUs: RTX 4090/5090/A6000) and exposes a
//! simple Bearer-auth REST API, so it is the natural first provider to wire up
//! (`claude/flamejob-gpu-cost-per-hash-ranking.md`).
//!
//! The wire shape (endpoints, request/response JSON) is modeled on RunPod's
//! documented v2 Pods REST API. Request-building and response-parsing are pure
//! helpers with unit tests; the actual HTTP calls are thin and hand-verified
//! against the live API (CI has no network — same convention as the agent's
//! Xorg renderers). Adjust `BASE`/field names here if RunPod's API shifts.

use async_trait::async_trait;
use serde_json::Value;

use super::driver::{CloudDriver, CloudInstance, CloudInstanceSpec, InstanceState};

const BASE: &str = "https://rest.runpod.io";

pub struct RunPodDriver {
    client: reqwest::Client,
    api_key: String,
    base: String,
}

impl RunPodDriver {
    pub fn new(api_key: String) -> Self {
        Self {
            client: reqwest::Client::new(),
            api_key,
            base: BASE.to_string(),
        }
    }

    #[cfg(test)]
    fn with_base(api_key: String, base: String) -> Self {
        Self {
            client: reqwest::Client::new(),
            api_key,
            base,
        }
    }
}

/// `POST`/`GET` collection endpoint. Pure.
fn pods_url(base: &str) -> String {
    format!("{base}/v2/pods")
}

/// Single-pod endpoint for terminate. Pure.
fn pod_url(base: &str, id: &str) -> String {
    format!("{base}/v2/pods/{id}")
}

/// RunPod cloud tier for a spec. Interruptible → the cheaper COMMUNITY (peer)
/// tier; otherwise SECURE. Pure.
fn cloud_tier(interruptible: bool) -> &'static str {
    if interruptible {
        "COMMUNITY"
    } else {
        "SECURE"
    }
}

/// Build the create-pod request body from a spec. Pure, so it is unit-tested.
fn launch_body(spec: &CloudInstanceSpec) -> Value {
    let env: serde_json::Map<String, Value> = spec
        .env
        .iter()
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();
    serde_json::json!({
        "name": format!("{}-{}", spec.name_prefix, short_rand()),
        "imageName": spec.image,
        "gpuTypeId": spec.gpu,
        "gpuCount": spec.count,
        "cloudType": cloud_tier(spec.interruptible),
        "env": Value::Object(env),
    })
}

/// A short random suffix so concurrent launches get distinct names.
fn short_rand() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..8].to_string()
}

/// Map a RunPod status string to our lifecycle state. Pure.
fn state_from_str(s: &str) -> InstanceState {
    let u = s.to_ascii_uppercase();
    if u.contains("RUN") {
        InstanceState::Running
    } else if u.contains("EXIT")
        || u.contains("STOP")
        || u.contains("TERMINAT")
        || u.contains("DEAD")
    {
        InstanceState::Stopped
    } else {
        // CREATED / PENDING / STARTING / RESTARTING / unknown → provisioning.
        InstanceState::Pending
    }
}

/// Parse one pod object into a `CloudInstance`. Prefers `desiredStatus`, falls
/// back to `lastStatus`/`status`. Returns `None` without an id. Pure.
fn parse_pod(v: &Value) -> Option<CloudInstance> {
    let id = v.get("id").and_then(Value::as_str)?.to_string();
    let status = v
        .get("desiredStatus")
        .or_else(|| v.get("lastStatus"))
        .or_else(|| v.get("status"))
        .and_then(Value::as_str)
        .unwrap_or("PENDING");
    Some(CloudInstance {
        id,
        state: state_from_str(status),
    })
}

/// Parse a list response: either a bare array or `{ "pods": [...] }` /
/// `{ "data": [...] }`. Pure.
fn parse_list(v: &Value) -> Vec<CloudInstance> {
    let arr = if let Some(a) = v.as_array() {
        a.clone()
    } else if let Some(a) = v.get("pods").and_then(Value::as_array) {
        a.clone()
    } else if let Some(a) = v.get("data").and_then(Value::as_array) {
        a.clone()
    } else {
        Vec::new()
    };
    arr.iter().filter_map(parse_pod).collect()
}

#[async_trait]
impl CloudDriver for RunPodDriver {
    fn provider(&self) -> &'static str {
        "runpod"
    }

    async fn launch(&self, spec: &CloudInstanceSpec) -> anyhow::Result<CloudInstance> {
        let resp = self
            .client
            .post(pods_url(&self.base))
            .bearer_auth(&self.api_key)
            .json(&launch_body(spec))
            .send()
            .await?;
        let status = resp.status();
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            anyhow::bail!("runpod launch failed: HTTP {status}: {body}");
        }
        // Create returns the pod object (possibly nested under `pod`).
        let pod = body.get("pod").unwrap_or(&body);
        parse_pod(pod)
            .ok_or_else(|| anyhow::anyhow!("runpod launch: no pod id in response: {body}"))
    }

    async fn terminate(&self, id: &str) -> anyhow::Result<()> {
        let resp = self
            .client
            .delete(pod_url(&self.base, id))
            .bearer_auth(&self.api_key)
            .send()
            .await?;
        let status = resp.status();
        // 404 = already gone; treat terminate as idempotent.
        if status.is_success() || status.as_u16() == 404 {
            return Ok(());
        }
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("runpod terminate {id} failed: HTTP {status}: {body}");
    }

    async fn list(&self) -> anyhow::Result<Vec<CloudInstance>> {
        let resp = self
            .client
            .get(pods_url(&self.base))
            .bearer_auth(&self.api_key)
            .send()
            .await?;
        let status = resp.status();
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            anyhow::bail!("runpod list failed: HTTP {status}: {body}");
        }
        Ok(parse_list(&body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> CloudInstanceSpec {
        CloudInstanceSpec {
            gpu: "NVIDIA GeForce RTX 4090".into(),
            count: 1,
            image: "ghcr.io/nc-intezra/fj-agent:latest".into(),
            name_prefix: "fj-pool-a".into(),
            env: vec![
                (
                    "FJ_SERVER".into(),
                    "wss://flamejob.example/agent/stream".into(),
                ),
                ("FJ_ENROLL_TOKEN".into(), "tok-123".into()),
            ],
            interruptible: false,
        }
    }

    #[test]
    fn urls_are_built_correctly() {
        assert_eq!(
            pods_url("https://rest.runpod.io"),
            "https://rest.runpod.io/v2/pods"
        );
        assert_eq!(
            pod_url("https://rest.runpod.io", "pod_xyz"),
            "https://rest.runpod.io/v2/pods/pod_xyz"
        );
    }

    #[test]
    fn cloud_tier_maps_interruptible_to_community() {
        assert_eq!(cloud_tier(true), "COMMUNITY");
        assert_eq!(cloud_tier(false), "SECURE");
    }

    #[test]
    fn launch_body_carries_gpu_image_and_env() {
        let b = launch_body(&spec());
        assert_eq!(b["imageName"], "ghcr.io/nc-intezra/fj-agent:latest");
        assert_eq!(b["gpuTypeId"], "NVIDIA GeForce RTX 4090");
        assert_eq!(b["gpuCount"], 1);
        assert_eq!(b["cloudType"], "SECURE");
        assert_eq!(b["env"]["FJ_SERVER"], "wss://flamejob.example/agent/stream");
        assert_eq!(b["env"]["FJ_ENROLL_TOKEN"], "tok-123");
        // name carries the pool prefix.
        assert!(b["name"].as_str().unwrap().starts_with("fj-pool-a-"));
    }

    #[test]
    fn interruptible_spec_requests_community() {
        let mut s = spec();
        s.interruptible = true;
        assert_eq!(launch_body(&s)["cloudType"], "COMMUNITY");
    }

    #[test]
    fn state_mapping() {
        assert_eq!(state_from_str("RUNNING"), InstanceState::Running);
        assert_eq!(state_from_str("running"), InstanceState::Running);
        assert_eq!(state_from_str("CREATED"), InstanceState::Pending);
        assert_eq!(state_from_str("PENDING"), InstanceState::Pending);
        assert_eq!(state_from_str("EXITED"), InstanceState::Stopped);
        assert_eq!(state_from_str("TERMINATED"), InstanceState::Stopped);
    }

    #[test]
    fn parse_pod_prefers_desired_status() {
        let v = serde_json::json!({"id":"pod_1","desiredStatus":"RUNNING","lastStatus":"EXITED"});
        let p = parse_pod(&v).unwrap();
        assert_eq!(p.id, "pod_1");
        assert_eq!(p.state, InstanceState::Running);
        assert!(p.is_live());
    }

    #[test]
    fn parse_pod_without_id_is_none() {
        assert!(parse_pod(&serde_json::json!({"desiredStatus":"RUNNING"})).is_none());
    }

    #[test]
    fn parse_list_handles_array_and_wrapped() {
        let arr = serde_json::json!([
            {"id":"a","desiredStatus":"RUNNING"},
            {"id":"b","desiredStatus":"EXITED"}
        ]);
        let got = parse_list(&arr);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].id, "a");
        assert_eq!(got[1].state, InstanceState::Stopped);

        let wrapped = serde_json::json!({"pods":[{"id":"c","lastStatus":"PENDING"}]});
        let got2 = parse_list(&wrapped);
        assert_eq!(got2.len(), 1);
        assert_eq!(got2[0].id, "c");
        assert_eq!(got2[0].state, InstanceState::Pending);

        assert!(parse_list(&serde_json::json!({"nope":1})).is_empty());
    }

    #[test]
    fn with_base_builds() {
        // Smoke: constructor compiles and stores the override base.
        let d = RunPodDriver::with_base("k".into(), "http://localhost:9".into());
        assert_eq!(d.base, "http://localhost:9");
        assert_eq!(d.provider(), "runpod");
    }
}
