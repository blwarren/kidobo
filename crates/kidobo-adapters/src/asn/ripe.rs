//! `RIPEstat` RIS origin-prefix requests and response validation.

use jiff::Timestamp;
use kidobo_core::AddressFamily;
use kidobo_core::network::{CanonicalCidr, parse_ip_cidr_token};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::http_client::{HttpClientError, HttpRequest, HttpResponse};

const ENDPOINT: &str = "https://stat.ripe.net/data/ris-prefixes/data.json";
pub(super) const SNAPSHOT_INTERVAL: u64 = 8 * 60 * 60;

#[derive(Debug, Error)]
pub(crate) enum RipeError {
    #[error(transparent)]
    Transport(#[from] HttpClientError),
    #[error("RIPE returned HTTP {0}")]
    Http(StatusCode),
    #[error("RIPE reported maintenance")]
    Maintenance,
    #[error("no originating prefixes")]
    NoOrigins,
    #[error("invalid RIPE response: {0}")]
    Invalid(&'static str),
}

impl RipeError {
    pub(super) fn rate_limited(&self) -> bool {
        matches!(self, Self::Http(StatusCode::TOO_MANY_REQUESTS))
    }

    pub(super) fn suspend(&self) -> bool {
        self.rate_limited() || matches!(self, Self::Maintenance)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RipeMetadata {
    pub(super) query_time: u64,
    latest_time: u64,
    earliest_time: u64,
    time: Option<String>,
    expiry: Option<String>,
    cached: bool,
    version: String,
    data_call_status: String,
    query_id: Option<String>,
}

impl RipeMetadata {
    pub(super) fn valid(&self) -> bool {
        self.query_time == self.latest_time
            && self.query_time.is_multiple_of(SNAPSHOT_INTERVAL)
            && self.earliest_time <= self.query_time
            && self.version.len() <= 16
            && self
                .version
                .strip_prefix("1.")
                .is_some_and(|minor| minor.parse::<u32>().is_ok())
            && matches!(self.data_call_status.as_str(), "supported" | "deprecated")
            && self
                .query_id
                .as_ref()
                .is_none_or(|id| id.len() <= 128 && !id.contains(char::is_control))
            && [&self.time, &self.expiry]
                .into_iter()
                .flatten()
                .all(|time| utc(time).is_some())
    }
}

// RIS labels snapshots in UTC but omits the offset in its JSON timestamps.
fn utc(value: &str) -> Option<Timestamp> {
    if value.len() > 40 {
        return None;
    }
    value
        .parse()
        .ok()
        .or_else(|| format!("{value}Z").parse().ok())
}

fn snapshot(value: &str) -> Result<u64, RipeError> {
    utc(value)
        .filter(|time| time.subsec_nanosecond() == 0)
        .and_then(|time| time.as_second().try_into().ok())
        .ok_or(RipeError::Invalid("invalid snapshot timestamp"))
}

#[derive(Deserialize)]
struct Status<'a> {
    status: &'a str,
    status_code: Option<u16>,
}

#[derive(Deserialize)]
struct Response {
    data_call_name: String,
    data_call_status: String,
    version: String,
    query_id: Option<String>,
    cached: bool,
    time: Option<String>,
    expiry: Option<String>,
    data: Data,
}

#[derive(Deserialize)]
struct Data {
    resource: String,
    list_prefixes: bool,
    types: [String; 1],
    noise: [String; 1],
    af: [String; 2],
    query_time: String,
    latest_time: String,
    earliest_time: String,
    counts: Families<usize>,
    prefixes: Families<Vec<Route>>,
}

#[derive(Deserialize)]
struct Families<T> {
    v4: Origins<T>,
    v6: Origins<T>,
}

#[derive(Deserialize)]
struct Origins<T> {
    originating: T,
}

// Parse as the array is read so a malformed entry cannot require buffering
// the entire array of strings before the first CIDR is checked.
#[derive(Deserialize)]
#[serde(try_from = "String")]
struct Route(CanonicalCidr);

impl TryFrom<String> for Route {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        parse_ip_cidr_token(&value).map(Self).ok_or("invalid CIDR")
    }
}

pub(super) fn fetch(
    send: impl FnOnce(HttpRequest) -> Result<HttpResponse, HttpClientError>,
    asn: u32,
    max_body_bytes: usize,
    now: u64,
) -> Result<(Vec<CanonicalCidr>, RipeMetadata), RipeError> {
    let response = send(HttpRequest {
        url: format!(
            "{ENDPOINT}?resource={asn}&list_prefixes=true&types=o&af=v4,v6&noise=filter&sourceapp=kidobo"
        ),
        if_none_match: None,
        if_modified_since: None,
        validator_scope: None,
        max_body_bytes,
    })?;
    if response.status != StatusCode::OK {
        if response.status.is_server_error()
            && serde_json::from_slice::<Status<'_>>(&response.body)
                .is_ok_and(|body| body.status == "maintenance")
        {
            return Err(RipeError::Maintenance);
        }
        return Err(RipeError::Http(response.status));
    }
    if response.body.len() > max_body_bytes {
        return Err(RipeError::Invalid("body exceeds configured limit"));
    }
    parse(&response.body, asn, now)
}

fn parse(body: &[u8], asn: u32, now: u64) -> Result<(Vec<CanonicalCidr>, RipeMetadata), RipeError> {
    // Maintenance and error responses need not have the success payload.
    let status: Status<'_> = serde_json::from_slice(body)
        .map_err(|_| RipeError::Invalid("invalid JSON or missing status"))?;
    if status.status_code == Some(429) {
        return Err(RipeError::Http(StatusCode::TOO_MANY_REQUESTS));
    }
    if status.status == "maintenance" {
        return Err(RipeError::Maintenance);
    }
    if status.status != "ok" || status.status_code != Some(200) {
        return Err(RipeError::Invalid("unsuccessful API status"));
    }
    let response: Response = serde_json::from_slice(body)
        .map_err(|_| RipeError::Invalid("incomplete or malformed result"))?;
    let data = response.data;
    if response.data_call_name != "ris-prefixes"
        || data.resource != asn.to_string()
        || !data.list_prefixes
        || data.types != ["o"]
        || data.noise != ["filter"]
        || !(data.af == ["v4", "v6"] || data.af == ["v6", "v4"])
    {
        return Err(RipeError::Invalid("unexpected endpoint, ASN or filters"));
    }
    let metadata = RipeMetadata {
        query_time: snapshot(&data.query_time)?,
        latest_time: snapshot(&data.latest_time)?,
        earliest_time: snapshot(&data.earliest_time)?,
        time: response.time,
        expiry: response.expiry,
        cached: response.cached,
        version: response.version,
        data_call_status: response.data_call_status,
        query_id: response.query_id,
    };
    if !metadata.valid() || metadata.query_time > now {
        return Err(RipeError::Invalid(
            "inconsistent or unsupported snapshot metadata",
        ));
    }
    let mut prefixes = Vec::new();
    for (family, count, routes) in [
        (AddressFamily::Ipv4, data.counts.v4, data.prefixes.v4),
        (AddressFamily::Ipv6, data.counts.v6, data.prefixes.v6),
    ] {
        if routes.originating.len() != count.originating {
            return Err(RipeError::Invalid("origin prefix count mismatch"));
        }
        for Route(prefix) in routes.originating {
            if prefix.family() != family || !allowed(prefix) {
                return Err(RipeError::Invalid("unexpected family or unfiltered prefix"));
            }
            prefixes.push(prefix);
        }
    }
    if prefixes.is_empty() {
        return Err(RipeError::NoOrigins);
    }
    prefixes.sort_unstable();
    prefixes.dedup();
    Ok((prefixes, metadata))
}

pub(super) fn allowed(prefix: CanonicalCidr) -> bool {
    match prefix {
        CanonicalCidr::V4(net) => (1..32).contains(&net.prefix()) && !net.network().is_private(),
        CanonicalCidr::V6(net) => {
            (1..128).contains(&net.prefix()) && !net.network().is_unique_local()
        }
    }
}

#[cfg(test)]
pub(super) fn test_metadata(query_time: u64) -> RipeMetadata {
    RipeMetadata {
        query_time,
        latest_time: query_time,
        earliest_time: 0,
        time: None,
        expiry: None,
        cached: false,
        version: "1.0".into(),
        data_call_status: "supported".into(),
        query_id: None,
    }
}

#[cfg(test)]
mod tests {
    use reqwest::StatusCode;
    use serde_json::{Value, json};

    use super::{RipeMetadata, fetch, parse, test_metadata};
    use crate::http_client::{HttpClient, HttpClientError, HttpRequest, HttpResponse};

    const NOW: u64 = 1_797_436_368;
    const SNAPSHOT: u64 = 1_797_408_000;

    fn example() -> Value {
        json!({
            "status": "ok", "status_code": 200, "data_call_name": "ris-prefixes",
            "data_call_status": "supported", "version": "1.0", "cached": false,
            "time": "2026-12-16T15:52:48.451565", "expiry": "2026-12-23T15:52:48.450153",
            "query_id": "20261216155248-8fa6a195-aee2-4ac0-8011-3a2716b6854f",
            "server_id": "app172", "process_time": 42,
            "data": {
                "resource": "213412", "list_prefixes": true,
                "types": ["o"], "af": ["v4", "v6"], "noise": ["filter"],
                "query_time": "2026-12-16T08:00:00", "latest_time": "2026-12-16T08:00:00",
                "earliest_time": "2022-02-19T00:00:00",
                "counts": {"v4": {"originating": 5}, "v6": {"originating": 0}},
                "prefixes": {
                    "v4": {"originating": ["91.196.152.0/24", "94.231.206.0/24",
                        "91.231.89.0/24", "91.230.168.0/24", "195.184.76.0/24"]},
                    "v6": {"originating": []}
                }
            }
        })
    }

    struct Client(HttpResponse);

    impl HttpClient for Client {
        fn fetch(&self, request: HttpRequest) -> Result<HttpResponse, HttpClientError> {
            assert_eq!(
                request.url,
                "https://stat.ripe.net/data/ris-prefixes/data.json?resource=213412&list_prefixes=true&types=o&af=v4,v6&noise=filter&sourceapp=kidobo"
            );
            assert_eq!(request.max_body_bytes, 4096);
            Ok(self.0.clone())
        }
    }

    fn client(status: StatusCode, body: Vec<u8>) -> Client {
        Client(HttpResponse {
            status,
            body,
            validator_scope: None,
            etag: None,
            last_modified: None,
        })
    }

    #[test]
    fn fetch_requests_filtered_origins_and_keeps_snapshot_separate_from_expiry() {
        let client = client(StatusCode::OK, example().to_string().into_bytes());
        let (prefixes, metadata) =
            fetch(|request| client.fetch(request), 213_412, 4096, NOW).expect("filtered result");
        assert_eq!(prefixes.len(), 5);
        assert_eq!(prefixes[0].to_string(), "91.196.152.0/24");
        assert_eq!(prefixes[4].to_string(), "195.184.76.0/24");
        assert_eq!(metadata.query_time, SNAPSHOT);
        assert_eq!(
            metadata.expiry.as_deref(),
            Some("2026-12-23T15:52:48.450153")
        );
        let stored = serde_json::to_value(&metadata).expect("cache metadata");
        assert_eq!(stored["query_id"], example()["query_id"]);
        assert!(stored.get("server_id").is_none());
        assert_eq!(
            serde_json::from_value::<RipeMetadata>(stored).expect("metadata"),
            metadata
        );
    }

    #[test]
    fn cached_metadata_rejects_inconsistent_or_unaligned_snapshots() {
        let mut metadata = test_metadata(SNAPSHOT);
        assert!(metadata.valid());
        metadata.latest_time += 8 * 3600;
        assert!(!metadata.valid());
        assert!(!test_metadata(SNAPSHOT + 1).valid());
    }

    #[test]
    fn duplicate_routes_are_counted_before_deduplication_and_one_family_is_sufficient() {
        let mut response = example();
        response["data"]["counts"]["v6"]["originating"] = json!(2);
        response["data"]["prefixes"]["v6"]["originating"] =
            json!(["2001:db8::/32", "2001:db8::/32"]);
        let (both, _) = parse(response.to_string().as_bytes(), 213_412, NOW).expect("dual stack");
        assert_eq!(both.len(), 6);
        response["data"]["counts"]["v4"]["originating"] = json!(0);
        response["data"]["prefixes"]["v4"]["originating"] = json!([]);
        let (v6, _) = parse(response.to_string().as_bytes(), 213_412, NOW).expect("only IPv6");
        assert_eq!(v6.len(), 1);
        assert_eq!(v6[0].to_string(), "2001:db8::/32");
        response["data"]["counts"]["v6"]["originating"] = json!(0);
        response["data"]["prefixes"]["v6"]["originating"] = json!([]);
        let empty = parse(response.to_string().as_bytes(), 213_412, NOW).expect_err("empty result");
        assert!(matches!(empty, super::RipeError::NoOrigins));
        assert!(!empty.suspend());
        assert_eq!(empty.to_string(), "no originating prefixes");
    }

    #[test]
    fn incomplete_mismatched_or_unfiltered_results_reject_the_whole_response() {
        for (path, value) in [
            ("/status", json!("error")),
            ("/status_code", json!(206)),
            ("/data_call_name", json!("announced-prefixes")),
            ("/version", json!("2.0")),
            ("/data/resource", json!("64512")),
            ("/data/list_prefixes", json!(false)),
            ("/data/types", json!(["o", "t"])),
            ("/data/af", json!(["v4", "v4"])),
            ("/data/noise", json!(["keep"])),
            ("/data/counts/v4/originating", json!(4)),
            ("/data/prefixes/v6", Value::Null),
            ("/data/latest_time", json!("2026-12-16T16:00:00")),
            ("/data/earliest_time", json!("2026-12-17T00:00:00")),
            ("/data/query_time", json!("not a timestamp")),
            ("/data/prefixes/v4/originating/2", json!("invalid")),
            ("/data/prefixes/v4/originating/2", json!("2001:db8::/48")),
            ("/data/prefixes/v4/originating/2", json!("0.0.0.0/0")),
            ("/data/prefixes/v4/originating/2", json!("10.0.0.0/8")),
            ("/data/prefixes/v4/originating/2", json!("192.0.2.1/32")),
        ] {
            let mut response = example();
            *response.pointer_mut(path).expect("fixture field") = value;
            parse(response.to_string().as_bytes(), 213_412, NOW).expect_err(path);
        }
        for prefix in ["::/0", "2001:db8::1/128", "fc00::/7"] {
            let mut response = example();
            response["data"]["counts"]["v6"]["originating"] = json!(1);
            response["data"]["prefixes"]["v6"]["originating"] = json!([prefix]);
            assert!(
                matches!(
                    parse(response.to_string().as_bytes(), 213_412, NOW),
                    Err(super::RipeError::Invalid(
                        "unexpected family or unfiltered prefix"
                    ))
                ),
                "{prefix}"
            );
        }
        let (_, snapshot) =
            parse(example().to_string().as_bytes(), 213_412, SNAPSHOT).expect("current snapshot");
        assert_eq!(snapshot.query_time, SNAPSHOT);
        parse(example().to_string().as_bytes(), 213_412, SNAPSHOT - 1)
            .expect_err("future snapshot");
        let mut invalid = example();
        for field in ["query_time", "latest_time"] {
            invalid["data"][field] = json!("2026-12-16T08:01:00");
        }
        parse(invalid.to_string().as_bytes(), 213_412, NOW).expect_err("not a dump timestamp");
    }

    #[test]
    fn only_rate_limiting_and_explicit_maintenance_suspend_remaining_requests() {
        for (status, body, rate_limited, suspend) in [
            (StatusCode::TOO_MANY_REQUESTS, vec![], true, true),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                br#"{"status":"maintenance","status_code":503}"#.to_vec(),
                false,
                true,
            ),
            (StatusCode::SERVICE_UNAVAILABLE, vec![], false, false),
            (
                StatusCode::OK,
                br#"{"status":"error","status_code":429}"#.to_vec(),
                true,
                true,
            ),
            (
                StatusCode::OK,
                br#"{"status":"maintenance"}"#.to_vec(),
                false,
                true,
            ),
            (
                StatusCode::PARTIAL_CONTENT,
                example().to_string().into_bytes(),
                false,
                false,
            ),
            (StatusCode::OK, b"malformed".to_vec(), false, false),
        ] {
            let error = fetch(|req| client(status, body).fetch(req), 213_412, 4096, NOW)
                .expect_err("failed fetch");
            assert_eq!(
                (error.rate_limited(), error.suspend()),
                (rate_limited, suspend)
            );
        }
    }

    #[test]
    fn rejects_a_valid_result_larger_than_the_body_limit() {
        let mut body = example().to_string().into_bytes();
        body.resize(4097, b' ');
        fetch(
            |req| client(StatusCode::OK, body).fetch(req),
            213_412,
            4096,
            NOW,
        )
        .expect_err("oversized JSON");
    }
}
