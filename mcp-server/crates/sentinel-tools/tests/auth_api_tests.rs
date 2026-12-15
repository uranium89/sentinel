//! Auth-profile memory semantics and API schema ingestion tests.

use std::collections::BTreeMap;

use sentinel_core::SentinelError;
use sentinel_store::MemoryAuthStore;
use sentinel_tools::auth_profile::{auth_profile_clear, auth_profile_set, AuthProfileSetParams};
use sentinel_tools::ingest_api_schema::{parse_schema, MAX_SCHEMA_BYTES};

fn headers(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn auth_profiles_are_memory_only_and_summarized_without_values() {
    let mut store = MemoryAuthStore::new();
    let summary = auth_profile_set(
        &mut store,
        AuthProfileSetParams {
            profile: "admin".to_owned(),
            headers: headers(&[("Authorization", "Bearer supersecret")]),
            cookies: Some(headers(&[("sid", "cookievalue")])),
        },
    )
    .unwrap();

    assert_eq!(summary.profile, "admin");
    assert_eq!(summary.header_names, vec!["Authorization"]);
    assert_eq!(summary.cookie_names, vec!["sid"]);
    let serialized = serde_json::to_string(&summary).unwrap();
    assert!(!serialized.contains("supersecret"));
    assert!(!serialized.contains("cookievalue"));

    let profile = store.profile("admin").unwrap();
    assert_eq!(profile.header("Authorization"), Some("Bearer supersecret"));
    assert_eq!(profile.cookie("sid"), Some("cookievalue"));

    let cleared = auth_profile_clear(&mut store, "admin");
    assert!(cleared.cleared);
    assert!(store.profile("admin").is_none());
}

#[test]
fn auth_profile_rejects_bad_names_and_empty_values() {
    let mut store = MemoryAuthStore::new();
    let cases = [
        AuthProfileSetParams {
            profile: "../evil".to_owned(),
            headers: headers(&[("X-Test", "value")]),
            cookies: None,
        },
        AuthProfileSetParams {
            profile: "ok".to_owned(),
            headers: headers(&[("Bad Header", "value")]),
            cookies: None,
        },
        AuthProfileSetParams {
            profile: "ok".to_owned(),
            headers: headers(&[("X-Test", "")]),
            cookies: None,
        },
        AuthProfileSetParams {
            profile: "ok".to_owned(),
            headers: BTreeMap::new(),
            cookies: None,
        },
    ];
    for case in cases {
        assert!(matches!(
            auth_profile_set(&mut store, case),
            Err(SentinelError::InvalidInput { .. })
        ));
    }
}

#[test]
fn ingests_openapi_json() {
    let document = r#"{"openapi":"3.0.0","info":{"title":"Demo","version":"1.2.3"},"components":{"securitySchemes":{"bearerAuth":{"type":"http"}}},"paths":{"/users/{id}":{"get":{"operationId":"getUser","parameters":[{"name":"id","in":"path"}],"security":[{"bearerAuth":[]}]},"delete":{"deprecated":true}}}}"#;
    let inventory = parse_schema("inline", document, None).unwrap();
    assert_eq!(inventory.kind, "openapi");
    assert_eq!(inventory.title.as_deref(), Some("Demo"));
    assert_eq!(inventory.version.as_deref(), Some("1.2.3"));
    assert_eq!(inventory.security_schemes, vec!["bearerAuth"]);
    assert!(inventory.routes.iter().any(|route| route.method == "GET"
        && route.path == "/users/{id}"
        && route.params.contains(&"id".to_owned())
        && route.security_schemes.contains(&"bearerAuth".to_owned())));
    assert!(inventory
        .routes
        .iter()
        .any(|route| route.method == "DELETE" && route.deprecated));
    assert!(inventory.untrusted);
}

#[test]
fn ingests_openapi_yaml() {
    let document = "openapi: 3.0.0\ninfo:\n  title: Yaml API\n  version: '2.0'\npaths:\n  /ping:\n    get:\n      operationId: ping\n";
    let inventory = parse_schema("inline", document, None).unwrap();
    assert_eq!(inventory.title.as_deref(), Some("Yaml API"));
    assert_eq!(inventory.routes.len(), 1);
    assert_eq!(inventory.routes[0].method, "GET");
}

#[test]
fn ingests_graphql_introspection() {
    let document = r#"{"data":{"__schema":{"types":[{"kind":"OBJECT","name":"Query","fields":[{"name":"user","args":[{"name":"id"}],"isDeprecated":false}]},{"kind":"OBJECT","name":"Mutation","fields":[{"name":"login","args":[]}]}]}}}"#;
    let inventory = parse_schema("inline", document, None).unwrap();
    assert_eq!(inventory.kind, "graphql");
    assert!(inventory
        .routes
        .iter()
        .any(|route| route.path == "/graphql#Query.user" && route.params == vec!["id".to_owned()]));
    assert!(inventory
        .routes
        .iter()
        .any(|route| route.path == "/graphql#Mutation.login"));
}

#[test]
fn ingests_graphql_sdl() {
    let document = "type Query {\n  user(id: ID!): User\n  health: String\n}\n";
    let inventory = parse_schema("inline", document, Some("graphql")).unwrap();
    assert!(inventory
        .routes
        .iter()
        .any(|route| route.path == "/graphql#Query.user"));
    assert!(inventory
        .routes
        .iter()
        .any(|route| route.path == "/graphql#Query.health"));
}

#[test]
fn rejects_malformed_oversized_and_deep_schemas() {
    assert!(parse_schema("inline", "{not json", None).is_err());
    assert!(parse_schema("inline", "openapi: [unclosed", None).is_err());
    assert!(parse_schema("inline", "{\"openapi\":\"3.0.0\"}", None).is_err());

    let oversized = "a".repeat(MAX_SCHEMA_BYTES + 1);
    assert!(parse_schema("inline", &oversized, None).is_err());

    let deep = format!("{{\"a\":{}{}}}", "[".repeat(100), "]".repeat(100));
    assert!(parse_schema("inline", &deep, None).is_err());
}
