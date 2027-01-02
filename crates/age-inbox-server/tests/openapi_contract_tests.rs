use serde_yaml_ng::Value;
use std::collections::HashSet;
use std::path::PathBuf;

fn spec() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/openapi.yaml");
    let raw = std::fs::read_to_string(&path).expect("read openapi.yaml");
    serde_yaml_ng::from_str(&raw).expect("parse openapi.yaml")
}

fn resolve<'a>(root: &'a Value, reference: &str) -> &'a Value {
    assert!(
        reference.starts_with("#/"),
        "only local refs expected: {reference}"
    );
    let mut current = root;
    for part in reference[2..].split('/') {
        let key = part.replace("~1", "/").replace("~0", "~");
        current = current
            .get(&key)
            .unwrap_or_else(|| panic!("unresolved reference {reference}"));
    }
    current
}

fn collect_refs<'a>(value: &'a Value, refs: &mut Vec<&'a str>) {
    match value {
        Value::Mapping(map) => {
            for (key, item) in map {
                if key.as_str() == Some("$ref") {
                    refs.push(item.as_str().expect("string $ref"));
                } else {
                    collect_refs(item, refs);
                }
            }
        }
        Value::Sequence(items) => items.iter().for_each(|item| collect_refs(item, refs)),
        _ => {}
    }
}

fn collect_routes(block: &str, prefix: &str, routes: &mut HashSet<(String, String)>) {
    let mut rest = block;
    while let Some(index) = rest.find(".route(") {
        rest = &rest[index + ".route(".len()..];
        let rest_trimmed = rest.trim_start();
        let rest_after_quote = rest_trimmed.strip_prefix('"').expect("route path literal");
        let end = rest_after_quote.find('"').expect("closing route quote");
        let raw_path = &rest_after_quote[..end];
        let path = format!("{prefix}{}", raw_path.replace("{*path}", "{path}"));
        let after_path = &rest_after_quote[end + 1..];
        let next_route = after_path.find(".route(").unwrap_or(after_path.len());
        let handler = &after_path[..next_route];
        let mut method: Option<(usize, &str)> = None;
        for (name, token) in [("get", "get("), ("post", "post("), ("delete", "delete(")] {
            if let Some(position) = handler.find(token) {
                if method.is_none_or(|(best, _)| position < best) {
                    method = Some((position, name));
                }
            }
        }
        routes.insert((path, method.expect("route handler method").1.to_string()));
        rest = after_path;
    }
}

fn router_routes() -> HashSet<(String, String)> {
    let source =
        std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/api/mod.rs"))
            .unwrap();
    let v1_start = source.find("let v1 = Router::new()").expect("v1 router");
    let v2_start = source.find("let v2 = Router::new()").expect("v2 router");
    let v1_block = &source[v1_start..v2_start];
    let v2_tail = &source[v2_start..];
    let v2_end = v2_tail
        .find(".fallback(v2_not_found)")
        .expect("v2 fallback");
    let v2_block = &v2_tail[..v2_end];
    let mut routes = HashSet::new();
    collect_routes(v1_block, "", &mut routes);
    collect_routes(v2_block, "/v2", &mut routes);
    routes
}

#[test]
fn openapi_paths_methods_and_refs_match_the_router_contract() {
    let root = spec();
    assert_eq!(root["openapi"], "3.1.1");
    assert_eq!(root["info"]["version"], "2.2.0");

    let mut refs = Vec::new();
    collect_refs(&root, &mut refs);
    assert!(!refs.is_empty());
    for reference in refs {
        let _ = resolve(&root, reference);
    }

    let paths = root["paths"].as_mapping().expect("paths mapping");
    let mut documented_pairs = HashSet::new();
    for (path, item) in paths {
        let path = path.as_str().unwrap().to_string();
        for method in [
            "get", "post", "put", "delete", "patch", "head", "options", "trace",
        ] {
            if item.get(method).is_some() {
                documented_pairs.insert((path.clone(), method.to_string()));
            }
        }
    }
    assert_eq!(
        documented_pairs,
        router_routes(),
        "OpenAPI paths/methods and Axum routes diverged"
    );

    let expected_operations: HashSet<&str> = [
        "createInbox",
        "getVaultConfig",
        "uploadFileRoot",
        "uploadFilePath",
        "unlockVault",
        "lockVault",
        "listFiles",
        "downloadFile",
        "getFileMetadata",
        "deleteFile",
        "listFilesRaw",
        "downloadFileRaw",
        "deleteFileRaw",
        "createInboxV2",
        "getVaultConfigV2",
        "uploadFileV2",
        "uploadFileEncryptedV2",
        "unlockVaultV2",
        "lockVaultV2",
        "listFilesV2",
        "downloadFileV2",
        "getFileMetadataV2",
        "deleteFileV2",
        "listFilesRawV2",
        "downloadFileRawV2",
        "downloadFileMetadataRawV2",
        "deleteFileRawV2",
    ]
    .into_iter()
    .collect();
    let mut found = HashSet::new();
    for (path, item) in paths {
        let path = path.as_str().unwrap();
        assert!(
            !path.contains("{*"),
            "OpenAPI must not use Axum wildcard syntax"
        );
        let item = item.as_mapping().unwrap();
        for method in [
            "get", "post", "put", "delete", "patch", "head", "options", "trace",
        ] {
            let Some(operation) = item.get(method) else {
                continue;
            };
            let operation_id = operation["operationId"].as_str().unwrap();
            assert!(
                found.insert(operation_id.to_string()),
                "duplicate {operation_id}"
            );
            assert!(
                operation["responses"]
                    .as_mapping()
                    .unwrap()
                    .keys()
                    .any(|key| key.as_str() == Some("200") || key.as_str() == Some("206")),
                "{operation_id} has no success response"
            );
            let parameters = operation
                .get("parameters")
                .and_then(Value::as_sequence)
                .cloned()
                .unwrap_or_default();
            let resolved: Vec<&Value> = parameters
                .iter()
                .map(|parameter| {
                    if let Some(reference) = parameter.get("$ref").and_then(Value::as_str) {
                        resolve(&root, reference)
                    } else {
                        parameter
                    }
                })
                .collect();
            // Every `{name}` placeholder must be documented as a path parameter.
            for segment in path.split('/') {
                if let Some(name) = segment.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                    let has_path_param = resolved
                        .iter()
                        .any(|parameter| parameter["in"] == "path" && parameter["name"] == name);
                    assert!(has_path_param, "{operation_id} lacks path parameter {name}");
                }
            }
            if path.starts_with("/v2/") {
                let file_operation = matches!(
                    operation_id,
                    "downloadFileV2"
                        | "getFileMetadataV2"
                        | "deleteFileV2"
                        | "downloadFileRawV2"
                        | "downloadFileMetadataRawV2"
                        | "deleteFileRawV2"
                );
                if file_operation {
                    let path_param = resolved.iter().find(|parameter| {
                        parameter["in"] == "query" && parameter["name"] == "path"
                    });
                    assert!(
                        path_param.is_some_and(|parameter| parameter["required"] == true),
                        "{operation_id} must require the path query parameter"
                    );
                }
                if matches!(operation_id, "uploadFileV2" | "uploadFileEncryptedV2") {
                    let path_param = resolved.iter().find(|parameter| {
                        parameter["in"] == "query" && parameter["name"] == "path"
                    });
                    assert!(
                        path_param.is_some_and(|parameter| parameter["required"] == false),
                        "{operation_id} path query parameter must be optional"
                    );
                }
            }
        }
    }
    let expected: HashSet<String> = expected_operations
        .into_iter()
        .map(str::to_string)
        .collect();
    assert_eq!(found, expected);
}

#[test]
fn openapi_v2_documents_error_and_range_shapes() {
    let root = spec();
    let components = &root["components"];
    assert_eq!(
        components["schemas"]["ErrorResV2"]["properties"]["error"]["$ref"],
        "#/components/schemas/ErrorDetail"
    );
    assert_eq!(
        components["schemas"]["ErrorResV1"]["properties"]["error"]["type"],
        "string"
    );
    let range_v1 = &components["responses"]["RangeNotSatisfiableV1"];
    assert!(range_v1["content"].get("text/plain").is_some());
    assert!(range_v1["headers"].get("Content-Range").is_some());
    let range_v2 = &components["responses"]["RangeNotSatisfiableV2"];
    assert!(range_v2["content"].get("application/json").is_some());
    assert!(range_v2["headers"].get("Content-Range").is_some());

    let download = &root["paths"]["/v2/inbox/{name}/download"]["get"];
    assert!(download["description"]
        .as_str()
        .unwrap()
        .contains("never from sidecar"));
    assert!(download["responses"].get("206").is_some());
    assert!(download["responses"].get("416").is_some());
    let metadata = &root["paths"]["/v2/inbox/{name}/metadata"]["get"]["responses"]["200"]
        ["content"]["application/json"]["schema"]["$ref"];
    assert_eq!(metadata, "#/components/schemas/FileMetadataV2");
    let metadata_schema = &components["schemas"]["FileMetadataV2"];
    let properties = metadata_schema["properties"].as_mapping().unwrap();
    assert!(properties.contains_key("plaintext_size"));
    assert!(properties.contains_key("ciphertext_size"));
    assert!(properties.contains_key("extended"));
    assert!(!properties.contains_key("filesize"));
    assert_eq!(metadata_schema["additionalProperties"], false);
    assert_eq!(
        metadata_schema["properties"]["extended"]["additionalProperties"],
        true
    );
    assert!(metadata_schema["required"]
        .as_sequence()
        .unwrap()
        .iter()
        .any(|value| value.as_str() == Some("extended")));

    let upload = &root["paths"]["/v2/inbox/{name}/upload"]["post"];
    assert!(upload["description"]
        .as_str()
        .unwrap()
        .contains("Exactly one"));
    assert!(upload["responses"].get("413").is_some());

    let encrypted_upload = &root["paths"]["/v2/inbox/{name}/upload-encrypted"]["post"];
    assert!(encrypted_upload["description"]
        .as_str()
        .unwrap()
        .contains("X25519"));
    assert!(encrypted_upload["responses"].get("413").is_some());
    assert_eq!(
        root["paths"]["/v2/inbox/{name}/config"]["get"]["responses"]["200"]["content"]
            ["application/json"]["schema"]["$ref"],
        "#/components/schemas/VaultConfigResponseV2"
    );
    let create_v2 = &components["schemas"]["CreateInboxRequestV2"];
    for field in ["mode", "password", "public_key", "permissions"] {
        assert!(create_v2["properties"].get(field).is_some(), "{field}");
    }

    for operation in [
        &root["paths"]["/v2/inbox"]["post"],
        &root["paths"]["/v2/inbox/{name}/unlock"]["post"],
    ] {
        assert_eq!(
            operation["responses"]["413"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/ErrorResV2"
        );
    }
    for operation in [
        &root["paths"]["/v2/inbox/{name}/metadata"]["get"],
        &root["paths"]["/v2/inbox/{name}/download"]["get"],
    ] {
        assert!(operation["responses"].get("413").is_some());
    }
    for operation in [
        &root["paths"]["/inbox"]["post"],
        &root["paths"]["/inbox/{name}/unlock"]["post"],
    ] {
        let response = &operation["responses"]["400"]["content"];
        assert!(response.get("application/json").is_some());
        assert!(response.get("text/plain").is_some());
        assert!(operation["responses"].get("413").is_some());
    }
}
