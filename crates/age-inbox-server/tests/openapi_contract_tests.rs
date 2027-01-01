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

fn router_paths() -> HashSet<String> {
    let source =
        std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/api/mod.rs"))
            .unwrap();
    let mut paths = HashSet::new();
    let mut rest = source.as_str();
    while let Some(index) = rest.find(".route(") {
        rest = &rest[index + ".route(".len()..];
        let rest_trimmed = rest.trim_start();
        let rest_after_quote = rest_trimmed.strip_prefix('"').expect("route path literal");
        let end = rest_after_quote.find('"').expect("closing route quote");
        let path = rest_after_quote[..end].replace("{*path}", "{path}");
        paths.insert(path);
        rest = &rest_after_quote[end + 1..];
    }
    paths
}

#[test]
fn openapi_paths_methods_and_refs_match_the_router_contract() {
    let root = spec();
    assert_eq!(root["openapi"], "3.1.1");
    assert_eq!(root["info"]["version"], "2.0.0");

    let mut refs = Vec::new();
    collect_refs(&root, &mut refs);
    assert!(!refs.is_empty());
    for reference in refs {
        let _ = resolve(&root, reference);
    }

    let paths = root["paths"].as_mapping().expect("paths mapping");
    let documented: HashSet<String> = paths
        .keys()
        .map(|key| key.as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        documented,
        router_paths(),
        "OpenAPI and Axum paths diverged"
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
        "unlockVaultV2",
        "lockVaultV2",
        "listFilesV2",
        "downloadFileV2",
        "getFileMetadataV2",
        "deleteFileV2",
        "listFilesRawV2",
        "downloadFileRawV2",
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
                if operation_id == "uploadFileV2" {
                    let path_param = resolved.iter().find(|parameter| {
                        parameter["in"] == "query" && parameter["name"] == "path"
                    });
                    assert!(
                        path_param.is_some_and(|parameter| parameter["required"] == false),
                        "uploadFileV2 path query parameter must be optional"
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
}
