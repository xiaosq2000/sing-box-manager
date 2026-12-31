//! Workspace crate dependency DAG and source-policy enforcement tests.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

const FORBIDDEN_WORKSPACE_WIDE: &[&str] = &[
    "aws-lc-rs",
    "aws-lc-sys",
    "core-foundation-sys",
    "native-tls",
    "openssl-sys",
    "rustls-native-certs",
    "rustls-platform-verifier",
    "security-framework-sys",
    "system-configuration",
];

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn load_metadata() -> Value {
    let output = Command::new("cargo")
        .current_dir(workspace_root())
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--all-features",
        ])
        .output()
        .expect("run cargo metadata");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("parse cargo metadata JSON")
}

fn transitive_package_names(metadata: &Value, root_pkg_name: &str) -> BTreeSet<String> {
    let packages = metadata["packages"].as_array().expect("packages array");
    let mut id_to_name = BTreeMap::new();
    let mut root_id = None;
    for pkg in packages {
        let id = pkg["id"].as_str().expect("pkg id").to_string();
        let name = pkg["name"].as_str().expect("pkg name").to_string();
        if name == root_pkg_name {
            root_id = Some(id.clone());
        }
        id_to_name.insert(id, name);
    }
    let root_id = root_id.unwrap_or_else(|| panic!("workspace crate {root_pkg_name} not found"));

    let nodes = metadata["resolve"]["nodes"]
        .as_array()
        .expect("resolve.nodes array");
    let mut edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for node in nodes {
        let id = node["id"].as_str().expect("node id").to_string();
        let deps = node["deps"]
            .as_array()
            .expect("node deps")
            .iter()
            .filter_map(|dep| dep["pkg"].as_str().map(str::to_string))
            .collect();
        edges.insert(id, deps);
    }

    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(root_id.clone());
    while let Some(current) = queue.pop_front() {
        if let Some(children) = edges.get(&current) {
            for child in children {
                if visited.insert(child.clone()) {
                    queue.push_back(child.clone());
                }
            }
        }
    }

    visited
        .into_iter()
        .filter_map(|id| id_to_name.get(&id).cloned())
        .collect()
}

#[test]
fn workspace_crate_dag_matches_architecture_plan() {
    let metadata = load_metadata();
    let workspace_members: BTreeSet<String> = metadata["workspace_members"]
        .as_array()
        .expect("workspace_members")
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();

    let packages = metadata["packages"].as_array().expect("packages");
    let workspace_names: BTreeSet<String> = packages
        .iter()
        .filter(|pkg| workspace_members.contains(pkg["id"].as_str().unwrap_or("")))
        .map(|pkg| pkg["name"].as_str().expect("name").to_string())
        .collect();

    let allowed_internal: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::from([
        ("sbm-model", BTreeSet::new()),
        ("sbm-crypto", BTreeSet::from(["sbm-model"])),
        ("sbm-config", BTreeSet::from(["sbm-model"])),
        ("sbm-ui", BTreeSet::new()),
        ("sbm-web", BTreeSet::from(["sbm-model"])),
        (
            "sbc-core",
            BTreeSet::from(["sbm-model", "sbm-crypto", "sbm-config"]),
        ),
        (
            "sbc-platform",
            BTreeSet::from(["sbm-model", "sbm-config", "sbc-core"]),
        ),
        (
            "sbc",
            BTreeSet::from([
                "sbm-model",
                "sbm-crypto",
                "sbm-config",
                "sbm-ui",
                "sbc-core",
                "sbc-platform",
            ]),
        ),
        (
            "sbm",
            BTreeSet::from(["sbm-model", "sbm-crypto", "sbm-config", "sbm-ui", "sbm-web"]),
        ),
        ("xtask", BTreeSet::from(["sbm-crypto"])),
    ]);

    let expected_names: BTreeSet<String> = allowed_internal
        .keys()
        .map(|name| (*name).to_string())
        .collect();
    assert_eq!(
        workspace_names, expected_names,
        "workspace crate topology drifted from expected 10-crate DAG"
    );

    for pkg in packages {
        let name = pkg["name"].as_str().expect("name");
        let Some(allowed) = allowed_internal.get(name) else {
            continue;
        };
        let deps = pkg["dependencies"].as_array().expect("dependencies");
        for dep in deps {
            let dep_name = dep["name"].as_str().expect("dep name");
            // Inspect declared dependencies across all targets and kinds, not transitive ones.
            assert!(
                name != "sbc-core"
                    || !matches!(dep_name, "windows-sys" | "rustix" | "windows" | "zbus"),
                "sbc-core must not depend directly on {dep_name}"
            );
            // reqwest brings its HTTP transport transitively; only TLS test fixtures use tokio-rustls.
            if name == "sbc-core" {
                assert!(
                    !matches!(
                        dep_name,
                        "hyper" | "hyper-util" | "http-body-util" | "bytes"
                    ),
                    "sbc-core must not depend directly on {dep_name}"
                );
                assert!(
                    dep_name != "tokio-rustls" || dep["kind"].as_str() == Some("dev"),
                    "sbc-core may only depend on tokio-rustls as a dev-dependency"
                );
            }
            if workspace_names.contains(dep_name) {
                assert!(
                    allowed.contains(dep_name),
                    "crate `{name}` must not depend on workspace crate `{dep_name}`"
                );
            }
        }
    }
}

#[test]
fn forbidden_external_dependencies_are_absent() {
    let metadata = load_metadata();
    // Metadata unifies weak optional features even for disabled edges (e.g.
    // instant-acme's optional hyper-rustls transport). Check what Cargo actually
    // enables across all targets, including build and dev dependencies.
    let tree = Command::new("cargo")
        .current_dir(workspace_root())
        .args([
            "tree",
            "--locked",
            "--workspace",
            "--all-features",
            "--target",
            "all",
            "--prefix",
            "none",
            "--color",
            "never",
        ])
        .output()
        .expect("run cargo tree");
    assert!(
        tree.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&tree.stderr)
    );
    let tree = String::from_utf8(tree.stdout).expect("cargo tree output");
    let all_names: BTreeSet<_> = tree
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert!(all_names.contains("sbm"));

    for banned in FORBIDDEN_WORKSPACE_WIDE {
        assert!(
            !all_names.contains(banned),
            "forbidden crate `{banned}` found in Cargo dependency graph"
        );
    }

    let per_crate_bans: &[(&str, &[&str])] = &[
        (
            "sbm-model",
            &[
                "tokio",
                "clap",
                "ratatui",
                "crossterm",
                "hyper",
                "windows-sys",
                "rustix",
                "reqwest",
                "instant-acme",
                "axum",
                "rusqlite",
                "ring",
            ],
        ),
        (
            "sbm-crypto",
            &["ring", "cc", "tokio", "hyper", "rusqlite", "instant-acme"],
        ),
        (
            "sbm-config",
            &[
                "tokio",
                "hyper",
                "reqwest",
                "instant-acme",
                "windows-sys",
                "rustix",
                "rusqlite",
            ],
        ),
        (
            "sbm-ui",
            &[
                "tokio",
                "hyper",
                "reqwest",
                "instant-acme",
                "axum",
                "rusqlite",
            ],
        ),
        (
            "sbm-web",
            &[
                "tokio",
                "hyper",
                "reqwest",
                "instant-acme",
                "axum",
                "rusqlite",
            ],
        ),
        (
            "sbc-core",
            &[
                "windows",
                "zbus",
                "clap",
                "ratatui",
                "axum",
                "rusqlite",
                "instant-acme",
            ],
        ),
        (
            "sbc-platform",
            &["clap", "ratatui", "axum", "rusqlite", "instant-acme"],
        ),
        ("sbc", &["axum", "rusqlite", "instant-acme"]),
    ];

    for (crate_name, banned_list) in per_crate_bans {
        let transitive = transitive_package_names(&metadata, crate_name);
        for banned in *banned_list {
            assert!(
                !transitive.contains(*banned),
                "crate `{crate_name}` transitively depends on forbidden crate `{banned}`"
            );
        }
    }
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn rust_sources_contain_no_hardcoded_operator_home_paths() {
    let root = workspace_root();
    let mut files = Vec::new();
    collect_rs_files(&root.join("crates"), &mut files);
    collect_rs_files(&root.join("xtask"), &mut files);

    // Split needle so this policy test itself does not self-match.
    let forbidden_prefix = concat!("/", "home/");
    for path in files {
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
        assert!(
            !text.contains(forbidden_prefix),
            "hardcoded operator home path found in {}",
            path.display()
        );
    }
}
