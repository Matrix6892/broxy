use super::process::{Result, cargo, cargo_with_target, checked};
use crate::domain::dag::PackageNode;
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    time::Instant,
};

#[derive(Deserialize)]
struct RawWorkspace {
    packages: Vec<RawPackage>,
    workspace_members: BTreeSet<String>,
}
#[derive(Deserialize)]
struct RawPackage {
    id: String,
    name: String,
    manifest_path: PathBuf,
    targets: Vec<RawTarget>,
    dependencies: Vec<RawDep>,
}
#[derive(Deserialize)]
struct RawTarget {
    name: String,
    kind: Vec<String>,
}
#[derive(Deserialize)]
struct RawDep {
    name: String,
    path: Option<PathBuf>,
}

pub struct PkgMeta {
    pub name: String,
    pub manifest_dir: PathBuf,
    pub rel_dir: String,
    pub src_dir: PathBuf,
    pub local_deps: Vec<String>,
}

pub struct WorkspaceGraph {
    pub members: BTreeSet<String>,
    pub packages: BTreeMap<String, PkgMeta>,
    pub pkg_by_id: BTreeMap<String, String>,
    pub all_test_targets: BTreeSet<(String, String)>,
}

impl WorkspaceGraph {
    pub fn load(root: &Path, target_dir: &Path) -> Result<Self> {
        let metadata = checked(
            cargo(root, target_dir, "metadata").args(["--format-version", "1", "--no-deps"]),
        )?;
        let raw: RawWorkspace = serde_json::from_slice(&metadata.stdout)?;
        let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let mut packages = BTreeMap::new();
        let mut pkg_by_id = BTreeMap::new();
        let mut all_test_targets = BTreeSet::new();

        for pkg in raw.packages {
            if !raw.workspace_members.contains(&pkg.id) {
                continue;
            }
            let manifest_dir = pkg
                .manifest_path
                .parent()
                .ok_or("missing package manifest parent")?
                .to_path_buf();
            let rel_dir = manifest_dir
                .strip_prefix(root)
                .or_else(|_| manifest_dir.strip_prefix(&canon_root))
                .unwrap_or(&manifest_dir)
                .to_string_lossy()
                .replace('\\', "/");
            let src_dir = manifest_dir.join("src");
            for t in pkg.targets {
                if t.kind.iter().any(|k| k == "test") {
                    all_test_targets.insert((pkg.name.clone(), t.name));
                }
            }
            let local_deps = pkg
                .dependencies
                .into_iter()
                .filter(|d| d.path.is_some())
                .map(|d| d.name)
                .collect();
            pkg_by_id.insert(pkg.id, pkg.name.clone());
            packages.insert(
                pkg.name.clone(),
                PkgMeta {
                    name: pkg.name,
                    manifest_dir,
                    rel_dir,
                    src_dir,
                    local_deps,
                },
            );
        }

        Ok(Self {
            members: raw.workspace_members,
            packages,
            pkg_by_id,
            all_test_targets,
        })
    }

    pub fn dag_nodes(&self) -> Vec<PackageNode> {
        self.packages
            .values()
            .map(|p| PackageNode {
                name: p.name.clone(),
                manifest_rel_dir: p.rel_dir.clone(),
                local_deps: p.local_deps.clone(),
            })
            .collect()
    }

    pub fn member_srcs(&self, scope: Option<&BTreeSet<String>>) -> Vec<PathBuf> {
        self.packages
            .values()
            .filter(|p| scope.is_none_or(|s| s.contains(&p.name)))
            .map(|p| p.src_dir.clone())
            .collect()
    }
}

#[derive(Clone)]
pub struct UnitBin {
    pub package: String,
    pub target: String,
    pub exe: PathBuf,
    pub pkg_dir: PathBuf,
}

pub struct CompiledSuite {
    pub integration_bins: BTreeMap<(String, String), PathBuf>,
    pub bin_test_bins: BTreeMap<(String, String), PathBuf>,
    pub unit_bins: Vec<UnitBin>,
    pub build_elapsed_ms: u128,
}

impl CompiledSuite {
    pub fn build(
        root: &Path,
        target_dir: &Path,
        graph: &WorkspaceGraph,
        scope: Option<&BTreeSet<String>>,
        linker_flag: Option<&str>,
    ) -> Result<Self> {
        let start = Instant::now();
        let mut integration_bins = BTreeMap::new();
        let mut bin_test_bins = BTreeMap::new();
        let mut unit_map: BTreeMap<(String, String, String), UnitBin> = BTreeMap::new();

        if let Some(pkgs) = scope
            && pkgs.is_empty()
        {
            return Ok(Self {
                integration_bins,
                bin_test_bins,
                unit_bins: Vec::new(),
                build_elapsed_ms: 0,
            });
        }

        let mut cmd = cargo_with_target(root, target_dir, "test", linker_flag);
        cmd.args(["--no-run", "--all-targets", "--message-format=json"]);
        match scope {
            None => {
                cmd.arg("--workspace");
            }
            Some(pkgs) => {
                for p in pkgs {
                    cmd.args(["-p", p]);
                }
            }
        }
        let out = checked(&mut cmd)?;
        parse_artifacts(
            &out.stdout,
            graph,
            &mut integration_bins,
            &mut bin_test_bins,
            &mut unit_map,
        )?;

        let build_exp = scope.is_none_or(|s| s.contains("broxy-exp"))
            && graph.packages.contains_key("broxy-exp");
        if build_exp {
            let mut exp_cmd = cargo_with_target(root, target_dir, "test", linker_flag);
            exp_cmd.args([
                "--no-run",
                "-p",
                "broxy-exp",
                "--all-features",
                "--all-targets",
                "--message-format=json",
            ]);
            let exp_out = checked(&mut exp_cmd)?;
            parse_artifacts(
                &exp_out.stdout,
                graph,
                &mut integration_bins,
                &mut bin_test_bins,
                &mut unit_map,
            )?;
        }

        Ok(Self {
            integration_bins,
            bin_test_bins,
            unit_bins: unit_map.into_values().collect(),
            build_elapsed_ms: start.elapsed().as_millis(),
        })
    }
}

fn parse_artifacts(
    stdout: &[u8],
    graph: &WorkspaceGraph,
    integration_bins: &mut BTreeMap<(String, String), PathBuf>,
    bin_test_bins: &mut BTreeMap<(String, String), PathBuf>,
    unit_map: &mut BTreeMap<(String, String, String), UnitBin>,
) -> Result<()> {
    for line in std::str::from_utf8(stdout)?
        .lines()
        .filter(|l| l.starts_with('{'))
    {
        let row: Value = serde_json::from_str(line)?;
        if row.get("reason").and_then(Value::as_str) != Some("compiler-artifact") {
            continue;
        }
        let Some(pkg_id) = row.get("package_id").and_then(Value::as_str) else {
            continue;
        };
        let Some(pkg_name) = graph.pkg_by_id.get(pkg_id) else {
            continue;
        };
        let Some(pkg_meta) = graph.packages.get(pkg_name) else {
            continue;
        };
        let Some(exe) = row.get("executable").and_then(Value::as_str) else {
            continue;
        };
        let is_test_profile = row
            .pointer("/profile/test")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !is_test_profile {
            continue;
        }
        let Some(target_name) = row.pointer("/target/name").and_then(Value::as_str) else {
            continue;
        };
        let Some(kinds) = row.pointer("/target/kind").and_then(Value::as_array) else {
            continue;
        };
        let exe_path = PathBuf::from(exe);
        let is_integration = kinds.iter().any(|k| k.as_str() == Some("test"));
        let is_lib = kinds
            .iter()
            .any(|k| matches!(k.as_str(), Some("lib" | "rlib" | "proc-macro")));
        let is_bin = kinds.iter().any(|k| k.as_str() == Some("bin"));

        if is_integration {
            integration_bins.insert((pkg_name.clone(), target_name.to_owned()), exe_path);
        } else if is_lib || is_bin {
            let kind_tag = if is_lib { "lib" } else { "bin" };
            if is_bin {
                bin_test_bins.insert((pkg_name.clone(), target_name.to_owned()), exe_path.clone());
            }
            unit_map.insert(
                (pkg_name.clone(), kind_tag.to_owned(), target_name.to_owned()),
                UnitBin {
                    package: pkg_name.clone(),
                    target: target_name.to_owned(),
                    exe: exe_path,
                    pkg_dir: pkg_meta.manifest_dir.clone(),
                },
            );
        }
    }
    Ok(())
}
