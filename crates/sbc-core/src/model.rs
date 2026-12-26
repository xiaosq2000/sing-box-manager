//! Independent subscription and signed artifact views.
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use sbm_config::{ClientNodes, REQUIRED_CLIENT_RULE_TAGS, rule_snapshot_leaf};
use sbm_model::{
    AccountSummary, ArtifactKind, ClientManifest, DirectExceptions, ENVELOPE_VERSION, Envelope,
    ManifestArtifact, NodeSelectionMode, NodeSpec, Protocol, RouteStrategy,
};
use semver::Version;
use serde::Serialize;

/// The interpreter's own release version, including overrides in release and E2E builds.
pub fn build_version() -> &'static str {
    option_env!("SBC_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
}

fn version(raw: &str) -> Result<Version, String> {
    Version::parse(raw).map_err(|_| format!("invalid semantic version {raw:?}"))
}

/// Build metadata does not participate in SemVer precedence.
pub fn compare_semver(a: &str, b: &str) -> Result<Ordering, String> {
    Ok(version(a)?.cmp_precedence(&version(b)?))
}

pub fn check_minimum_sbc_version(running: &str, minimum: &str) -> Result<(), String> {
    if compare_semver(running, minimum)
        .map_err(|e| format!("{e}; run `sbc upgrade`"))?
        .is_lt()
    {
        return Err(format!(
            "this subscription requires sbc {minimum} or later (running {running}); run `sbc upgrade`"
        ));
    }
    Ok(())
}

pub fn check_core_rule_compatibility(core: &str, minimum: &str) -> Result<(), String> {
    if compare_semver(core, minimum)?.is_lt() {
        return Err(format!(
            "these rules require sing-box {minimum} or later (selected {core}); run `sbc upgrade`"
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryChangeDecision {
    Upgrade,
    SkipDowngrade,
    UpToDate,
    Repair,
    RejectSameVersionDigestMismatch,
}

impl BinaryChangeDecision {
    /// Both digests must identify the same kind of object (archive or executable).
    pub fn decide(
        installed_version: &str,
        trusted_digest: &str,
        candidate_version: &str,
        candidate_digest: &str,
        intact: bool,
    ) -> Result<Self, String> {
        Ok(
            match compare_semver(candidate_version, installed_version)? {
                Ordering::Greater => Self::Upgrade,
                Ordering::Less => Self::SkipDowngrade,
                Ordering::Equal if !trusted_digest.eq_ignore_ascii_case(candidate_digest) => {
                    Self::RejectSameVersionDigestMismatch
                }
                Ordering::Equal if intact => Self::UpToDate,
                Ordering::Equal => Self::Repair,
            },
        )
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SubscriptionSnapshot {
    pub account: AccountSummary,
    pub nodes: Vec<NodeSpec>,
    pub default_route: RouteStrategy,
    pub default_protocol: Protocol,
    pub default_node: Option<String>,
    pub node_selection_mode: NodeSelectionMode,
    pub direct_exceptions: DirectExceptions,
    pub minimum_sbc_version: String,
}

impl<'a> From<&'a SubscriptionSnapshot> for sbm_config::ClientPolicy<'a> {
    fn from(snapshot: &'a SubscriptionSnapshot) -> Self {
        Self {
            nodes: &snapshot.nodes,
            default_node: snapshot.default_node.as_deref(),
            node_selection_mode: snapshot.node_selection_mode,
            default_protocol: snapshot.default_protocol,
            default_route: snapshot.default_route,
            direct_exceptions: &snapshot.direct_exceptions,
        }
    }
}

impl SubscriptionSnapshot {
    pub fn from_envelope(env: &Envelope, running_sbc_version: &str) -> Result<Self, String> {
        if env.version != ENVELOPE_VERSION {
            return Err(format!(
                "unsupported envelope version {}; run `sbc upgrade`",
                env.version
            ));
        }
        let minimum = &env.release.minimum_sbc_version;
        check_minimum_sbc_version(running_sbc_version, minimum)?;
        ClientNodes::desktop(env).map_err(|e| format!("{e}; run `sbc upgrade`"))?;
        if env
            .nodes
            .iter()
            .any(|node| node.protocols.enabled_protocols().is_empty())
        {
            return Err("subscription node has no supported protocol; run `sbc upgrade`".into());
        }
        // Presentation metadata belongs only in the cached wire envelope.
        let mut nodes = env.nodes.clone();
        for node in &mut nodes {
            node.note = None;
        }
        let routing = &env.routing;
        Ok(Self {
            account: env.account.clone(),
            nodes,
            default_route: routing.default_route,
            default_protocol: routing.default_protocol,
            default_node: routing.default_node.clone(),
            node_selection_mode: routing.node_selection_mode,
            direct_exceptions: routing.direct_exceptions.clone(),
            minimum_sbc_version: minimum.clone(),
        })
    }

    /// For hashing only: includes endpoint credentials, but not the interpreter floor.
    pub fn runtime_fingerprint_fields(&self) -> impl Serialize + '_ {
        (
            &self.account,
            &self.nodes,
            self.default_route,
            self.default_protocol,
            &self.default_node,
            self.node_selection_mode,
            &self.direct_exceptions,
        )
    }
}

/// Constructed only after signature, schema, path and digest validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactCatalog {
    pub sbc_version: String,
    pub sing_box_version: String,
    pub minimum_sing_box_version: String,
    artifacts: Vec<ManifestArtifact>,
}

impl ArtifactCatalog {
    pub(crate) fn from_verified(manifest: ClientManifest) -> Result<Self, String> {
        version(&manifest.sbc_version)?;
        version(&manifest.sing_box_version)?;
        version(&manifest.minimum_sing_box_version)?;
        let mut binaries = std::collections::HashSet::new();
        for art in &manifest.artifacts {
            if art.kind != ArtifactKind::RuleSet {
                let platform = art
                    .platform
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or("binary missing platform")?;
                if !binaries.insert((art.kind, platform.to_ascii_lowercase())) {
                    return Err(format!("duplicate {:?} binary for {platform}", art.kind));
                }
            }
        }
        Ok(Self {
            sbc_version: manifest.sbc_version,
            sing_box_version: manifest.sing_box_version,
            minimum_sing_box_version: manifest.minimum_sing_box_version,
            artifacts: manifest.artifacts,
        })
    }

    pub(crate) fn artifact(&self, path: &str) -> Option<&ManifestArtifact> {
        self.artifacts.iter().find(|art| art.path == path)
    }

    fn binary(&self, kind: ArtifactKind, platform: &str) -> Option<&ManifestArtifact> {
        self.artifacts
            .iter()
            .find(|a| a.kind == kind && a.platform.as_deref() == Some(platform))
    }

    pub fn sbc_archive(&self, platform: &str) -> Option<&ManifestArtifact> {
        self.binary(ArtifactKind::Sbc, platform)
    }

    pub fn sing_box_archive(&self, platform: &str) -> Option<&ManifestArtifact> {
        self.binary(ArtifactKind::SingBox, platform)
    }

    /// Select by exact logical tag, never by a subscription-supplied filename.
    pub fn resolve_required_rules(&self) -> Result<BTreeMap<String, ManifestArtifact>, String> {
        let mut roles = BTreeMap::new();
        let mut tags = BTreeSet::new();
        let mut leaves = BTreeSet::new();
        for art in self
            .artifacts
            .iter()
            .filter(|a| a.kind == ArtifactKind::RuleSet)
        {
            let tag = art
                .tag
                .as_deref()
                .filter(|t| !t.is_empty())
                .ok_or("missing rule role")?;
            let leaf = rule_snapshot_leaf(&art.path).map_err(|e| e.to_string())?;
            if art.platform.is_some()
                || !tags.insert(tag.to_ascii_lowercase())
                || !leaves.insert(leaf.to_ascii_lowercase())
            {
                return Err(format!("ambiguous or duplicate rule mapping for {tag}"));
            }
            if REQUIRED_CLIENT_RULE_TAGS.contains(&tag) {
                roles.insert(tag.to_owned(), art.clone());
            }
        }
        for tag in REQUIRED_CLIENT_RULE_TAGS {
            if !roles.contains_key(tag) {
                return Err(format!("required rule {tag} missing from signed manifest"));
            }
        }
        Ok(roles)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_precedence_and_interpreter_floors() {
        for pair in [
            "0.5.0-alpha",
            "0.5.0-alpha.2",
            "0.5.0-alpha.10",
            "0.5.0-alpha.x",
            "0.5.0-rc.1",
            "0.5.0",
            "0.5.1",
        ]
        .windows(2)
        {
            assert!(compare_semver(pair[0], pair[1]).unwrap().is_lt());
            assert!(
                check_minimum_sbc_version(pair[0], pair[1])
                    .unwrap_err()
                    .contains("sbc upgrade")
            );
            assert!(check_core_rule_compatibility(pair[0], pair[1]).is_err());
            assert!(check_core_rule_compatibility(pair[1], pair[0]).is_ok());
        }
        for bad in [
            "v1.0.0",
            "1.0",
            " 1.0.0",
            "01.0.0",
            "1.0.0-01",
            "1.0.0-a..b",
            "1.0.0+a+b",
            "1.0.0-rc_1",
            "1.0.0+",
        ] {
            assert!(compare_semver(bad, "1.0.0").is_err(), "{bad}");
            assert!(compare_semver("1.0.0", bad).is_err(), "{bad}");
        }
        assert_eq!(
            compare_semver("1.0.0-rc.1+one", "1.0.0-rc.1+two"),
            Ok(Ordering::Equal)
        );
        assert_eq!(
            compare_semver("1.0.0+001", "1.0.0+002"),
            Ok(Ordering::Equal)
        );
    }

    #[test]
    fn direction_is_by_version_but_repair_requires_a_trusted_identity() {
        use BinaryChangeDecision::*;
        for (candidate, digest, intact, expected) in [
            ("0.5.1", "bb", true, Upgrade),
            ("0.5.0-rc.1", "aa", false, SkipDowngrade),
            ("0.5.0", "AA", true, UpToDate),
            ("0.5.0", "aa", false, Repair),
            ("0.5.0+other", "bb", true, RejectSameVersionDigestMismatch),
            ("0.5.0", "bb", false, RejectSameVersionDigestMismatch),
        ] {
            assert_eq!(
                BinaryChangeDecision::decide(
                    "0.5.0",
                    &"aa".repeat(32),
                    candidate,
                    &digest.repeat(32),
                    intact
                ),
                Ok(expected)
            );
        }
    }
}
