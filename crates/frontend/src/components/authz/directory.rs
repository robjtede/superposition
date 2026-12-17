use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::json;
use superposition_types::api::authz::casbin::{
    CasbinRule, Collective, CollectiveKind, Link, PolicyDimension,
};

use crate::api::casbin::AuthzScope;

fn dimension_label(dimension: PolicyDimension) -> String {
    match dimension {
        PolicyDimension::All => "*".to_string(),
        PolicyDimension::AnyValue { dimension } => format!("{} = any_value", *dimension),
        PolicyDimension::Exact { dimension, value } => {
            format!("{} = {}", *dimension, json!(value))
        }
        PolicyDimension::Pattern { dimension, pattern } => {
            format!("{} ~ {}", *dimension, *pattern)
        }
        PolicyDimension::Unrecognized { raw } => raw,
    }
}

/// Shows a placeholder in previews while an input is blank.
pub(super) fn or_blank(value: &str, fallback: &str) -> String {
    match value.trim() {
        "" => fallback,
        value => value,
    }
    .to_string()
}

pub(super) trait RuleView {
    fn sentence(&self) -> String;
    fn inherited_from(&self, scope: &AuthzScope) -> Option<&'static str>;
}

impl RuleView for CasbinRule {
    fn sentence(&self) -> String {
        match self {
            Self::Link(link) => {
                format!("{} has the {} role", role_label(&link.user), link.role)
            }
            Self::Policy(p) => {
                policy_head(&p.sub, &p.act, &p.obj)
                    + &join_where(&where_clauses(&p.attr, &p.dimension))
            }
        }
    }

    fn inherited_from(&self, scope: &AuthzScope) -> Option<&'static str> {
        inherited_from(self.domain(), scope)
    }
}

pub(super) fn inherited_from(domain: &str, scope: &AuthzScope) -> Option<&'static str> {
    if domain == scope.to_string() {
        None
    } else if domain == "*" {
        Some("from global")
    } else if domain.ends_with("_*") {
        Some("from organisation")
    } else {
        Some("from another scope")
    }
}

pub(super) fn policy_head(sub: &str, act: &str, obj: &str) -> String {
    let who = if sub == "*" { "Everyone" } else { sub };
    let what = match (act, obj) {
        ("*", "*") => "do anything on everything".to_string(),
        ("*", obj) => format!("do anything on {obj}"),
        (act, "*") => format!("{act} everything"),
        (act, obj) => format!("{act} {obj}"),
    };
    format!("{who} can {what}")
}

pub(super) fn where_clauses(attr: &str, dimension: &PolicyDimension) -> Vec<String> {
    let mut clauses = Vec::new();
    if !matches!(attr, "" | "*") {
        clauses.push(format!("key matches {attr}"));
    }
    if *dimension != PolicyDimension::All {
        clauses.push(dimension_label(dimension.clone()));
    }
    clauses
}

fn join_where(clauses: &[String]) -> String {
    if clauses.is_empty() {
        String::new()
    } else {
        format!(" where {}", clauses.join(" and "))
    }
}

pub(super) fn scope_label(scope: &AuthzScope) -> String {
    match scope {
        AuthzScope::Admin => "every organisation and workspace".to_string(),
        AuthzScope::Org(org) => format!("all workspaces of {org}"),
        AuthzScope::Workspace(org, workspace) => format!("{org} / {workspace}"),
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct Directory {
    pub(super) rules: Vec<CasbinRule>,
    pub(super) collectives: Vec<Collective>,
}

impl Directory {
    pub(super) fn kind(&self, name: &str) -> Option<CollectiveKind> {
        self.collectives
            .iter()
            .find(|c| c.name == name)
            .map(|c| c.kind)
    }

    pub(super) fn of_kind(&self, kind: CollectiveKind) -> Vec<Collective> {
        self.collectives
            .iter()
            .filter(|c| c.kind == kind)
            .cloned()
            .collect()
    }

    /// Names assigned like a group or role that have no definition yet.
    pub(super) fn undefined(&self) -> BTreeSet<String> {
        self.rules
            .iter()
            .filter_map(|r| match r {
                CasbinRule::Link(Link { role, .. }) if self.kind(role).is_none() => {
                    Some(role.clone())
                }
                _ => None,
            })
            .collect()
    }

    pub(super) fn people(&self) -> BTreeSet<String> {
        let undefined = self.undefined();
        self.rules
            .iter()
            .map(|r| r.holder().to_string())
            .filter(|name| self.kind(name).is_none() && !undefined.contains(name))
            .collect()
    }

    pub(super) fn links_from(&self, name: &str) -> Vec<CasbinRule> {
        self.rules
            .iter()
            .filter(|r| matches!(r, CasbinRule::Link(Link { user, .. }) if user == name))
            .cloned()
            .collect()
    }

    pub(super) fn links_to(&self, name: &str) -> Vec<CasbinRule> {
        self.rules
            .iter()
            .filter(|r| matches!(r, CasbinRule::Link(Link { role, .. }) if role == name))
            .cloned()
            .collect()
    }

    pub(super) fn policies_of(&self, subjects: &BTreeSet<String>) -> Vec<CasbinRule> {
        self.rules
            .iter()
            .filter(|r| matches!(r, CasbinRule::Policy(p) if subjects.contains(&p.sub)))
            .cloned()
            .collect()
    }

    pub(super) fn reachable(&self, start: &[&str]) -> BTreeSet<String> {
        let mut found = start.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        loop {
            let before = found.len();
            for rule in &self.rules {
                if let CasbinRule::Link(Link { user, role, .. }) = rule
                    && found.contains(user)
                {
                    found.insert(role.clone());
                }
            }
            if found.len() == before {
                return found;
            }
        }
    }

    /// Groups and roles a person gets through a group or through Everyone, labelled with the source.
    pub(super) fn inherited(&self, name: &str) -> BTreeSet<String> {
        let direct = self
            .links_from(name)
            .iter()
            .map(|r| r.target().to_string())
            .collect::<BTreeSet<_>>();
        let direct = &direct;
        direct
            .iter()
            .map(String::as_str)
            .chain(["*"])
            .flat_map(|source| {
                self.reachable(&[source])
                    .into_iter()
                    .filter(move |r| r != source && r != "*" && !direct.contains(r))
                    .map(move |r| format!("{r} via {}", role_label(source)))
            })
            .collect()
    }

    pub(super) fn mentions(&self, name: &str, term: &str) -> bool {
        role_label(name).to_lowercase().contains(term)
            || self
                .rules
                .iter()
                .any(|r| r.mentions(name) && r.sentence().to_lowercase().contains(term))
    }
}

pub(super) fn role_label(role: &str) -> &str {
    if role == "*" { "Everyone" } else { role }
}
