//! Locality, bridge-hop and Zone-of-Influence collision commands.

use super::{parse_flags, ListFlags};
use crate::registry::AgentRegistryV2;
use crate::roster::now_unix_ms;
use crate::types::{
    BridgeHopClaim, BridgeWitnessGraph, CollisionScope, LocalityScope, ZoneOfInfluence,
};

pub(super) const LOCALITY_USAGE: &str = "\
Locality commands:
  locality <id>
  localities [--home H] [paging]
  collisions --threshold-bp BP [--home H] [--now-ms MS] [paging]
                                         (Zone-of-Influence overlap >= BP basis points)
  bind-home <id> <home_neighborhood_id> [--now-ms MS]
  set-zone <id> --zone-json JSON | --clear [--now-ms MS]
  home-reads <id> <count> [--batch-id ID] [--now-ms MS]
  record-hop <id> --graph-namespace NS --graph-index IDX --membership-predicate P --hop-json JSON
";

/// Whether `cmd` is a locality command handled by [`run`].
pub(super) fn handles(cmd: &str) -> bool {
    matches!(
        cmd,
        "locality"
            | "localities"
            | "collisions"
            | "bind-home"
            | "set-zone"
            | "home-reads"
            | "record-hop"
    )
}

fn to_json(value: impl serde::Serialize) -> Result<serde_json::Value, String> {
    serde_json::to_value(value).map_err(|e| e.to_string())
}

fn now_ms(flags: &ListFlags) -> Result<u64, String> {
    flags.value("--now-ms").map_or(Ok(now_unix_ms()), |v| {
        v.parse().map_err(|_| "invalid --now-ms".to_owned())
    })
}

fn required<'a>(flags: &'a ListFlags, flag: &str) -> Result<&'a str, String> {
    flags
        .value(flag)
        .ok_or_else(|| format!("{flag} is required"))
}

fn positional<'a>(tail: &'a [String], count: usize, usage: &str) -> Result<&'a [String], String> {
    if tail.len() < count || tail[..count].iter().any(|a| a.starts_with("--")) {
        return Err(format!("usage: {usage}"));
    }
    Ok(&tail[..count])
}

pub(super) async fn run(
    reg: &AgentRegistryV2,
    cmd: &str,
    tail: &[String],
) -> Result<serde_json::Value, String> {
    match cmd {
        "locality" => {
            let [id] = positional(tail, 1, "locality <id>")? else {
                unreachable!()
            };
            to_json(reg.locality(id).await.map_err(|e| e.to_string())?)
        }
        "localities" => {
            let flags = parse_flags(tail, &["--home"])?;
            let scope = flags
                .value("--home")
                .map_or(LocalityScope::All, |h| LocalityScope::Home(h.to_owned()));
            let page = if flags.all {
                reg.collect_localities(&scope).await
            } else {
                reg.locality_page(&scope, flags.cursor.as_ref(), flags.limit)
                    .await
            };
            to_json(page.map_err(|e| e.to_string())?)
        }
        "collisions" => {
            let flags = parse_flags(tail, &["--threshold-bp", "--home", "--now-ms"])?;
            let threshold_bp = required(&flags, "--threshold-bp")?
                .parse()
                .map_err(|_| "invalid --threshold-bp")?;
            let scope = CollisionScope {
                home_neighborhood_id: flags.value("--home").map(str::to_owned),
                threshold_bp,
            };
            let now = now_ms(&flags)?;
            let page = if flags.all {
                reg.collect_collision_advisories(&scope, now).await
            } else {
                reg.collision_advisories(&scope, flags.cursor.as_ref(), flags.limit, now)
                    .await
            };
            to_json(page.map_err(|e| e.to_string())?)
        }
        _ => write(reg, cmd, tail).await,
    }
}

async fn write(
    reg: &AgentRegistryV2,
    cmd: &str,
    tail: &[String],
) -> Result<serde_json::Value, String> {
    let result = match cmd {
        "bind-home" => {
            let [id, home] = positional(tail, 2, "bind-home <id> <home>")? else {
                unreachable!()
            };
            let flags = parse_flags(&tail[2..], &["--now-ms"])?;
            reg.bind_home_neighborhood(id, home, now_ms(&flags)?).await
        }
        "set-zone" => {
            let [id] = positional(tail, 1, "set-zone <id> --zone-json JSON | --clear")? else {
                unreachable!()
            };
            let rest: Vec<String> = tail[1..]
                .iter()
                .filter(|a| *a != "--clear")
                .cloned()
                .collect();
            let clear = rest.len() != tail.len() - 1;
            let flags = parse_flags(&rest, &["--zone-json", "--now-ms"])?;
            let zone = match (clear, flags.value("--zone-json")) {
                (true, None) => None,
                (false, Some(raw)) => Some(
                    serde_json::from_str::<ZoneOfInfluence>(raw)
                        .map_err(|e| format!("invalid --zone-json: {e}"))?,
                ),
                _ => return Err("set-zone takes exactly one of --zone-json or --clear".to_owned()),
            };
            reg.set_zone_of_influence(id, zone, now_ms(&flags)?).await
        }
        "home-reads" => {
            let [id, count] = positional(tail, 2, "home-reads <id> <count>")? else {
                unreachable!()
            };
            let count = count.parse().map_err(|_| "invalid read count")?;
            let flags = parse_flags(&tail[2..], &["--batch-id", "--now-ms"])?;
            let now = now_ms(&flags)?;
            if let Some(batch_id) = flags.value("--batch-id") {
                reg.record_home_reads_idempotent(id, batch_id, count, now)
                    .await
            } else {
                reg.record_home_reads(id, count, now).await
            }
        }
        "record-hop" => {
            let [id] = positional(tail, 1, "record-hop <id> [witness options]")? else {
                unreachable!()
            };
            let flags = parse_flags(
                &tail[1..],
                &[
                    "--graph-namespace",
                    "--graph-index",
                    "--membership-predicate",
                    "--hop-json",
                ],
            )?;
            let graph = BridgeWitnessGraph::new(
                required(&flags, "--graph-namespace")?,
                required(&flags, "--graph-index")?,
                required(&flags, "--membership-predicate")?,
            );
            let claim: BridgeHopClaim = serde_json::from_str(required(&flags, "--hop-json")?)
                .map_err(|e| format!("invalid --hop-json: {e}"))?;
            reg.record_bridge_hop(id, &graph, claim).await
        }
        other => return Err(format!("unknown locality command '{other}'")),
    };
    to_json(result.map_err(|e| e.to_string())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn positional_arguments_reject_flags_and_short_input() {
        assert!(positional(&s(&["a"]), 2, "x").is_err());
        assert!(positional(&s(&["--now-ms", "5"]), 1, "x").is_err());
        assert_eq!(
            positional(&s(&["a", "b", "--now-ms"]), 2, "x").unwrap(),
            &s(&["a", "b"])[..]
        );
        assert!(handles("collisions") && handles("record-hop") && !handles("list"));
    }

    #[test]
    fn hop_claim_json_defaults_to_one_read() {
        let claim: BridgeHopClaim = serde_json::from_str(
            r#"{"hop_id":"h1","to_neighborhood_id":"east","reason":"needs input",
                "observed_at_ms":5,
                "edge":{"source_node":"a","predicate":"depends-on","destination_node":"b"}}"#,
        )
        .unwrap();
        assert_eq!(claim.reads, 1);
        assert!(claim.validate().is_ok());
        assert!(serde_json::from_str::<BridgeHopClaim>(r#"{"hop_id":"h1","bogus":1}"#).is_err());
    }
}
