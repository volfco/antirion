//! `pricing.upstream_import`: the prices providers return with their model lists, imported into
//! `pricing.models["<provider_type>/<model>"]` so they price calls like any configured price
//! (below a deployment's own `price`, above the catalog). Refreshed at startup, on the configured
//! cron schedule, and opportunistically whenever an operator lists or tests a provider. A key the
//! importer wrote before (its canonical value is recorded under
//! `pricing.upstream_import.models`) is updated; a key anyone edited by hand is left alone.

use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::time::{Duration, Instant};

use antirion_config::cron::Cron;
use antirion_core::RequestId;
use antirion_core::audit::{Actor, ActorKind};
use antirion_limits::money::Dec;
use antirion_limits::price::{Price, Rate};
use antirion_providers::DeploymentRt;
use antirion_providers::listing::{Fetched, Listed, Listing};
use http_body_util::BodyExt;
use serde_json::{Map, Value};

use crate::Runtime;
use crate::changes::Target;
use crate::commit::{AuditContext, Mutation};
use crate::snapshot::Snapshot;

/// How often the setting and the schedule are read.
const POLL: Duration = Duration::from_secs(10);
/// The longest one page of a listing waits for its answer.
const TIMEOUT: Duration = Duration::from_secs(30);
/// The largest page read.
const LIST_BODY: usize = 8 << 20;
/// The most pages of one provider's list read in a refresh.
const MAX_PAGES: usize = 20;
/// What a failed refresh waits before trying again.
const RETRY_AFTER: Duration = Duration::from_secs(15 * 60);

/// The canonical text of a price object, for comparing values across formatting (`"2.50"` and
/// `"2.5"` are the same price).
fn canon(v: &Value) -> Option<String> {
    Price::parse(v).ok().map(|p| p.to_json().to_string())
}

/// The object at `key` of `parent`, inserted empty when absent; `None` when it holds another type.
fn object_mut<'a>(parent: &'a mut Map<String, Value>, key: &str) -> Option<&'a mut Map<String, Value>> {
    if !parent.contains_key(key) {
        parent.insert(key.to_owned(), Value::Object(Map::new()));
    }
    parent.get_mut(key).and_then(Value::as_object_mut)
}

/// Plans the import over `doc`: writes each priced model whose key is absent or still holds the
/// value the importer last recorded, records what it writes, and deletes each recorded entry
/// whose model the provider no longer lists while it still holds the recorded value (an
/// operator-edited value is never deleted). Returns the candidate document and how many
/// `pricing.models` entries changed. Unchanged when the import is disabled.
///
/// Each item's completeness flag says whether its listing was read to the end: an incomplete
/// (page-truncated) listing may write, but must never prune — models on unread pages look
/// absent (independent review P2).
#[cfg(test)]
fn plan(doc: &Value, items: &[(String, Vec<Listed>)]) -> (Value, usize) {
    let items: Vec<(String, Vec<Listed>, bool)> =
        items.iter().map(|(t, m)| (t.clone(), m.clone(), true)).collect();
    plan_items(doc, &items)
}

fn plan_items(doc: &Value, items: &[(String, Vec<Listed>, bool)]) -> (Value, usize) {
    let enabled = doc
        .pointer("/pricing/upstream_import/enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !enabled {
        return (doc.clone(), 0);
    }
    let records: Map<String, Value> = doc
        .pointer("/pricing/upstream_import/models")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let current_models: Map<String, Value> = doc
        .pointer("/pricing/models")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if doc.get("pricing").is_some_and(|p| !p.is_object())
        || doc.pointer("/pricing/models").is_some_and(|m| !m.is_object())
    {
        return (doc.clone(), 0);
    }
    let mut writes: Vec<(String, Value, String)> = Vec::new();
    // A token rate beyond any real list price means a vendor's field was read with the wrong
    // unit (per-1M read as per-token lands 10⁶× too high); such a price is not imported.
    let cap = Dec::parse("100000").unwrap_or(Dec::ZERO);
    for (provider_type, listed, _) in items {
        let mut sorted: Vec<&Listed> = listed.iter().collect();
        sorted.sort_by(|a, b| a.id.cmp(&b.id));
        for model in sorted {
            let Some(price) = &model.price else { continue };
            let key = format!("{provider_type}/{}", model.id);
            let new_value = price.to_catalog_value();
            let Some(new_canon) = canon(&new_value) else {
                continue;
            };
            let Some(parsed) = Price::parse(&new_value).ok() else {
                continue;
            };
            if Rate::ALL
                .iter()
                .filter(|r| r.is_token_rate())
                .any(|r| parsed.base.get(*r).is_some_and(|d| d > cap))
            {
                continue;
            }
            let write = match current_models.get(&key).cloned() {
                // Recorded but deleted: the operator removed it to opt this model out.
                None => !records.contains_key(&key),
                Some(cur) => {
                    let cur_canon = canon(&cur);
                    cur_canon.as_deref() != Some(new_canon.as_str())
                        && records.get(&key).and_then(Value::as_str) == cur_canon.as_deref()
                }
            };
            if write && !writes.iter().any(|(k, _, _)| k == &key) {
                writes.push((key, new_value, new_canon));
            }
        }
    }
    // Prune what the importer wrote for models a provider no longer lists: the key is recorded,
    // its model id is absent from this listing, and the entry still holds the recorded value.
    // An operator edit (current value differs from the record) or a hand-made entry (no record)
    // is kept, and a recorded entry already deleted by hand stays deleted (its record remains,
    // so a relisting does not resurrect it).
    let mut deletes: Vec<String> = Vec::new();
    for (provider_type, listed, complete) in items {
        if !complete {
            continue;
        }
        let prefix = format!("{provider_type}/");
        for (key, recorded) in &records {
            let Some(model_id) = key.strip_prefix(&prefix) else {
                continue;
            };
            if listed.iter().any(|m| m.id == model_id) || deletes.contains(key) {
                continue;
            }
            if current_models
                .get(key)
                .is_some_and(|cur| canon(cur).as_deref() == recorded.as_str())
            {
                deletes.push(key.clone());
            }
        }
    }
    if writes.is_empty() && deletes.is_empty() {
        return (doc.clone(), 0);
    }
    let mut out = doc.clone();
    let Some(root) = out.as_object_mut() else {
        return (doc.clone(), 0);
    };
    let Some(pricing) = object_mut(root, "pricing") else {
        return (doc.clone(), 0);
    };
    let changed = writes.len() + deletes.len();
    if let Some(models) = object_mut(pricing, "models") {
        for (key, value, _) in &writes {
            models.insert(key.clone(), value.clone());
        }
        for key in &deletes {
            models.shift_remove(key);
        }
    }
    if let Some(records) = object_mut(pricing, "upstream_import").and_then(|up| object_mut(up, "models")) {
        for (key, _, recorded) in &writes {
            records.insert(key.clone(), Value::from(recorded.as_str()));
        }
        for key in &deletes {
            records.shift_remove(key);
        }
    }
    (out, changed)
}

/// Imports the priced models of `(provider_type, listed)` pairs into `pricing.models`, as one
/// configuration change. Returns how many entries changed; zero when the import is disabled or
/// nothing differs.
///
/// # Errors
/// When the change could not be stored.
pub async fn import_listed(
    rt: &Runtime,
    provider_type: &str,
    models: &[Listed],
    complete: bool,
) -> Result<usize, String> {
    apply(rt, &[(provider_type.to_owned(), models.to_vec(), complete)]).await
}

async fn apply(rt: &Runtime, items: &[(String, Vec<Listed>, bool)]) -> Result<usize, String> {
    let snap = rt.gens.load();
    if !snap.pricing.settings.upstream_import.enabled {
        return Ok(0);
    }
    // Nothing to change against the serving document: skip the commit entirely.
    if plan_items(&snap.config.doc, items).1 == 0 {
        return Ok(0);
    }
    let items: Vec<(String, Vec<Listed>, bool)> = items.to_vec();
    let count = Arc::new(parking_lot::Mutex::new(0usize));
    let written = Arc::clone(&count);
    let result = rt
        .mutate(|state| {
            let (candidate, changed) = plan_items(&state.doc, &items);
            *written.lock() = changed;
            Ok::<_, String>(Mutation {
                candidate,
                writer: "api".to_owned(),
                written: vec![Target::Setting("pricing")],
                credentials: Vec::new(),
                meta_edits: Vec::new(),
                dry_run: false,
                source: "api".to_owned(),
                audit: Some(AuditContext {
                    actor: Actor {
                        kind: ActorKind::System,
                        id: Some("pricing_import".to_owned()),
                    },
                    action: "settings.pricing.import_upstream".to_owned(),
                    resource: "settings/pricing".to_owned(),
                    request_id: RequestId::generate().as_str().to_owned(),
                    source_ip: None,
                    status_code: 200,
                    reason: None,
                }),
            })
        })
        .await;
    match result {
        Ok(_) => Ok(*count.lock()),
        Err(e) => Err(e.to_string()),
    }
}

/// A fingerprint of a provider's configuration, matching the Admin API's: a model list fetched
/// here is the list an operator's models view reuses while it is fresh.
fn fingerprint(doc: &Value, name: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    doc.pointer(&format!(
        "/providers/{}",
        name.replace('~', "~0").replace('/', "~1")
    ))
    .map(Value::to_string)
    .hash(&mut h);
    h.finish()
}

/// Fetches every page of one provider's model list through egress, as the Admin API's listing
/// does.
async fn fetch_list(
    rt: &Runtime,
    snap: &Snapshot,
    p: &Arc<antirion_providers::ProviderRt>,
    listing: Listing,
) -> Result<(Vec<Listed>, bool), String> {
    let d = DeploymentRt::direct(p, "", "", None);
    let tls = snap.security.egress_tls.clone().unwrap_or_else(|| p.tls.clone());
    let mut models: Vec<Listed> = Vec::new();
    let mut page: Option<String> = None;
    // False only when the page cap stops the walk with a further page pending.
    let mut complete = true;
    for _ in 0..MAX_PAGES {
        let request_id = RequestId::generate();
        let mut request = d
            .listing_request(listing, None, &request_id, page.as_deref(), TIMEOUT)
            .map_err(|e| format!("{e:?}"))?;
        d.authorize(&mut request, &rt.creds, &tls)
            .await
            .map_err(|e| format!("{e:?}"))?;
        let mut resp = tokio::time::timeout(TIMEOUT, rt.egress.send(request))
            .await
            .map_err(|_| "the provider did not answer in time".to_owned())?
            .map_err(|e| e.to_string())?;
        if !resp.status.is_success() {
            return Err(format!("the provider answered {}", resp.status.as_u16()));
        }
        let mut read = Vec::new();
        let reading = async {
            while let Some(frame) = resp.body.frame().await {
                let frame = frame.map_err(|e| e.to_string())?;
                if let Ok(data) = frame.into_data() {
                    read.extend_from_slice(&data);
                    if read.len() > LIST_BODY {
                        return Err("the provider's answer is too large".to_owned());
                    }
                }
            }
            Ok(())
        };
        tokio::time::timeout(TIMEOUT, reading)
            .await
            .map_err(|_| "the provider's answer did not arrive in time".to_owned())??;
        let parsed = antirion_providers::listing::parse(listing, &read).map_err(|e| e.to_string())?;
        for m in parsed.models {
            if !models.iter().any(|x| x.id == m.id) {
                models.push(m);
            }
        }
        match parsed.next {
            Some(next) if Some(&next) != page.as_ref() => {
                page = Some(next);
                complete = false;
            }
            _ => {
                complete = true;
                break;
            }
        }
    }
    models.sort_by(|a, b| a.id.cmp(&b.id));
    Ok((models, complete))
}

/// Fetches every provider that has a model listing (sorted by name, so when two providers of one
/// type price the same model differently the earlier name's price is the stable winner), keeps
/// each list for the Admin API, and imports the prices. `false` when any fetch failed; the
/// prices in use stay.
async fn refresh(rt: &Runtime, snap: &Snapshot) -> bool {
    let mut names: Vec<&String> = snap.providers.providers.keys().collect();
    names.sort();
    let mut by_type: BTreeMap<String, (Vec<Listed>, bool)> = BTreeMap::new();
    let mut ok = true;
    for name in names {
        let p = &snap.providers.providers[name];
        let Some(listing) = p.listing() else { continue };
        match fetch_list(rt, snap, p, listing).await {
            Ok((models, complete)) => {
                rt.state.provider_checks.store_list(
                    name,
                    Fetched {
                        fingerprint: fingerprint(&snap.config.doc, name),
                        at: rt.now(),
                        models: Arc::new(models.clone()),
                    },
                );
                let into = by_type
                    .entry(p.kind.as_str().to_owned())
                    .or_insert_with(|| (Vec::new(), true));
                into.1 &= complete;
                for m in models {
                    if !into.0.iter().any(|x| x.id == m.id) {
                        into.0.push(m);
                    }
                }
            }
            Err(why) => {
                ok = false;
                tracing::warn!(provider = %name, reason = %why, "the provider's model prices could not be refreshed");
            }
        }
    }
    // Apply whenever a listing succeeded, priced or not: an empty or priceless listing is what
    // prunes entries for models the provider stopped listing.
    if !by_type.is_empty() {
        let items: Vec<(String, Vec<Listed>, bool)> =
            by_type.into_iter().map(|(t, (m, c))| (t, m, c)).collect();
        match apply(rt, &items).await {
            Ok(0) => {}
            Ok(n) => {
                tracing::info!(models = n, "upstream model prices were imported");
            }
            Err(why) => {
                ok = false;
                tracing::warn!(reason = %why, "the imported model prices could not be stored");
            }
        }
    }
    ok
}

/// Follows `pricing.upstream_import` until shutdown: a refresh at startup and whenever the
/// setting is turned on, one on each schedule match, and a retry after failures.
pub async fn run(rt: Arc<Runtime>) {
    let mut primed = false;
    let mut last_fired: Option<i64> = None;
    let mut last_try: Option<Instant> = None;
    let mut last_ok = true;
    loop {
        let snap = rt.gens.load();
        let settings = snap.pricing.settings.upstream_import.clone();
        if !settings.enabled {
            primed = false;
            last_fired = None;
            last_try = None;
        } else {
            let minute = rt.now().0.div_euclid(60_000_000);
            let matches = Cron::parse(settings.schedule())
                .map(|c| c.matches(minute))
                .unwrap_or(false);
            let retry_due = !last_ok && last_try.is_some_and(|t| t.elapsed() >= RETRY_AFTER);
            if !primed || retry_due || (matches && last_fired != Some(minute)) {
                last_try = Some(Instant::now());
                last_ok = refresh(&rt, &snap).await;
                primed = true;
                // A refresh that spans the matching minute has served it: firing again at the
                // next poll would double-read every provider for one schedule tick.
                let end_minute = rt.now().0.div_euclid(60_000_000);
                if Cron::parse(settings.schedule())
                    .map(|c| c.matches(end_minute))
                    .unwrap_or(false)
                {
                    last_fired = Some(end_minute);
                } else if matches {
                    last_fired = Some(minute);
                }
            }
        }
        tokio::select! {
            () = rt.shutdown.cancelled() => return,
            () = tokio::time::sleep(POLL) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{plan, plan_items};
    use antirion_providers::listing::{Listed, UpstreamPrice};

    fn listed(id: &str, input: &str, output: &str) -> Listed {
        Listed {
            id: id.to_owned(),
            price: Some(UpstreamPrice {
                input: Some(input.to_owned()),
                output: Some(output.to_owned()),
                ..UpstreamPrice::default()
            }),
            ..Listed::default()
        }
    }

    fn doc(models: Value) -> Value {
        json!({"pricing": {"upstream_import": {"enabled": true}, "models": models}})
    }

    #[test]
    fn imports_absent_keys_and_updates_its_own() {
        let items = vec![("openai".to_owned(), vec![listed("gpt-x", "2.5", "10")])];
        let (candidate, changed) = plan(&doc(json!({})), &items);
        assert_eq!(changed, 1);
        assert_eq!(
            candidate["pricing"]["models"]["openai/gpt-x"],
            json!({"input": "2.5", "output": "10"})
        );
        assert_eq!(
            candidate["pricing"]["upstream_import"]["models"]["openai/gpt-x"],
            json!("{\"input\":\"2.5\",\"output\":\"10\"}")
        );

        // The same price again changes nothing.
        let (again, changed) = plan(&candidate, &items);
        assert_eq!((again, changed), (candidate.clone(), 0));

        // A new upstream price replaces the importer's own recorded value.
        let newer = vec![("openai".to_owned(), vec![listed("gpt-x", "3", "12")])];
        let (candidate, changed) = plan(&candidate, &newer);
        assert_eq!(changed, 1);
        assert_eq!(
            candidate["pricing"]["models"]["openai/gpt-x"]["input"],
            json!("3")
        );
    }

    #[test]
    fn a_hand_edited_key_is_never_overwritten() {
        let items = vec![("openai".to_owned(), vec![listed("gpt-x", "2.5", "10")])];
        let manual = doc(json!({"openai/gpt-x": {"input": "9", "output": "9"}}));
        let (candidate, changed) = plan(&manual, &items);
        assert_eq!(changed, 0);
        assert_eq!(candidate, manual);

        // An operator edit after an import is likewise left alone from then on.
        let (imported, _) = plan(&doc(json!({})), &items);
        let mut edited = imported.clone();
        edited["pricing"]["models"]["openai/gpt-x"]["input"] = json!("7");
        let (candidate, changed) = plan(&edited, &items);
        assert_eq!(changed, 0);
        assert_eq!(candidate, edited);
        let _ = imported;
    }

    #[test]
    fn formatting_differences_are_the_same_price() {
        let items = vec![("openai".to_owned(), vec![listed("gpt-x", "2.5", "10")])];
        let ours = json!({"pricing": {"upstream_import": {"enabled": true,
            "models": {"openai/gpt-x": "{\"input\":\"2.50\",\"output\":\"10.00\"}"}},
            "models": {"openai/gpt-x": {"input": "2.50", "output": "10.00"}}}});
        let (candidate, changed) = plan(&ours, &items);
        assert_eq!(changed, 0);
        assert_eq!(candidate, ours, "an equal price, however written, is no change");
    }

    #[test]
    fn a_deleted_import_stays_deleted_and_absurd_prices_are_refused() {
        let items = vec![("openai".to_owned(), vec![listed("gpt-x", "2.5", "10")])];
        let (imported, _) = plan(&doc(json!({})), &items);
        let mut deleted = imported.clone();
        deleted["pricing"]["models"]
            .as_object_mut()
            .unwrap()
            .remove("openai/gpt-x");
        let (candidate, changed) = plan(&deleted, &items);
        assert_eq!(changed, 0, "deleting the entry opts the model out");
        assert_eq!(candidate, deleted);

        let absurd = vec![("openai".to_owned(), vec![listed("gpt-x", "150000", "10")])];
        let (candidate, changed) = plan(&doc(json!({})), &absurd);
        assert_eq!(changed, 0, "a misread unit prices nothing");
        assert_eq!(candidate["pricing"]["models"], json!({}));
    }

    #[test]
    fn a_recorded_entry_for_an_unlisted_model_is_pruned() {
        let items = vec![("openai".to_owned(), vec![listed("gpt-x", "2.5", "10")])];
        let (imported, _) = plan(&doc(json!({})), &items);
        // The provider no longer lists gpt-x: its recorded, untouched entry is deleted, record
        // included, so a later relisting imports it fresh.
        let empty = vec![("openai".to_owned(), Vec::new())];
        let (candidate, changed) = plan(&imported, &empty);
        assert_eq!(changed, 1);
        assert_eq!(candidate["pricing"]["models"], json!({}));
        assert_eq!(candidate["pricing"]["upstream_import"]["models"], json!({}));
        let (relisted, changed) = plan(&candidate, &items);
        assert_eq!(changed, 1, "a pruned model imports again when relisted");
        assert_eq!(
            relisted["pricing"]["models"]["openai/gpt-x"]["input"],
            json!("2.5")
        );
        // Unpriced now but still listed: kept, not pruned (the listed set is every model id).
        let unpriced = vec![(
            "openai".to_owned(),
            vec![Listed {
                id: "gpt-x".to_owned(),
                ..Listed::default()
            }],
        )];
        let (candidate, changed) = plan(&imported, &unpriced);
        assert_eq!(changed, 0);
        assert_eq!(candidate, imported);
    }

    #[test]
    fn an_incomplete_listing_never_prunes() {
        // A page-truncated listing looks like models vanished; pruning on it would drop
        // imported prices for models on unread pages (independent review P2).
        let items = vec![("openai".to_owned(), vec![listed("gpt-x", "2.5", "10")])];
        let (imported, _) = plan(&doc(json!({})), &items);
        let partial = vec![("openai".to_owned(), Vec::new(), false)];
        let (candidate, changed) = plan_items(&imported, &partial);
        assert_eq!(changed, 0);
        assert_eq!(candidate, imported);
    }

    #[test]
    fn an_operator_edited_entry_is_never_pruned() {
        let items = vec![("openai".to_owned(), vec![listed("gpt-x", "2.5", "10")])];
        let (imported, _) = plan(&doc(json!({})), &items);
        let mut edited = imported.clone();
        edited["pricing"]["models"]["openai/gpt-x"]["input"] = json!("7");
        let empty = vec![("openai".to_owned(), Vec::new())];
        let (candidate, changed) = plan(&edited, &empty);
        assert_eq!(changed, 0, "the operator's value wins over the prune");
        assert_eq!(candidate, edited);
        // Another provider type's listing does not prune this type's entries.
        let other = vec![("anthropic".to_owned(), Vec::new())];
        let (candidate, changed) = plan(&imported, &other);
        assert_eq!(changed, 0);
        assert_eq!(candidate, imported);
    }

    #[test]
    fn disabled_imports_nothing() {
        let items = vec![("openai".to_owned(), vec![listed("gpt-x", "2.5", "10")])];
        let off = json!({"pricing": {"upstream_import": {"enabled": false}, "models": {}}});
        assert_eq!(plan(&off, &items), (off.clone(), 0));
        let absent = json!({"pricing": {"models": {}}});
        assert_eq!(plan(&absent, &items), (absent.clone(), 0));
    }
}
