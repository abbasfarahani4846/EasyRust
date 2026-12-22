use crate::store::Store;
use crate::Profile;
use anyhow::{anyhow, Context, Result};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn fetch(url: &str) -> Result<Vec<Profile>> {
    fetch_with_proxy(url, None)
}

pub fn fetch_with_proxy(url: &str, proxy: Option<&str>) -> Result<Vec<Profile>> {
    let mut builder = ureq::AgentBuilder::new().timeout(Duration::from_secs(20));
    if let Some(proxy_url) = proxy {
        if let Ok(p) = ureq::Proxy::new(proxy_url) {
            builder = builder.proxy(p);
        }
    }
    let response = builder
        .build()
        .get(url)
        .set(
            "User-Agent",
            concat!("EasyVpn/", env!("CARGO_PKG_VERSION")),
        )
        .call()
        .context("fetching subscription")?;
    let text = response
        .into_string()
        .context("reading subscription response")?;
    Ok(crate::import::import_text(&text, None))
}

pub fn fetch_auto(url: &str, fallback_proxy: Option<&str>) -> Result<Vec<Profile>> {
    match fetch_with_proxy(url, None) {
        Ok(profiles) => Ok(profiles),
        Err(direct_err) => {
            if let Some(proxy) = fallback_proxy {
                fetch_with_proxy(url, Some(proxy)).or(Err(direct_err))
            } else {
                Err(direct_err)
            }
        }
    }
}

pub fn update(store: &mut Store, sub_id: &str) -> Result<usize> {
    update_with_proxy(store, sub_id, None)
}

pub fn update_with_proxy(
    store: &mut Store,
    sub_id: &str,
    fallback_proxy: Option<&str>,
) -> Result<usize> {
    let url = store
        .subscriptions
        .iter()
        .find(|sub| sub.id == sub_id)
        .ok_or_else(|| anyhow!("subscription not found: {sub_id}"))?
        .url
        .clone();

    // Do all fallible work before changing the store.
    let profiles = fetch_auto(&url, fallback_proxy)?;
    let updated_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs();
    let selected_identity = store
        .selected_profile()
        .filter(|p| p.subscription_id.as_deref() == Some(sub_id))
        .map(|p| (p.name.clone(), p.address.clone()));

    store
        .profiles
        .retain(|p| p.subscription_id.as_deref() != Some(sub_id));
    if selected_identity.is_some() {
        store.selected = None;
    }

    let count = profiles.len();
    for mut profile in profiles {
        profile.id.clear();
        profile.subscription_id = Some(sub_id.to_owned());
        let matches_selected = selected_identity
            .as_ref()
            .map(|(name, address)| profile.name == *name && profile.address == *address)
            .unwrap_or(false);
        let id = store.add_profile(profile);
        if matches_selected && store.selected.is_none() {
            store.selected = Some(id);
        }
    }

    if let Some(sub) = store.subscriptions.iter_mut().find(|sub| sub.id == sub_id) {
        sub.updated_at = updated_at;
    }
    store.parser_version = crate::store::CURRENT_PARSER_VERSION;
    Ok(count)
}

pub fn update_all(store: &mut Store) -> Vec<(String, Result<usize>)> {
    let ids: Vec<String> = store
        .subscriptions
        .iter()
        .map(|sub| sub.id.clone())
        .collect();
    ids.into_iter()
        .map(|id| {
            let result = update(store, &id);
            (id, result)
        })
        .collect()
}
