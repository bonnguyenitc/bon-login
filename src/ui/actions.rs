use super::*;

impl BonLoginApp {
    pub fn toggle_proxy_checked(&mut self, proxy_id: &str, cx: &mut Context<Self>) {
        if !self.checked_proxy_ids.remove(proxy_id) {
            self.checked_proxy_ids.insert(proxy_id.to_string());
        }
        cx.notify();
    }

    pub fn toggle_all_filtered_proxies_checked(&mut self, cx: &mut Context<Self>) {
        let ids: Vec<String> = self
            .filtered_proxy_indices()
            .into_iter()
            .map(|i| self.saved_proxies[i].id.clone())
            .collect();
        let all_checked = !ids.is_empty() && ids.iter().all(|id| self.checked_proxy_ids.contains(id));
        if all_checked {
            for id in ids {
                self.checked_proxy_ids.remove(&id);
            }
        } else {
            for id in ids {
                self.checked_proxy_ids.insert(id);
            }
        }
        cx.notify();
    }

    pub fn clear_checked_proxies(&mut self, cx: &mut Context<Self>) {
        self.checked_proxy_ids.clear();
        cx.notify();
    }

    pub fn copy_checked_saved_proxies(&mut self, cx: &mut Context<Self>) {
        let lines: Vec<String> = self
            .saved_proxies
            .iter()
            .filter(|sp| self.checked_proxy_ids.contains(&sp.id))
            .map(|sp| sp.config.to_editable_string())
            .collect();
        if lines.is_empty() {
            return;
        }
        let count = lines.len();
        cx.write_to_clipboard(ClipboardItem::new_string(lines.join("\n")));
        self.banner_message = Some(format!("Copied {count} proxy(s) to clipboard"));
        cx.notify();
    }

    pub fn delete_checked_saved_proxies(&mut self, cx: &mut Context<Self>) {
        let ids: Vec<String> = self.checked_proxy_ids.drain().collect();
        if ids.is_empty() {
            return;
        }
        let count = ids.len();
        for id in &ids {
            self.checking_proxy_ids.remove(id);
            if let Some(handle) = self.proxy_check_tasks.remove(id) {
                handle.abort();
            }
        }
        if let Ok(db) = self.db.lock() {
            let _ = db.with_transaction(|db| {
                for id in &ids {
                    let _ = db.delete_proxy(id);
                }
                Ok(())
            });
        }
        self.reload_profiles();
        self.banner_message = Some(format!("Deleted {count} proxy(s)"));
        cx.notify();
    }

    pub fn extend_saved_proxy_days(&mut self, proxy_id: &str, days: i64, cx: &mut Context<Self>) {
        let Some(mut sp) = self.saved_proxies.iter().find(|p| p.id == proxy_id).cloned() else {
            return;
        };
        let now = crate::models::unix_now();
        sp.expired_at = if days <= 0 {
            None
        } else {
            let base = sp.expired_at.unwrap_or(now).max(now);
            Some(base + days * 86_400)
        };
        if let Ok(db) = self.db.lock() {
            let _ = db.upsert_proxy(&sp);
        }
        self.reload_profiles();
        self.banner_message = Some(if days <= 0 {
            format!("Cleared expiration for '{}'", sp.name)
        } else {
            format!("Extended '{}' by +{days} days ({})", sp.name, sp.format_expired_at())
        });
        cx.notify();
    }

    pub fn extend_checked_saved_proxies_days(&mut self, days: i64, cx: &mut Context<Self>) {
        let checked = self.checked_proxy_ids.clone();
        if checked.is_empty() {
            return;
        }
        let now = crate::models::unix_now();
        let mut count = 0;
        if let Ok(db) = self.db.lock() {
            let _ = db.with_transaction(|db| {
                for sp in &self.saved_proxies {
                    if checked.contains(&sp.id) {
                        let mut updated = sp.clone();
                        let base = updated.expired_at.unwrap_or(now).max(now);
                        updated.expired_at = Some(base + days * 86_400);
                        let _ = db.upsert_proxy(&updated);
                        count += 1;
                    }
                }
                Ok(())
            });
        }
        self.reload_profiles();
        self.banner_message = Some(format!("Extended {count} proxy(s) by +{days} days"));
        cx.notify();
    }

    pub fn add_saved_proxies_from_input(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let group_tag = self.proxy_selected_tag.trim().to_string();
        let raw = self.proxy_raw_input.read(cx).value().to_string();
        let tokens: Vec<&str> = raw
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();

        if tokens.is_empty() {
            self.banner_message =
                Some("Enter at least one proxy (e.g. http://192.168.1.1:3000:user:pass)".to_string());
            cx.notify();
            return;
        }

        let base_idx = self.saved_proxies.len() + 1;
        let default_proto = self.proxy_add_protocol;
        let expire_raw = self.proxy_expire_input.read(cx).value().to_string();
        let parsed_expired_at = match SavedProxy::parse_expiration_strict(&expire_raw) {
            Ok(exp) => exp,
            Err(msg) => {
                self.banner_message = Some(msg.to_string());
                cx.notify();
                return;
            }
        };
        let mut added = Vec::new();
        for (i, token) in tokens.into_iter().enumerate() {
            match ProxyConfig::parse_with_optional_name(token, default_proto) {
                Ok(Some((cfg, explicit_name))) => {
                    let name = explicit_name
                        .unwrap_or_else(|| format!("Proxy #{:02}", base_idx + i));
                    let mut sp = SavedProxy::new(name, group_tag.clone(), cfg);
                    sp.expired_at = parsed_expired_at;
                    added.push(sp);
                }
                Ok(None) => {}
                Err(e) => {
                    self.banner_message = Some(format!("Invalid proxy '{token}': {e}"));
                    cx.notify();
                    return;
                }
            }
        }

        // The pasted list is only cleared once every proxy is saved; on error the user keeps their input.
        let saved = match self.db.lock() {
            Ok(db) => db.with_transaction(|db| {
                for sp in &added {
                    db.upsert_proxy(sp)?;
                }
                Ok(())
            }),
            Err(_) => Err(anyhow::anyhow!("DB lock error")),
        };
        if let Err(e) = saved {
            self.banner_message = Some(format!("Failed to save proxies, nothing was added: {e}"));
            cx.notify();
            return;
        }
        let count = added.len();
        self.proxy_raw_input = cx.new(|cx| {
            TextareaState::new(window, cx)
                .rows(6)
                .placeholder("One proxy per line (type:host:port:login:password:name)")
        });
        self.popup_modal = None;
        self.reload_profiles();
        self.selected_proxy_group = "All".to_string();
        self.banner_message = Some(format!("Added {count} proxy(s) (Tag: #{group_tag})"));
        cx.notify();
    }

    pub fn delete_saved_proxy(&mut self, proxy_id: &str, cx: &mut Context<Self>) {
        self.checked_proxy_ids.remove(proxy_id);
        self.checking_proxy_ids.remove(proxy_id);
        if let Some(handle) = self.proxy_check_tasks.remove(proxy_id) {
            handle.abort();
        }
        if let Ok(db) = self.db.lock() {
            let _ = db.delete_proxy(proxy_id);
        }
        self.reload_profiles();
        self.banner_message = Some("Deleted proxy".to_string());
        cx.notify();
    }

    pub fn check_saved_proxy(&mut self, proxy_id: &str, cx: &mut Context<Self>) {
        self.run_saved_proxy_action(proxy_id, false, cx);
    }

    pub fn rotate_saved_proxy_ip(&mut self, proxy_id: &str, cx: &mut Context<Self>) {
        self.run_saved_proxy_action(proxy_id, true, cx);
    }

    fn run_saved_proxy_action(&mut self, proxy_id: &str, rotate: bool, cx: &mut Context<Self>) {
        let Some(sp) = self.saved_proxies.iter().find(|p| p.id == proxy_id).cloned() else {
            return;
        };
        let pid = sp.id.clone();
        let proxy_name = sp.name.clone();
        let disp = sp.config.display_short();
        if let Some(prev) = self.proxy_check_tasks.remove(&pid) {
            prev.abort();
        }
        self.checking_proxy_ids.insert(pid.clone());
        self.banner_message = Some(if rotate {
            format!("Rotating IP for '{proxy_name}'...")
        } else {
            format!("Checking proxy '{proxy_name}' ({disp})...")
        });
        cx.notify();

        let tokio_handle = self.tokio_handle.clone();
        let db = self.db.clone();
        let join_handle = tokio_handle.spawn(async move {
            crate::control::check_or_rotate_saved_proxy(&db, &sp, rotate).await
        });
        let abort_handle = join_handle.abort_handle();
        let task_id = abort_handle.id();
        self.proxy_check_tasks.insert(pid.clone(), abort_handle);

        cx.spawn(async move |this, cx| {
            let join_res = join_handle.await;
            let _ = this.update(cx, |app, cx| {
                if app
                    .proxy_check_tasks
                    .get(&pid)
                    .is_some_and(|h| h.id() == task_id)
                {
                    app.proxy_check_tasks.remove(&pid);
                    app.checking_proxy_ids.remove(&pid);
                }
                let res = match join_res {
                    Ok(r) => r,
                    Err(e) if e.is_cancelled() => return,
                    Err(e) => Err(anyhow::anyhow!("Join error: {e}")),
                };
                if !app.saved_proxies.iter().any(|p| p.id == pid) {
                    return;
                }
                match res {
                    Ok((rot_opt, geo)) => {
                        app.reload_profiles();
                        app.banner_message = Some(match rot_opt {
                            Some(rot) => format!(
                                "Rotated '{proxy_name}' ({rot}) -> {}",
                                geo.summary_badge()
                            ),
                            None => format!("Proxy '{proxy_name}' OK: {}", geo.summary_badge()),
                        });
                    }
                    Err(e) => {
                        app.reload_profiles();
                        app.banner_message =
                            Some(format!("Proxy '{proxy_name}' failed: {e}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn check_filtered_saved_proxies(&mut self, cx: &mut Context<Self>) {
        let filtered = self.filtered_proxy_indices();
        let ids: Vec<String> = if !self.checked_proxy_ids.is_empty() {
            filtered
                .into_iter()
                .filter_map(|i| {
                    let id = &self.saved_proxies[i].id;
                    self.checked_proxy_ids.contains(id).then(|| id.clone())
                })
                .collect()
        } else {
            filtered
                .into_iter()
                .map(|i| self.saved_proxies[i].id.clone())
                .collect()
        };
        for id in ids {
            self.check_saved_proxy(&id, cx);
        }
    }

    pub fn apply_saved_proxy_to_selected_profile(
        &mut self,
        proxy_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(sp) = self.saved_proxies.iter().find(|p| p.id == proxy_id).cloned() else {
            return;
        };
        let Some(sel_id) = self.selected_profile_id.clone() else {
            self.banner_message = Some("Select a profile first".to_string());
            cx.notify();
            return;
        };
        let Some(mut prof) = self.profiles.iter().find(|p| p.id == sel_id).cloned() else {
            return;
        };
        prof.assign_saved_proxy(&sp);
        if let Ok(db) = self.db.lock() {
            let _ = db.upsert_profile(&prof);
        }
        self.reload_profiles();
        self.select_profile(&sel_id, window, cx);
        self.banner_message = Some(format!(
            "Assigned proxy '{}' (#{}) to profile '{}'",
            sp.name, sp.group_tag, prof.name
        ));
        cx.notify();
    }

    pub fn assign_filtered_proxies_to_profiles(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let proxy_indices = self.filtered_proxy_indices();
        if proxy_indices.is_empty() {
            return;
        }
        let target_indices = self.filtered_profile_indices();
        if target_indices.is_empty() {
            return;
        }
        if let Ok(db) = self.db.lock() {
            let _ = db.with_transaction(|db| {
                for (idx, &prof_ix) in target_indices.iter().enumerate() {
                    let mut prof = self.profiles[prof_ix].clone();
                    let chosen = &self.saved_proxies[proxy_indices[idx % proxy_indices.len()]];
                    prof.assign_saved_proxy(chosen);
                    let _ = db.upsert_profile(&prof);
                }
                Ok(())
            });
        }
        self.reload_profiles();
        if let Some(sel) = self.selected_profile_id.clone() {
            self.select_profile(&sel, window, cx);
        }
        self.active_view = WorkspaceView::Profiles;
        self.banner_message = Some(format!(
            "Assigned '{}' proxy group round-robin across profiles",
            self.selected_proxy_group
        ));
        cx.notify();
    }

    pub fn switch_proxy_sub_tab(&mut self, tab: ProxySubTab, cx: &mut Context<Self>) {
        self.proxy_sub_tab = tab;
        if tab == ProxySubTab::FreeProxies
            && self.free_proxies.is_empty()
            && !self.fetching_free_proxies
        {
            self.fetch_free_proxies(cx);
            return;
        }
        cx.notify();
    }

    pub fn toggle_free_proxy_checked(&mut self, key: &str, cx: &mut Context<Self>) {
        if !self.checked_free_keys.remove(key) {
            self.checked_free_keys.insert(key.to_string());
        }
        cx.notify();
    }

    pub fn toggle_all_filtered_free_proxies_checked(&mut self, cx: &mut Context<Self>) {
        let filtered = self.filtered_free_proxy_indices();
        let all_checked = !filtered.is_empty()
            && filtered
                .iter()
                .all(|&i| self.checked_free_keys.contains(&self.free_proxies[i].endpoint_key()));
        for i in filtered {
            let k = self.free_proxies[i].endpoint_key();
            if all_checked {
                self.checked_free_keys.remove(&k);
            } else {
                self.checked_free_keys.insert(k);
            }
        }
        cx.notify();
    }

    pub fn clear_checked_free_proxies(&mut self, cx: &mut Context<Self>) {
        self.checked_free_keys.clear();
        cx.notify();
    }

    pub fn copy_checked_free_proxies(&mut self, cx: &mut Context<Self>) {
        let lines: Vec<String> = self
            .free_proxies
            .iter()
            .filter(|fp| self.checked_free_keys.contains(&fp.endpoint_key()))
            .map(|fp| fp.config.to_editable_string())
            .collect();
        if lines.is_empty() {
            return;
        }
        let count = lines.len();
        cx.write_to_clipboard(ClipboardItem::new_string(lines.join("\n")));
        self.banner_message = Some(format!("Copied {count} free proxy(s) to clipboard"));
        cx.notify();
    }

    pub fn fetch_free_proxies(&mut self, cx: &mut Context<Self>) {
        if self.fetching_free_proxies {
            return;
        }
        if let Some(prev) = self.free_proxy_batch_task.take() {
            prev.abort();
        }
        self.fetching_free_proxies = true;
        self.verifying_free_proxies = false;
        self.banner_message = Some("Fetching public free proxy feeds...".to_string());
        cx.notify();

        let tokio_handle = self.tokio_handle.clone();
        let join_handle =
            tokio_handle.spawn(async move { crate::geoip::fetch_free_proxy_candidates().await });
        self.free_proxy_batch_task = Some(join_handle.abort_handle());

        cx.spawn(async move |this, cx| {
            let res = join_handle.await;
            let _ = this.update(cx, |app, cx| {
                app.fetching_free_proxies = false;
                app.free_proxy_batch_task = None;
                match res {
                    Ok(Ok(mut list)) => {
                        let prev_verified: HashMap<String, crate::models::GeoInfo> = app
                            .free_proxies
                            .iter()
                            .filter_map(|fp| {
                                fp.verified_geo
                                    .as_ref()
                                    .map(|g| (fp.endpoint_key(), g.clone()))
                            })
                            .collect();
                        for item in &mut list {
                            if let Some(g) = prev_verified.get(&item.endpoint_key()) {
                                item.verified_geo = Some(g.clone());
                            }
                        }
                        let total = list.len();
                        app.free_proxies = list;
                        app.checked_free_keys.clear();
                        app.banner_message = Some(format!(
                            "Loaded {total} free proxies — auto-scanning top candidates..."
                        ));
                        app.verify_filtered_free_proxies(24, cx);
                    }
                    Ok(Err(e)) => {
                        app.banner_message = Some(format!("Failed to fetch free proxies: {e}"));
                    }
                    Err(_) => {}
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn stop_verifying_free_proxies(&mut self, cx: &mut Context<Self>) {
        if let Some(h) = self.free_proxy_batch_task.take() {
            h.abort();
        }
        for (_, h) in self.free_proxy_tasks.drain() {
            h.abort();
        }
        self.checking_free_keys.clear();
        self.verifying_free_proxies = false;
        self.banner_message = Some("Stopped free proxy scan".to_string());
        cx.notify();
    }

    pub fn check_single_free_proxy(&mut self, key: &str, cx: &mut Context<Self>) {
        let Some(fp) = self
            .free_proxies
            .iter()
            .find(|p| p.endpoint_key() == key)
            .cloned()
        else {
            return;
        };
        let k = fp.endpoint_key();
        let disp = fp.config.display_short();
        if let Some(prev) = self.free_proxy_tasks.remove(&k) {
            prev.abort();
        }
        self.checking_free_keys.insert(k.clone());
        self.banner_message = Some(format!("Checking free proxy {disp}..."));
        cx.notify();

        let cfg = fp.config.clone();
        let tokio_handle = self.tokio_handle.clone();
        let join_handle =
            tokio_handle.spawn(async move { crate::control::check_free_proxy_config_fast(&cfg).await });
        let abort_handle = join_handle.abort_handle();
        let task_id = abort_handle.id();
        self.free_proxy_tasks.insert(k.clone(), abort_handle);

        cx.spawn(async move |this, cx| {
            let join_res = join_handle.await;
            let _ = this.update(cx, |app, cx| {
                if app
                    .free_proxy_tasks
                    .get(&k)
                    .is_some_and(|h| h.id() == task_id)
                {
                    app.free_proxy_tasks.remove(&k);
                    app.checking_free_keys.remove(&k);
                }
                let res = match join_res {
                    Ok(r) => r,
                    Err(e) if e.is_cancelled() => return,
                    Err(e) => Err(anyhow::anyhow!("Join error: {e}")),
                };
                if let Some(slot) = app.free_proxies.iter_mut().find(|p| p.endpoint_key() == k) {
                    match res {
                        Ok(geo) => {
                            slot.country_code = geo.country_code.clone();
                            slot.timezone = geo.timezone.clone();
                            slot.last_error = None;
                            app.banner_message =
                                Some(format!("Free proxy {disp} LIVE: {}", geo.summary_badge()));
                            slot.verified_geo = Some(geo);
                        }
                        Err(e) => {
                            slot.verified_geo = None;
                            slot.last_error = Some("DEAD".to_string());
                            app.banner_message = Some(format!("Free proxy {disp} dead: {e}"));
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn verify_filtered_free_proxies(&mut self, max_candidates: usize, cx: &mut Context<Self>) {
        let filtered = self.filtered_free_proxy_indices();
        let target_indices: Vec<usize> = if !self.checked_free_keys.is_empty() {
            filtered
                .into_iter()
                .filter(|&i| {
                    self.checked_free_keys
                        .contains(&self.free_proxies[i].endpoint_key())
                })
                .collect()
        } else {
            // Prioritize unchecked candidates first, then already-checked ones
            let mut unchecked: Vec<usize> = filtered
                .iter()
                .copied()
                .filter(|&i| {
                    self.free_proxies[i].verified_geo.is_none()
                        && self.free_proxies[i].last_error.is_none()
                })
                .collect();
            if unchecked.is_empty() {
                unchecked = filtered;
            }
            unchecked.truncate(max_candidates);
            unchecked
        };
        if target_indices.is_empty() {
            self.banner_message = Some("No free proxies match current filter".to_string());
            cx.notify();
            return;
        }
        if let Some(prev) = self.free_proxy_batch_task.take() {
            prev.abort();
        }
        let targets: Vec<(String, ProxyConfig)> = target_indices
            .into_iter()
            .map(|i| {
                let fp = &self.free_proxies[i];
                (fp.endpoint_key(), fp.config.clone())
            })
            .collect();
        for (k, _) in &targets {
            self.checking_free_keys.insert(k.clone());
        }
        let scan_total = targets.len();
        self.verifying_free_proxies = true;
        self.banner_message = Some(format!("Scanning {scan_total} free proxies for live HTTPS/SOCKS5..."));
        cx.notify();

        let (tx, mut rx) =
            tokio::sync::mpsc::channel::<(String, anyhow::Result<crate::models::GeoInfo>)>(32);
        let tokio_handle = self.tokio_handle.clone();
        let worker = tokio_handle.spawn(async move {
            let mut set = tokio::task::JoinSet::new();
            for (key, cfg) in targets {
                let tx_cl = tx.clone();
                set.spawn(async move {
                    let res = crate::control::check_free_proxy_config_fast(&cfg).await;
                    let _ = tx_cl.send((key, res)).await;
                });
            }
            while set.join_next().await.is_some() {}
        });
        self.free_proxy_batch_task = Some(worker.abort_handle());

        cx.spawn(async move |this, cx| {
            while let Some((key, res)) = rx.recv().await {
                let ok = this.update(cx, |app, cx| {
                    app.checking_free_keys.remove(&key);
                    if let Some(slot) = app.free_proxies.iter_mut().find(|p| p.endpoint_key() == key)
                    {
                        match res {
                            Ok(geo) => {
                                slot.country_code = geo.country_code.clone();
                                slot.timezone = geo.timezone.clone();
                                slot.last_error = None;
                                slot.verified_geo = Some(geo);
                            }
                            Err(_) => {
                                slot.verified_geo = None;
                                slot.last_error = Some("DEAD".to_string());
                            }
                        }
                    }
                    cx.notify();
                });
                if ok.is_err() {
                    break;
                }
            }
            let _ = this.update(cx, |app, cx| {
                app.verifying_free_proxies = false;
                app.free_proxy_batch_task = None;
                app.checking_free_keys.clear();
                // Sort verified LIVE proxies to the top so user can pick them immediately
                app.free_proxies.sort_by(|a, b| {
                    let rank = |p: &crate::models::FreeProxyCandidate| -> u8 {
                        if p.verified_geo.is_some() {
                            0
                        } else if p.last_error.is_none() {
                            1
                        } else {
                            2
                        }
                    };
                    rank(a).cmp(&rank(b)).then_with(|| {
                        a.effective_latency_ms()
                            .unwrap_or(9999)
                            .cmp(&b.effective_latency_ms().unwrap_or(9999))
                    })
                });
                let live_cnt = app.live_free_proxies_count();
                app.banner_message = Some(format!(
                    "Scan complete: {live_cnt} live free proxy(s) verified ready"
                ));
                cx.notify();
            });
        })
        .detach();
    }

    pub fn save_free_proxy_to_my_proxies(
        &mut self,
        key: &str,
        cx: &mut Context<Self>,
    ) -> Option<SavedProxy> {
        let fp = self
            .free_proxies
            .iter()
            .find(|p| p.endpoint_key() == key)?
            .clone();
        if let Some(existing) = self.saved_proxies.iter().find(|sp| {
            sp.config.protocol == fp.config.protocol
                && sp.config.host.eq_ignore_ascii_case(&fp.config.host)
                && sp.config.port == fp.config.port
        }) {
            let cloned = existing.clone();
            self.banner_message = Some(format!(
                "Proxy {} is already in My Proxies ('{}')",
                fp.config.display_short(),
                cloned.name
            ));
            cx.notify();
            return Some(cloned);
        }
        let sp = fp.to_saved_proxy("free");
        if let Ok(db) = self.db.lock() {
            let _ = db.insert_tag("free");
            let _ = db.upsert_proxy(&sp);
        }
        self.reload_profiles();
        self.banner_message = Some(format!(
            "Saved '{}' to My Proxies (#free)",
            sp.config.display_short()
        ));
        cx.notify();
        Some(sp)
    }

    pub fn save_selected_or_live_free_proxies(&mut self, cx: &mut Context<Self>) {
        let candidates: Vec<crate::models::FreeProxyCandidate> =
            if !self.checked_free_keys.is_empty() {
                self.free_proxies
                    .iter()
                    .filter(|fp| self.checked_free_keys.contains(&fp.endpoint_key()))
                    .cloned()
                    .collect()
            } else {
                self.free_proxies
                    .iter()
                    .filter(|fp| fp.verified_geo.is_some())
                    .cloned()
                    .collect()
            };
        if candidates.is_empty() {
            self.banner_message = Some(
                "Select free proxies or click 'Scan Live' first to save verified proxies"
                    .to_string(),
            );
            cx.notify();
            return;
        }
        let mut added_count = 0usize;
        if let Ok(db) = self.db.lock() {
            let _ = db.insert_tag("free");
            let _ = db.with_transaction(|db| {
                for fp in &candidates {
                    let exists = self.saved_proxies.iter().any(|sp| {
                        sp.config.protocol == fp.config.protocol
                            && sp.config.host.eq_ignore_ascii_case(&fp.config.host)
                            && sp.config.port == fp.config.port
                    });
                    if !exists {
                        let sp = fp.to_saved_proxy("free");
                        let _ = db.upsert_proxy(&sp);
                        added_count += 1;
                    }
                }
                Ok(())
            });
        }
        self.checked_free_keys.clear();
        self.reload_profiles();
        self.banner_message = Some(format!(
            "Saved {added_count} free proxy(s) to My Proxies (#free)"
        ));
        cx.notify();
    }

    pub fn apply_free_proxy_to_selected_profile(
        &mut self,
        key: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(sp) = self.save_free_proxy_to_my_proxies(key, cx) else {
            return;
        };
        self.apply_saved_proxy_to_selected_profile(&sp.id, window, cx);
    }

    pub fn proxies_for_batch_group(&self) -> Vec<SavedProxy> {
        if self.batch_proxy_group == "None" {
            return Vec::new();
        }
        self.saved_proxies
            .iter()
            .filter(|sp| {
                self.batch_proxy_group == "All"
                    || sp.group_tag.eq_ignore_ascii_case(&self.batch_proxy_group)
            })
            .cloned()
            .collect()
    }

    fn cancel_modal_proxy_check(&mut self) {
        if let Some(handle) = self.modal_proxy_task.take() {
            handle.abort();
        }
        if let Some(m) = self.modal.as_mut() {
            m.checking_proxy = false;
        }
    }

    pub fn fill_modal_proxy_from_group(
        &mut self,
        group_name: Option<&str>,
        cx: &mut Context<Self>,
    ) {
        self.cancel_modal_proxy_check();
        let chosen_sp = group_name.and_then(|grp| {
            let candidates: Vec<&SavedProxy> = self
                .saved_proxies
                .iter()
                .filter(|sp| sp.group_tag.eq_ignore_ascii_case(grp))
                .collect();
            if candidates.is_empty() {
                None
            } else {
                let idx = (rand::random::<u32>() as usize) % candidates.len();
                Some(candidates[idx].clone())
            }
        });
        if let Some(m) = self.modal.as_mut() {
            match chosen_sp {
                Some(sp) => {
                    m.proxy_mode = ProxyEditMode::SavedPool;
                    m.draft.profile.assign_saved_proxy(&sp);
                    m.proxy_check_error = None;
                    self.banner_message = Some(format!(
                        "Picked proxy '{}' from group '#{}'",
                        sp.name, sp.group_tag
                    ));
                }
                None => {
                    m.draft.profile.clear_proxy();
                    m.proxy_check_error = None;
                }
            }
            cx.notify();
        }
    }

    pub fn set_modal_proxy_mode(
        &mut self,
        mode: ProxyEditMode,
        cx: &mut Context<Self>,
    ) {
        self.cancel_modal_proxy_check();
        if let Some(m) = self.modal.as_mut() {
            m.proxy_mode = mode;
            m.proxy_check_error = None;
            if mode == ProxyEditMode::Direct {
                m.draft.profile.clear_proxy();
            }
            cx.notify();
        }
    }

    pub fn select_saved_proxy_for_modal(
        &mut self,
        proxy_id: &str,
        cx: &mut Context<Self>,
    ) {
        self.cancel_modal_proxy_check();
        let Some(sp) = self.saved_proxies.iter().find(|p| p.id == proxy_id).cloned() else {
            return;
        };
        if let Some(m) = self.modal.as_mut() {
            m.proxy_mode = ProxyEditMode::SavedPool;
            m.draft.profile.assign_saved_proxy(&sp);
            m.proxy_check_error = None;
            self.banner_message = Some(format!("Selected proxy '{}' (#{})", sp.name, sp.group_tag));
            cx.notify();
        }
    }

    pub fn set_modal_region_preset(
        &mut self,
        tz: &str,
        loc: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(m) = self.modal.as_mut() {
            let tz_s = tz.to_string();
            let loc_s = loc.to_string();
            m.custom_tz_input = cx.new(|cx| InputState::new(window, cx).default_value(tz_s));
            m.custom_locale_input = cx.new(|cx| InputState::new(window, cx).default_value(loc_s));
            cx.notify();
        }
    }

    pub fn check_modal_proxy(&mut self, cx: &mut Context<Self>) {
        self.cancel_modal_proxy_check();
        let Some(m) = self.modal.as_mut() else {
            return;
        };
        let Some(cfg) = m.draft.profile.proxy.clone() else {
            m.proxy_check_error =
                Some("Select a proxy from Proxy manager before checking".to_string());
            cx.notify();
            return;
        };
        m.checking_proxy = true;
        m.proxy_check_error = None;
        cx.notify();

        let tokio_handle = self.tokio_handle.clone();
        let db = self.db.clone();
        let cfg_for_db = cfg.clone();

        let join_handle = tokio_handle.spawn(async move {
            crate::control::check_proxy_config_live(&cfg).await
        });
        let abort_handle = join_handle.abort_handle();
        let task_id = abort_handle.id();
        self.modal_proxy_task = Some(abort_handle);

        cx.spawn(async move |this, cx| {
            let join_res = join_handle.await;
            let _ = this.update(cx, |app, cx| {
                if app
                    .modal_proxy_task
                    .as_ref()
                    .is_some_and(|h| h.id() == task_id)
                {
                    app.modal_proxy_task = None;
                }
                let res = match join_res {
                    Ok(r) => r,
                    Err(e) if e.is_cancelled() => return,
                    Err(e) => Err(anyhow::anyhow!("Join error: {e}")),
                };
                if let Some(m) = app.modal.as_mut() {
                    m.checking_proxy = false;
                    match res {
                        Ok(geo) => {
                            m.draft.profile.resolved_geo = Some(geo.clone());
                            m.proxy_check_error = None;
                            if let Ok(db_guard) = db.lock() {
                                let _ = db_guard.sync_geo_for_proxy_endpoint(&cfg_for_db, &geo);
                            }
                            app.reload_profiles();
                            app.banner_message =
                                Some(format!("Proxy OK: {}", geo.summary_badge()));
                        }
                        Err(e) => {
                            m.draft.profile.resolved_geo = None;
                            m.proxy_check_error = Some(e.to_string());
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn select_profile(
        &mut self,
        profile_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.selected_profile_id = Some(profile_id.to_string());
        self.refresh_selected_bookmarks();
        self.refresh_selected_disk_usage(cx);
        if self.active_view == WorkspaceView::EditProfile
            && let Some(p) = self.profiles.iter().find(|p| p.id == profile_id).cloned()
        {
            self.modal = Some(ProfileModalState::from_profile(
                &self.workspace_root,
                &p,
                true,
                window,
                cx,
            ));
        }
        cx.notify();
    }

    pub fn open_edit_view(
        &mut self,
        profile_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.active_view = WorkspaceView::EditProfile;
        self.select_profile(profile_id, window, cx);
    }

    pub fn open_edit_cookies_view(
        &mut self,
        profile_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.active_view = WorkspaceView::EditProfile;
        self.select_profile(profile_id, window, cx);
        if let Some(m) = self.modal.as_mut() {
            m.active_tab = profile_modal::ProfileEditorTab::Cookies;
        }
        cx.notify();
    }

    pub fn randomize_profile_seed(
        &mut self,
        profile_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(mut p) = self.profiles.iter().find(|p| p.id == profile_id).cloned() else {
            return;
        };
        p.reseed();
        if let Ok(db) = self.db.lock() {
            let _ = db.upsert_profile(&p);
        }
        self.reseed_flash_seed = Some(p.seed);
        self.reload_profiles();
        self.select_profile(profile_id, window, cx);
        self.banner_message = Some(format!("Reseeded '{}' -> #{}", p.name, p.seed));
        cx.notify();
    }

    pub fn generate_batch_profiles(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let prefix = {
            let s = self.batch_prefix_input.read(cx).value().trim().to_string();
            if s.is_empty() {
                "Account".to_string()
            } else {
                s
            }
        };
        let group = self.batch_selected_group.trim().to_string();
        let pool = self.proxies_for_batch_group();
        let requested_count = self
            .batch_count_input
            .read(cx)
            .value()
            .trim()
            .parse::<usize>()
            .unwrap_or(5)
            .clamp(1, 50);

        let mut created = Vec::new();
        let base_idx = self.profiles.len() + 1;

        for i in 0..requested_count {
            let mut p =
                Profile::new_default(format!("{prefix}-{:02}", base_idx + i), self.batch_os);
            p.set_brand(self.batch_brand);
            p.group_tag = group.clone();
            if !pool.is_empty() {
                p.assign_saved_proxy(&pool[i % pool.len()]);
            }
            created.push(p);
        }

        if let Ok(db) = self.db.lock() {
            let _ = db.with_transaction(|db| {
                for p in &created {
                    let _ = db.upsert_profile(p);
                }
                Ok(())
            });
        }
        let count = created.len();
        let last_id = created.last().map(|p| p.id.clone());
        self.reload_profiles();
        if let Some(id) = last_id {
            self.select_profile(&id, window, cx);
        }
        self.active_view = WorkspaceView::Profiles;
        self.banner_message = Some(if group.is_empty() {
            format!("Created {count} profiles")
        } else {
            format!("Created {count} profiles in folder '{group}'")
        });
        cx.notify();
    }

    pub fn export_all_profiles_backup(&mut self, cx: &mut Context<Self>) {
        if let Ok(db) = self.db.lock() {
            match db.export_profiles_json() {
                Ok((path, json)) => {
                    cx.write_to_clipboard(ClipboardItem::new_string(json));
                    self.banner_message = Some(format!(
                        "Exported all profiles JSON to clipboard & {}. {}",
                        path.display(),
                        crate::db::EXPORT_SECRETS_WARNING
                    ));
                }
                Err(e) => {
                    self.banner_message = Some(format!("Export failed: {e}"));
                }
            }
            cx.notify();
        }
    }

    pub fn cancel_extension_task(&mut self, ext_id: &str) -> bool {
        if let Some((handle, flag)) = self.ext_tasks.remove(ext_id) {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
            handle.abort();
            true
        } else {
            false
        }
    }

    pub fn close_popup_modal(&mut self, cx: &mut Context<Self>) {
        if let Some((handle, flag)) = self.ext_url_task.take() {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
            handle.abort();
        }
        if self.downloading_ext {
            self.downloading_ext = false;
            self.banner_message = Some("Canceled extension download".to_string());
        }
        self.popup_modal = None;
        cx.notify();
    }

    pub fn toggle_extension(&mut self, ext_id: &str, cx: &mut Context<Self>) {
        if self.ext_tasks.contains_key(ext_id) {
            self.cancel_extension_task(ext_id);
            if let Ok(db) = self.db.lock() {
                let _ = db.set_extension_enabled(ext_id, false);
            }
            let target_dir = self.workspace_root.join("extensions").join(ext_id);
            if crate::extensions::is_placeholder_extension_dir(&target_dir) {
                crate::extensions::remove_extension_files_in(&self.workspace_root, ext_id);
            }
            self.reload_extensions_only();
            self.banner_message = Some("Stopped extension download".to_string());
            cx.notify();
            return;
        }
        let Some(ext) = self.extensions.iter().find(|e| e.id == ext_id).cloned() else {
            return;
        };
        let next_enabled = !ext.enabled;
        let target_dir = self.workspace_root.join("extensions").join(&ext.id);
        let defer_enable = next_enabled
            && crate::extensions::needs_remote_extension_download_in(&self.workspace_root, &ext);
        if !defer_enable {
            if let Ok(db) = self.db.lock() {
                let _ = db.set_extension_enabled(ext_id, next_enabled);
            }
            self.reload_extensions_only();
        }

        if next_enabled {
            if crate::extensions::needs_remote_extension_download_in(&self.workspace_root, &ext) {
                let eid = ext.id.clone();
                let ename = ext.name.clone();
                let ext_for_task = ext.clone();
                let root_for_task = self.workspace_root.clone();
                let tokio_handle = self.tokio_handle.clone();
                let cancel_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let flag_for_task = cancel_flag.clone();
                let flag_for_ui = cancel_flag.clone();

                let join_handle = tokio_handle.spawn(async move {
                    crate::extensions::activate_extension_cancellable_in(
                        &root_for_task,
                        ext_for_task,
                        &flag_for_task,
                    )
                    .await
                });
                self.ext_tasks
                    .insert(eid.clone(), (join_handle.abort_handle(), cancel_flag));
                self.banner_message = Some(format!("Downloading & activating {}...", ext.name));

                cx.spawn(async move |this, cx| {
                    let res = join_handle.await;
                    let _ = this.update(cx, |app, cx| {
                        if app
                            .ext_tasks
                            .get(&eid)
                            .is_some_and(|(_, f)| Arc::ptr_eq(f, &flag_for_ui))
                        {
                            app.ext_tasks.remove(&eid);
                        }
                        if flag_for_ui.load(std::sync::atomic::Ordering::SeqCst) {
                            cx.notify();
                            return;
                        }
                        match res {
                            Ok(Ok(updated_ext)) => {
                                if let Ok(db) = app.db.lock() {
                                    let _ = db.upsert_extension(&updated_ext);
                                }
                                app.reload_extensions_only();
                                app.banner_message =
                                    Some(format!("Activated & synced extension: {ename}"));
                            }
                            Ok(Err(e)) => {
                                if let Ok(db) = app.db.lock() {
                                    let _ = db.set_extension_enabled(&eid, false);
                                }
                                app.reload_extensions_only();
                                app.banner_message =
                                    Some(format!("Extension sync failed ({ename}): {e}"));
                            }
                            Err(e) if e.is_cancelled() => {}
                            Err(e) => {
                                if let Ok(db) = app.db.lock() {
                                    let _ = db.set_extension_enabled(&eid, false);
                                }
                                app.reload_extensions_only();
                                app.banner_message =
                                    Some(format!("Extension task error ({ename}): {e}"));
                            }
                        }
                        cx.notify();
                    });
                })
                .detach();
            } else {
                let _ = crate::extensions::ensure_extension_unpacked_in(&self.workspace_root, &ext);
                self.banner_message = Some(format!("Enabled extension: {}", ext.name));
            }
        } else {
            if crate::extensions::is_placeholder_extension_dir(&target_dir) {
                crate::extensions::remove_extension_files_in(&self.workspace_root, ext_id);
            }
            self.banner_message = Some(format!("Disabled extension: {}", ext.name));
        }
        cx.notify();
    }

    pub fn open_or_copy_extension_agent_cli(&mut self, ext_id: &str, cx: &mut Context<Self>) {
        let Some(ext) = self.extensions.iter().find(|e| e.id == ext_id).cloned() else {
            return;
        };
        let Some((_runtime_id, entry_url)) =
            crate::extensions::resolve_extension_runtime_info_in(&self.workspace_root, &ext)
        else {
            self.banner_message = Some(format!("Enable '{}' first to unpack its manifest", ext.name));
            cx.notify();
            return;
        };

        let running_target = self
            .selected_profile_id
            .as_ref()
            .and_then(|pid| {
                let prof = self.profiles.iter().find(|p| &p.id == pid)?;
                match self.statuses.get(pid) {
                    Some(ProfileStatus::Running(info)) => {
                        Some((prof.short_id(), info.ws_url.clone()))
                    }
                    _ => None,
                }
            })
            .or_else(|| {
                self.profiles.iter().find_map(|p| match self.statuses.get(&p.id) {
                    Some(ProfileStatus::Running(info)) => {
                        Some((p.short_id(), info.ws_url.clone()))
                    }
                    _ => None,
                })
            });

        if let Some((short_id, ws_url)) = running_target {
            let cli = format!(
                "agent-browser --session bon_{short_id} tab new \"{entry_url}\" && agent-browser --session bon_{short_id} snapshot -i"
            );
            cx.write_to_clipboard(ClipboardItem::new_string(cli));
            let ename = ext.name.clone();
            let tokio_handle = self.tokio_handle.clone();
            self.banner_message = Some(format!(
                "Opening {} in bon_{short_id} & copied Agent CLI...",
                ext.name
            ));
            cx.notify();
            let root_dir = self.workspace_root.clone();
            cx.spawn(async move |this, cx| {
                let res = tokio_handle
                    .spawn_blocking(move || {
                        crate::launcher::agent_open_extension_tab_in(
                            &root_dir, &short_id, &ws_url, &entry_url,
                        )
                    })
                    .await;
                let _ = this.update(cx, |app, cx| {
                    if let Ok(Ok(next_cmd)) = res {
                        app.banner_message =
                            Some(format!("Opened {ename} tab! Next: {next_cmd}"));
                    }
                    cx.notify();
                });
            })
            .detach();
        } else {
            let cli = format!("agent-browser tab new \"{entry_url}\" && agent-browser snapshot -i");
            cx.write_to_clipboard(ClipboardItem::new_string(cli));
            self.banner_message = Some(format!(
                "Copied {} Agent CLI ({entry_url})",
                ext.name
            ));
            cx.notify();
        }
    }
    pub fn pick_extension_file_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let tokio_handle = self.tokio_handle.clone();
        let input_entity = self.ext_file_input.clone();
        cx.spawn_in(window, async move |this, cx| {
            let chosen = tokio_handle
                .spawn_blocking(|| {
                    crate::platform::choose_file_blocking("Choose Extension File (.CRX or .ZIP)", &[])
                })
                .await
                .ok()
                .flatten();

            if let Some(path_str) = chosen {
                let _ = this.update_in(cx, |app, window, cx| {
                    let _ = input_entity;
                    app.ext_file_input = cx.new(|cx| {
                        InputState::new(window, cx)
                            .placeholder("Path to .CRX or .ZIP file")
                            .default_value(path_str)
                    });
                    cx.notify();
                });
            }
        })
        .detach();
    }

    pub fn upload_extension_from_input(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let raw_path = self.ext_file_input.read(cx).value().trim().to_string();
        let tokio_handle = self.tokio_handle.clone();
        let db_arc = self.db.clone();
        let root_dir = self.workspace_root.clone();
        self.banner_message = Some("Installing extension...".to_string());
        cx.notify();

        cx.spawn_in(window, async move |this, cx| {
            let res = tokio_handle
                .spawn_blocking(move || {
                    let path_str = if raw_path.is_empty() {
                        crate::platform::choose_file_blocking(
                            "Choose Extension File (.CRX or .ZIP)",
                            &[],
                        )
                        .ok_or_else(|| anyhow::anyhow!("Canceled file selection"))?
                    } else {
                        raw_path
                    };
                    crate::extensions::install_extension_from_file_in(
                        &root_dir,
                        std::path::Path::new(&path_str),
                    )
                })
                .await
                .unwrap_or_else(|e| Err(anyhow::anyhow!("Upload task error: {e}")));

            let _ = this.update_in(cx, |app, window, cx| {
                match res {
                    Ok(ext) => {
                        let ext_name = ext.name.clone();
                        if let Ok(db) = db_arc.lock() {
                            let _ = db.upsert_extension(&ext);
                        }
                        workspace_views::invalidate_extension_icon_cache(&ext.id);
                        app.reload_profiles();
                        app.ext_file_input = cx.new(|cx| {
                            InputState::new(window, cx).placeholder("Path to .CRX or .ZIP file")
                        });
                        app.popup_modal = None;
                        app.banner_message = Some(format!("Uploaded extension: {ext_name}"));
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        if msg.contains("Canceled") {
                            app.banner_message = None;
                        } else {
                            app.banner_message = Some(format!("Upload Extension failed: {msg}"));
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn download_extension_from_url_input(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let url = self.ext_url_input.read(cx).value().trim().to_string();
        if url.is_empty() {
            self.banner_message = Some("Please paste a Chrome Web Store or .CRX/.ZIP URL".to_string());
            cx.notify();
            return;
        }
        if self.downloading_ext {
            return;
        }
        if let Some((handle, flag)) = self.ext_url_task.take() {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
            handle.abort();
        }
        self.downloading_ext = true;
        self.banner_message = Some("Downloading extension...".to_string());
        cx.notify();

        let db_arc = self.db.clone();
        let tokio_handle = self.tokio_handle.clone();
        let root_dir = self.workspace_root.clone();
        let cancel_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag_for_task = cancel_flag.clone();
        let flag_for_ui = cancel_flag.clone();
        self.ext_url_input = cx.new(|cx| InputState::new(window, cx).placeholder("Input URL"));

        let join_handle = tokio_handle.spawn(async move {
            crate::extensions::download_extension_from_url_cancellable_in(
                &root_dir,
                &url,
                None,
                &flag_for_task,
            )
            .await
        });
        self.ext_url_task = Some((join_handle.abort_handle(), cancel_flag));

        cx.spawn(async move |this, cx| {
            let res = join_handle.await;
            let _ = this.update(cx, |app, cx| {
                if app
                    .ext_url_task
                    .as_ref()
                    .is_some_and(|(_, f)| Arc::ptr_eq(f, &flag_for_ui))
                {
                    app.ext_url_task = None;
                    app.downloading_ext = false;
                }
                if flag_for_ui.load(std::sync::atomic::Ordering::SeqCst) {
                    cx.notify();
                    return;
                }
                match res {
                    Ok(Ok(ext)) => {
                        let ext_name = ext.name.clone();
                        if let Ok(db) = db_arc.lock() {
                            let _ = db.upsert_extension(&ext);
                        }
                        workspace_views::invalidate_extension_icon_cache(&ext.id);
                        app.reload_profiles();
                        app.popup_modal = None;
                        app.banner_message = Some(format!("Downloaded extension: {ext_name}"));
                    }
                    Ok(Err(e)) => {
                        app.banner_message = Some(format!("Download Extension error: {e}"));
                    }
                    Err(e) if e.is_cancelled() => {}
                    Err(e) => {
                        app.banner_message = Some(format!("Download task error: {e}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn request_delete(&mut self, action: PendingDeleteAction, cx: &mut Context<Self>) {
        self.popup_modal = Some(ActivePopupModal::ConfirmDelete(action));
        cx.notify();
    }

    pub fn confirm_pending_delete(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(ActivePopupModal::ConfirmDelete(action)) = self.popup_modal.take() else {
            self.popup_modal = None;
            cx.notify();
            return;
        };
        match action {
            PendingDeleteAction::Profile(id) => {
                self.delete_profile(&id, window, cx);
            }
            PendingDeleteAction::CheckedProfiles => {
                self.delete_checked_profiles(window, cx);
            }
            PendingDeleteAction::PermanentProfile(id) => {
                self.permanently_delete_profile(&id, window, cx);
            }
            PendingDeleteAction::EmptyTrash => {
                self.empty_trash(window, cx);
            }
            PendingDeleteAction::Group(grp) => {
                self.delete_group_and_reset(&grp, window, cx);
            }
            PendingDeleteAction::Proxy(pid) => {
                self.delete_saved_proxy(&pid, cx);
            }
            PendingDeleteAction::CheckedProxies => {
                self.delete_checked_saved_proxies(cx);
            }
            PendingDeleteAction::Tag(tag) => {
                self.delete_tag_and_reset(&tag, cx);
            }
            PendingDeleteAction::Extension(ext_id) => {
                self.cancel_extension_task(&ext_id);
                let ext_name = self
                    .extensions
                    .iter()
                    .find(|e| e.id == ext_id)
                    .map(|e| e.name.clone())
                    .unwrap_or_else(|| ext_id.clone());
                let removed = self
                    .db
                    .lock()
                    .ok()
                    .and_then(|db| db.delete_extension(&ext_id).ok())
                    .unwrap_or(false);
                if removed {
                    crate::extensions::remove_extension_files_in(&self.workspace_root, &ext_id);
                    workspace_views::invalidate_extension_icon_cache(&ext_id);
                    self.reload_profiles();
                    self.banner_message = Some(format!("Removed extension: {ext_name}"));
                } else {
                    self.banner_message = Some("Default extensions cannot be deleted".to_string());
                }
                cx.notify();
            }
            PendingDeleteAction::WipeProfile(id) => {
                self.wipe_single_profile_data(&id, cx);
            }
            PendingDeleteAction::CleanProfileCache(id) => {
                self.clean_single_profile_cache(&id, cx);
            }
            PendingDeleteAction::CleanCheckedCache => {
                self.clean_checked_profiles_cache(cx);
            }
        }
    }

    pub fn toggle_profile_sort(&mut self, col: ProfileSortColumn, cx: &mut Context<Self>) {
        if self.sort_col == Some(col) {
            self.sort_asc = !self.sort_asc;
        } else {
            self.sort_col = Some(col);
            self.sort_asc = !matches!(col, ProfileSortColumn::Updated | ProfileSortColumn::Status);
        }
        cx.notify();
    }

    pub fn filtered_profile_indices_rc(&self) -> std::rc::Rc<[usize]> {
        let rev = self.profile_data_rev;
        let status_sig = if self.sort_col == Some(ProfileSortColumn::Status) {
            // Hash each (id, rank) pair: summing id lengths made A:Running->Stopped + B:Stopped->Running invisible.
            self.statuses
                .iter()
                .fold(0u64, |acc, (k, st)| {
                    use std::hash::{Hash, Hasher};
                    let r: u8 = match st {
                        ProfileStatus::Running(_) => 3,
                        ProfileStatus::Starting => 2,
                        ProfileStatus::Error => 1,
                        ProfileStatus::Stopped => 0,
                    };
                    let mut h = std::collections::hash_map::DefaultHasher::new();
                    (k, r).hash(&mut h);
                    acc.wrapping_add(h.finish())
                })
        } else {
            0
        };
        if let Some((c_rev, c_q, c_grp, c_col, c_asc, c_sig, cached)) =
            self.profile_indices_cache.borrow().as_ref()
            && *c_rev == rev
            && c_q == &self.search_query
            && c_grp == &self.selected_group
            && *c_col == self.sort_col
            && *c_asc == self.sort_asc
            && *c_sig == status_sig
        {
            return cached.clone();
        }
        let group_opt = (self.selected_group != "All").then_some(self.selected_group.as_str());
        let mut out: Vec<usize> = self
            .profiles
            .iter()
            .enumerate()
            .filter_map(|(i, p)| p.matches_filter(&self.search_query, group_opt).then_some(i))
            .collect();
        if let Some(col) = self.sort_col {
            let asc = self.sort_asc;
            let status_rank = |id: &str| -> u8 {
                match self.statuses.get(id) {
                    Some(ProfileStatus::Running(_)) => 3,
                    Some(ProfileStatus::Starting) => 2,
                    Some(ProfileStatus::Error) => 1,
                    _ => 0,
                }
            };
            let cmp_ci = |s1: &str, s2: &str| {
                s1.bytes()
                    .map(|b| b.to_ascii_lowercase())
                    .cmp(s2.bytes().map(|b| b.to_ascii_lowercase()))
            };
            out.sort_by(|&ia, &ib| {
                let a = &self.profiles[ia];
                let b = &self.profiles[ib];
                let empty_ord = match col {
                    ProfileSortColumn::Tags => {
                        let a_empty = a.tags.is_empty() && a.group_tag.trim().is_empty();
                        let b_empty = b.tags.is_empty() && b.group_tag.trim().is_empty();
                        a_empty.cmp(&b_empty)
                    }
                    ProfileSortColumn::Notes => {
                        a.notes.trim().is_empty().cmp(&b.notes.trim().is_empty())
                    }
                    ProfileSortColumn::Proxy => a.proxy.is_none().cmp(&b.proxy.is_none()),
                    _ => std::cmp::Ordering::Equal,
                };
                if empty_ord != std::cmp::Ordering::Equal {
                    return empty_ord;
                }
                let ord = match col {
                    ProfileSortColumn::Id => cmp_ci(&a.id, &b.id),
                    ProfileSortColumn::Name => cmp_ci(&a.name, &b.name),
                    ProfileSortColumn::Tags => {
                        let a_lbl = a
                            .tags
                            .first()
                            .map(String::as_str)
                            .unwrap_or(a.group_tag.trim());
                        let b_lbl = b
                            .tags
                            .first()
                            .map(String::as_str)
                            .unwrap_or(b.group_tag.trim());
                        cmp_ci(a_lbl, b_lbl)
                    }
                    ProfileSortColumn::Notes => cmp_ci(a.notes.trim(), b.notes.trim()),
                    ProfileSortColumn::Proxy => match (&a.proxy, &b.proxy) {
                        (Some(pa), Some(pb)) => {
                            cmp_ci(&pa.host, &pb.host).then_with(|| pa.port.cmp(&pb.port))
                        }
                        _ => std::cmp::Ordering::Equal,
                    },
                    ProfileSortColumn::Updated => a
                        .last_launched_at
                        .unwrap_or(0)
                        .cmp(&b.last_launched_at.unwrap_or(0))
                        .then_with(|| a.created_at.cmp(&b.created_at)),
                    ProfileSortColumn::Status => status_rank(&a.id).cmp(&status_rank(&b.id)),
                };
                let final_ord = if asc { ord } else { ord.reverse() };
                final_ord.then_with(|| b.created_at.cmp(&a.created_at))
            });
        }
        let rc: std::rc::Rc<[usize]> = out.into();
        *self.profile_indices_cache.borrow_mut() = Some((
            rev,
            self.search_query.clone(),
            self.selected_group.clone(),
            self.sort_col,
            self.sort_asc,
            status_sig,
            rc.clone(),
        ));
        rc
    }

    pub fn filtered_profile_indices(&self) -> Vec<usize> {
        self.filtered_profile_indices_rc().to_vec()
    }

    pub fn distinct_groups_with_counts(&self) -> Vec<(String, usize)> {
        self.cached_group_counts.clone()
    }

    /// Preset tags first, then every custom tag already used by any profile.
    pub fn tag_choices(&self) -> Vec<String> {
        let mut out: Vec<String> = Profile::PRESET_TAGS.iter().map(|t| t.to_string()).collect();
        for t in self.profiles.iter().flat_map(|p| p.tags.iter()) {
            if !out.iter().any(|o| o.eq_ignore_ascii_case(t)) {
                out.push(t.clone());
            }
        }
        out
    }

    pub fn open_create_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let default_name = format!("Profile-{:02}", self.profiles.len() + 1);
        let profile = Profile::new_default(default_name, PlatformType::HOST);
        self.show_create_modal(&profile, window, cx);
    }

    fn show_create_modal(&mut self, profile: &Profile, window: &mut Window, cx: &mut Context<Self>) {
        let mut modal = ProfileModalState::from_profile(&self.workspace_root, profile, false, window, cx);
        modal.templates = self.db.lock().map(|db| db.list_templates()).unwrap_or_default();
        self.modal = Some(modal);
        self.active_view = WorkspaceView::EditProfile;
        cx.notify();
    }

    pub fn open_create_modal_from_template(&mut self, name: &str, window: &mut Window, cx: &mut Context<Self>) {
        let typed = self.modal.as_ref().map(|m| m.name_input.read(cx).value().to_string()).unwrap_or_default();
        let loaded = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("Database lock poisoned"))
            .and_then(|db| db.load_template(name));
        match loaded {
            Ok(t) => {
                self.show_create_modal(&Profile::from_template(&t, typed), window, cx);
                self.banner_message = Some(format!("Applied template '{name}' with a new fingerprint"));
            }
            Err(e) => self.banner_message = Some(format!("{e:#}")),
        }
        cx.notify();
    }

    pub fn save_modal_as_template(&mut self, cx: &mut Context<Self>) {
        let Some(modal) = self.modal.as_mut() else {
            return;
        };
        let saved = modal.build_profile(cx).and_then(|p| {
            let db = self.db.lock().map_err(|_| anyhow::anyhow!("Database lock poisoned"))?;
            let name = db.save_template(&p.name, &p)?;
            Ok((name, db.list_templates()))
        });
        match saved {
            Ok((name, all)) => {
                modal.templates = all;
                self.banner_message = Some(format!("Saved template '{name}' (without proxy, cookies, notes and 2FA)"));
            }
            Err(e) => modal.validation_error = Some(e.to_string()),
        }
        cx.notify();
    }

    pub fn update_extensions_ui(&mut self, cx: &mut Context<Self>) {
        if self.updating_extensions {
            return;
        }
        self.updating_extensions = true;
        self.banner_message = Some("Checking the Chrome Web Store for extension updates...".to_string());
        cx.notify();
        let (root, exts, tokio) = (self.workspace_root.clone(), self.extensions.clone(), self.tokio_handle.clone());
        cx.spawn(async move |this, cx| {
            let res = tokio
                .spawn(async move { crate::extensions::update_store_extensions_in(&root, exts).await })
                .await
                .unwrap_or_else(|e| Err(anyhow::anyhow!("Join error: {e}")));
            let _ = this.update(cx, |app, cx| {
                app.updating_extensions = false;
                for ext in &app.extensions {
                    crate::ui::workspace_views::invalidate_extension_icon_cache(&ext.id);
                }
                app.banner_message = Some(match res {
                    Err(e) => format!("{e:#}"),
                    Ok(done) => {
                        let changed: Vec<String> = done
                            .iter()
                            .filter_map(|(n, old, r)| r.as_ref().ok().filter(|new| *new != old).map(|new| format!("{n} {new}")))
                            .collect();
                        let failed: Vec<String> =
                            done.iter().filter_map(|(n, _, r)| r.as_ref().err().map(|e| format!("{n}: {e}"))).collect();
                        if !failed.is_empty() {
                            format!("Update failed for {}", failed.join("; "))
                        } else if changed.is_empty() {
                            format!("{} extension(s) already up to date", done.len())
                        } else {
                            format!("Updated {}", changed.join(", "))
                        }
                    }
                });
                cx.notify();
            });
        })
        .detach();
    }

    pub fn reload_schedules(&mut self) {
        self.schedules = self.db.lock().ok().and_then(|db| crate::schedule::list(&db).ok()).unwrap_or_default();
    }

    /// Runs a schedule change, then shows its result or error in the banner.
    pub fn change_schedule(
        &mut self,
        change: impl FnOnce(&crate::db::Database) -> anyhow::Result<String>,
        cx: &mut Context<Self>,
    ) {
        let res = self.db.lock().map_err(|_| anyhow::anyhow!("Database lock poisoned")).and_then(|db| change(&db));
        self.banner_message = Some(res.unwrap_or_else(|e| format!("{e:#}")));
        self.reload_schedules();
        cx.notify();
    }

    pub fn add_schedule_ui(&mut self, cx: &mut Context<Self>) {
        let Some(ActivePopupModal::AgentFlows(af)) = &self.popup_modal else {
            return;
        };
        let flow = af.save_name_input.read(cx).value().trim().to_string();
        let spec = af.schedule_input.read(cx).value().trim().to_string();
        let target = af.target_id.clone().or_else(|| self.selected_profile_id.clone());
        let Some(target) = target else {
            self.banner_message = Some("Select a profile first".to_string());
            cx.notify();
            return;
        };
        self.change_schedule(
            move |db| {
                if flow.is_empty() {
                    anyhow::bail!("Enter the flow name first");
                }
                crate::schedule::add(db, &flow, &target, &spec)?;
                Ok(format!("Scheduled '{flow}' {spec}. It runs while BonLogin is open"))
            },
            cx,
        );
    }

    pub fn save_modal_profile(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(m) = self.modal.as_mut() {
            let n = m.bookmark_name_input.clone();
            let u = m.bookmark_url_input.clone();
            profile_modal::push_bookmark_from_inputs(&mut m.bookmarks, &n, &u, window, cx);
        }
        let Some(modal) = self.modal.as_ref() else {
            return;
        };
        let cookies_raw = modal.cookies_input.read(cx).value().to_string();
        let bm_items = modal.bookmarks.clone();
        match modal.build_profile(cx) {
            Ok(profile) => {
                let save_res = self
                    .db
                    .lock()
                    .map_err(|_| anyhow::anyhow!("Database lock poisoned"))
                    .and_then(|db| db.save_profile_bundle(&profile, Some(&cookies_raw), Some(&bm_items)));
                let normalized_cookies = match save_res {
                    Ok(bundle_opt) => bundle_opt,
                    Err(e) => {
                        let msg = e.to_string();
                        if let Some(m) = self.modal.as_mut() {
                            if msg.contains("Bookmark") {
                                m.active_tab = profile_modal::ProfileEditorTab::Bookmarks;
                            } else if !cookies_raw.trim().is_empty() && !msg.contains("SQLite") {
                                m.active_tab = profile_modal::ProfileEditorTab::Cookies;
                            }
                            m.validation_error = Some(msg);
                        }
                        cx.notify();
                        return;
                    }
                };

                let saved_id = profile.id.clone();
                let saved_name = profile.name.clone();
                let live_pair = self.running_session_pair(&saved_id);
                self.reload_profiles();
                self.select_profile(&saved_id, window, cx);
                self.active_view = WorkspaceView::Profiles;
                if let (Some((sid, ws_url)), Some(bundle)) = (live_pair, normalized_cookies) {
                    let badge = bundle.summary_badge();
                    let state_str = bundle.to_state_json_pretty();
                    let tokio_handle = self.tokio_handle.clone();
                    let prof_name = saved_name.clone();
                    self.banner_message = Some(format!(
                        "Saved '{saved_name}' & injecting {badge} into live browser..."
                    ));
                    cx.notify();
                    let root_dir = self.workspace_root.clone();
                    cx.spawn(async move |this, cx| {
                        let res = tokio_handle
                            .spawn_blocking(move || {
                                crate::launcher::agent_import_state_or_cookies_in(
                                    &root_dir, &sid, &ws_url, &state_str,
                                )
                            })
                            .await
                            .unwrap_or_else(|e| Err(anyhow::anyhow!("Join error: {e}")));
                        let _ = this.update(cx, |app, cx| {
                            app.banner_message = Some(match res {
                                Ok(msg) => format!("Saved '{prof_name}' • {msg}"),
                                Err(e) => format!("Saved '{prof_name}', live cookie inject failed: {e}"),
                            });
                            cx.notify();
                        });
                    })
                    .detach();
                } else {
                    self.banner_message = Some(format!("Saved profile '{saved_name}'"));
                    cx.notify();
                }
            }
            Err(e) => {
                if let Some(m) = self.modal.as_mut() {
                    m.validation_error = Some(e.to_string());
                }
                cx.notify();
            }
        }
    }

    pub fn set_modal_cookies_text(
        &mut self,
        text: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(m) = self.modal.as_mut() else {
            return;
        };
        m.validation_error = None;
        m.cookies_input = cx.new(|cx| {
            crate::ui::input::TextareaState::new(window, cx)
                .rows(14)
                .placeholder("Paste Cookie-Editor JSON [...], State JSON, J2Team JSON, Netscape .txt, cURL, or key=value...")
                .default_value(text)
        });
        cx.notify();
    }

    pub fn pick_modal_cookie_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let tokio_handle = self.tokio_handle.clone();
        let startup_url = self
            .modal
            .as_ref()
            .map(|m| m.startup_url_input.read(cx).value().to_string())
            .unwrap_or_default();
        cx.spawn_in(window, async move |this, cx| {
            let loaded = tokio_handle
                .spawn_blocking(move || -> anyhow::Result<Option<(String, String)>> {
                    let Some(path_str) = crate::platform::choose_file_blocking(
                        "Choose Cookie File (.json or .txt)",
                        &[],
                    ) else {
                        return Ok(None);
                    };
                    let raw = std::fs::read_to_string(&path_str)?;
                    Ok(Some((path_str, raw)))
                })
                .await
                .unwrap_or(Ok(None));

            let _ = this.update_in(cx, |app, window, cx| match loaded {
                Ok(Some((path_str, raw))) => {
                    match crate::launcher::parse_and_normalize_cookies(&raw, Some(&startup_url)) {
                        Ok(bundle) => {
                            let badge = bundle.summary_badge();
                            app.set_modal_cookies_text(bundle.to_state_json_pretty(), window, cx);
                            app.banner_message =
                                Some(format!("Imported {badge} from {path_str}"));
                        }
                        Err(e) => {
                            app.set_modal_cookies_text(raw, window, cx);
                            if let Some(m) = app.modal.as_mut() {
                                m.validation_error = Some(format!("Cookie file error: {e}"));
                            }
                        }
                    }
                    cx.notify();
                }
                Ok(None) => {}
                Err(e) => {
                    app.banner_message = Some(format!("Failed to read cookie file: {e}"));
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub fn paste_modal_cookies_from_clipboard(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(clip) = cx.read_from_clipboard().and_then(|item| item.text()) else {
            self.banner_message = Some("Clipboard is empty".to_string());
            cx.notify();
            return;
        };
        if clip.trim().is_empty() {
            self.banner_message = Some("Clipboard text is empty".to_string());
            cx.notify();
            return;
        }
        let startup_url = self
            .modal
            .as_ref()
            .map(|m| m.startup_url_input.read(cx).value().to_string())
            .unwrap_or_default();
        match crate::launcher::parse_and_normalize_cookies(&clip, Some(&startup_url)) {
            Ok(bundle) => {
                let badge = bundle.summary_badge();
                self.set_modal_cookies_text(bundle.to_state_json_pretty(), window, cx);
                self.banner_message = Some(format!("Pasted & normalized {badge}"));
            }
            Err(_) => {
                self.set_modal_cookies_text(clip, window, cx);
                self.banner_message = Some("Pasted raw text from clipboard".to_string());
            }
        }
        cx.notify();
    }

    pub fn format_modal_cookies(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(m) = self.modal.as_ref() else {
            return;
        };
        let raw = m.cookies_input.read(cx).value().to_string();
        let startup_url = m.startup_url_input.read(cx).value().to_string();
        if raw.trim().is_empty() {
            return;
        }
        match crate::launcher::parse_and_normalize_cookies(&raw, Some(&startup_url)) {
            Ok(bundle) => {
                let badge = bundle.summary_badge();
                self.set_modal_cookies_text(bundle.to_state_json_pretty(), window, cx);
                self.banner_message = Some(format!("Normalized {badge}"));
            }
            Err(e) => {
                if let Some(m) = self.modal.as_mut() {
                    m.validation_error = Some(format!("Cookie format error: {e}"));
                }
            }
        }
        cx.notify();
    }

    pub fn clone_profile(
        &mut self,
        profile_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(orig) = self.profiles.iter().find(|p| p.id == profile_id).cloned() else {
            return;
        };
        let Some(cloned) = self
            .db
            .lock()
            .ok()
            .and_then(|db| db.clone_profiles(&orig, 1, None).ok())
            .and_then(|mut v| v.pop())
        else {
            return;
        };
        let new_id = cloned.id.clone();
        self.reload_profiles();
        self.select_profile(&new_id, window, cx);
        self.banner_message = Some(format!(
            "Cloned '{}' -> seed #{}",
            cloned.name, cloned.seed
        ));
        cx.notify();
    }
    pub fn open_clone_modal(
        &mut self,
        profile_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(orig) = self.profiles.iter().find(|p| p.id == profile_id) else {
            return;
        };
        let orig_name = orig.name.clone();
        let target_id = orig.id.clone();
        let count_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("1–50")
                .default_value("3")
        });
        let prefix_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Name prefix")
                .default_value(format!("{orig_name} Copy"))
        });
        self.popup_modal = Some(ActivePopupModal::CloneProfile(CloneProfileModalState {
            target_id,
            count_input,
            prefix_input,
        }));
        cx.notify();
    }

    pub fn submit_clone_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(ActivePopupModal::CloneProfile(cm)) = self.popup_modal.take() else {
            return;
        };
        let Some(src) = self.profiles.iter().find(|p| p.id == cm.target_id).cloned() else {
            return;
        };
        let count = cm
            .count_input
            .read(cx)
            .value()
            .trim()
            .parse::<usize>()
            .unwrap_or(1)
            .clamp(1, 50);
        let prefix = cm.prefix_input.read(cx).value().trim().to_string();
        let last_id = self
            .db
            .lock()
            .ok()
            .and_then(|db| db.clone_profiles(&src, count, Some(&prefix)).ok())
            .and_then(|v| v.last().map(|p| p.id.clone()));
        self.popup_modal = None;
        self.reload_profiles();
        if let Some(id) = last_id {
            self.select_profile(&id, window, cx);
        }
        self.banner_message = Some(format!("Cloned {count} profile(s) from '{}'", src.name));
        cx.notify();
    }

    pub fn wipe_single_profile_data(&mut self, profile_id: &str, cx: &mut Context<Self>) {
        let Some(prof) = self.profiles.iter().find(|p| p.id == profile_id).cloned() else {
            return;
        };
        if matches!(
            self.statuses.get(profile_id),
            Some(ProfileStatus::Running(_) | ProfileStatus::Starting)
        ) {
            self.banner_message =
                Some("Stop the browser before wiping profile data".to_string());
            cx.notify();
            return;
        }
        if let Some(prev) = self.profile_aux_tasks.remove(profile_id) {
            prev.abort();
        }
        let pid = prof.id.clone();
        let pid_done = pid.clone();
        let name = prof.name.clone();
        if self.selected_profile_id.as_deref() == Some(profile_id) {
            self.selected_disk_usage = "0 B".to_string();
        }
        self.banner_message = Some(format!("Wiping browser data for '{name}'..."));
        cx.notify();
        let root_dir = self.workspace_root.clone();
        let tokio_handle = self.tokio_handle.clone();
        let join_handle =
            tokio_handle.spawn_blocking(move || crate::launcher::wipe_profile_data_in(&root_dir, &pid));
        let abort_handle = join_handle.abort_handle();
        let task_id = abort_handle.id();
        self.profile_aux_tasks
            .insert(profile_id.to_string(), abort_handle);
        cx.spawn(async move |this, cx| {
            let res = join_handle
                .await
                .unwrap_or_else(|e| Err(anyhow::anyhow!("Join error: {e}")));
            let _ = this.update(cx, |app, cx| {
                if app
                    .profile_aux_tasks
                    .get(&pid_done)
                    .is_some_and(|h| h.id() == task_id)
                {
                    app.profile_aux_tasks.remove(&pid_done);
                }
                app.banner_message = Some(match res {
                    Ok(()) => format!("Wiped browser data for '{name}' (profile config kept)"),
                    Err(e) => format!("Wipe data failed: {e}"),
                });
                cx.notify();
            });
        })
        .detach();
    }

    pub fn reseed_checked_profiles(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let targets: Vec<Profile> = self
            .profiles
            .iter()
            .filter(|p| self.checked_profile_ids.contains(&p.id))
            .cloned()
            .collect();
        if targets.is_empty() {
            return;
        }
        let count = targets.len();
        if let Ok(db) = self.db.lock() {
            let _ = db.with_transaction(|db| {
                for mut p in targets {
                    p.reseed();
                    let _ = db.upsert_profile(&p);
                }
                Ok(())
            });
        }
        self.reload_profiles();
        if let Some(sel) = self.selected_profile_id.clone() {
            self.select_profile(&sel, window, cx);
        }
        self.banner_message = Some(format!("Reseeded fingerprints for {count} profile(s)"));
        cx.notify();
    }

    pub fn rotate_proxies_for_checked(&mut self, cx: &mut Context<Self>) {
        let ids: Vec<String> = self
            .profiles
            .iter()
            .filter(|p| {
                self.checked_profile_ids.contains(&p.id)
                    && p.proxy
                        .as_ref()
                        .and_then(|px| px.change_ip_url.as_ref())
                        .is_some()
            })
            .map(|p| p.id.clone())
            .collect();
        if ids.is_empty() {
            self.banner_message =
                Some("No checked profiles have a proxy rotation URL configured".to_string());
            cx.notify();
            return;
        }
        for id in ids {
            self.rotate_profile_proxy_ip(&id, cx);
        }
    }

    pub fn rotate_checked_saved_proxies(&mut self, cx: &mut Context<Self>) {
        let ids: Vec<String> = self
            .saved_proxies
            .iter()
            .filter(|sp| {
                self.checked_proxy_ids.contains(&sp.id) && sp.config.change_ip_url.is_some()
            })
            .map(|sp| sp.id.clone())
            .collect();
        if ids.is_empty() {
            self.banner_message =
                Some("No selected proxies have a rotation URL (|http://...)".to_string());
            cx.notify();
            return;
        }
        for id in ids {
            self.rotate_saved_proxy_ip(&id, cx);
        }
    }

    pub fn open_edit_proxy_modal(
        &mut self,
        proxy_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(sp) = self.saved_proxies.iter().find(|p| p.id == proxy_id).cloned() else {
            return;
        };
        let name_val = sp.name.clone();
        let rot_val = sp.config.change_ip_url.clone().unwrap_or_default();
        let exp_val = sp
            .expired_at
            .map(crate::models::format_unix_dd_mm_yyyy)
            .unwrap_or_default();
        let conn_val = {
            let mut c = sp.config.clone();
            c.change_ip_url = None;
            c.to_editable_string()
        };
        let conn_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("host:port:user:pass or socks5://user:pass@host:port")
                .default_value(conn_val)
        });
        let name_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Proxy name")
                .default_value(name_val)
        });
        let rotate_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Rotation webhook URL (http://...)")
                .default_value(rot_val)
        });
        let expire_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("DD/MM/YYYY or days (empty = no expiry)")
                .default_value(exp_val)
        });
        self.popup_modal = Some(ActivePopupModal::EditProxy(EditProxyModalState {
            proxy_id: sp.id,
            selected_tag: sp.group_tag,
            name_input,
            conn_input,
            rotate_input,
            expire_input,
        }));
        cx.notify();
    }

    pub fn save_edit_proxy_modal(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let Some(ActivePopupModal::EditProxy(em)) = self.popup_modal.as_ref() else {
            return;
        };
        let Some(mut sp) = self
            .saved_proxies
            .iter()
            .find(|p| p.id == em.proxy_id)
            .cloned()
        else {
            self.popup_modal = None;
            return;
        };
        let conn_raw = em.conn_input.read(cx).value().trim().to_string();
        let next_conn = match crate::models::ProxyConfig::parse_with_default_protocol(
            &conn_raw,
            sp.config.protocol,
        ) {
            Ok(Some(c)) => c,
            Ok(None) => {
                self.banner_message = Some("Proxy must not be empty".to_string());
                cx.notify();
                return;
            }
            Err(e) => {
                self.banner_message = Some(format!("Invalid proxy: {e}"));
                cx.notify();
                return;
            }
        };
        let rot_raw = em.rotate_input.read(cx).value().trim().to_string();
        let next_rot = if rot_raw.is_empty()
            || rot_raw.eq_ignore_ascii_case("none")
            || rot_raw.eq_ignore_ascii_case("clear")
        {
            None
        } else if rot_raw.starts_with("http://") || rot_raw.starts_with("https://") {
            Some(rot_raw)
        } else {
            self.banner_message =
                Some("Rotation URL must start with http:// or https:// (or leave empty)".to_string());
            cx.notify();
            return;
        };
        let exp_raw = em.expire_input.read(cx).value().trim().to_string();
        let next_exp = match crate::models::SavedProxy::parse_expiration_strict(&exp_raw) {
            Ok(exp) => exp,
            Err(msg) => {
                self.banner_message = Some(msg.to_string());
                cx.notify();
                return;
            }
        };
        let new_name = em.name_input.read(cx).value().trim().to_string();
        if !new_name.is_empty() {
            sp.name = new_name;
        }
        sp.group_tag = em.selected_tag.trim().to_string();
        let c = &sp.config;
        if (next_conn.protocol, &next_conn.host, next_conn.port, &next_conn.username, &next_conn.password)
            != (c.protocol, &c.host, c.port, &c.username, &c.password)
        {
            if let Ok(db) = self.db.lock() {
                let _ = db.repoint_profiles_proxy(&sp.config, &next_conn);
            }
            sp.config.protocol = next_conn.protocol;
            sp.config.host = next_conn.host;
            sp.config.port = next_conn.port;
            sp.config.username = next_conn.username;
            sp.config.password = next_conn.password;
            sp.resolved_geo = None;
            sp.last_error = None;
        }
        sp.config.change_ip_url = next_rot;
        sp.expired_at = next_exp;
        if let Ok(db) = self.db.lock() {
            let _ = db.upsert_proxy(&sp);
        }
        self.popup_modal = None;
        self.reload_profiles();
        self.banner_message = Some(format!("Updated proxy '{}'", sp.name));
        cx.notify();
    }

    pub fn pick_and_import_json_ui(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let tokio_handle = self.tokio_handle.clone();
        let db = self.db.clone();
        cx.spawn_in(window, async move |this, cx| {
            let res = tokio_handle
                .spawn_blocking(move || -> anyhow::Result<Option<(String, usize)>> {
                    let Some(path_str) = crate::platform::choose_file_blocking(
                        "Choose BonLogin Profiles JSON Backup",
                        &["json"],
                    ) else {
                        return Ok(None);
                    };
                    let raw = std::fs::read_to_string(&path_str)?;
                    let count = db
                        .lock()
                        .map_err(|_| anyhow::anyhow!("DB lock error"))?
                        .import_profiles_json(&raw)?;
                    Ok(Some((path_str, count)))
                })
                .await
                .unwrap_or(Ok(None));
            let _ = this.update(cx, |app, cx| {
                match res {
                    Ok(Some((path_str, count))) => {
                        app.reload_profiles();
                        app.banner_message =
                            Some(format!("Imported {count} profile(s) from JSON ({path_str})"));
                    }
                    Ok(None) => {}
                    Err(e) => {
                        app.banner_message = Some(format!("JSON import failed: {e}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn broadcast_totp_to_checked_running(&mut self, cx: &mut Context<Self>) {
        let targets: Vec<(Profile, u16)> = self
            .profiles
            .iter()
            .filter(|p| {
                (self.checked_profile_ids.is_empty() || self.checked_profile_ids.contains(&p.id))
                    && !p.totp_secret.trim().is_empty()
            })
            .filter_map(|p| match self.statuses.get(&p.id) {
                Some(ProfileStatus::Running(info)) => Some((p.clone(), info.cdp_port)),
                _ => None,
            })
            .collect();
        if targets.is_empty() {
            self.banner_message =
                Some("No running profiles with 2FA secret configured".to_string());
            cx.notify();
            return;
        }
        let total = targets.len();
        let tokio_handle = self.tokio_handle.clone();
        cx.spawn(async move |this, cx| {
            let ok_count = tokio_handle
                .spawn_blocking(move || {
                    std::thread::scope(|s| {
                        let handles: Vec<_> = targets
                            .into_iter()
                            .map(|(p, port)| {
                                s.spawn(move || crate::launcher::cdp_type_totp(&p, port).is_ok())
                            })
                            .collect();
                        handles
                            .into_iter()
                            .filter_map(|h| h.join().ok().filter(|&ok| ok))
                            .count()
                    })
                })
                .await
                .unwrap_or(0);
            let _ = this.update(cx, |app, cx| {
                app.banner_message = Some(format!(
                    "Typed 2FA TOTP code across {ok_count}/{total} running browser(s)"
                ));
                cx.notify();
            });
        })
        .detach();
    }

    pub fn copy_pinned_tab_cli(&mut self, profile_id: &str, cx: &mut Context<Self>) {
        let Some(prof) = self.profiles.iter().find(|p| p.id == profile_id).cloned() else {
            return;
        };
        let short_id = prof.short_id();
        let cmd = if let Some(ProfileStatus::Running(info)) = self.statuses.get(profile_id).cloned() {
            let sid = short_id.clone();
            let ws = info.ws_url.clone();
            let root_dir = self.workspace_root.clone();
            self.tokio_handle.spawn_blocking(move || {
                let _ = crate::launcher::ensure_agent_browser_pinned_tab_in(
                    &root_dir, &sid, "tab1", &ws, None,
                );
            });
            format!(
                "{} && agent-browser --session bon_{short_id}_tab1 snapshot -i -c",
                info.pinned_tab_cli(&short_id, "tab1")
            )
        } else {
            format!("bon-login launch {short_id} --pin-tab tab1")
        };
        cx.write_to_clipboard(ClipboardItem::new_string(cmd));
        self.banner_message = Some(format!(
            "Copied Pinned-Tab Agent CLI (session bon_{short_id}_tab1)"
        ));
        cx.notify();
    }

    pub fn open_agent_flows_modal(
        &mut self,
        profile_id: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.saved_flows = crate::flows::list_saved_flows_in(&self.workspace_root);
        let save_name_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Flow name (e.g. login_flow)")
        });
        let vars_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Vars: key=val, pass=123 (optional)")
        });
        let csv_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Path to .csv file (or leave empty)")
        });
        let add_step_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(
                "Step for flow named above, e.g. --out otp http https://api.x/otp  or  fill \"#otp\" {{otp}}",
            )
        });
        let schedule_input = cx.new(|cx| InputState::new(window, cx).placeholder("every 6h  or  daily 09:00"));
        self.reload_schedules();
        self.popup_modal = Some(ActivePopupModal::AgentFlows(AgentFlowsModalState {
            schedule_input,
            target_id: profile_id,
            expanded_flow_name: None,
            save_name_input,
            vars_input,
            csv_input,
            add_step_input,
            concurrency: 3,
        }));
        cx.notify();
    }

    /// Same syntax as `bon-login flow add <flow> ...`; targets the flow named in the name input.
    pub fn add_flow_step_ui(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(ActivePopupModal::AgentFlows(af)) = self.popup_modal.clone() else {
            return;
        };
        let raw_name = af.save_name_input.read(cx).value().trim().to_string();
        if raw_name.is_empty() {
            self.banner_message = Some("Enter a flow name first".to_string());
            cx.notify();
            return;
        }
        let line = af.add_step_input.read(cx).value().to_string();
        let tokens = crate::flows::split_step_line(&line);
        let added = crate::flows::parse_step_tokens(&tokens).and_then(|(at, step)| {
            crate::flows::add_flow_step_in(&self.workspace_root, &raw_name, at, step)
        });
        match added {
            Ok(flow) => {
                if let Some(ActivePopupModal::AgentFlows(m)) = self.popup_modal.as_mut() {
                    m.add_step_input = cx.new(|cx| {
                        InputState::new(window, cx).placeholder("Next step (same syntax)")
                    });
                    m.expanded_flow_name = Some(flow.name.clone());
                }
                self.saved_flows = crate::flows::list_saved_flows_in(&self.workspace_root);
                self.banner_message =
                    Some(format!("Added step to '{}' ({} steps)", flow.name, flow.steps.len()));
            }
            Err(e) => {
                self.banner_message = Some(format!("Add step failed: {e:#}"));
            }
        }
        cx.notify();
    }

    pub fn save_history_as_flow_ui(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(ActivePopupModal::AgentFlows(af)) = self.popup_modal.clone() else {
            return;
        };
        let raw_name = af.save_name_input.read(cx).value().trim().to_string();
        if raw_name.is_empty() {
            self.banner_message = Some("Enter a flow name first".to_string());
            cx.notify();
            return;
        }
        let target_prof = af
            .target_id
            .as_ref()
            .or(self.selected_profile_id.as_ref())
            .and_then(|id| self.profiles.iter().find(|p| &p.id == id))
            .cloned();
        let Some(prof) = target_prof else {
            self.banner_message = Some("Select a profile first".to_string());
            cx.notify();
            return;
        };
        let raw_vars = af.vars_input.read(cx).value().to_string();
        let var_pairs: Vec<(String, String)> =
            crate::flows::parse_flow_vars_text(&raw_vars)
                .into_iter()
                .collect();
        match crate::flows::save_profile_history_as_flow_in(
            &self.workspace_root,
            &raw_name,
            &prof,
            &var_pairs,
        ) {
            Ok(flow) => {
                if let Some(ActivePopupModal::AgentFlows(m)) = self.popup_modal.as_mut() {
                    m.save_name_input = cx.new(|cx| {
                        InputState::new(window, cx).placeholder("Flow name (e.g. login_flow)")
                    });
                }
                self.saved_flows = crate::flows::list_saved_flows_in(&self.workspace_root);
                self.banner_message = Some(format!(
                    "Saved flow '{}' ({} steps from '{}')",
                    flow.name,
                    flow.steps.len(),
                    prof.name
                ));
            }
            Err(e) => {
                self.banner_message = Some(format!("Save flow failed: {e}"));
            }
        }
        cx.notify();
    }

    pub fn clear_profile_flow_history_ui(&mut self, cx: &mut Context<Self>) {
        let flow_target_id = match &self.popup_modal {
            Some(ActivePopupModal::AgentFlows(af)) => af.target_id.clone(),
            _ => None,
        };
        let target_prof = flow_target_id
            .as_ref()
            .or(self.selected_profile_id.as_ref())
            .and_then(|id| self.profiles.iter().find(|p| &p.id == id))
            .cloned();
        if let Some(prof) = target_prof {
            crate::flows::clear_flow_session_cache_in(&self.workspace_root, &prof.short_id());
            self.banner_message =
                Some(format!("Cleared recorded DOM steps for '{}'", prof.name));
            cx.notify();
        }
    }

    pub fn delete_saved_flow_ui(&mut self, flow_name: &str, cx: &mut Context<Self>) {
        if let Ok(path) = crate::flows::flow_file_path_in(&self.workspace_root, flow_name) {
            let _ = std::fs::remove_file(path);
        }
        if let Some(ActivePopupModal::AgentFlows(m)) = self.popup_modal.as_mut()
            && m.expanded_flow_name.as_deref() == Some(flow_name)
        {
            m.expanded_flow_name = None;
        }
        self.saved_flows = crate::flows::list_saved_flows_in(&self.workspace_root);
        self.banner_message = Some(format!("Deleted flow '{flow_name}'"));
        cx.notify();
    }

    pub fn toggle_expanded_flow_ui(&mut self, flow_name: &str, cx: &mut Context<Self>) {
        if let Some(ActivePopupModal::AgentFlows(m)) = self.popup_modal.as_mut() {
            if m.expanded_flow_name.as_deref() == Some(flow_name) {
                m.expanded_flow_name = None;
            } else {
                m.expanded_flow_name = Some(flow_name.to_string());
            }
            cx.notify();
        }
    }

    pub fn mutate_flow_step_ui(
        &mut self,
        flow_name: &str,
        step_idx: usize,
        action: &str,
        cx: &mut Context<Self>,
    ) {
        match crate::flows::mutate_flow_step_in(&self.workspace_root, flow_name, step_idx, action) {
            Ok(_) => {
                self.saved_flows = crate::flows::list_saved_flows_in(&self.workspace_root);
            }
            Err(e) => {
                self.banner_message = Some(format!("Flow step update failed: {e}"));
            }
        }
        cx.notify();
    }

    /// Starts the flow on the targeted profiles; returns the first target's short id (None if nothing ran).
    pub fn run_saved_flow_ui(&mut self, flow_name: &str, cx: &mut Context<Self>) -> Option<String> {
        let (flow_target_id, extra_vars, csv_raw_input, concurrency) = match &self.popup_modal {
            Some(ActivePopupModal::AgentFlows(af)) => (
                af.target_id.clone(),
                crate::flows::parse_flow_vars_text(&af.vars_input.read(cx).value()),
                af.csv_input.read(cx).value().trim().to_string(),
                af.concurrency.clamp(1, 32),
            ),
            _ => (None, std::collections::HashMap::new(), String::new(), 3),
        };
        let csv_rows = if !csv_raw_input.is_empty() {
            let content = if std::path::Path::new(&csv_raw_input).is_file() {
                match std::fs::read_to_string(&csv_raw_input) {
                    Ok(c) => c,
                    Err(e) => {
                        self.banner_message = Some(format!("Failed to read CSV file: {e}"));
                        cx.notify();
                        return None;
                    }
                }
            } else {
                csv_raw_input
            };
            match crate::flows::parse_flow_csv_rows(&content) {
                Ok(rows) => rows,
                Err(e) => {
                    self.banner_message = Some(format!("Invalid CSV data: {e}"));
                    cx.notify();
                    return None;
                }
            }
        } else {
            Vec::new()
        };
        let target_ids: Vec<String> = if let Some(pid) = &flow_target_id {
            vec![pid.clone()]
        } else if !self.checked_profile_ids.is_empty() {
            self.checked_profile_ids.iter().cloned().collect()
        } else if let Some(sel) = &self.selected_profile_id {
            vec![sel.clone()]
        } else {
            Vec::new()
        };
        let targets: Vec<Profile> = self
            .profiles
            .iter()
            .filter(|p| target_ids.contains(&p.id))
            .cloned()
            .collect();
        if targets.is_empty() {
            self.banner_message = Some("Select at least 1 profile to run flow".to_string());
            cx.notify();
            return None;
        }
        let flow_name_str = flow_name.to_string();
        let first_short_id = targets[0].short_id();
        // The Flow Builder stays open to show live progress; the Flows list closes.
        if matches!(self.popup_modal, Some(ActivePopupModal::AgentFlows(_))) {
            self.popup_modal = None;
        }
        self.banner_message = Some(format!(
            "Running flow '{flow_name_str}' on {} profile(s) ({}× concurrency)...",
            targets.len(),
            concurrency.min(targets.len())
        ));
        cx.notify();

        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(concurrency));
        for (idx, prof) in targets.into_iter().enumerate() {
            let pid = prof.id.clone();
            let pid_task = pid.clone();
            let prof_name = prof.name.clone();
            let fn_cl = flow_name_str.clone();
            let vars_cl =
                crate::flows::resolve_profile_csv_vars(&prof, idx, &csv_rows, &extra_vars);
            let existing_ws = match self.statuses.get(&pid) {
                Some(ProfileStatus::Starting) => continue,
                Some(ProfileStatus::Running(info)) => Some(info.ws_url.clone()),
                _ => None,
            };
            if let Some(prev) = self.profile_tasks.remove(&pid) {
                prev.abort();
            }
            if existing_ws.is_none() {
                self.statuses.insert(pid.clone(), ProfileStatus::Starting);
            }
            let tokio_handle = self.tokio_handle.clone();
            let db = self.db.clone();
            let sup = self.supervisor.clone();
            let root_for_flow = self.workspace_root.clone();
            let sem_cl = sem.clone();
            let join_handle = tokio_handle.spawn(async move {
                let _permit = sem_cl.acquire_owned().await?;
                let ws_url = if let Some(ws) = existing_ws {
                    ws
                } else {
                    sup.ensure_launched(&db, &prof).await?.ws_url
                };
                tokio::task::spawn_blocking(move || {
                    crate::flows::run_flow_on_live_session_in(
                        &root_for_flow,
                        &fn_cl,
                        &prof,
                        &ws_url,
                        &vars_cl,
                    )
                })
                .await?
            });
            self.profile_tasks
                .insert(pid_task.clone(), join_handle.abort_handle());
            let fn_done = flow_name_str.clone();
            cx.spawn(async move |this, cx| {
                let join_res = join_handle.await;
                let _ = this.update(cx, |app, cx| {
                    app.profile_tasks.remove(&pid_task);
                    let res = match join_res {
                        Ok(r) => r,
                        Err(e) if e.is_cancelled() => {
                            app.fb_run_finished(&fn_done, None);
                            return;
                        }
                        Err(e) => Err(anyhow::anyhow!("Flow task error: {e}")),
                    };
                    let live_info = app.supervisor.live_info(&pid_task);
                    app.fb_run_finished(&fn_done, res.as_ref().err());
                    match res {
                        Ok(steps) => {
                            if let Some(info) = live_info {
                                app.statuses
                                    .insert(pid_task.clone(), ProfileStatus::Running(info));
                            }
                            app.reload_profiles();
                            app.banner_message = Some(format!(
                                "Flow '{fn_done}' finished on '{prof_name}' ({steps} steps OK)"
                            ));
                        }
                        Err(e) => {
                            if let Some(info) = live_info {
                                app.statuses
                                    .insert(pid_task.clone(), ProfileStatus::Running(info));
                            } else {
                                app.statuses.insert(pid_task.clone(), ProfileStatus::Error);
                            }
                            app.reload_profiles();
                            app.banner_message =
                                Some(format!("Flow '{fn_done}' failed on '{prof_name}': {e}"));
                        }
                    }
                    cx.notify();
                });
            })
            .detach();
        }
        Some(first_short_id)
    }

    pub fn toggle_http_api_server(&mut self, cx: &mut Context<Self>) {
        if let Some(handle) = self.http_api_task.take() {
            handle.abort();
            if let Some(ads) = self.adspower_api_task.take() {
                ads.abort();
            }
            self.http_api_engine = None;
            self.http_api_port = None;
            self.banner_message = Some("Stopped Local HTTP Control API".to_string());
            cx.notify();
            return;
        }
        let port = 19820u16;
        let std_listener = match std::net::TcpListener::bind(("127.0.0.1", port)) {
            Ok(l) if l.set_nonblocking(true).is_ok() => l,
            Ok(_) => {
                self.banner_message = Some("Failed to set non-blocking socket".to_string());
                cx.notify();
                return;
            }
            Err(e) => {
                self.banner_message =
                    Some(format!("Local API port {port} busy or failed to bind: {e}"));
                cx.notify();
                return;
            }
        };
        let (mut_tx, mut mut_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let engine = crate::control::ControlEngine::attached(
            self.db.clone(),
            self.supervisor.clone(),
            Arc::new(move || {
                let _ = mut_tx.send(());
            }),
        );
        self.http_api_engine = Some(engine.clone());
        let tokio_handle = self.tokio_handle.clone();
        let join_handle = tokio_handle.spawn(async move {
            let listener = tokio::net::TcpListener::from_std(std_listener)?;
            crate::control::serve_control_http_with_engine(listener, engine).await
        });
        self.http_api_task = Some(join_handle.abort_handle());
        self.http_api_port = Some(port);
        cx.spawn(async move |this, cx| {
            while mut_rx.recv().await.is_some() {
                while mut_rx.try_recv().is_ok() {}
                let alive = this
                    .update(cx, |app, cx| {
                        app.reload_profiles();
                        for p in &app.profiles {
                            match app.supervisor.live_info(&p.id) {
                                Some(info) => {
                                    app.statuses
                                        .insert(p.id.clone(), ProfileStatus::Running(info));
                                }
                                None if matches!(
                                    app.statuses.get(&p.id),
                                    Some(ProfileStatus::Running(_))
                                ) =>
                                {
                                    app.statuses.insert(p.id.clone(), ProfileStatus::Stopped);
                                }
                                None => {}
                            }
                        }
                        cx.notify();
                    })
                    .is_ok();
                if !alive {
                    break;
                }
            }
        })
        .detach();
        cx.write_to_clipboard(ClipboardItem::new_string(format!(
            "http://127.0.0.1:{port}/profiles"
        )));
        self.banner_message = Some(format!(
            "Local HTTP API online at http://127.0.0.1:{port} (copied URL)"
        ));
        cx.notify();
    }

    /// Serves the Local API on AdsPower's port too, for scripts that cannot change the address.
    pub fn toggle_adspower_port(&mut self, cx: &mut Context<Self>) {
        const ADSPOWER_PORT: u16 = 50325;
        cx.notify();
        if let Some(task) = self.adspower_api_task.take() {
            task.abort();
            self.banner_message = Some(format!("Closed port {ADSPOWER_PORT}"));
            return;
        }
        let Some(engine) = self.http_api_engine.clone() else { return };
        let bound = std::net::TcpListener::bind(("127.0.0.1", ADSPOWER_PORT)).and_then(|l| {
            l.set_nonblocking(true)?;
            Ok(l)
        });
        self.banner_message = Some(match bound {
            Ok(l) => {
                let task = self.tokio_handle.spawn(async move {
                    crate::control::serve_control_http_with_engine(tokio::net::TcpListener::from_std(l)?, engine).await
                });
                self.adspower_api_task = Some(task.abort_handle());
                format!("AdsPower scripts can now use http://local.adspower.net:{ADSPOWER_PORT}")
            }
            Err(e) => format!("Port {ADSPOWER_PORT} is busy (is AdsPower open?): {e}"),
        });
    }

    pub fn arrange_presets_for_monitor(
        mon_w: i32,
        mon_h: i32,
        target_count: usize,
    ) -> Vec<(String, i32, i32)> {
        let usable_w = mon_w.max(500);
        let usable_h = mon_h.max(360);
        let auto_n = target_count.max(1);
        let (auto_w, auto_h) = crate::launcher::auto_fit_window_size(usable_w, usable_h, auto_n);
        vec![
            (format!("Auto Fit ({auto_n})"), auto_w, auto_h),
            ("2×1 Split".to_string(), (usable_w / 2).max(200), usable_h),
            (
                "2×2 Grid".to_string(),
                (usable_w / 2).max(200),
                (usable_h / 2).max(180),
            ),
            (
                "3×2 Grid".to_string(),
                (usable_w / 3).max(200),
                (usable_h / 2).max(180),
            ),
            (
                "4×2 Grid".to_string(),
                (usable_w / 4).max(200),
                (usable_h / 2).max(180),
            ),
            ("3×1 Split".to_string(), (usable_w / 3).max(200), usable_h),
            (
                "3×3 Grid".to_string(),
                (usable_w / 3).max(200),
                (usable_h / 3).max(180),
            ),
            (
                "4×3 Grid".to_string(),
                (usable_w / 4).max(200),
                (usable_h / 3).max(180),
            ),
        ]
    }

    pub fn open_arrange_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let disp_rects = crate::launcher::display_rects();
        let sel_idx = self
            .saved_arrange_prefs
            .display_idx
            .min(disp_rects.len().saturating_sub(1));
        let (_, _, mon_w, mon_h) = disp_rects
            .get(sel_idx)
            .copied()
            .unwrap_or((0, 0, 1440, 900));
        let count = self.running_targets_for_arrange().len();
        let presets = Self::arrange_presets_for_monitor(mon_w, mon_h, count);
        self.arrange_display_idx = sel_idx;
        self.arrange_preset_idx = self.saved_arrange_prefs.preset_idx;
        let size_str = self
            .arrange_preset_idx
            .and_then(|idx| presets.get(idx))
            .map(|(_, pw, ph)| format!("{pw},{ph}"))
            .unwrap_or_else(|| self.saved_arrange_prefs.custom_size.clone());
        self.set_arrange_size_text(size_str, window, cx);
        self.popup_modal = Some(super::ActivePopupModal::ArrangeWindows);
        cx.notify();
    }

    pub fn set_arrange_size_text(
        &mut self,
        text: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.arrange_size_input
            .update(cx, |input, cx| input.set_value(text, window, cx));
        cx.notify();
    }

    pub fn running_targets_for_arrange(&self) -> Vec<(u16, String)> {
        let visible = self.filtered_profile_indices_rc();
        let mut seen = std::collections::HashSet::with_capacity(self.profiles.len());
        let mut out = Vec::new();
        for &idx in visible.iter() {
            if let Some(p) = self.profiles.get(idx)
                && let Some(ProfileStatus::Running(info)) = self.statuses.get(&p.id)
                && seen.insert(p.id.as_str())
            {
                out.push((info.cdp_port, info.ws_url.clone()));
            }
        }
        for p in &self.profiles {
            if let Some(ProfileStatus::Running(info)) = self.statuses.get(&p.id)
                && seen.insert(p.id.as_str())
            {
                out.push((info.cdp_port, info.ws_url.clone()));
            }
        }
        out
    }

    pub fn arrange_open_browsers(&mut self, cx: &mut Context<Self>) {
        let raw_size = self.arrange_size_input.read(cx).value().to_string();
        let Some((win_w, win_h)) = crate::launcher::parse_window_size(&raw_size) else {
            self.banner_message =
                Some("Invalid window size (use Width,Height e.g. 487,474)".to_string());
            cx.notify();
            return;
        };

        let display_rects = crate::launcher::display_rects();
        let disp_idx = self
            .arrange_display_idx
            .min(display_rects.len().saturating_sub(1));
        self.arrange_display_idx = disp_idx;
        let (mon_x, mon_y, mon_w, mon_h) = display_rects
            .get(disp_idx)
            .copied()
            .unwrap_or((0, 0, 1440, 900));

        let targets = self.running_targets_for_arrange();
        let presets = Self::arrange_presets_for_monitor(mon_w, mon_h, targets.len());
        let resolved_preset = self
            .arrange_preset_idx
            .filter(|&idx| {
                presets
                    .get(idx)
                    .is_some_and(|(_, pw, ph)| format!("{pw},{ph}") == raw_size.trim())
            })
            .or_else(|| {
                presets
                    .iter()
                    .position(|(_, pw, ph)| format!("{pw},{ph}") == raw_size.trim())
            });
        self.arrange_preset_idx = resolved_preset;
        self.saved_arrange_prefs = super::ArrangePrefs {
            display_idx: disp_idx,
            preset_idx: resolved_preset,
            custom_size: format!("{win_w},{win_h}"),
        };
        self.saved_arrange_prefs.save_in(&self.workspace_root);
        self.popup_modal = None;

        let disp_num = disp_idx + 1;
        if targets.is_empty() {
            self.banner_message = Some(format!(
                "Saved arrange size {win_w}×{win_h} on Display {disp_num}"
            ));
            cx.notify();
            return;
        }
        let tokio_handle = self.tokio_handle.clone();
        cx.spawn(async move |this, cx| {
            let (ok_count, total, applied_w, applied_h) = tokio_handle
                .spawn_blocking(move || {
                    crate::control::tile_window_targets(
                        &targets,
                        (mon_x, mon_y, mon_w, mon_h),
                        win_w,
                        win_h,
                    )
                })
                .await
                .unwrap_or((0, 0, win_w, win_h));
            let _ = this.update(cx, |app, cx| {
                app.banner_message = Some(format!(
                    "Arranged {ok_count}/{total} open browser(s) to {applied_w}×{applied_h} on Display {disp_num}"
                ));
                cx.notify();
            });
        })
        .detach();
    }


    pub fn delete_profile(
        &mut self,
        profile_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(handle) = self.profile_tasks.remove(profile_id) {
            handle.abort();
        }
        let short_id = self
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .map(|p| p.short_id())
            .unwrap_or_default();
        let sup = self.supervisor.clone();
        let pid_s = profile_id.to_string();
        self.tokio_handle.spawn_blocking(move || {
            sup.stop(&pid_s, &short_id);
        });
        if let Ok(db) = self.db.lock() {
            let _ = db.soft_delete_profile(profile_id);
        }
        self.statuses.remove(profile_id);
        self.checked_profile_ids.remove(profile_id);
        self.reload_profiles();
        if let Some(first) = self.profiles.first().map(|p| p.id.clone()) {
            self.select_profile(&first, window, cx);
        } else {
            self.selected_profile_id = None;
            self.modal = None;
        }
        self.banner_message =
            Some("Moved profile to Trash (restore anytime from Trash tab)".to_string());
        cx.notify();
    }

    pub fn permanently_delete_profile(
        &mut self,
        profile_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(handle) = self.profile_tasks.remove(profile_id) {
            handle.abort();
        }
        let short_id = self
            .profiles
            .iter()
            .chain(self.trashed_profiles.iter())
            .find(|p| p.id == profile_id)
            .map(|p| p.short_id())
            .unwrap_or_default();
        // Data is wiped only after the row is gone; a busy DB must not leave a Trash entry with no data.
        let deleted = match self.db.lock() {
            Ok(db) => db.delete_profile(profile_id),
            Err(_) => Err(anyhow::anyhow!("DB lock error")),
        };
        if let Err(e) = deleted {
            self.banner_message = Some(format!("Delete failed, browser data kept: {e}"));
            cx.notify();
            return;
        }
        let sup = self.supervisor.clone();
        let wipe_id = profile_id.to_string();
        self.tokio_handle.spawn_blocking(move || {
            let _ = sup.stop_and_wipe(&wipe_id, &short_id);
        });
        self.statuses.remove(profile_id);
        self.checked_profile_ids.remove(profile_id);
        self.reload_profiles();
        if let Some(first) = self.profiles.first().map(|p| p.id.clone()) {
            self.select_profile(&first, window, cx);
        }
        self.banner_message = Some("Permanently deleted profile and wiped browser data".to_string());
        cx.notify();
    }

    pub fn restore_trashed_profile(
        &mut self,
        profile_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Ok(db) = self.db.lock() {
            let _ = db.restore_profile(profile_id);
        }
        self.reload_profiles();
        self.select_profile(profile_id, window, cx);
        self.banner_message = Some("Restored profile from Trash".to_string());
        cx.notify();
    }

    pub fn restore_all_trashed_profiles(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ids: Vec<String> = self.trashed_profiles.iter().map(|p| p.id.clone()).collect();
        let count = ids.len();
        if let Ok(db) = self.db.lock() {
            let _ = db.with_transaction(|db| {
                for id in &ids {
                    let _ = db.restore_profile(id);
                }
                Ok(())
            });
        }
        self.reload_profiles();
        if let Some(first) = self.profiles.first().map(|p| p.id.clone()) {
            self.select_profile(&first, window, cx);
        }
        self.profile_sub_tab = ProfileSubTab::Local;
        self.banner_message = Some(format!("Restored {count} profile(s) from Trash"));
        cx.notify();
    }

    pub fn empty_trash(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let pairs: Vec<(String, String)> = self
            .trashed_profiles
            .iter()
            .map(|p| (p.id.clone(), p.short_id()))
            .collect();
        let count = pairs.len();
        let deleted = match self.db.lock() {
            Ok(db) => db.with_transaction(|db| {
                for (id, _) in &pairs {
                    db.delete_profile(id)?;
                }
                Ok(())
            }),
            Err(_) => Err(anyhow::anyhow!("DB lock error")),
        };
        if let Err(e) = deleted {
            self.banner_message = Some(format!("Empty Trash failed, nothing was wiped: {e}"));
            cx.notify();
            return;
        }
        let sup = self.supervisor.clone();
        self.tokio_handle.spawn_blocking(move || {
            crate::launcher::parallel_map(&pairs, |(id, sid)| {
                let _ = sup.stop_and_wipe(id, sid);
            });
        });
        self.reload_profiles();
        self.banner_message = Some(format!("Emptied Trash ({count} profile(s) permanently deleted)"));
        cx.notify();
    }

    pub fn copy_profile_totp(&mut self, profile_id: &str, cx: &mut Context<Self>) {
        let Some(prof) = self.profiles.iter().find(|p| p.id == profile_id).cloned() else {
            return;
        };
        if let Some((code, rem)) = prof.current_totp() {
            cx.write_to_clipboard(ClipboardItem::new_string(code.clone()));
            self.flash_copied_key(format!("totp:{profile_id}"), cx);
            if let Some(ProfileStatus::Running(info)) = self.statuses.get(profile_id).cloned() {
                let cdp_port = info.cdp_port;
                let code_to_type = format!("{code}\n");
                let type_seed = prof.seed;
                let prof_name = prof.name.clone();
                let tokio_handle = self.tokio_handle.clone();
                self.banner_message = Some(format!(
                    "Copied & auto-typing 2FA {code} ({rem}s) into '{prof_name}'..."
                ));
                cx.notify();
                cx.spawn(async move |this, cx| {
                    let ok = tokio_handle
                        .spawn_blocking(move || {
                            crate::launcher::cdp_type_as_human(cdp_port, &code_to_type, type_seed).is_ok()
                        })
                        .await
                        .unwrap_or(false);
                    if ok {
                        let _ = this.update(cx, |app, cx| {
                            app.banner_message = Some(format!(
                                "Typed & copied 2FA code for '{prof_name}': {code} ({rem}s)"
                            ));
                            cx.notify();
                        });
                    }
                })
                .detach();
                return;
            }
            self.banner_message = Some(format!(
                "Copied 2FA code for '{}': {code} (valid {rem}s)",
                prof.name
            ));
        } else {
            self.banner_message = Some("Invalid or empty 2FA secret on this profile".to_string());
        }
        cx.notify();
    }

    pub fn capture_profile_screenshot(&mut self, profile_id: &str, cx: &mut Context<Self>) {
        let Some(prof) = self.profiles.iter().find(|p| p.id == profile_id).cloned() else {
            return;
        };
        let Some(ProfileStatus::Running(info)) = self.statuses.get(profile_id).cloned() else {
            self.banner_message = Some("Start the profile first to capture a screenshot".to_string());
            cx.notify();
            return;
        };
        let sid = prof.short_id();
        let name = prof.name.clone();
        let cdp_port = info.cdp_port;
        let root_dir = self.workspace_root.clone();
        let tokio_handle = self.tokio_handle.clone();
        cx.spawn(async move |this, cx| {
            let res = tokio_handle
                .spawn_blocking(move || {
                    crate::launcher::cdp_capture_screenshot_in(&root_dir, &sid, cdp_port, None)
                })
                .await
                .unwrap_or_else(|e| Err(anyhow::anyhow!("Join error: {e}")));
            let _ = this.update(cx, |app, cx| {
                match res {
                    Ok(path) => {
                        let path_s = path.display().to_string();
                        cx.write_to_clipboard(ClipboardItem::new_string(path_s.clone()));
                        app.banner_message = Some(format!(
                            "Saved screenshot for '{name}': {path_s} (copied path)"
                        ));
                    }
                    Err(e) => {
                        app.banner_message = Some(format!("Screenshot failed: {e}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// `username` picks one of several logins saved for the open site.
    pub fn autofill_saved_login(&mut self, profile_id: &str, username: Option<String>, cx: &mut Context<Self>) {
        let Some(prof) = self.profiles.iter().find(|p| p.id == profile_id).cloned() else {
            return;
        };
        let Some(ProfileStatus::Running(info)) = self.statuses.get(profile_id).cloned() else {
            self.banner_message = Some("Start the profile and open the login page first".to_string());
            cx.notify();
            return;
        };
        self.banner_message = Some(format!("Typing the saved login into '{}'...", prof.name));
        cx.notify();
        let root_dir = self.workspace_root.clone();
        let tokio_handle = self.tokio_handle.clone();
        cx.spawn(async move |this, cx| {
            let res = tokio_handle
                .spawn_blocking(move || {
                    let db = crate::db::Database::open_at(&root_dir)?;
                    crate::launcher::cdp_autofill_login(&db, &prof, info.cdp_port, username.as_deref(), false)
                })
                .await
                .unwrap_or_else(|e| Err(anyhow::anyhow!("Join error: {e}")));
            let _ = this.update(cx, |app, cx| {
                app.banner_message = Some(match res {
                    Ok(r) => format!("Filled {} on {}", r["filled"], r["host"]).replace('"', ""),
                    Err(e) => format!("Autofill stopped: {e}"),
                });
                cx.notify();
            });
        })
        .detach();
    }

    /// Runs `change` on the logins of the profile open in the Quick Meta window, then reloads them there.
    pub fn change_quick_meta_logins(
        &mut self,
        change: impl FnOnce(&crate::db::Database, &str) -> anyhow::Result<()> + Send + 'static,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(ActivePopupModal::QuickMeta(QuickMetaModalState { profile_id: Some(pid), .. })) = &self.popup_modal else {
            return;
        };
        let (pid, db, tokio_handle) = (pid.clone(), self.db.clone(), self.tokio_handle.clone());
        cx.spawn_in(window, async move |this, cx| {
            let target = pid.clone();
            // Off the UI thread: the first save asks the system for the encryption key.
            let res = tokio_handle
                .spawn_blocking(move || {
                    let db = db.lock().map_err(|_| anyhow::anyhow!("DB lock error"))?;
                    change(&db, &target)?;
                    db.list_accounts(&target)
                })
                .await
                .unwrap_or_else(|e| Err(anyhow::anyhow!("Join error: {e}")));
            let _ = this.update_in(cx, |app, window, cx| {
                match (res, app.popup_modal.as_mut()) {
                    (Ok(logins), Some(ActivePopupModal::QuickMeta(m))) if m.profile_id.as_ref() == Some(&pid) => {
                        m.logins = logins;
                        for input in [&m.login_user_input, &m.login_pass_input] {
                            input.update(cx, |i, cx| i.set_value("", window, cx));
                        }
                    }
                    (Err(e), _) => app.banner_message = Some(format!("Saved logins not changed: {e}")),
                    _ => {}
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn focus_profile_browser(&mut self, profile_id: &str, cx: &mut Context<Self>) {
        let Some(prof) = self.profiles.iter().find(|p| p.id == profile_id).cloned() else {
            return;
        };
        let Some(ProfileStatus::Running(info)) = self.statuses.get(profile_id).cloned() else {
            self.banner_message = Some("Profile is not running".to_string());
            cx.notify();
            return;
        };
        let pid_s = prof.id;
        let name = prof.name;
        let pid = info.pid;
        let cdp_port = info.cdp_port;
        let ws_url = info.ws_url;
        let tokio_handle = self.tokio_handle.clone();
        let root_dir = self.workspace_root.clone();
        cx.spawn(async move |this, cx| {
            let res = tokio_handle
                .spawn_blocking(move || {
                    crate::launcher::cdp_focus_window_in(&root_dir, &pid_s, pid, cdp_port, &ws_url)
                })
                .await
                .unwrap_or_else(|e| Err(anyhow::anyhow!("Join error: {e}")));
            let _ = this.update(cx, |app, cx| {
                app.banner_message = Some(match res {
                    Ok(()) => format!("Focused browser window for '{name}'"),
                    Err(e) => format!("Focus failed for '{name}': {e}"),
                });
                cx.notify();
            });
        })
        .detach();
    }

    pub fn open_quick_meta_modal(
        &mut self,
        profile_id: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (tags, note, totp, bookmarks) = if let Some(pid) = &profile_id
            && let Some(p) = self.profiles.iter().find(|x| &x.id == pid)
        {
            let bm_list = crate::launcher::read_profile_bookmarks_in(&self.workspace_root, p);
            (p.tags.clone(), p.notes.clone(), p.totp_secret.clone(), bm_list)
        } else {
            (Vec::new(), String::new(), String::new(), Vec::new())
        };
        let tag_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Custom tag (e.g. Shop-01, Tier1)...")
        });
        let note_input = cx.new(|cx| {
            TextareaState::new(window, cx)
                .rows(3)
                .placeholder("Account note, recovery email, status...")
                .default_value(note)
        });
        let totp_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Base32 2FA Secret or otpauth:// URI...")
                .default_value(totp)
        });
        let bm_name_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Title (optional)")
        });
        let bm_url_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("URL (e.g. seller.tiktok.com)")
        });
        let logins = profile_id
            .as_ref()
            .and_then(|pid| self.db.lock().ok()?.list_accounts(pid).ok())
            .unwrap_or_default();
        self.popup_modal = Some(ActivePopupModal::QuickMeta(QuickMetaModalState {
            profile_id,
            tags,
            tag_input,
            note_input,
            totp_input,
            bookmarks,
            bm_name_input,
            bm_url_input,
            logins,
            login_site_input: cx.new(|cx| InputState::new(window, cx).placeholder("facebook.com")),
            login_user_input: cx.new(|cx| InputState::new(window, cx).placeholder("Username or email")),
            login_pass_input: cx.new(|cx| InputState::new(window, cx).placeholder("Password").masked(true)),
        }));
        cx.notify();
    }

    pub fn add_quick_meta_bookmark_from_inputs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(ActivePopupModal::QuickMeta(qm)) = self.popup_modal.as_mut() {
            let n = qm.bm_name_input.clone();
            let u = qm.bm_url_input.clone();
            profile_modal::push_bookmark_from_inputs(&mut qm.bookmarks, &n, &u, window, cx);
            cx.notify();
        }
    }

    pub fn open_or_copy_bookmark(&mut self, profile_id: &str, name: &str, url: &str, cx: &mut Context<Self>) {
        let url_s = url.to_string();
        let name_s = name.to_string();
        if let Some(ProfileStatus::Running(info)) = self.statuses.get(profile_id).cloned() {
            let cdp_port = info.cdp_port;
            let tokio_handle = self.tokio_handle.clone();
            cx.write_to_clipboard(ClipboardItem::new_string(url_s.clone()));
            self.banner_message = Some(format!("Opening bookmark '{name_s}' ({url_s})..."));
            cx.notify();
            cx.spawn(async move |this, cx| {
                let u_nav = url_s.clone();
                let res = tokio_handle
                    .spawn_blocking(move || crate::launcher::cdp_navigate_page(cdp_port, &u_nav))
                    .await
                    .unwrap_or_else(|e| Err(anyhow::anyhow!("Join error: {e}")));
                let _ = this.update(cx, |app, cx| {
                    app.banner_message = Some(match res {
                        Ok(()) => format!("Opened bookmark '{name_s}' in active tab"),
                        Err(_) => format!("Copied bookmark URL: {url_s}"),
                    });
                    cx.notify();
                });
            })
            .detach();
        } else {
            cx.write_to_clipboard(ClipboardItem::new_string(url_s.clone()));
            self.banner_message = Some(format!("Copied bookmark '{name_s}': {url_s}"));
            cx.notify();
        }
    }

    pub fn save_quick_meta_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(ActivePopupModal::QuickMeta(qm)) = self.popup_modal.as_mut() else {
            return;
        };
        let n = qm.bm_name_input.clone();
        let u = qm.bm_url_input.clone();
        profile_modal::push_bookmark_from_inputs(&mut qm.bookmarks, &n, &u, window, cx);
        let profile_id_opt = qm.profile_id.clone();
        let tags = qm.tags.clone();
        let note = qm.note_input.read(cx).value().trim().to_string();
        let totp = qm.totp_input.read(cx).value().trim().to_string();
        let bms = qm.bookmarks.clone();

        if let Some(pid) = profile_id_opt {
            if let Some(prof) = self.profiles.iter().find(|p| p.id == pid) {
                let existing =
                    crate::launcher::read_profile_bookmarks_in(&self.workspace_root, prof);
                let is_live = self.running_session_pair(&pid).is_some()
                    || self.supervisor.live_info(&pid).is_some();
                if is_live && bms != existing {
                    self.banner_message = Some(format!(
                        "Stop running browser '{}' before editing disk Bookmarks",
                        prof.name
                    ));
                    cx.notify();
                    return;
                }
            }
            if let Ok(db) = self.db.lock() {
                let _ = db.update_profile_quick_meta(&pid, &note, &tags, &totp);
            }
            let mut bm_error = None;
            if self.running_session_pair(&pid).is_none()
                && self.supervisor.live_info(&pid).is_none()
                && let Ok(user_data_dir) =
                    crate::launcher::profile_user_data_dir_in(&self.workspace_root, &pid)
                && let Err(e) = crate::launcher::write_profile_bookmarks_items(&user_data_dir, &bms)
            {
                bm_error = Some(e);
            }
            self.banner_message = Some(match bm_error {
                None => "Updated tags, bookmarks, note & 2FA".to_string(),
                Some(e) => format!("Updated tags, note & 2FA, but bookmarks were not saved: {e}"),
            });
        } else {
            let targets: Vec<Profile> = self
                .profiles
                .iter()
                .filter(|p| self.checked_profile_ids.contains(&p.id))
                .cloned()
                .collect();
            if !bms.is_empty()
                && targets.iter().any(|p| {
                    let is_live = self.running_session_pair(&p.id).is_some()
                        || self.supervisor.live_info(&p.id).is_some();
                    is_live
                        && bms != crate::launcher::read_profile_bookmarks_in(&self.workspace_root, p)
                })
            {
                self.banner_message =
                    Some("Stop running browsers before batch-editing disk Bookmarks".to_string());
                cx.notify();
                return;
            }
            let count = targets.len();
            let mut bm_failed = 0usize;
            if let Ok(db) = self.db.lock() {
                let _ = db.with_transaction(|db| {
                    for p in &targets {
                        let new_note = if note.is_empty() { &p.notes } else { &note };
                        let new_tags = if tags.is_empty() { &p.tags } else { &tags };
                        let _ =
                            db.update_profile_quick_meta(&p.id, new_note, new_tags, &p.totp_secret);
                        if !bms.is_empty()
                            && let Ok(user_data_dir) =
                                crate::launcher::profile_user_data_dir_in(&self.workspace_root, &p.id)
                            && crate::launcher::write_profile_bookmarks_items(&user_data_dir, &bms)
                                .is_err()
                        {
                            bm_failed += 1;
                        }
                    }
                    Ok(())
                });
            }
            self.banner_message = Some(if bm_failed == 0 {
                format!("Updated tags, bookmarks & note on {count} profile(s)")
            } else {
                format!("Updated {count} profile(s); bookmarks not saved on {bm_failed}")
            });
        }
        self.popup_modal = None;
        self.reload_profiles();
        if let Some(sel) = self.selected_profile_id.clone() {
            self.select_profile(&sel, window, cx);
        }
        cx.notify();
    }

    pub fn export_single_profile_zip(&mut self, profile_id: &str, cx: &mut Context<Self>) {
        if matches!(
            self.statuses.get(profile_id),
            Some(ProfileStatus::Running(_) | ProfileStatus::Starting)
        ) || self.supervisor.live_info(profile_id).is_some()
        {
            self.banner_message =
                Some("Stop the browser before exporting a full .zip archive".to_string());
            cx.notify();
            return;
        }
        let Some(prof) = self.profiles.iter().find(|p| p.id == profile_id).cloned() else {
            return;
        };
        let name = prof.name.clone();
        let root_dir = self.workspace_root.clone();
        let out_dir = crate::db::export_dir_for_root(&root_dir);
        let tokio_handle = self.tokio_handle.clone();
        self.banner_message = Some(format!("Packing full .zip backup for '{name}'..."));
        cx.notify();
        cx.spawn(async move |this, cx| {
            let res = tokio_handle
                .spawn_blocking(move || {
                    crate::launcher::export_profile_archive_zip_in(&root_dir, &out_dir, &prof)
                })
                .await
                .unwrap_or_else(|e| Err(anyhow::anyhow!("Join error: {e}")));
            let _ = this.update(cx, |app, cx| {
                match res {
                    Ok(path) => {
                        let path_s = path.display().to_string();
                        cx.write_to_clipboard(ClipboardItem::new_string(path_s.clone()));
                        app.banner_message =
                            Some(format!(
                                "Exported backup (.zip): {path_s} (copied path). {}",
                                crate::db::EXPORT_SECRETS_WARNING
                            ));
                    }
                    Err(e) => {
                        app.banner_message = Some(format!("Backup export failed: {e}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn clean_single_profile_cache(&mut self, profile_id: &str, cx: &mut Context<Self>) {
        let Some(prof) = self.profiles.iter().find(|p| p.id == profile_id).cloned() else {
            return;
        };
        if matches!(
            self.statuses.get(&prof.id),
            Some(ProfileStatus::Running(_) | ProfileStatus::Starting)
        ) {
            self.banner_message =
                Some("Stop the browser before cleaning profile disk cache".to_string());
            cx.notify();
            return;
        }
        let pid = prof.id.clone();
        let pid_for_ui = pid.clone();
        let name = prof.name.clone();
        let root_dir = self.workspace_root.clone();
        let tokio_handle = self.tokio_handle.clone();
        cx.spawn(async move |this, cx| {
            let res = tokio_handle
                .spawn_blocking(move || crate::launcher::clean_profile_cache_in(&root_dir, &pid))
                .await
                .unwrap_or_else(|e| Err(anyhow::anyhow!("Join error: {e}")));
            let _ = this.update(cx, |app, cx| {
                app.banner_message = Some(match res {
                    Ok((freed, rem)) => {
                        if app.selected_profile_id.as_deref() == Some(pid_for_ui.as_str()) {
                            app.selected_disk_usage = crate::launcher::format_bytes(rem);
                        }
                        format!(
                            "Cleaned '{name}': freed {} (remaining {})",
                            crate::launcher::format_bytes(freed),
                            crate::launcher::format_bytes(rem)
                        )
                    }
                    Err(e) => format!("Clean cache failed: {e}"),
                });
                cx.notify();
            });
        })
        .detach();
    }

    pub fn request_clean_checked_cache(&mut self, cx: &mut Context<Self>) {
        if self.checked_profile_ids.is_empty() {
            self.banner_message =
                Some("Select at least one profile to clean cache".to_string());
            cx.notify();
            return;
        }
        let has_stopped = self.checked_profile_ids.iter().any(|id| {
            !matches!(
                self.statuses.get(id),
                Some(ProfileStatus::Running(_) | ProfileStatus::Starting)
            )
        });
        if !has_stopped {
            self.banner_message =
                Some("Stop selected profile(s) before cleaning cache".to_string());
            cx.notify();
            return;
        }
        self.request_delete(PendingDeleteAction::CleanCheckedCache, cx);
    }

    pub fn clean_checked_profiles_cache(&mut self, cx: &mut Context<Self>) {
        if self.checked_profile_ids.is_empty() {
            self.banner_message =
                Some("Select at least one profile to clean cache".to_string());
            cx.notify();
            return;
        }
        let ids: Vec<String> = self
            .profiles
            .iter()
            .filter(|p| self.checked_profile_ids.contains(&p.id))
            .filter(|p| {
                !matches!(
                    self.statuses.get(&p.id),
                    Some(ProfileStatus::Running(_) | ProfileStatus::Starting)
                )
            })
            .map(|p| p.id.clone())
            .collect();
        if ids.is_empty() {
            self.banner_message = Some("No stopped profiles to clean cache".to_string());
            cx.notify();
            return;
        }
        let count = ids.len();
        let root_dir = self.workspace_root.clone();
        let tokio_handle = self.tokio_handle.clone();
        cx.spawn(async move |this, cx| {
            let total_freed = tokio_handle
                .spawn_blocking(move || {
                    crate::launcher::parallel_map(&ids, |id| {
                        crate::launcher::clean_profile_cache_in(&root_dir, id)
                            .map(|(f, _)| f)
                            .unwrap_or(0)
                    })
                    .into_iter()
                    .fold(0u64, u64::saturating_add)
                })
                .await
                .unwrap_or(0);
            let _ = this.update(cx, |app, cx| {
                app.refresh_selected_disk_usage(cx);
                app.banner_message = Some(format!(
                    "Cleaned cache on {count} profile(s): freed {}",
                    crate::launcher::format_bytes(total_freed)
                ));
                cx.notify();
            });
        })
        .detach();
    }

    pub fn export_profiles_csv_ui(&mut self, cx: &mut Context<Self>) {
        let res = self.db.lock().ok().and_then(|db| db.export_profiles_csv().ok());
        if let Some((path, _)) = res {
            let path_s = path.display().to_string();
            cx.write_to_clipboard(ClipboardItem::new_string(path_s.clone()));
            self.banner_message = Some(format!(
                "Exported CSV: {path_s} (copied path). {}",
                crate::db::EXPORT_SECRETS_WARNING
            ));
        } else {
            self.banner_message = Some("Failed to export profiles CSV".to_string());
        }
        cx.notify();
    }

    pub fn pick_and_import_csv_ui(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let tokio_handle = self.tokio_handle.clone();
        let db = self.db.clone();
        cx.spawn_in(window, async move |this, cx| {
            let res = tokio_handle
                .spawn_blocking(move || -> anyhow::Result<Option<(String, crate::import::ImportReport)>> {
                    let Some(path_str) =
                        crate::platform::choose_file_blocking("Choose a CSV, TSV, XLSX or AdsPower TXT file", &[])
                    else {
                        return Ok(None);
                    };
                    let rows = crate::import::read_table(std::path::Path::new(&path_str))?;
                    let count = db
                        .lock()
                        .map_err(|_| anyhow::anyhow!("DB lock error"))?
                        .import_profiles_table(rows)?;
                    Ok(Some((path_str, count)))
                })
                .await
                .unwrap_or(Ok(None));
            let _ = this.update(cx, |app, cx| {
                match res {
                    Ok(Some((path_str, r))) => {
                        app.reload_profiles();
                        let skipped = match r.logins_without_site {
                            0 => String::new(),
                            n => format!(". {n} password(s) skipped: the table has no website for them"),
                        };
                        app.banner_message = Some(format!(
                            "Imported {} profile(s), {} login(s), {} cookie set(s) from {path_str}{skipped}",
                            r.imported, r.saved_logins, r.with_cookies
                        ));
                    }
                    Ok(None) => {}
                    Err(e) => {
                        app.banner_message = Some(format!("Import failed: {e:#}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn sync_clipboard_to_checked_running(&mut self, cx: &mut Context<Self>) {
        let Some(clip) = cx.read_from_clipboard().and_then(|item| item.text()) else {
            self.banner_message = Some("Clipboard is empty".to_string());
            cx.notify();
            return;
        };
        let val = clip.trim().to_string();
        if val.is_empty() {
            self.banner_message = Some("Clipboard text is empty".to_string());
            cx.notify();
            return;
        }
        let use_checked = self.profiles.iter().any(|p| {
            self.checked_profile_ids.contains(&p.id)
                && matches!(self.statuses.get(&p.id), Some(ProfileStatus::Running(_)))
        });
        let ports: Vec<(u16, u32)> = self
            .profiles
            .iter()
            .filter(|p| !use_checked || self.checked_profile_ids.contains(&p.id))
            .filter_map(|p| match self.statuses.get(&p.id) {
                Some(ProfileStatus::Running(info)) => Some((info.cdp_port, p.seed)),
                _ => None,
            })
            .collect();
        if ports.is_empty() {
            self.banner_message = Some("No running profiles to sync".to_string());
            cx.notify();
            return;
        }
        let is_url = val.starts_with("http://") || val.starts_with("https://");
        let total = ports.len();
        let tokio_handle = self.tokio_handle.clone();
        cx.spawn(async move |this, cx| {
            let ok_count = tokio_handle
                .spawn_blocking(move || {
                    std::thread::scope(|s| {
                        let handles: Vec<_> = ports
                            .into_iter()
                            .map(|(port, seed)| {
                                let v = val.clone();
                                s.spawn(move || {
                                    if is_url {
                                        crate::launcher::cdp_navigate_page(port, &v).is_ok()
                                    } else {
                                        crate::launcher::cdp_type_as_human(port, &v, seed).is_ok()
                                    }
                                })
                            })
                            .collect();
                        handles
                            .into_iter()
                            .filter_map(|h| h.join().ok().filter(|&ok| ok))
                            .count()
                    })
                })
                .await
                .unwrap_or(0);
            let _ = this.update(cx, |app, cx| {
                app.banner_message = Some(if is_url {
                    format!("Synced URL navigation across {ok_count}/{total} running browser(s)")
                } else {
                    format!("Synced human-typing across {ok_count}/{total} running browser(s)")
                });
                cx.notify();
            });
        })
        .detach();
    }

    pub fn type_clipboard_as_human(&mut self, profile_id: &str, cx: &mut Context<Self>) {
        let Some(clip) = cx.read_from_clipboard().and_then(|item| item.text()) else {
            self.banner_message = Some("Clipboard is empty".to_string());
            cx.notify();
            return;
        };
        if clip.is_empty() {
            self.banner_message = Some("Clipboard text is empty".to_string());
            cx.notify();
            return;
        }
        let Some(ProfileStatus::Running(info)) = self.statuses.get(profile_id).cloned() else {
            self.banner_message = Some("Start the profile first to human-type clipboard".to_string());
            cx.notify();
            return;
        };
        let cdp_port = info.cdp_port;
        let seed = self
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .map(|p| p.seed)
            .unwrap_or(1);
        let tokio_handle = self.tokio_handle.clone();
        cx.spawn(async move |this, cx| {
            let res = tokio_handle
                .spawn_blocking(move || crate::launcher::cdp_type_as_human(cdp_port, &clip, seed))
                .await
                .unwrap_or_else(|e| Err(anyhow::anyhow!("Join error: {e}")));
            let _ = this.update(cx, |app, cx| {
                app.banner_message = Some(match res {
                    Ok(n) => format!("Human-typed {n} character(s) from clipboard"),
                    Err(e) => format!("Human-type failed: {e}"),
                });
                cx.notify();
            });
        })
        .detach();
    }

    pub fn export_checked_profiles_zip(&mut self, cx: &mut Context<Self>) {
        let targets: Vec<Profile> = self
            .profiles
            .iter()
            .filter(|p| self.checked_profile_ids.contains(&p.id))
            .filter(|p| !matches!(self.statuses.get(&p.id), Some(ProfileStatus::Running(_))))
            .cloned()
            .collect();
        if targets.is_empty() {
            self.banner_message =
                Some("Stop running profiles before exporting full .zip archives".to_string());
            cx.notify();
            return;
        }
        let count = targets.len();
        let root_dir = self.workspace_root.clone();
        let out_dir = crate::db::export_dir_for_root(&root_dir);
        let tokio_handle = self.tokio_handle.clone();
        self.banner_message = Some(format!("Packing {count} profile archive(s) (.zip)..."));
        cx.notify();
        cx.spawn(async move |this, cx| {
            let res = tokio_handle
                .spawn_blocking(move || {
                    let mut ok = 0usize;
                    let mut last_dir = String::new();
                    for prof in &targets {
                        if let Ok(path) = crate::launcher::export_profile_archive_zip_in(
                            &root_dir, &out_dir, prof,
                        ) {
                            ok += 1;
                            if let Some(parent) = path.parent() {
                                last_dir = parent.display().to_string();
                            }
                        }
                    }
                    (ok, last_dir)
                })
                .await
                .unwrap_or((0, String::new()));
            let _ = this.update(cx, |app, cx| {
                let (ok, dir) = res;
                app.banner_message =
                    Some(format!(
                        "Exported {ok}/{count} .zip archive(s) to {dir}. {}",
                        crate::db::EXPORT_SECRETS_WARNING
                    ));
                cx.notify();
            });
        })
        .detach();
    }

    pub fn browse_and_import_backup_zip(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let tokio_handle = self.tokio_handle.clone();
        cx.spawn(async move |this, cx| {
            let chosen = tokio_handle
                .spawn_blocking(|| {
                    crate::platform::choose_file_blocking(
                        "Select BonLogin Profile Backup (.zip)",
                        &["zip"],
                    )
                })
                .await
                .ok()
                .flatten();
            if let Some(path) = chosen {
                let _ = this.update(cx, |app, cx| {
                    app.import_backup_zip_path(path, cx);
                });
            }
        })
        .detach();
    }

    pub fn open_import_backup_zip_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let zip_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Path to backup .zip file...")
        });
        self.popup_modal = Some(ActivePopupModal::ImportBackupZip(ImportBackupZipModalState {
            zip_input,
        }));
        cx.notify();
    }

    pub fn import_backup_zip_from_input(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let Some(ActivePopupModal::ImportBackupZip(ibz)) = self.popup_modal.as_ref() else {
            return;
        };
        let raw = ibz.zip_input.read(cx).value().trim().to_string();
        if raw.is_empty() {
            self.banner_message = Some("Select or paste a .zip backup file path first".to_string());
            cx.notify();
            return;
        }
        self.import_backup_zip_path(raw, cx);
    }

    fn import_backup_zip_path(&mut self, raw: String, cx: &mut Context<Self>) {
        let db = self.db.clone();
        let tokio_handle = self.tokio_handle.clone();
        self.popup_modal = None;
        self.banner_message = Some("Restoring profile backup (.zip)...".to_string());
        cx.notify();
        cx.spawn(async move |this, cx| {
            let res = tokio_handle
                .spawn_blocking(move || {
                    // The DB lock is held only for the id lookup and the final upsert, never during unzip/copy.
                    let lock_err = || anyhow::anyhow!("DB lock error");
                    let (root_dir, existing_ids) = {
                        let guard = db.lock().map_err(|_| lock_err())?;
                        (guard.root_dir().to_path_buf(), guard.all_profile_ids()?)
                    };
                    let restored = crate::launcher::import_profile_archive_zip_in(
                        &root_dir,
                        std::path::Path::new(&raw),
                        &existing_ids,
                    )?;
                    db.lock().map_err(|_| lock_err())?.upsert_profile(&restored)?;
                    Ok(restored)
                })
                .await
                .unwrap_or_else(|e| Err(anyhow::anyhow!("Join error: {e}")));
            let _ = this.update(cx, |app, cx| {
                match res {
                    Ok(restored) => {
                        let rid = restored.id.clone();
                        let rname = restored.name.clone();
                        app.reload_profiles();
                        app.selected_profile_id = Some(rid);
                        app.banner_message =
                            Some(format!("Restored profile '{rname}' from .zip backup"));
                    }
                    Err(e) => {
                        app.banner_message = Some(format!("Failed to import .zip backup: {e}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn open_cookie_robot_modal(
        &mut self,
        profile_id: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let urls_input = cx.new(|cx| {
            TextareaState::new(window, cx)
                .rows(6)
                .default_value("https://www.google.com\nhttps://www.youtube.com\nhttps://www.wikipedia.org")
        });
        self.popup_modal = Some(ActivePopupModal::CookieRobot(CookieRobotModalState {
            target_id: profile_id,
            urls_input,
            dwell_secs: 5,
        }));
        cx.notify();
    }

    pub fn seed_profile(&mut self, profile_id: &str, cx: &mut Context<Self>) {
        let Some(prof) = self.profiles.iter().find(|p| p.id == profile_id).cloned() else {
            return;
        };
        let urls = prof.seed_urls();
        let pid = prof.id.clone();
        let short_id = prof.short_id();
        let name = prof.name.clone();
        let existing_ws = match self.statuses.get(&pid) {
            Some(ProfileStatus::Starting) => return,
            Some(ProfileStatus::Running(info)) => Some(info.ws_url.clone()),
            _ => None,
        };
        if existing_ws.is_none() {
            self.statuses.insert(pid.clone(), ProfileStatus::Starting);
        }
        self.banner_message = Some(format!("Seeding '{name}' ({} pages)...", urls.len()));
        cx.notify();
        let tokio_handle = self.tokio_handle.clone();
        let db = self.db.clone();
        let sup = self.supervisor.clone();
        let root = self.workspace_root.clone();
        let join_handle = tokio_handle.spawn(async move {
            let ws_url = if let Some(ws) = existing_ws {
                ws
            } else {
                sup.ensure_launched(&db, &prof).await?.ws_url
            };
            tokio::task::spawn_blocking(move || {
                crate::launcher::run_cookie_robot_warmup_in(&root, &short_id, &ws_url, &urls, 4)
            })
            .await?
        });
        cx.spawn(async move |this, cx| {
            let join_res = join_handle.await;
            let _ = this.update(cx, |app, cx| {
                let res = match join_res {
                    Ok(r) => r,
                    Err(e) if e.is_cancelled() => return,
                    Err(e) => Err(anyhow::anyhow!("Seed task error: {e}")),
                };
                let live = app.supervisor.live_info(&pid);
                match res {
                    Ok(visited) if visited > 0 => {
                        if let Ok(guard) = app.db.lock() {
                            let _ = guard.mark_profile_seeded(&pid);
                        }
                        if let Some(info) = live {
                            app.statuses.insert(pid.clone(), ProfileStatus::Running(info));
                        }
                        app.reload_profiles();
                        app.banner_message = Some(format!(
                            "Seeded '{name}': visited {visited} pages"
                        ));
                    }
                    Ok(_) => {
                        app.banner_message = Some(format!("Seed failed for '{name}': no page opened"));
                    }
                    Err(e) => {
                        if let Some(info) = live {
                            app.statuses.insert(pid.clone(), ProfileStatus::Running(info));
                        }
                        app.banner_message = Some(format!("Seed failed for '{name}': {e}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn audit_profile(&mut self, profile_id: &str, cx: &mut Context<Self>) {
        let Some(prof) = self.profiles.iter().find(|p| p.id == profile_id).cloned() else {
            return;
        };
        let name = prof.name.clone();
        let existing = match self.statuses.get(profile_id) {
            Some(ProfileStatus::Starting) => return,
            Some(ProfileStatus::Running(info)) => Some(info.cdp_port),
            _ => None,
        };
        if existing.is_none() {
            self.statuses.insert(prof.id.clone(), ProfileStatus::Starting);
        }
        self.banner_message = Some(format!("Auditing '{name}'..."));
        cx.notify();
        let tokio_handle = self.tokio_handle.clone();
        let db = self.db.clone();
        let sup = self.supervisor.clone();
        let root = self.workspace_root.clone();
        let pid = prof.id.clone();
        cx.spawn(async move |this, cx| {
            let launched = if let Some(port) = existing {
                Ok(port)
            } else {
                sup.ensure_launched(&db, &prof).await.map(|info| info.cdp_port)
            };
            let res = match launched {
                Ok(port) => {
                    tokio_handle
                        .spawn_blocking(move || {
                            crate::launcher::write_profile_audit(&root, &prof, port)
                        })
                        .await
                        .unwrap_or_else(|e| Err(anyhow::anyhow!("Audit task error: {e}")))
                }
                Err(e) => Err(e),
            };
            let _ = this.update(cx, |app, cx| {
                if let Some(info) = app.supervisor.live_info(&pid) {
                    app.statuses.insert(pid, ProfileStatus::Running(info));
                }
                app.banner_message = Some(match res {
                    Ok(report) => format!(
                        "Audit '{name}' saved {}",
                        report.get("json").and_then(|v| v.as_str()).unwrap_or("audits/")
                    ),
                    Err(e) => format!("Audit failed for '{name}': {e}"),
                });
                cx.notify();
            });
        })
        .detach();
    }

    pub fn start_cookie_robot(&mut self, cx: &mut Context<Self>) {
        let Some(ActivePopupModal::CookieRobot(cr)) = self.popup_modal.take() else {
            return;
        };
        let raw_urls = cr.urls_input.read(cx).value().to_string();
        let urls: Vec<String> = raw_urls
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        if urls.is_empty() {
            self.popup_modal = Some(ActivePopupModal::CookieRobot(cr));
            self.banner_message = Some("Enter at least 1 warm-up URL".to_string());
            cx.notify();
            return;
        }
        let dwell = cr.dwell_secs;
        let target_ids: Vec<String> = if let Some(pid) = &cr.target_id {
            vec![pid.clone()]
        } else {
            self.checked_profile_ids.iter().cloned().collect()
        };
        if target_ids.is_empty() {
            return;
        }
        let targets: Vec<Profile> = self
            .profiles
            .iter()
            .filter(|p| target_ids.contains(&p.id))
            .cloned()
            .collect();
        let total_urls = urls.len();
        self.banner_message = Some(format!(
            "Cookie Robot started for {} profile(s) ({total_urls} sites, {dwell}s each)...",
            targets.len()
        ));
        cx.notify();

        for prof in targets {
            let pid = prof.id.clone();
            let pid_task = pid.clone();
            let short_id = prof.short_id();
            let prof_name = prof.name.clone();
            let urls_clone = urls.clone();
            let existing_ws = match self.statuses.get(&pid) {
                Some(ProfileStatus::Starting) => continue,
                Some(ProfileStatus::Running(info)) => Some(info.ws_url.clone()),
                _ => None,
            };
            if let Some(prev) = self.profile_tasks.remove(&pid) {
                prev.abort();
            }
            if existing_ws.is_none() {
                self.statuses.insert(pid.clone(), ProfileStatus::Starting);
            }
            let tokio_handle = self.tokio_handle.clone();
            let db = self.db.clone();
            let sup = self.supervisor.clone();
            let root_for_robot = self.workspace_root.clone();
            let join_handle = tokio_handle.spawn(async move {
                let ws_url = if let Some(ws) = existing_ws {
                    ws
                } else {
                    sup.ensure_launched(&db, &prof).await?.ws_url
                };
                tokio::task::spawn_blocking(move || {
                    crate::launcher::run_cookie_robot_warmup_in(
                        &root_for_robot,
                        &short_id,
                        &ws_url,
                        &urls_clone,
                        dwell,
                    )
                })
                .await?
            });
            self.profile_tasks
                .insert(pid_task.clone(), join_handle.abort_handle());
            cx.spawn(async move |this, cx| {
                let join_res = join_handle.await;
                let _ = this.update(cx, |app, cx| {
                    app.profile_tasks.remove(&pid_task);
                    let res = match join_res {
                        Ok(r) => r,
                        Err(e) if e.is_cancelled() => return,
                        Err(e) => Err(anyhow::anyhow!("Warm-up task error: {e}")),
                    };
                    let live_info = app.supervisor.live_info(&pid_task);
                    match res {
                        Ok(visited) => {
                            if let Some(info) = live_info {
                                app.statuses.insert(pid_task.clone(), ProfileStatus::Running(info));
                            }
                            app.reload_profiles();
                            app.banner_message = Some(format!(
                                "Cookie Robot finished '{prof_name}': visited {visited}/{total_urls} sites & saved cookies"
                            ));
                        }
                        Err(e) => {
                            if let Some(info) = live_info {
                                app.statuses.insert(pid_task.clone(), ProfileStatus::Running(info));
                            } else {
                                app.statuses.insert(pid_task.clone(), ProfileStatus::Error);
                            }
                            app.banner_message =
                                Some(format!("Cookie Robot failed on '{prof_name}': {e}"));
                        }
                    }
                    cx.notify();
                });
            })
            .detach();
        }
    }


    pub fn toggle_check_profile(&mut self, profile_id: &str, cx: &mut Context<Self>) {
        if !self.checked_profile_ids.remove(profile_id) {
            self.checked_profile_ids.insert(profile_id.to_string());
        }
        cx.notify();
    }

    pub fn toggle_check_all_filtered(&mut self, cx: &mut Context<Self>) {
        let filtered_ids: Vec<String> = self
            .filtered_profile_indices()
            .into_iter()
            .map(|i| self.profiles[i].id.clone())
            .collect();
        if filtered_ids.is_empty() {
            return;
        }
        let all_checked = filtered_ids
            .iter()
            .all(|id| self.checked_profile_ids.contains(id));
        if all_checked {
            for id in filtered_ids {
                self.checked_profile_ids.remove(&id);
            }
        } else {
            for id in filtered_ids {
                self.checked_profile_ids.insert(id);
            }
        }
        cx.notify();
    }

    pub fn launch_checked_profiles(&mut self, cx: &mut Context<Self>) {
        let ids: Vec<String> = self
            .profiles
            .iter()
            .filter(|p| self.checked_profile_ids.contains(&p.id))
            .filter(|p| !matches!(self.statuses.get(&p.id), Some(ProfileStatus::Running(_))))
            .map(|p| p.id.clone())
            .collect();
        for id in ids {
            self.launch_profile(&id, cx);
        }
    }

    pub fn stop_checked_profiles(&mut self, cx: &mut Context<Self>) {
        let ids: Vec<String> = self
            .checked_profile_ids
            .iter()
            .filter(|id| {
                matches!(
                    self.statuses.get(*id),
                    Some(ProfileStatus::Running(_) | ProfileStatus::Starting)
                )
            })
            .cloned()
            .collect();
        for id in ids {
            self.stop_profile(&id, cx);
        }
    }

    pub fn check_proxies_for_checked(&mut self, cx: &mut Context<Self>) {
        let ids: Vec<String> = self.checked_profile_ids.iter().cloned().collect();
        for id in ids {
            self.check_profile_proxy(&id, cx);
        }
    }

    pub fn move_checked_profiles_from_input(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let target_group = self.batch_selected_group.trim().to_string();
        let mut moved = 0usize;
        if let Ok(db) = self.db.lock() {
            let _ = db.with_transaction(|db| {
                for mut prof in self
                    .profiles
                    .iter()
                    .filter(|p| self.checked_profile_ids.contains(&p.id))
                    .cloned()
                {
                    prof.group_tag = target_group.clone();
                    if db.upsert_profile(&prof).is_ok() {
                        moved += 1;
                    }
                }
                Ok(())
            });
        }
        self.reload_profiles();
        if let Some(sel) = self.selected_profile_id.clone() {
            self.select_profile(&sel, window, cx);
        }
        self.banner_message = Some(if target_group.is_empty() {
            format!("Removed group from {moved} profile(s)")
        } else {
            format!("Moved {moved} profile(s) to folder '{target_group}'")
        });
        cx.notify();
    }

    pub fn copy_checked_ids_to_clipboard(&mut self, cx: &mut Context<Self>) {
        let rows: Vec<String> = self
            .profiles
            .iter()
            .filter(|p| self.checked_profile_ids.contains(&p.id))
            .map(|p| {
                let proxy_str = p
                    .proxy
                    .as_ref()
                    .map(|px| px.display_short())
                    .unwrap_or_else(|| "direct".to_string());
                format!("{}\t{}\t{}\t{}", p.id, p.name, p.group_tag, proxy_str)
            })
            .collect();
        let count = rows.len();
        cx.write_to_clipboard(ClipboardItem::new_string(rows.join("\n")));
        self.banner_message = Some(format!(
            "Copied {count} profile row(s) (ID, Name, Folder, Proxy) to clipboard"
        ));
        cx.notify();
    }

    pub fn copy_checked_names_to_clipboard(&mut self, cx: &mut Context<Self>) {
        let names: Vec<String> = self
            .profiles
            .iter()
            .filter(|p| self.checked_profile_ids.contains(&p.id))
            .map(|p| p.name.clone())
            .collect();
        let count = names.len();
        cx.write_to_clipboard(ClipboardItem::new_string(names.join("\n")));
        self.banner_message = Some(format!("Copied {count} profile name(s) to clipboard"));
        cx.notify();
    }

    pub fn batch_update_checked_profiles(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.checked_profile_ids.iter().any(|id| {
            matches!(
                self.statuses.get(id),
                Some(ProfileStatus::Running(_) | ProfileStatus::Starting)
            )
        }) {
            self.banner_message =
                Some("Stop running browsers before batch-updating profiles".to_string());
            cx.notify();
            return;
        }
        let targets: Vec<Profile> = self
            .profiles
            .iter()
            .filter(|p| self.checked_profile_ids.contains(&p.id))
            .cloned()
            .collect();
        if targets.is_empty() {
            self.banner_message = Some("Check at least 1 profile first".to_string());
            cx.notify();
            return;
        }
        let prefix = self.batch_prefix_input.read(cx).value().trim().to_string();
        let group = self.batch_selected_group.trim().to_string();
        let target_os = self.batch_os;
        let target_brand = self.batch_brand;
        let mut updated = 0usize;

        if let Ok(db) = self.db.lock() {
            let _ = db.with_transaction(|db| {
                for (idx, mut prof) in targets.into_iter().enumerate() {
                    prof.set_platform(target_os);
                    prof.set_brand(target_brand);
                    prof.reseed();
                    if !prefix.is_empty() && prefix != "Profile" {
                        prof.name = format!("{prefix}-{:02}", idx + 1);
                    }
                    if !group.is_empty() {
                        prof.group_tag = group.clone();
                    }
                    if db.upsert_profile(&prof).is_ok() {
                        updated += 1;
                    }
                }
                Ok(())
            });
        }
        self.reload_profiles();
        if let Some(sel) = self.selected_profile_id.clone() {
            self.select_profile(&sel, window, cx);
        }
        self.active_view = WorkspaceView::Profiles;
        self.banner_message = Some(format!(
            "Batch updated {updated} checked profile(s) ({})",
            target_os.label()
        ));
        cx.notify();
    }

    pub fn export_profile_cookies_json(&mut self, profile_id: &str, cx: &mut Context<Self>) {
        let Some(prof) = self.profiles.iter().find(|p| p.id == profile_id).cloned() else {
            return;
        };
        if let Some((short_id, ws_url)) = self.running_session_pair(profile_id) {
            let prof_name = prof.name.clone();
            let root_for_exp = self.workspace_root.clone();
            let root_for_save = self.workspace_root.clone();
            let tokio_handle = self.tokio_handle.clone();
            self.banner_message = Some(format!("Exporting live cookies for '{prof_name}'..."));
            cx.notify();
            cx.spawn(async move |this, cx| {
                let sid = short_id.clone();
                let res = tokio_handle
                    .spawn_blocking(move || {
                        crate::launcher::agent_export_state_in(&root_for_exp, &sid, &ws_url)
                    })
                    .await
                    .unwrap_or_else(|e| Err(anyhow::anyhow!("Join error: {e}")));
                let _ = this.update(cx, |app, cx| {
                    match res {
                        Ok((_, json)) => {
                            let _ = crate::launcher::save_prelaunch_cookies_in(
                                &root_for_save,
                                &short_id,
                                &json,
                            );
                            let dl_path = crate::db::export_dir_for_root(&root_for_save)
                                .join(format!("bon_{short_id}_cookies.json"));
                            cx.write_to_clipboard(ClipboardItem::new_string(json.clone()));
                            app.banner_message = Some(match std::fs::write(&dl_path, &json) {
                                Ok(()) => format!(
                                    "Exported live cookies for '{prof_name}' to clipboard & {}",
                                    dl_path.display()
                                ),
                                Err(e) => format!(
                                    "Copied cookies to clipboard (file save failed: {e})"
                                ),
                            });
                        }
                        Err(e) => {
                            app.banner_message = Some(format!("Export cookies failed: {e}"));
                        }
                    }
                    cx.notify();
                });
            })
            .detach();
        } else {
            let sid = prof.short_id();
            let payload = crate::db::read_saved_cookies_in(&self.workspace_root, &sid)
                .unwrap_or_else(|| "[]".to_string());
            let dl_path = crate::db::export_dir_for_root(&self.workspace_root)
                .join(format!("bon_{sid}_cookies.json"));
            cx.write_to_clipboard(ClipboardItem::new_string(payload.clone()));
            self.banner_message = Some(match std::fs::write(&dl_path, &payload) {
                Ok(()) => format!(
                    "Exported cookies JSON for '{}' to clipboard & {}",
                    prof.name,
                    dl_path.display()
                ),
                Err(e) => format!(
                    "Copied cookies for '{}' to clipboard (file save failed: {e})",
                    prof.name
                ),
            });
            cx.notify();
        }
    }

    pub fn copy_single_profile_proxy(&mut self, profile_id: &str, cx: &mut Context<Self>) {
        let Some(prof) = self.profiles.iter().find(|p| p.id == profile_id) else {
            return;
        };
        let text = prof
            .proxy
            .as_ref()
            .map(|p| p.to_editable_string())
            .unwrap_or_else(|| "Local IP".to_string());
        cx.write_to_clipboard(ClipboardItem::new_string(text.clone()));
        self.banner_message = Some(format!("Copied proxy: {text}"));
        cx.notify();
    }

    pub fn flash_copied_key(&mut self, key: String, cx: &mut Context<Self>) {
        self.recently_copied_key = Some(key.clone());
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(750))
                .await;
            let _ = this.update(cx, |app, cx| {
                if app.recently_copied_key.as_deref() == Some(key.as_str()) {
                    app.recently_copied_key = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub fn copy_profile_id(&mut self, profile_id: &str, cx: &mut Context<Self>) {
        let Some(prof) = self.profiles.iter().find(|p| p.id == profile_id) else {
            return;
        };
        let short_id = prof.short_id();
        let prof_name = prof.name.clone();
        cx.write_to_clipboard(ClipboardItem::new_string(short_id.clone()));
        self.flash_copied_key(format!("id:{profile_id}"), cx);
        self.banner_message = Some(format!("Copied ID for '{prof_name}': {short_id}"));
        cx.notify();
    }

    pub fn copy_agent_browser_cli(&mut self, profile_id: &str, cx: &mut Context<Self>) {
        let Some(prof) = self.profiles.iter().find(|p| p.id == profile_id) else {
            return;
        };
        let short_id = prof.short_id();
        let cmd = if let Some(ProfileStatus::Running(info)) = self.statuses.get(profile_id) {
            let sid = short_id.clone();
            let ws = info.ws_url.clone();
            let root_dir = self.workspace_root.clone();
            self.tokio_handle.spawn_blocking(move || {
                let _ = crate::launcher::agent_sync_targets_in(&root_dir, &sid, &ws);
            });
            format!(
                "{} && agent-browser --session bon_{short_id} snapshot -i -c",
                info.agent_browser_cli(&short_id)
            )
        } else {
            format!("bon-login agent {short_id} snapshot -i -c")
        };
        cx.write_to_clipboard(ClipboardItem::new_string(cmd.clone()));
        self.banner_message = Some(format!(
            "Copied Agent CLI & synced popups (session bon_{short_id})"
        ));
        cx.notify();
    }

    pub fn delete_group_and_reset(
        &mut self,
        group_name: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Ok(db) = self.db.lock() {
            let _ = db.delete_group(group_name);
        }
        self.reload_profiles();
        if self.selected_group.eq_ignore_ascii_case(group_name) {
            self.selected_group = "All".to_string();
        }
        if self.batch_selected_group.eq_ignore_ascii_case(group_name) {
            self.batch_selected_group = self.saved_groups.first().cloned().unwrap_or_default();
        }
        if let Some(sel) = self.selected_profile_id.clone() {
            self.select_profile(&sel, window, cx);
        }
        self.banner_message = Some(format!("Removed group '{group_name}'"));
        cx.notify();
    }

    pub fn create_group_from_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let g = self.batch_move_group_input.read(cx).value().trim().to_string();
        if g.is_empty() {
            return;
        }
        if let Ok(db) = self.db.lock() {
            let _ = db.insert_group(&g);
        }
        self.batch_move_group_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Enter new group name..."));
        self.reload_profiles();
        self.batch_selected_group = g.clone();
        if let Some(m) = self.modal.as_mut() {
            m.draft.profile.group_tag = g.clone();
        }
        self.banner_message = Some(format!("Created group '{g}'"));
        cx.notify();
    }

    pub fn create_tag_from_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        let t = self.new_tag_input.read(cx).value().trim().to_string();
        if t.is_empty() {
            return false;
        }
        if let Ok(db) = self.db.lock() {
            let _ = db.insert_tag(&t);
        }
        self.new_tag_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Enter new tag name..."));
        self.reload_profiles();
        self.proxy_selected_tag = t.clone();
        self.banner_message = Some(format!("Created proxy tag '#{t}'"));
        cx.notify();
        true
    }

    pub fn delete_tag_and_reset(&mut self, tag_name: &str, cx: &mut Context<Self>) {
        if let Ok(db) = self.db.lock() {
            let _ = db.delete_tag(tag_name);
        }
        self.reload_profiles();
        if self.selected_proxy_group.eq_ignore_ascii_case(tag_name) {
            self.selected_proxy_group = "All".to_string();
        }
        if self.proxy_selected_tag.eq_ignore_ascii_case(tag_name) {
            self.proxy_selected_tag = self.saved_tags.first().cloned().unwrap_or_default();
        }
        self.banner_message = Some(format!("Removed proxy tag '#{tag_name}'"));
        cx.notify();
    }

    pub fn assign_single_saved_proxy_to_checked(
        &mut self,
        proxy_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(sp) = self.saved_proxies.iter().find(|p| p.id == proxy_id).cloned() else {
            return;
        };
        let targets: Vec<Profile> = self
            .profiles
            .iter()
            .filter(|p| self.checked_profile_ids.contains(&p.id))
            .cloned()
            .collect();
        let mut updated = 0usize;
        if let Ok(db) = self.db.lock() {
            let _ = db.with_transaction(|db| {
                for mut prof in targets {
                    prof.assign_saved_proxy(&sp);
                    if db.upsert_profile(&prof).is_ok() {
                        updated += 1;
                    }
                }
                Ok(())
            });
        }
        self.reload_profiles();
        if let Some(sel) = self.selected_profile_id.clone() {
            self.select_profile(&sel, window, cx);
        }
        self.banner_message = Some(format!(
            "Assigned proxy '{}' (#{}) to {updated} profile(s)",
            sp.name, sp.group_tag
        ));
        cx.notify();
    }

    pub fn batch_update_proxies_for_checked(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let targets: Vec<Profile> = self
            .profiles
            .iter()
            .filter(|p| self.checked_profile_ids.contains(&p.id))
            .cloned()
            .collect();
        if targets.is_empty() {
            return;
        }
        let pool = self.proxies_for_batch_group();
        if self.batch_proxy_group != "None" && pool.is_empty() {
            self.banner_message =
                Some("No proxies in Proxy manager yet. Open Proxy manager to add proxies first.".to_string());
            cx.notify();
            return;
        }
        let mut updated = 0usize;
        if let Ok(db) = self.db.lock() {
            let _ = db.with_transaction(|db| {
                for (idx, mut prof) in targets.into_iter().enumerate() {
                    if self.batch_proxy_group == "None" {
                        prof.clear_proxy();
                    } else {
                        prof.assign_saved_proxy(&pool[idx % pool.len()]);
                    }
                    if db.upsert_profile(&prof).is_ok() {
                        updated += 1;
                    }
                }
                Ok(())
            });
        }
        self.reload_profiles();
        if let Some(sel) = self.selected_profile_id.clone() {
            self.select_profile(&sel, window, cx);
        }
        self.banner_message = Some(if self.batch_proxy_group == "None" {
            format!("Cleared proxy (Without proxy) on {updated} profile(s)")
        } else {
            format!("Updated proxies from Proxy manager on {updated} profile(s)")
        });
        cx.notify();
    }

    pub fn delete_checked_profiles(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let deletable_ids: Vec<String> = self
            .checked_profile_ids
            .iter()
            .filter(|id| !matches!(self.statuses.get(*id), Some(ProfileStatus::Running(_))))
            .cloned()
            .collect();
        if deletable_ids.is_empty() {
            self.banner_message =
                Some("Stop running profiles before moving them to Trash".to_string());
            cx.notify();
            return;
        }
        let count = deletable_ids.len();
        for id in &deletable_ids {
            if let Some(handle) = self.profile_tasks.remove(id) {
                handle.abort();
            }
        }
        let trashed = match self.db.lock() {
            Ok(db) => db.with_transaction(|db| {
                for id in &deletable_ids {
                    db.soft_delete_profile(id)?;
                }
                Ok(())
            }),
            Err(_) => Err(anyhow::anyhow!("DB lock error")),
        };
        if let Err(e) = trashed {
            self.banner_message = Some(format!("Move to Trash failed, nothing was moved: {e}"));
            cx.notify();
            return;
        }
        for id in &deletable_ids {
            self.statuses.remove(id);
            self.checked_profile_ids.remove(id);
        }
        self.reload_profiles();
        if let Some(first) = self.profiles.first().map(|p| p.id.clone()) {
            self.select_profile(&first, window, cx);
        } else {
            self.selected_profile_id = None;
            self.modal = None;
        }
        self.banner_message = Some(format!(
            "Moved {count} profile(s) to Trash (restore anytime from Trash tab)"
        ));
        cx.notify();
    }

    pub fn check_profile_proxy(&mut self, profile_id: &str, cx: &mut Context<Self>) {
        self.run_profile_proxy_action(profile_id, false, cx);
    }

    pub fn rotate_profile_proxy_ip(&mut self, profile_id: &str, cx: &mut Context<Self>) {
        self.run_profile_proxy_action(profile_id, true, cx);
    }

    fn run_profile_proxy_action(
        &mut self,
        profile_id: &str,
        rotate: bool,
        cx: &mut Context<Self>,
    ) {
        let Some(profile) = self.profiles.iter().find(|p| p.id == profile_id).cloned() else {
            return;
        };
        if rotate && profile.proxy.is_none() {
            self.banner_message = Some("Profile has no proxy configured".to_string());
            cx.notify();
            return;
        }
        let pid = profile.id.clone();
        let prof_name = profile.name.clone();
        if let Some(prev) = self.profile_aux_tasks.remove(&pid) {
            prev.abort();
        }
        self.banner_message = Some(if rotate {
            format!("Rotating proxy IP for '{prof_name}'...")
        } else {
            format!("Checking proxy for '{prof_name}'...")
        });
        cx.notify();

        let tokio_handle = self.tokio_handle.clone();
        let db = self.db.clone();
        let join_handle = tokio_handle.spawn(async move {
            crate::control::check_or_rotate_profile_proxy(&db, &profile, rotate).await
        });
        let abort_handle = join_handle.abort_handle();
        let task_id = abort_handle.id();
        self.profile_aux_tasks.insert(pid.clone(), abort_handle);

        cx.spawn(async move |this, cx| {
            let join_res = join_handle.await;
            let _ = this.update(cx, |app, cx| {
                if app
                    .profile_aux_tasks
                    .get(&pid)
                    .is_some_and(|h| h.id() == task_id)
                {
                    app.profile_aux_tasks.remove(&pid);
                }
                let res = match join_res {
                    Ok(r) => r,
                    Err(e) if e.is_cancelled() => return,
                    Err(e) => Err(anyhow::anyhow!("Task join error: {e}")),
                };
                if !app.profiles.iter().any(|p| p.id == pid) {
                    return;
                }
                let still_running =
                    matches!(app.statuses.get(&pid), Some(ProfileStatus::Running(_)));
                match res {
                    Ok((rot_opt, geo)) => {
                        app.reload_profiles();
                        if !still_running
                            && matches!(app.statuses.get(&pid), Some(ProfileStatus::Error))
                        {
                            app.statuses.insert(pid.clone(), ProfileStatus::Stopped);
                        }
                        app.banner_message = Some(match rot_opt {
                            Some(rot) => format!(
                                "Rotated '{prof_name}' ({rot}) -> {}",
                                geo.summary_badge()
                            ),
                            None => format!("Proxy OK: {}", geo.summary_badge()),
                        });
                    }
                    Err(e) => {
                        let err_s = e.to_string();
                        if !still_running
                            && !matches!(app.statuses.get(&pid), Some(ProfileStatus::Starting))
                        {
                            app.statuses.insert(pid.clone(), ProfileStatus::Error);
                        }
                        app.banner_message = Some(format!("Proxy failed: {err_s}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn launch_profile(&mut self, profile_id: &str, cx: &mut Context<Self>) {
        if matches!(
            self.statuses.get(profile_id),
            Some(ProfileStatus::Running(_) | ProfileStatus::Starting)
        ) {
            return;
        }
        let Some(profile) = self.profiles.iter().find(|p| p.id == profile_id).cloned() else {
            return;
        };
        let pid = profile.id.clone();
        let short_id = profile.short_id();
        if let Some(prev) = self.profile_tasks.remove(&pid) {
            prev.abort();
        }
        if let Some(aux) = self.profile_aux_tasks.remove(&pid) {
            aux.abort();
        }
        self.statuses.insert(pid.clone(), ProfileStatus::Starting);
        cx.notify();

        let tokio_handle = self.tokio_handle.clone();
        let db = self.db.clone();
        let sup = self.supervisor.clone();
        let join_handle = tokio_handle.spawn(async move { sup.ensure_launched(&db, &profile).await });
        let abort_handle = join_handle.abort_handle();
        let task_id = abort_handle.id();
        self.profile_tasks.insert(pid.clone(), abort_handle);

        cx.spawn(async move |this, cx| {
            let join_res = join_handle.await;
            let _ = this.update(cx, |app, cx| {
                if app
                    .profile_tasks
                    .get(&pid)
                    .is_some_and(|h| h.id() == task_id)
                {
                    app.profile_tasks.remove(&pid);
                }
                let still_starting =
                    matches!(app.statuses.get(&pid), Some(ProfileStatus::Starting));
                let res = match join_res {
                    Ok(r) => r,
                    Err(e) if e.is_cancelled() => return,
                    Err(e) => Err(anyhow::anyhow!("Launch task error: {e}")),
                };
                if !still_starting || !app.profiles.iter().any(|p| p.id == pid) {
                    if res.is_ok() {
                        let sup_stop = app.supervisor.clone();
                        let pid_stop = pid.clone();
                        let sid_stop = short_id.clone();
                        app.tokio_handle.spawn_blocking(move || {
                            sup_stop.stop(&pid_stop, &sid_stop);
                        });
                    }
                    return;
                }
                match res {
                    Ok(info) => {
                        app.reload_profiles();
                        app.statuses
                            .insert(pid.clone(), ProfileStatus::Running(info.clone()));
                        app.banner_message = Some(format!(
                            "Launched PID {} • Agent session: bon_{short_id} (port {})",
                            info.pid, info.cdp_port
                        ));
                    }
                    Err(e) => {
                        app.statuses.insert(pid.clone(), ProfileStatus::Error);
                        app.banner_message = Some(format!("Launch blocked: {e}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn stop_profile(&mut self, profile_id: &str, cx: &mut Context<Self>) {
        let cancelled_starting = if let Some(handle) = self.profile_tasks.remove(profile_id) {
            handle.abort();
            true
        } else {
            false
        };
        let short_id = self
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .map(|p| p.short_id())
            .unwrap_or_default();
        let sup = self.supervisor.clone();
        let pid_s = profile_id.to_string();
        let had_owned = sup.contains_owned(profile_id);
        if had_owned || !cancelled_starting {
            self.tokio_handle.spawn_blocking(move || {
                sup.stop(&pid_s, &short_id);
            });
        }
        self.statuses
            .insert(profile_id.to_string(), ProfileStatus::Stopped);
        self.banner_message = Some(if cancelled_starting {
            "Stopped starting profile".to_string()
        } else {
            "Stopped browser session (cookies flushed)".to_string()
        });
        cx.notify();
    }

    fn running_session_pair(&self, profile_id: &str) -> Option<(String, String)> {
        let profile = self.profiles.iter().find(|p| p.id == profile_id)?;
        let ProfileStatus::Running(info) = self.statuses.get(profile_id)? else {
            return None;
        };
        Some((profile.short_id(), info.ws_url.clone()))
    }


    pub fn install_kernel(&mut self, cx: &mut Context<Self>) {
        self.install_kernel_opts(false, None, cx);
    }

    pub fn install_kernel_opts(&mut self, force: bool, version: Option<&'static str>, cx: &mut Context<Self>) {
        if self.installing_kernel {
            return;
        }
        self.installing_kernel = true;
        self.banner_message = Some(
            format!(
                "Downloading & installing Chromium {} (~140-200MB)...",
                version.unwrap_or(crate::kernel::installable_versions()[0])
            ),
        );
        cx.notify();

        let tokio_handle = self.tokio_handle.clone();
        cx.spawn(async move |this, cx| {
            let res = tokio_handle
                .spawn_blocking(move || crate::launcher::install_kernel_blocking(force, version))
                .await
                .unwrap_or_else(|e| Err(anyhow::anyhow!("Kernel install join error: {e}")));

            let _ = this.update(cx, |app, cx| {
                app.installing_kernel = false;
                match res {
                    Ok(info) => {
                        app.banner_message = Some(format!(
                            "Kernel installed & unquarantined: {}",
                            info.path.display()
                        ));
                        if let Some(m) = app.modal.as_mut()
                            && !m.kernels.contains(&info.version_label)
                        {
                            m.kernels.push(info.version_label.clone());
                        }
                        // An extra version does not change the one new profiles start on.
                        if version.is_none() {
                            app.kernel_info = Some(info);
                        }
                    }
                    Err(e) => {
                        app.banner_message = Some(format!("Kernel install failed: {e}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn cancel_profile_modal(&mut self, cx: &mut Context<Self>) {
        if let Some(handle) = self.modal_proxy_task.take() {
            handle.abort();
        }
        self.modal = None;
        if self.active_view == WorkspaceView::EditProfile {
            self.active_view = WorkspaceView::Profiles;
        }
        cx.notify();
    }

    pub fn handle_escape_shortcut(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.popup_modal.is_some() {
            self.popup_modal = None;
            cx.notify();
            return;
        }
        if self.active_view == WorkspaceView::EditProfile {
            self.cancel_profile_modal(cx);
            return;
        }
        if !self.checked_profile_ids.is_empty() {
            self.checked_profile_ids.clear();
            cx.notify();
            return;
        }
        if !self.checked_proxy_ids.is_empty() {
            self.checked_proxy_ids.clear();
            cx.notify();
            return;
        }
        if !self.checked_free_keys.is_empty() {
            self.checked_free_keys.clear();
            cx.notify();
            return;
        }
        window.blur(cx);
    }

    pub fn handle_close_window_or_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.popup_modal.is_some() {
            self.popup_modal = None;
            cx.notify();
            return;
        }
        if self.active_view == WorkspaceView::EditProfile {
            self.cancel_profile_modal(cx);
            return;
        }
        window.remove_window();
    }

    pub fn focus_active_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.popup_modal = None;
        if self.active_view == WorkspaceView::Proxies
            && self.proxy_sub_tab == ProxySubTab::FreeProxies
        {
            let input = self.free_proxy_search_input.clone();
            input.update(cx, |state, cx| state.focus(window, cx));
            cx.notify();
            return;
        }
        if self.active_view != WorkspaceView::Profiles {
            self.active_view = WorkspaceView::Profiles;
        }
        if self.profile_sub_tab == ProfileSubTab::Group {
            self.profile_sub_tab = ProfileSubTab::Local;
        }
        let input = self.search_input.clone();
        input.update(cx, |state, cx| state.focus(window, cx));
        cx.notify();
    }

    pub fn refresh_workspace_shortcut(&mut self, cx: &mut Context<Self>) {
        self.reload_profiles();
        self.refresh_selected_disk_usage(cx);
        self.banner_message = Some("Workspace synced".to_string());
        cx.notify();
    }

    pub fn stop_all_running_profiles(&mut self, cx: &mut Context<Self>) {
        let ids: Vec<String> = self
            .statuses
            .iter()
            .filter_map(|(id, st)| {
                matches!(st, ProfileStatus::Running(_) | ProfileStatus::Starting)
                    .then(|| id.clone())
            })
            .collect();
        if ids.is_empty() {
            self.banner_message = Some("No running browser sessions".to_string());
            cx.notify();
            return;
        }
        let count = ids.len();
        for id in ids {
            self.stop_profile(&id, cx);
        }
        self.banner_message = Some(format!(
            "Stopped {count} running browser session(s) (cookies flushed)"
        ));
        cx.notify();
    }

    pub fn launch_or_stop_selected(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.selected_profile_id.clone() else {
            self.banner_message = Some("No profile selected".to_string());
            cx.notify();
            return;
        };
        if matches!(
            self.statuses.get(&id),
            Some(ProfileStatus::Running(_) | ProfileStatus::Starting)
        ) {
            self.stop_profile(&id, cx);
        } else {
            self.launch_profile(&id, cx);
        }
    }

    pub fn copy_agent_cli_selected(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.selected_profile_id.clone() else {
            self.banner_message = Some("No profile selected".to_string());
            cx.notify();
            return;
        };
        self.copy_agent_browser_cli(&id, cx);
    }

    pub fn delete_selected(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.selected_profile_id.clone() else {
            self.banner_message = Some("No profile selected".to_string());
            cx.notify();
            return;
        };
        // Same confirm dialog as the row button: delete stops a running browser, so a stray Cmd+Backspace must not.
        self.request_delete(PendingDeleteAction::Profile(id), cx);
    }

    pub fn open_synchronizer_modal(&mut self, cx: &mut Context<Self>) {
        let live = crate::launcher::current_synchronizer_status();
        let running_ids: Vec<String> = self
            .profiles
            .iter()
            .filter_map(|p| {
                matches!(self.statuses.get(&p.id), Some(ProfileStatus::Running(_)))
                    .then(|| p.id.clone())
            })
            .collect();
        let master_id = if live.active {
            self.profiles
                .iter()
                .find(|p| p.short_id() == live.master_short_id)
                .map(|p| p.id.clone())
                .or_else(|| running_ids.first().cloned())
        } else {
            self.selected_profile_id
                .clone()
                .filter(|id| running_ids.contains(id))
                .or_else(|| {
                    running_ids
                        .iter()
                        .find(|id| self.checked_profile_ids.contains(*id))
                        .cloned()
                })
                .or_else(|| running_ids.first().cloned())
        };
        let mut follower_ids = HashSet::new();
        for id in &running_ids {
            if Some(id.as_str()) != master_id.as_deref() {
                if self.checked_profile_ids.is_empty()
                    || self.checked_profile_ids.contains(id)
                    || follower_ids.is_empty()
                {
                    follower_ids.insert(id.clone());
                }
            }
        }
        self.popup_modal = Some(ActivePopupModal::Synchronizer(SynchronizerModalState {
            master_id,
            follower_ids,
            auto_tile: true,
        }));
        cx.notify();
    }

    pub fn start_synchronizer_from_modal(&mut self, cx: &mut Context<Self>) {
        let Some(ActivePopupModal::Synchronizer(st)) = self.popup_modal.clone() else {
            return;
        };
        let running_profiles: Vec<(Profile, crate::models::RuntimeInfo)> = self
            .profiles
            .iter()
            .filter_map(|p| {
                if let Some(ProfileStatus::Running(rt)) = self.statuses.get(&p.id) {
                    Some((p.clone(), rt.clone()))
                } else {
                    None
                }
            })
            .collect();
        let Some((master_prof, master_rt)) = st
            .master_id
            .as_ref()
            .and_then(|mid| running_profiles.iter().find(|(p, _)| &p.id == mid))
            .or_else(|| running_profiles.first())
            .cloned()
        else {
            self.banner_message = Some("No running Master profile available".to_string());
            cx.notify();
            return;
        };
        let follower_pairs: Vec<(Profile, crate::models::RuntimeInfo)> = running_profiles
            .into_iter()
            .filter(|(p, _)| p.id != master_prof.id && st.follower_ids.contains(&p.id))
            .collect();
        if follower_pairs.is_empty() {
            self.banner_message =
                Some("Select at least 1 running Follower profile".to_string());
            cx.notify();
            return;
        }
        let followers_for_sync: Vec<(String, u16)> = follower_pairs
            .iter()
            .map(|(p, rt)| (p.short_id(), rt.cdp_port))
            .collect();
        match crate::launcher::start_background_synchronizer(
            master_prof.short_id(),
            master_rt.cdp_port,
            followers_for_sync,
        ) {
            Ok(sync_status) => {
                if st.auto_tile {
                    let mut tile_targets = vec![(master_rt.cdp_port, master_rt.ws_url.clone())];
                    for (_, rt) in &follower_pairs {
                        tile_targets.push((rt.cdp_port, rt.ws_url.clone()));
                    }
                    let disp_idx = self.arrange_display_idx;
                    self.tokio_handle.spawn_blocking(move || {
                        let mon_rect = crate::launcher::display_rect(disp_idx);
                        let (_, _, mw, mh) = mon_rect;
                        let (aw, ah) =
                            crate::launcher::auto_fit_window_size(mw, mh, tile_targets.len());
                        let _ = crate::control::tile_window_targets(
                            &tile_targets,
                            mon_rect,
                            aw,
                            ah,
                        );
                    });
                }
                self.popup_modal = None;
                self.banner_message = Some(format!(
                    "Synchronizer active: Master '{}' (#{}) → {} follower(s)",
                    master_prof.name,
                    sync_status.master_short_id,
                    sync_status.follower_short_ids.len()
                ));
            }
            Err(e) => {
                self.banner_message = Some(format!("Synchronizer error: {e}"));
            }
        }
        cx.notify();
    }

    pub fn stop_synchronizer_ui(&mut self, cx: &mut Context<Self>) {
        let st = crate::launcher::stop_background_synchronizer();
        self.popup_modal = None;
        self.banner_message = Some(format!(
            "Stopped Synchronizer ({} events mirrored)",
            st.mirrored_events
        ));
        cx.notify();
    }

    pub fn open_profile_preflight(&mut self, profile_id: &str, cx: &mut Context<Self>) {
        let Some(prof) = self.profiles.iter().find(|p| p.id == profile_id).cloned() else {
            return;
        };
        let Some(ProfileStatus::Running(rt)) = self.statuses.get(profile_id).cloned() else {
            self.banner_message = Some(format!("Profile '{}' is not running", prof.name));
            cx.notify();
            return;
        };
        let root_dir = self.workspace_root.clone();
        let prof_name = prof.name.clone();
        let tokio_handle = self.tokio_handle.clone();
        cx.spawn(async move |this, cx| {
            let res = tokio_handle
                .spawn_blocking(move || -> anyhow::Result<String> {
                    let udir = crate::launcher::profile_user_data_dir_in(&root_dir, &prof.id)?;
                    let url = crate::launcher::write_profile_preflight_card(&prof, &udir, None);
                    crate::launcher::cdp_navigate_page(rt.cdp_port, &url)?;
                    Ok(url)
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                match res {
                    Ok(Ok(_)) => {
                        app.banner_message =
                            Some(format!("Opened Preflight Card in '{prof_name}'"));
                    }
                    Ok(Err(e)) => {
                        app.banner_message = Some(format!("Preflight error: {e}"));
                    }
                    Err(e) => {
                        app.banner_message = Some(format!("Preflight task error: {e}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
}
