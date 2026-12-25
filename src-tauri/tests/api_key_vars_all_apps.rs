//! End-to-end coverage for API-key variables in every additive provider format.
//!
//! These tests only use an isolated home plus explicit client-directory overrides.  They never
//! start a client binary and never inspect the developer's real configuration.

use std::{ffi::OsString, fs, path::Path};

use cc_switch_lib::{
    api_key_vars::{
        self,
        runner::{self, ApiKeyRefreshConfig, RefreshOutput, ScriptContext, ScriptRun},
        ApiKeyVarInput,
    },
    AppType, Provider, ProviderService,
};
use serde_json::json;

#[path = "integration/support/mod.rs"]
mod support;
use support::{create_test_state, ensure_test_home, reset_test_fs, test_mutex};

const VAR: &str = "IT_ALL_APPS_KEY";
const FIRST: &str = "all-apps-key-one";
const SECOND: &str = "all-apps-key-two";
const THIRD: &str = "all-apps-key-three";

/// Restores process overrides even when an assertion panics.  Every client-specific path below
/// must remain rooted in `ensure_test_home()`.
struct EnvRestore(Vec<(&'static str, Option<OsString>)>);

impl EnvRestore {
    fn set(name: &'static str, value: &Path) -> Self {
        let old = std::env::var_os(name);
        std::env::set_var(name, value);
        Self(vec![(name, old)])
    }

    fn also_set(&mut self, name: &'static str, value: &Path) {
        self.0.push((name, std::env::var_os(name)));
        std::env::set_var(name, value);
    }
}

impl Drop for EnvRestore {
    fn drop(&mut self) {
        for (name, old) in self.0.drain(..).rev() {
            match old {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
    }
}

fn config(enabled: bool, script_dir: &Path) -> ApiKeyRefreshConfig {
    ApiKeyRefreshConfig {
        enabled,
        script_dir: script_dir.display().to_string(),
        timeout_secs: Some(5),
        lead_time_secs: None,
        retry_count: 0,
    }
}

fn key_provider(app: AppType, id: &str) -> Provider {
    let settings_config = match app {
        AppType::OpenCode => json!({
            "npm": "@ai-sdk/openai-compatible", "name": id,
            "options": {"baseURL": "https://api.example.test/v1", "apiKey": format!("{{{{{VAR}}}}}")},
            "models": {"model-a": {"name": "Model A", "apiKey": format!("{{{{{VAR}}}}}")}},
            "headers": {"Authorization": "{{NOT_A_KEY}}"},
        }),
        AppType::OpenClaw => json!({
            "baseUrl": "https://api.example.test/v1", "apiKey": format!("{{{{{VAR}}}}}"),
            "api": "openai-completions", "models": [{"id": "model-a", "apiKey": format!("{{{{{VAR}}}}}")}],
            "headers": {"Authorization": "{{NOT_A_KEY}}"},
        }),
        AppType::Hermes => json!({
            "api": "openai-chat", "base_url": "https://api.example.test/v1",
            "api_key": format!("{{{{{VAR}}}}}"),
            "models": {"model-a": {"name": "Model A", "api_key": format!("{{{{{VAR}}}}}")}},
        }),
        AppType::Pi => json!({
            "name": id, "baseUrl": "https://api.example.test/v1", "apiKey": format!("{{{{{VAR}}}}}"),
            "api": "openai-completions", "models": [{"id": "model-a", "apiKey": format!("{{{{{VAR}}}}}")}],
        }),
        AppType::Mcode => json!({
            "name": id, "kind": "custom", "enabled": true, "api": "openai-completions",
            "options": {"baseURL": "https://api.example.test/v1", "apiKey": format!("{{{{{VAR}}}}}")},
            "models": {"model-a": {"name": "Model A", "api_key": format!("{{{{{VAR}}}}}")}},
        }),
        _ => unreachable!("this fixture only covers additive app formats"),
    };
    let mut provider = Provider::with_id(id.to_string(), id.to_string(), settings_config, None);
    provider.category = Some("custom".into());
    provider
}

fn run_multifile_fixture(dir: &Path) -> runner::ScriptRun {
    fs::create_dir_all(dir.join("lib")).expect("create multi-file script fixture");
    let module = dir.join("lib").join("key.mjs");
    if !module.exists() {
        fs::write(&module, "export const apiKey = process.env.TEST_KEY;\n")
            .expect("write imported module");
        fs::write(
            dir.join("index.mjs"),
            "import { apiKey } from './lib/key.mjs';\nconsole.log(JSON.stringify({ apiKey }));\n",
        )
        .expect("write index.mjs");
    }
    std::env::set_var("TEST_KEY", FIRST);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let result = runtime
        .block_on(async {
            let node = runner::resolve_node(None)
                .await
                .expect("Node is required for this E2E fixture");
            runner::run_script(
                &config(true, dir),
                &ScriptContext {
                    var_name: VAR.into(),
                    reason: "manual",
                    current_expires_at: None,
                },
                Some(node.to_str().expect("Unicode Node path")),
                &[],
            )
            .await
        })
        .expect("run multi-file Node fixture");
    std::env::remove_var("TEST_KEY");
    result
}

fn assert_inside(path: &Path, home: &Path) {
    assert!(
        path.starts_with(home),
        "{} escaped isolated test home {}",
        path.display(),
        home.display()
    );
}

fn cached_run(value: &str) -> ScriptRun {
    ScriptRun {
        output: RefreshOutput {
            api_key: value.to_string(),
            expires_at: None,
            refresh_after: None,
            message: None,
        },
        resolved_file: "index.mjs".into(),
    }
}

#[test]
fn refresh_projects_shared_key_to_all_additive_apps_without_enabling_drafts() {
    let _guard = test_mutex().lock().unwrap_or_else(|e| e.into_inner());
    reset_test_fs();
    let home = ensure_test_home().to_path_buf();
    let pi_dir = home.join("isolated-pi-agent");
    let mcode_dir = home.join("isolated-mcode");
    let hermes_dir = home.join("isolated-hermes");
    let mut env = EnvRestore::set("PI_CODING_AGENT_DIR", &pi_dir);
    env.also_set("MINIMAX_DATA_DIR", &mcode_dir);
    env.also_set("MAVIS_DATA_DIR", &mcode_dir);
    env.also_set("HERMES_HOME", &hermes_dir);
    for path in [&pi_dir, &mcode_dir, &hermes_dir] {
        assert_inside(path, &home);
    }

    let script_dir = home.join("scripts").join("multi file");
    let state = create_test_state().expect("state");
    state
        .db
        .upsert_api_key_var(None, VAR, &config(true, &script_dir))
        .expect("save variable");
    let first = run_multifile_fixture(&script_dir);
    assert_eq!(
        first.output.api_key, FIRST,
        "the fixture must import lib/key.mjs"
    );
    api_key_vars::commit_result(&state, VAR, Ok(first)).expect("commit first script result");

    let apps = [
        AppType::OpenCode,
        AppType::OpenClaw,
        AppType::Hermes,
        AppType::Pi,
        AppType::Mcode,
    ];
    for app in &apps {
        ProviderService::add(
            &state,
            app.clone(),
            key_provider(
                app.clone(),
                &format!("{}/live-a", app.as_str()).replace('/', "-"),
            ),
            true,
        )
        .unwrap_or_else(|error| panic!("add first live {} provider: {error}", app.as_str()));
        ProviderService::add(
            &state,
            app.clone(),
            key_provider(
                app.clone(),
                &format!("{}/live-b", app.as_str()).replace('/', "-"),
            ),
            true,
        )
        .unwrap_or_else(|error| panic!("add second live {} provider: {error}", app.as_str()));
        ProviderService::add(
            &state,
            app.clone(),
            key_provider(
                app.clone(),
                &format!("{}/draft", app.as_str()).replace('/', "-"),
            ),
            false,
        )
        .unwrap_or_else(|error| panic!("save inactive {} draft: {error}", app.as_str()));
    }

    // Changing the script output simulates a real refresh.  `commit_result` must update only
    // entries which actually exist in each native config, and must leave literal templates in DB.
    fs::write(
        script_dir.join("lib").join("key.mjs"),
        format!("export const apiKey = '{SECOND}';\n"),
    )
    .expect("advance fixture value");
    let next = run_multifile_fixture(&script_dir);
    let outcome = api_key_vars::commit_result(&state, VAR, Ok(next)).expect("commit refreshed key");
    assert_eq!(
        outcome.updated_providers.len(),
        10,
        "{:#?}",
        outcome.live_errors
    );
    assert!(outcome.live_errors.is_empty(), "{:#?}", outcome.live_errors);

    // A malformed native file must only fail that projection.  The successful apps still move
    // forward, and repairing the file lets the next refresh recover the missing projection.
    let openclaw_path = home.join(".openclaw").join("openclaw.json");
    let valid_openclaw = fs::read_to_string(&openclaw_path).expect("read isolated OpenClaw file");
    fs::write(&openclaw_path, "{ malformed json5").expect("make OpenClaw projection fail");
    fs::write(
        script_dir.join("lib").join("key.mjs"),
        format!("export const apiKey = '{THIRD}';\n"),
    )
    .expect("advance fixture value again");
    let partial = api_key_vars::commit_result(&state, VAR, Ok(run_multifile_fixture(&script_dir)))
        .expect("commit despite one projection failure");
    assert_eq!(
        partial.updated_providers.len(),
        8,
        "{:#?}",
        partial.live_errors
    );
    assert!(
        partial
            .live_errors
            .iter()
            .any(|error| error.contains("openclaw/")),
        "{:#?}",
        partial.live_errors
    );
    assert!(
        ProviderService::read_live_settings(AppType::OpenCode)
            .expect("OpenCode remains writable")
            .to_string()
            .contains(THIRD),
        "an OpenClaw error must not roll back other applications"
    );
    fs::write(&openclaw_path, valid_openclaw).expect("repair isolated OpenClaw file");
    let recovered =
        api_key_vars::commit_result(&state, VAR, Ok(run_multifile_fixture(&script_dir)))
            .expect("retry repaired projection");
    assert_eq!(
        recovered.updated_providers.len(),
        10,
        "{:#?}",
        recovered.live_errors
    );
    assert!(
        recovered.live_errors.is_empty(),
        "{:#?}",
        recovered.live_errors
    );

    for app in apps {
        let rendered = if app == AppType::Pi {
            fs::read_to_string(pi_dir.join("models.json")).expect("read isolated Pi models.json")
        } else {
            ProviderService::read_live_settings(app.clone())
                .unwrap_or_else(|error| {
                    panic!("read isolated {} live configuration: {error}", app.as_str())
                })
                .to_string()
        };
        assert!(
            rendered.contains(THIRD),
            "{} did not receive refreshed value: {rendered}",
            app.as_str()
        );
        assert!(
            !rendered.contains(VAR),
            "{} leaked reference into live: {rendered}",
            app.as_str()
        );
        let draft = state
            .db
            .get_provider_by_id(&format!("{}-draft", app.as_str()), &app)
            .expect("read draft")
            .expect("draft row");
        assert!(
            draft
                .settings_config
                .to_string()
                .contains(&format!("{{{{{VAR}}}}}")),
            "{} DB template was replaced",
            app.as_str()
        );
        assert!(
            !rendered.contains(&format!("{}-draft", app.as_str())),
            "{} draft was unexpectedly enabled",
            app.as_str()
        );
        if matches!(app, AppType::OpenCode | AppType::OpenClaw) {
            assert!(
                rendered.contains("NOT_A_KEY"),
                "{} must preserve unrelated request headers",
                app.as_str()
            );
        }
    }

    let refs = api_key_vars::all_references(&state.db).expect("collect all references");
    assert_eq!(refs.get(VAR).expect("shared ref").len(), 15);
    let view = api_key_vars::list_views(&state.db)
        .expect("masked views")
        .into_iter()
        .find(|view| view.name == VAR)
        .expect("view");
    assert!(
        !serde_json::to_string(&view).unwrap().contains(THIRD),
        "views must mask the current secret"
    );

    // Removing a native entry leaves its saved template in the database, but a refresh must
    // report it as inactive instead of recreating it.
    ProviderService::remove_from_live_config(&state, AppType::OpenClaw, "openclaw-live-a")
        .expect("remove one OpenClaw native provider");
    let omitted = api_key_vars::commit_result(&state, VAR, Ok(run_multifile_fixture(&script_dir)))
        .expect("refresh after native removal");
    assert_eq!(
        omitted.updated_providers.len(),
        9,
        "{:#?}",
        omitted.live_errors
    );
    assert!(omitted.live_errors.is_empty(), "{:#?}", omitted.live_errors);
    let after_remove = fs::read_to_string(&openclaw_path).expect("read OpenClaw after refresh");
    assert!(
        !after_remove.contains("openclaw-live-a"),
        "refresh must not resurrect a removed native provider: {after_remove}"
    );
}

#[test]
fn unresolved_drafts_are_allowed_but_live_enable_is_rejected_without_writing() {
    let _guard = test_mutex().lock().unwrap_or_else(|e| e.into_inner());
    reset_test_fs();
    let home = ensure_test_home().to_path_buf();
    let pi_dir = home.join("unresolved-pi");
    let mut env = EnvRestore::set("PI_CODING_AGENT_DIR", &pi_dir);
    env.also_set("MINIMAX_DATA_DIR", &home.join("unresolved-mcode"));
    env.also_set("MAVIS_DATA_DIR", &home.join("unresolved-mcode"));
    env.also_set("HERMES_HOME", &home.join("unresolved-hermes"));
    let state = create_test_state().expect("state");

    let missing = "IT_UNDEFINED_PI_DRAFT_KEY";
    api_key_vars::resolve::cache_remove(missing);
    let mut draft = key_provider(AppType::Pi, "pi-unresolved-draft");
    draft.settings_config =
        api_key_vars::resolve::rewrite_refs(&AppType::Pi, &draft.settings_config, VAR, missing)
            .expect("give this test an independently undefined variable");
    let mut live = draft.clone();
    live.id = "pi-unresolved-live".into();
    ProviderService::add(&state, AppType::Pi, draft, false)
        .expect("unresolved inactive draft is storable");
    let before = pi_dir.join("models.json");
    assert!(
        !before.exists(),
        "inactive draft must not create Pi live config"
    );

    assert!(
        ProviderService::add(&state, AppType::Pi, live, true).is_err(),
        "unknown variable must block enabling"
    );
    assert!(
        !before.exists(),
        "failed enable must not write a literal reference into live config"
    );
}

#[cfg(windows)]
#[test]
fn claude_desktop_direct_profile_resolves_variable_and_keeps_database_template() {
    let _guard = test_mutex().lock().unwrap_or_else(|e| e.into_inner());
    reset_test_fs();
    let home = ensure_test_home().to_path_buf();
    let local_app_data = home.join("Desktop AppData").join("Local");
    assert_inside(&local_app_data, &home);
    let _env = EnvRestore::set("LOCALAPPDATA", &local_app_data);
    let state = create_test_state().expect("state");
    state
        .db
        .upsert_api_key_var(None, VAR, &config(true, &home.join("desktop-script")))
        .expect("save variable");
    api_key_vars::commit_result(&state, VAR, Ok(cached_run(FIRST))).expect("seed key value");

    let provider = Provider::with_id(
        "desktop-var".into(),
        "Desktop variable provider".into(),
        json!({"env": {
            "ANTHROPIC_BASE_URL": "https://desktop.example.test",
            "ANTHROPIC_AUTH_TOKEN": format!("{{{{{VAR}}}}}"),
        }}),
        None,
    );
    ProviderService::add(&state, AppType::ClaudeDesktop, provider, true)
        .expect("write isolated Claude Desktop direct profile");

    let profile = local_app_data
        .join("Claude-3p")
        .join("configLibrary")
        .join("00000000-0000-4000-8000-000000157210.json");
    assert_inside(&profile, &home);
    let first_profile = fs::read_to_string(&profile).expect("read isolated 3P profile");
    assert!(first_profile.contains(FIRST), "{first_profile}");
    assert!(!first_profile.contains(VAR), "{first_profile}");

    let refreshed = api_key_vars::commit_result(&state, VAR, Ok(cached_run(SECOND)))
        .expect("refresh Desktop provider");
    assert_eq!(
        refreshed.updated_providers.len(),
        1,
        "{:#?}",
        refreshed.live_errors
    );
    assert!(
        fs::read_to_string(&profile)
            .expect("read refreshed profile")
            .contains(SECOND),
        "Desktop profile was not re-projected"
    );
    let saved = state
        .db
        .get_provider_by_id("desktop-var", &AppType::ClaudeDesktop)
        .expect("read Desktop provider")
        .expect("saved Desktop provider");
    assert_eq!(
        saved.settings_config["env"]["ANTHROPIC_AUTH_TOKEN"],
        format!("{{{{{VAR}}}}}")
    );
}

#[test]
fn codex_toml_bearer_references_use_root_fallback_and_table_source_independently() {
    let _guard = test_mutex().lock().unwrap_or_else(|e| e.into_inner());
    reset_test_fs();
    let home = ensure_test_home().to_path_buf();
    let state = create_test_state().expect("state");
    state
        .db
        .upsert_api_key_var(None, VAR, &config(true, &home.join("codex-script")))
        .expect("save variable");
    api_key_vars::commit_result(&state, VAR, Ok(cached_run(FIRST))).expect("seed key value");

    let root_config = format!(
        "experimental_bearer_token = \"{{{{{VAR}}}}}\"\nmodel_provider = \"relay\"\n\n[model_providers.relay]\nname = \"Relay\"\nbase_url = \"https://codex.example.test/v1\"\nwire_api = \"responses\"\n"
    );
    let root_provider = Provider::with_id(
        "codex-root-bearer".into(),
        "Codex root bearer fallback".into(),
        json!({"auth": {}, "config": root_config}),
        None,
    );
    ProviderService::add(&state, AppType::Codex, root_provider, true)
        .expect("project root bearer fallback");
    let live_path = cc_switch_lib::get_codex_config_path();
    assert_inside(&live_path, &home);
    let live = fs::read_to_string(&live_path).expect("read isolated Codex config");
    assert_eq!(live.matches(FIRST).count(), 1, "{live}");
    assert!(!live.contains(VAR), "{live}");
    assert!(
        !live.contains("experimental_bearer_token = \"{{"),
        "a source root template must never reach native TOML: {live}"
    );

    let refreshed = api_key_vars::commit_result(&state, VAR, Ok(cached_run(SECOND)))
        .expect("refresh root fallback bearer");
    assert_eq!(
        refreshed.updated_providers.len(),
        1,
        "{:#?}",
        refreshed.live_errors
    );
    let live = fs::read_to_string(&live_path).expect("read refreshed Codex config");
    assert_eq!(live.matches(SECOND).count(), 1, "{live}");
    let saved_root = state
        .db
        .get_provider_by_id("codex-root-bearer", &AppType::Codex)
        .expect("read Codex row")
        .expect("saved Codex row");
    assert_eq!(
        saved_root.settings_config["auth"],
        json!({}),
        "the test intentionally has no auth API key"
    );
    assert_eq!(
        saved_root.settings_config["config"].as_str().expect("TOML"),
        root_config
    );

    let table_config = format!(
        "model_provider = \"relay\"\n\n[model_providers.relay]\nname = \"Relay\"\nbase_url = \"https://codex.example.test/v1\"\nwire_api = \"responses\"\nexperimental_bearer_token = \"{{{{{VAR}}}}}\"\n"
    );
    let table_provider = Provider::with_id(
        "codex-table-bearer".into(),
        "Codex table bearer".into(),
        json!({"auth": {}, "config": table_config}),
        None,
    );
    ProviderService::add(&state, AppType::Codex, table_provider, true)
        .expect("save table bearer provider");
    ProviderService::switch(&state, AppType::Codex, "codex-table-bearer")
        .expect("project table bearer source");
    let live = fs::read_to_string(&live_path).expect("read table bearer live TOML");
    assert_eq!(live.matches(SECOND).count(), 1, "{live}");
    assert!(!live.contains(VAR), "{live}");
    api_key_vars::commit_result(&state, VAR, Ok(cached_run(THIRD)))
        .expect("refresh table bearer source");
    let live = fs::read_to_string(&live_path).expect("read refreshed table bearer live TOML");
    assert_eq!(live.matches(THIRD).count(), 1, "{live}");
    let saved_table = state
        .db
        .get_provider_by_id("codex-table-bearer", &AppType::Codex)
        .expect("read table Codex row")
        .expect("saved table Codex row");
    assert_eq!(
        saved_table.settings_config["config"]
            .as_str()
            .expect("TOML"),
        table_config
    );
}

#[test]
fn unsynced_universal_reference_blocks_deletion_and_rename_keeps_derived_templates() {
    let _guard = test_mutex().lock().unwrap_or_else(|e| e.into_inner());
    reset_test_fs();
    let home = ensure_test_home().to_path_buf();
    let state = create_test_state().expect("state");
    state
        .db
        .upsert_api_key_var(None, VAR, &config(true, &home.join("universal-script")))
        .expect("save variable");
    api_key_vars::commit_result(&state, VAR, Ok(cached_run(FIRST))).expect("seed key value");

    let universal = serde_json::from_value(json!({
        "id": "universal-unsynced", "name": "Unsynced universal", "providerType": "custom",
        "baseUrl": "https://universal.example.test", "apiKey": format!("{{{{{VAR}}}}}"),
        "apps": {"claude": true}, "models": {}
    }))
    .expect("infer UniversalProvider from public JSON shape");
    ProviderService::upsert_universal(&state, universal).expect("save unsynced universal provider");
    let refs = api_key_vars::all_references(&state.db).expect("references include universal");
    let universal_ref = refs.get(VAR).expect("universal reference");
    assert_eq!(universal_ref.len(), 1);
    assert_eq!(universal_ref[0].app, "universal");
    assert!(
        api_key_vars::delete(&state, VAR).is_err(),
        "unsynced universal reference blocks deletion"
    );

    ProviderService::sync_universal_to_apps(&state, "universal-unsynced")
        .expect("derive child providers without requiring a live current provider");
    let child = state
        .db
        .get_provider_by_id(
            "universal-claude-universal-unsynced",
            &AppType::Claude,
        )
        .expect("read derived child")
        .expect("derived Claude child");
    assert_eq!(
        child.settings_config["env"]["ANTHROPIC_AUTH_TOKEN"],
        format!("{{{{{VAR}}}}}")
    );

    let renamed = "IT_ALL_APPS_KEY_RENAMED";
    api_key_vars::upsert(
        &state,
        &ApiKeyVarInput {
            name: renamed.into(),
            script_dir: String::new(),
            enabled: false,
            timeout_secs: None,
            lead_time_secs: None,
            retry_count: 0,
        },
        Some(VAR),
    )
    .expect("rename variable and all dependent templates atomically");
    let universal = state
        .db
        .get_universal_provider("universal-unsynced")
        .expect("read universal")
        .expect("universal remains");
    assert_eq!(universal.api_key, format!("{{{{{renamed}}}}}"));
    let child = state
        .db
        .get_provider_by_id(
            "universal-claude-universal-unsynced",
            &AppType::Claude,
        )
        .expect("read renamed child")
        .expect("child remains");
    assert_eq!(
        child.settings_config["env"]["ANTHROPIC_AUTH_TOKEN"],
        format!("{{{{{renamed}}}}}")
    );
}

#[test]
fn agy_zcode_and_qoder_refresh_preserve_templates_and_skip_drafts() {
    let _guard = test_mutex().lock().unwrap_or_else(|e| e.into_inner());
    reset_test_fs();
    let home = ensure_test_home().to_path_buf();
    let _env = EnvRestore::set("CC_SWITCH_TEST_HOME", &home);
    let state = create_test_state().expect("create test state");

    let script_dir = home.join("refresh-new-apps");
    fs::create_dir_all(&script_dir).expect("create script dir");
    fs::write(script_dir.join("index.mjs"), "export {};\n").expect("write index.mjs");
    api_key_vars::upsert(
        &state,
        &ApiKeyVarInput {
            name: VAR.into(),
            script_dir: script_dir.display().to_string(),
            enabled: true,
            timeout_secs: Some(5),
            lead_time_secs: None,
            retry_count: 0,
        },
        None,
    )
    .expect("create variable");
    api_key_vars::commit_result(&state, VAR, Ok(cached_run(FIRST)))
        .expect("seed variable value");

    let zcode_settings = json!({
        "name": "ZCode Live",
        "kind": "custom",
        "options": {"baseURL": "https://api.example.test/v1", "apiKey": format!("{{{{{VAR}}}}}")},
        "models": {"model-a": {"name": "Model A"}}
    });
    let mut zcode_live = Provider::with_id("zcode-live".into(), "ZCode Live".into(), zcode_settings.clone(), None);
    zcode_live.category = Some("custom".into());
    ProviderService::add(&state, AppType::ZCode, zcode_live, true).expect("add live zcode");
    let mut zcode_draft = Provider::with_id("zcode-draft".into(), "ZCode Draft".into(), zcode_settings, None);
    zcode_draft.category = Some("custom".into());
    ProviderService::add(&state, AppType::ZCode, zcode_draft, false).expect("add draft zcode");

    let qoder_settings = json!({
        "baseUrl": "https://api.example.test/v1",
        "apiKey": format!("{{{{{VAR}}}}}"),
        "models": [{"model": "qoder-model", "displayName": "Qoder Model"}]
    });
    let mut qoder_live = Provider::with_id("qoder-live".into(), "Qoder Live".into(), qoder_settings.clone(), None);
    qoder_live.category = Some("custom".into());
    ProviderService::add(&state, AppType::Qoder, qoder_live, true).expect("add live qoder");
    let qoder_cn_dir = home.join(".qoder-cn");
    fs::create_dir_all(&qoder_cn_dir).expect("create qoder-cn dir");
    fs::write(
        qoder_cn_dir.join("settings.json"),
        serde_json::to_string_pretty(&json!({
            "providers": {
                "qoder-live": {
                    "baseUrl": "https://api.example.test/v1",
                    "apiKey": FIRST,
                    "models": [{"model": "qoder-model", "displayName": "Qoder Model"}]
                }
            }
        }))
        .unwrap(),
    )
    .expect("seed qoder-cn settings");
    let mut qoder_draft = Provider::with_id("qoder-draft".into(), "Qoder Draft".into(), qoder_settings, None);
    qoder_draft.category = Some("custom".into());
    ProviderService::add(&state, AppType::Qoder, qoder_draft, false).expect("add draft qoder");

    let agy_settings = json!({
        "env": {
            "GOOGLE_GEMINI_BASE_URL": "https://api.example.test/v1",
            "GEMINI_API_KEY": format!("{{{{{VAR}}}}}")
        },
        "gateway": {
            "wireProtocol": "openai",
            "customHeaders": {"X-Api-Key": "Bearer {{NOT_A_KEY}}"}
        }
    });
    let mut agy_live = Provider::with_id("agy-live".into(), "Agy Live".into(), agy_settings.clone(), None);
    agy_live.category = Some("custom".into());
    state.db.save_provider_from_user(&AppType::Agy, &agy_live).expect("save agy provider");
    ProviderService::switch(&state, AppType::Agy, "agy-live").expect("switch agy provider");
    let preview = ProviderService::editor_view(&state, AppType::Agy, &agy_settings, Some("custom"))
        .expect("agy editor preview");
    let preview_str = preview.settings.to_string();
    assert!(preview_str.contains(&format!("{{{{{VAR}}}}}")), "agy preview should keep template: {preview_str}");
    assert!(!preview_str.contains(FIRST), "agy preview must not leak resolved secret: {preview_str}");

    let commit = api_key_vars::commit_result(&state, VAR, Ok(cached_run(SECOND)))
        .expect("refresh variable across Agy, ZCode, Qoder");
    assert!(commit.live_errors.is_empty(), "{:#?}", commit.live_errors);
    for (app, id) in [
        ("zcode", "zcode-live"),
        ("qoder", "qoder-live"),
        ("agy", "agy-live"),
    ] {
        assert!(
            commit
                .updated_providers
                .iter()
                .any(|p| p.app == app && p.provider_id == id),
            "missing {app}/{id} in {:?}",
            commit.updated_providers
        );
    }

    let zcode_disk = fs::read_to_string(home.join(".zcode").join("v2").join("provider_config.json")).expect("read zcode config");
    assert!(zcode_disk.contains(SECOND), "zcode missing refreshed key: {zcode_disk}");
    assert!(!zcode_disk.contains(VAR), "zcode leaked template: {zcode_disk}");
    assert!(!zcode_disk.contains("zcode-draft"), "zcode draft materialized: {zcode_disk}");

    for qoder_file in [
        home.join(".qoder").join("settings.json"),
        home.join(".qoder-cn").join("settings.json"),
    ] {
        let qoder_disk = fs::read_to_string(&qoder_file).expect("read qoder settings");
        assert!(qoder_disk.contains(SECOND), "{} missing refreshed key: {qoder_disk}", qoder_file.display());
        assert!(!qoder_disk.contains(VAR), "{} leaked template: {qoder_disk}", qoder_file.display());
        assert!(!qoder_disk.contains("qoder-draft"), "{} draft materialized: {qoder_disk}", qoder_file.display());
    }

    let agy_disk = fs::read_to_string(home.join(".gemini").join("config").join("config.json")).expect("read agy config");
    assert!(agy_disk.contains(SECOND), "agy missing refreshed key: {agy_disk}");
    assert!(!agy_disk.contains(VAR), "agy leaked template: {agy_disk}");
    assert!(agy_disk.contains("NOT_A_KEY"), "agy dropped unrelated custom header: {agy_disk}");

    for (app, id) in [
        (AppType::ZCode, "zcode-live"),
        (AppType::Qoder, "qoder-live"),
        (AppType::Agy, "agy-live"),
    ] {
        let stored = state.db.get_provider_by_id(id, &app).expect("read db").expect("row");
        assert!(
            stored.settings_config.to_string().contains(&format!("{{{{{VAR}}}}}")),
            "{} DB template was overwritten",
            app.as_str()
        );
    }

    ProviderService::remove_from_live_config(&state, AppType::Qoder, "qoder-live")
        .expect("remove live qoder provider");
    let qoder_after_remove = state
        .db
        .get_provider_by_id("qoder-live", &AppType::Qoder)
        .expect("read qoder after remove")
        .expect("qoder row stays in db");
    assert_eq!(
        qoder_after_remove.settings_config["apiKey"],
        format!("{{{{{VAR}}}}}"),
        "removing live Qoder provider must preserve its DB template"
    );
}

#[test]
fn remaining_six_apps_refresh_preserve_templates_and_skip_drafts() {
    let _guard = test_mutex().lock().unwrap_or_else(|e| e.into_inner());
    reset_test_fs();
    let home = ensure_test_home().to_path_buf();
    let _env = EnvRestore::set("CC_SWITCH_TEST_HOME", &home);
    let state = create_test_state().expect("create test state");

    let script_dir = home.join("refresh-remaining-six");
    fs::create_dir_all(&script_dir).expect("create script dir");
    fs::write(script_dir.join("index.mjs"), "export {};\n").expect("write index.mjs");
    api_key_vars::upsert(
        &state,
        &ApiKeyVarInput {
            name: VAR.into(),
            script_dir: script_dir.display().to_string(),
            enabled: true,
            timeout_secs: Some(5),
            lead_time_secs: None,
            retry_count: 0,
        },
        None,
    )
    .expect("create variable");
    api_key_vars::commit_result(&state, VAR, Ok(cached_run(FIRST)))
        .expect("seed variable value");

    let expired_var = "IT_ALL_APPS_EXPIRED";
    let expired_dir = home.join("refresh-expired");
    fs::create_dir_all(&expired_dir).expect("create expired script dir");
    fs::write(expired_dir.join("index.mjs"), "export {};\n").expect("write expired index.mjs");
    api_key_vars::upsert(
        &state,
        &ApiKeyVarInput {
            name: expired_var.into(),
            script_dir: expired_dir.display().to_string(),
            enabled: true,
            timeout_secs: Some(5),
            lead_time_secs: None,
            retry_count: 0,
        },
        None,
    )
    .expect("create expired variable");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64;
    api_key_vars::commit_result(
        &state,
        expired_var,
        Ok(ScriptRun {
            output: RefreshOutput {
                api_key: "expired-secret".into(),
                expires_at: Some(now - 60),
                refresh_after: None,
                message: None,
            },
            resolved_file: "index.mjs".into(),
        }),
    )
    .expect("seed expired variable");

    let var_ref = format!("{{{{{VAR}}}}}");

    let kimi_settings = |id: &str, key: &str| {
        json!({
            "provider": {
                "type": "openai",
                "base_url": "https://api.example.test/v1",
                "api_key": key,
                "custom_headers": {"X-Trace": "Bearer {{NOT_A_KEY}}"}
            },
            "models": {
                format!("{id}-model"): {
                    "model": "kimi-test",
                    "max_context_size": 128000,
                    "provider": id
                }
            }
        })
    };
    let mut kimi_live = Provider::with_id(
        "kimi-live".into(),
        "Kimi Live".into(),
        kimi_settings("kimi-live", &var_ref),
        None,
    );
    kimi_live.category = Some("custom".into());
    ProviderService::add(&state, AppType::Kimi, kimi_live.clone(), true).expect("add live kimi");
    let mut kimi_draft = Provider::with_id(
        "kimi-draft".into(),
        "Kimi Draft".into(),
        kimi_settings("kimi-draft", &var_ref),
        None,
    );
    kimi_draft.category = Some("custom".into());
    ProviderService::add(&state, AppType::Kimi, kimi_draft, false).expect("add draft kimi");
    let kimi_path = home.join(".kimi-code").join("config.toml");
    let kimi_existing = fs::read_to_string(&kimi_path).expect("read kimi config");
    let mut kimi_lines: Vec<&str> = kimi_existing
        .lines()
        .filter(|line| !line.trim_start().starts_with("default_model ="))
        .collect();
    kimi_lines.insert(0, "default_model = \"kimi-extra\"");
    let mut kimi_toml = kimi_lines.join("\n");
    kimi_toml.push_str(
        "\n\n[models.kimi-extra]\nprovider = \"kimi-live\"\nmodel = \"kimi-extra-id\"\nmax_context_size = 64000\n",
    );
    fs::write(&kimi_path, kimi_toml).expect("seed extra kimi model");

    let dsh_settings = |key: &str| {
        json!({
            "name": "DSH",
            "api": "openai-responses",
            "options": {
                "baseURL": "https://api.example.test/v1",
                "apiKey": key,
                "headers": {"X-Client": "cc-switch"}
            },
            "models": {
                "dsh-model": {
                    "name": "DSH Model",
                    "limit": {"context": 100000, "output": 1000}
                }
            }
        })
    };
    let mut dsh_live =
        Provider::with_id("dsh-live".into(), "DSH Live".into(), dsh_settings(&var_ref), None);
    dsh_live.category = Some("custom".into());
    ProviderService::add(&state, AppType::Dsh, dsh_live.clone(), true).expect("add live dsh");
    let mut dsh_draft = Provider::with_id(
        "dsh-draft".into(),
        "DSH Draft".into(),
        dsh_settings(&var_ref),
        None,
    );
    dsh_draft.category = Some("custom".into());
    ProviderService::add(&state, AppType::Dsh, dsh_draft, false).expect("add draft dsh");
    let dsh_web_path = home
        .join(".dsh")
        .join("profiles")
        .join("web")
        .join("cordis.patch.yml");
    let dsh_desktop_path = home
        .join(".dsh")
        .join("profiles")
        .join("desktop")
        .join("cordis.patch.yml");
    let dsh_creds_path = home.join(".dsh").join(".credentials.yaml");
    assert!(
        fs::read_to_string(&dsh_desktop_path)
            .expect("read desktop profile")
            .contains("dsh-live"),
        "desktop profile should start with dsh-live"
    );
    fs::write(&dsh_desktop_path, "[]\n").expect("remove dsh-live from desktop profile");

    let omp_settings = |key: &str| {
        json!({
            "baseUrl": "https://api.example.test/v1",
            "apiKey": key,
            "api": "openai-completions",
            "models": [{"id": "omp-model"}]
        })
    };
    let mut omp_live =
        Provider::with_id("omp-live".into(), "OMP Live".into(), omp_settings(&var_ref), None);
    omp_live.category = Some("custom".into());
    ProviderService::add(&state, AppType::Omp, omp_live.clone(), true).expect("add live omp");
    let mut omp_draft = Provider::with_id(
        "omp-draft".into(),
        "OMP Draft".into(),
        omp_settings(&var_ref),
        None,
    );
    omp_draft.category = Some("custom".into());
    ProviderService::add(&state, AppType::Omp, omp_draft, false).expect("add draft omp");

    let copilot_settings = |key: &str| {
        json!({
            "provider": {
                "type": "openai",
                "wireApi": "responses",
                "baseUrl": "https://api.example.test/v1",
                "apiKey": key,
                "bearerToken": key,
                "headers": {"X-Skip": "Bearer {{NOT_A_KEY}}"}
            },
            "models": [{"id": "copilot-model"}]
        })
    };
    let mut copilot_live = Provider::with_id(
        "copilot-live".into(),
        "Copilot Live".into(),
        copilot_settings(&var_ref),
        None,
    );
    copilot_live.category = Some("custom".into());
    ProviderService::add(&state, AppType::Copilot, copilot_live.clone(), true)
        .expect("add live copilot");
    let mut copilot_draft = Provider::with_id(
        "copilot-draft".into(),
        "Copilot Draft".into(),
        copilot_settings(&var_ref),
        None,
    );
    copilot_draft.category = Some("custom".into());
    ProviderService::add(&state, AppType::Copilot, copilot_draft, false)
        .expect("add draft copilot");
    let mut copilot_official = Provider::with_id(
        "copilot-official".into(),
        "Copilot Official".into(),
        copilot_settings(&var_ref),
        None,
    );
    copilot_official.category = Some("official".into());
    state
        .db
        .save_provider_from_user(&AppType::Copilot, &copilot_official)
        .expect("save official copilot card");
    let copilot_path = home.join(".copilot").join("providers.json");
    let mut copilot_doc: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&copilot_path).expect("read copilot json"))
            .expect("parse copilot json");
    copilot_doc["providers"]
        .as_array_mut()
        .expect("providers array")
        .push(json!({
            "name": "copilot-official",
            "baseUrl": "https://official.example.test/v1",
            "apiKey": "keep-copilot-official"
        }));
    copilot_doc["models"]
        .as_array_mut()
        .expect("models array")
        .push(json!({"id": "off-model", "provider": "copilot-official"}));
    fs::write(
        &copilot_path,
        serde_json::to_string_pretty(&copilot_doc).expect("serialize copilot json"),
    )
    .expect("seed official copilot entry");

    let wb_settings = |key: &str| {
        json!({
            "vendor": "Custom",
            "url": "https://api.example.test/v1/chat/completions",
            "apiKey": key,
            "models": [{"id": "wb-model", "name": "WB Model"}]
        })
    };
    let mut wb_live =
        Provider::with_id("wb-live".into(), "WB Live".into(), wb_settings(&var_ref), None);
    wb_live.category = Some("custom".into());
    ProviderService::add(&state, AppType::WorkBuddy, wb_live.clone(), true)
        .expect("add live workbuddy");
    let mut wb_draft = Provider::with_id(
        "wb-draft".into(),
        "WB Draft".into(),
        wb_settings(&var_ref),
        None,
    );
    wb_draft.category = Some("custom".into());
    ProviderService::add(&state, AppType::WorkBuddy, wb_draft, false)
        .expect("add draft workbuddy");
    let wb_cn_path = home.join(".workbuddy").join("models.json");
    let wb_ai_path = home.join(".workbuddy-ai").join("models.json");
    let wb_other_path = if wb_cn_path.exists() {
        &wb_ai_path
    } else {
        assert!(
            wb_ai_path.exists(),
            "adding live workbuddy must write to either Cn or Global models.json"
        );
        &wb_cn_path
    };
    fs::create_dir_all(wb_other_path.parent().expect("wb other parent"))
        .expect("create wb other dir");
    fs::write(
        wb_other_path,
        serde_json::to_string_pretty(&json!({
            "models": [{
                "id": "wb-model",
                "name": "WB Model",
                "vendor": "Custom",
                "url": "https://api.example.test/v1/chat/completions",
                "apiKey": FIRST,
                "ccSwitchProviderId": "wb-live"
            }]
        }))
        .expect("serialize wb other models"),
    )
    .expect("seed wb other models");

    let cb_settings = |id: &str, key: &str| {
        json!({
            "id": id,
            "name": id,
            "url": "https://api.example.test/v1/chat/completions",
            "apiKey": key
        })
    };
    let mut cb_live = Provider::with_id(
        "cb-live".into(),
        "CB Live".into(),
        cb_settings("cb-live", &var_ref),
        None,
    );
    cb_live.category = Some("custom".into());
    ProviderService::add(&state, AppType::Codebuddy, cb_live.clone(), true)
        .expect("add live codebuddy");
    let mut cb_draft = Provider::with_id(
        "cb-draft".into(),
        "CB Draft".into(),
        cb_settings("cb-draft", &var_ref),
        None,
    );
    cb_draft.category = Some("custom".into());
    ProviderService::add(&state, AppType::Codebuddy, cb_draft, false)
        .expect("add draft codebuddy");
    let mut cb_official = Provider::with_id(
        "cb-official".into(),
        "CB Official".into(),
        cb_settings("cb-official", &var_ref),
        None,
    );
    cb_official.category = Some("official".into());
    state
        .db
        .save_provider_from_user(&AppType::Codebuddy, &cb_official)
        .expect("save official codebuddy card");
    let cb_path = home.join(".codebuddy").join("models.json");
    let mut cb_doc: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&cb_path).expect("read codebuddy json"))
            .expect("parse codebuddy json");
    cb_doc["models"]
        .as_array_mut()
        .expect("codebuddy models array")
        .push(json!({
            "id": "cb-official",
            "name": "CB Official",
            "url": "https://official.example.test/v1/chat/completions",
            "apiKey": "keep-cb-official"
        }));
    fs::write(
        &cb_path,
        serde_json::to_string_pretty(&cb_doc).expect("serialize codebuddy json"),
    )
    .expect("seed official codebuddy entry");
    let mut cb_expired = Provider::with_id(
        "cb-expired".into(),
        "CB Expired".into(),
        cb_settings("cb-expired", &format!("{{{{{expired_var}}}}}")),
        None,
    );
    cb_expired.category = Some("custom".into());
    assert!(
        ProviderService::add(&state, AppType::Codebuddy, cb_expired, true).is_err(),
        "expired variable must be rejected on Codebuddy live save"
    );

    let commit = api_key_vars::commit_result(&state, VAR, Ok(cached_run(SECOND)))
        .expect("refresh variable across remaining 6 apps");
    assert!(commit.live_errors.is_empty(), "{:#?}", commit.live_errors);
    for (app, id) in [
        ("kimi", "kimi-live"),
        ("dsh", "dsh-live"),
        ("omp", "omp-live"),
        ("copilot", "copilot-live"),
        ("workbuddy", "wb-live"),
        ("codebuddy", "cb-live"),
    ] {
        assert!(
            commit
                .updated_providers
                .iter()
                .any(|p| p.app == app && p.provider_id == id),
            "missing {app}/{id} in {:?}",
            commit.updated_providers
        );
    }

    let kimi_disk = fs::read_to_string(&kimi_path).expect("read refreshed kimi config");
    assert!(kimi_disk.contains(SECOND), "kimi missing SECOND: {kimi_disk}");
    assert!(!kimi_disk.contains(VAR), "kimi leaked template: {kimi_disk}");
    assert!(!kimi_disk.contains("kimi-draft"), "kimi draft materialized: {kimi_disk}");
    assert!(kimi_disk.contains("kimi-extra"), "kimi dropped extra model: {kimi_disk}");
    assert!(
        kimi_disk.contains("default_model = \"kimi-extra\""),
        "kimi dropped default_model: {kimi_disk}"
    );
    assert!(
        kimi_disk.contains("NOT_A_KEY"),
        "kimi touched custom_headers: {kimi_disk}"
    );

    let dsh_creds = fs::read_to_string(&dsh_creds_path).expect("read refreshed dsh credentials");
    assert!(dsh_creds.contains(SECOND), "dsh missing SECOND: {dsh_creds}");
    assert!(!dsh_creds.contains(VAR), "dsh leaked template: {dsh_creds}");
    assert!(!dsh_creds.contains("dsh-draft"), "dsh draft materialized: {dsh_creds}");
    let dsh_web = fs::read_to_string(&dsh_web_path).expect("read dsh web profile");
    assert!(dsh_web.contains("dsh-live"), "dsh web missing live entry: {dsh_web}");
    let dsh_desktop = fs::read_to_string(&dsh_desktop_path).expect("read dsh desktop profile");
    assert!(
        !dsh_desktop.contains("dsh-live"),
        "dsh refresh must not resurrect removed desktop entry: {dsh_desktop}"
    );

    let omp_path = home.join(".omp").join("agent").join("models.yml");
    let omp_disk = fs::read_to_string(&omp_path).expect("read refreshed omp models");
    assert!(omp_disk.contains(SECOND), "omp missing SECOND: {omp_disk}");
    assert!(!omp_disk.contains(VAR), "omp leaked template: {omp_disk}");
    assert!(!omp_disk.contains("omp-draft"), "omp draft materialized: {omp_disk}");

    let copilot_disk = fs::read_to_string(&copilot_path).expect("read refreshed copilot json");
    let copilot_val: serde_json::Value =
        serde_json::from_str(&copilot_disk).expect("parse refreshed copilot json");
    let copilot_live_entry = copilot_val["providers"]
        .as_array()
        .expect("providers array")
        .iter()
        .find(|p| p["name"] == "copilot-live")
        .expect("copilot-live entry");
    assert_eq!(copilot_live_entry["apiKey"], SECOND);
    assert_eq!(copilot_live_entry["bearerToken"], SECOND);
    assert!(!copilot_disk.contains(VAR), "copilot leaked template: {copilot_disk}");
    assert!(
        !copilot_disk.contains("copilot-draft"),
        "copilot draft materialized: {copilot_disk}"
    );
    let copilot_off_entry = copilot_val["providers"]
        .as_array()
        .expect("providers array")
        .iter()
        .find(|p| p["name"] == "copilot-official")
        .expect("copilot-official entry");
    assert_eq!(copilot_off_entry["apiKey"], "keep-copilot-official");

    for wb_path in [&wb_cn_path, &wb_ai_path] {
        let wb_disk = fs::read_to_string(wb_path).expect("read refreshed workbuddy models");
        assert!(wb_disk.contains(SECOND), "{} missing SECOND: {wb_disk}", wb_path.display());
        assert!(!wb_disk.contains(VAR), "{} leaked template: {wb_disk}", wb_path.display());
        assert!(!wb_disk.contains("wb-draft"), "{} draft materialized: {wb_disk}", wb_path.display());
    }

    let cb_disk = fs::read_to_string(&cb_path).expect("read refreshed codebuddy json");
    let cb_val: serde_json::Value =
        serde_json::from_str(&cb_disk).expect("parse refreshed codebuddy json");
    let cb_live_entry = cb_val["models"]
        .as_array()
        .expect("codebuddy models")
        .iter()
        .find(|m| m["id"] == "cb-live")
        .expect("cb-live entry");
    assert_eq!(cb_live_entry["apiKey"], SECOND);
    let cb_off_entry = cb_val["models"]
        .as_array()
        .expect("codebuddy models")
        .iter()
        .find(|m| m["id"] == "cb-official")
        .expect("cb-official entry");
    assert_eq!(cb_off_entry["apiKey"], "keep-cb-official");
    assert!(!cb_disk.contains(VAR), "codebuddy leaked template: {cb_disk}");
    assert!(!cb_disk.contains("cb-draft"), "codebuddy draft materialized: {cb_disk}");
    assert!(!cb_disk.contains("cb-expired"), "expired codebuddy wrote live: {cb_disk}");

    api_key_vars::resolve::cache_remove(VAR);
    assert_eq!(
        ProviderService::list(&state, AppType::Kimi).expect("list kimi")["kimi-live"]
            .settings_config["provider"]["api_key"],
        var_ref
    );
    assert_eq!(
        ProviderService::list(&state, AppType::Dsh).expect("list dsh")["dsh-live"].settings_config
            ["options"]["apiKey"],
        var_ref
    );
    assert_eq!(
        ProviderService::list(&state, AppType::Omp).expect("list omp")["omp-live"].settings_config
            ["apiKey"],
        var_ref
    );
    let copilot_listed = &ProviderService::list(&state, AppType::Copilot).expect("list copilot")
        ["copilot-live"]
        .settings_config["provider"];
    assert_eq!(copilot_listed["apiKey"], var_ref);
    assert_eq!(copilot_listed["bearerToken"], var_ref);
    assert_eq!(
        ProviderService::list(&state, AppType::Codebuddy).expect("list codebuddy")["cb-live"]
            .settings_config["apiKey"],
        var_ref
    );
    api_key_vars::resolve::cache_set(VAR, true, Some(SECOND));

    ProviderService::remove_from_live_config(&state, AppType::Omp, "omp-live")
        .expect("remove live omp provider");
    assert_eq!(
        state
            .db
            .get_provider_by_id("omp-live", &AppType::Omp)
            .expect("read omp after remove")
            .expect("omp row stays in db")
            .settings_config["apiKey"],
        var_ref
    );
    ProviderService::switch(&state, AppType::Omp, "omp-live")
        .expect("re-add omp provider");

    kimi_live.settings_config = kimi_settings("kimi-live", "literal-kimi-key");
    kimi_live.settings_config["models"]["kimi-extra"] = json!({
        "model": "kimi-extra-id",
        "max_context_size": 64000,
        "provider": "kimi-live"
    });
    ProviderService::update(&state, AppType::Kimi, None, kimi_live).expect("update kimi literal");
    assert_eq!(
        state
            .db
            .get_provider_by_id("kimi-live", &AppType::Kimi)
            .expect("read kimi")
            .expect("kimi row")
            .settings_config["provider"]["api_key"],
        "literal-kimi-key"
    );

    dsh_live.settings_config = dsh_settings("literal-dsh-key");
    ProviderService::update(&state, AppType::Dsh, None, dsh_live).expect("update dsh literal");
    assert_eq!(
        state
            .db
            .get_provider_by_id("dsh-live", &AppType::Dsh)
            .expect("read dsh")
            .expect("dsh row")
            .settings_config["options"]["apiKey"],
        "literal-dsh-key"
    );

    omp_live.settings_config = omp_settings("literal-omp-key");
    ProviderService::update(&state, AppType::Omp, None, omp_live).expect("update omp literal");
    assert_eq!(
        state
            .db
            .get_provider_by_id("omp-live", &AppType::Omp)
            .expect("read omp")
            .expect("omp row")
            .settings_config["apiKey"],
        "literal-omp-key"
    );

    copilot_live.settings_config = copilot_settings("literal-copilot-key");
    ProviderService::update(&state, AppType::Copilot, None, copilot_live)
        .expect("update copilot literal");
    let copilot_after = state
        .db
        .get_provider_by_id("copilot-live", &AppType::Copilot)
        .expect("read copilot")
        .expect("copilot row");
    assert_eq!(copilot_after.settings_config["provider"]["apiKey"], "literal-copilot-key");
    assert_eq!(
        copilot_after.settings_config["provider"]["bearerToken"],
        "literal-copilot-key"
    );

    wb_live.settings_config = wb_settings("literal-wb-key");
    ProviderService::update(&state, AppType::WorkBuddy, None, wb_live)
        .expect("update workbuddy literal");
    assert_eq!(
        state
            .db
            .get_provider_by_id("wb-live", &AppType::WorkBuddy)
            .expect("read workbuddy")
            .expect("workbuddy row")
            .settings_config["apiKey"],
        "literal-wb-key"
    );

    cb_live.settings_config = cb_settings("cb-live", "literal-cb-key");
    ProviderService::update(&state, AppType::Codebuddy, None, cb_live)
        .expect("update codebuddy literal");
    assert_eq!(
        state
            .db
            .get_provider_by_id("cb-live", &AppType::Codebuddy)
            .expect("read codebuddy")
            .expect("codebuddy row")
            .settings_config["apiKey"],
        "literal-cb-key"
    );

    api_key_vars::resolve::cache_remove(VAR);
    api_key_vars::resolve::cache_remove(expired_var);
}
